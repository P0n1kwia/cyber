use crate::{
    audit::{Action, AuditEvent, LogEntry, LogFilter, Outcome},
    error::{AppError, AppResult},
    models::{Permission, now},
    session::CurrentUser,
    state::AppState,
};
use axum::{
    Json,
    extract::{Query, State},
    http::header,
    response::{IntoResponse, Response},
};
use chrono::DateTime;
use serde::Deserialize;
use serde_json::{Value, json};

pub const MAX_ROWS: usize = 1000;

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct LogQuery {
    user: String,
    from: String,
    to: String,
    action: String,
    result: String,
}

impl LogQuery {
    pub fn filter(&self) -> AppResult<LogFilter> {
        let invalid = |what: &str| {
            AppError::bad_request("invalid_filter", format!("Niepoprawny filtr: {what}."))
        };
        let time = |s: &str, what: &str| match s.trim() {
            "" => Ok(None),
            t => t.parse().map(Some).map_err(|_| invalid(what)),
        };
        Ok(LogFilter {
            user: Some(self.user.trim().to_string()).filter(|u| !u.is_empty()),
            from: time(&self.from, "data od")?,
            to: time(&self.to, "data do")?,
            action: match self.action.trim() {
                "" => None,
                a => Some(Action::parse(a).ok_or_else(|| invalid("typ zdarzenia"))?),
            },
            outcome: match self.result.trim() {
                "" => None,
                r => Some(Outcome::parse(r).ok_or_else(|| invalid("wynik"))?),
            },
        })
    }
}

pub fn log_event(cu: &CurrentUser, action: Action, outcome: Outcome, desc: String) -> AuditEvent {
    AuditEvent::new(action, outcome)
        .user(cu.user().username.as_str())
        .ip(cu.ip())
        .desc(desc)
}

pub async fn list(
    State(st): State<AppState>,
    cu: CurrentUser,
    Query(q): Query<LogQuery>,
) -> AppResult<Json<Value>> {
    cu.require(Permission::LogsRead)?;
    let filter = q.filter()?;
    let (entries, malformed) = st.audit().entries()?;
    let total = entries.len();
    let mut matched: Vec<_> = entries.into_iter().filter(|e| filter.matches(e)).collect();
    let count = matched.len();
    matched.reverse();
    matched.truncate(MAX_ROWS);

    st.record(log_event(
        &cu,
        Action::LogView,
        Outcome::Success,
        format!("przeglądanie dziennika ({}; wyników: {count})", filter.describe()),
    ))?;
    Ok(Json(json!({
        "entries": matched,
        "matched": count,
        "total": total,
        "malformed": malformed,
        "limit": MAX_ROWS,
        "actions": Action::ALL.map(Action::as_str),
    })))
}

pub async fn verify(State(st): State<AppState>, cu: CurrentUser) -> AppResult<Json<Value>> {
    cu.require(Permission::LogsVerify)?;
    let report = st.audit().verify()?;
    let (outcome, desc) = if report.intact {
        (
            Outcome::Success,
            format!(
                "weryfikacja integralności: dziennik nienaruszony (wpisów: {})",
                report.entries
            ),
        )
    } else {
        let first: Vec<&str> = report.issues.iter().take(3).map(|i| i.message.as_str()).collect();
        (
            Outcome::Failure,
            format!(
                "weryfikacja integralności: WYKRYTO INGERENCJĘ – problemów: {} ({}{})",
                report.issues.len(),
                first.join(" "),
                if report.issues.len() > 3 { " …" } else { "" }
            ),
        )
    };
    st.record(log_event(&cu, Action::LogVerify, outcome, desc))?;
    Ok(Json(json!(report)))
}

fn csv_field(value: &str) -> String {
    let risky = value.len() > 1 && value.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let value = if risky { format!("'{value}") } else { value.to_string() };
    format!("\"{}\"", value.replace('"', "\"\""))
}

pub const CSV_HEADER: [&str; 7] = ["nr", "czas_utc", "uzytkownik", "ip", "zdarzenie", "wynik", "opis"];

pub fn to_csv<'a>(entries: impl IntoIterator<Item = &'a LogEntry>) -> String {
    let mut out = String::from("\u{FEFF}");
    out.push_str(&CSV_HEADER.join(","));
    out.push_str("\r\n");
    for e in entries {
        let seq = e.seq.to_string();
        let fields = [&seq, &e.time, &e.user, &e.ip, &e.action, &e.result, &e.desc];
        out.push_str(&fields.map(|f| csv_field(f)).join(","));
        out.push_str("\r\n");
    }
    out
}

pub async fn export(
    State(st): State<AppState>,
    cu: CurrentUser,
    Query(q): Query<LogQuery>,
) -> AppResult<Response> {
    cu.require(Permission::LogsRead)?;
    let filter = q.filter()?;
    let (entries, _) = st.audit().entries()?;
    let rows: Vec<&LogEntry> = entries.iter().filter(|e| filter.matches(e)).collect();
    let csv = to_csv(rows.iter().copied());

    let stamp = DateTime::from_timestamp(now(), 0)
        .map(|t| t.format("%Y%m%d-%H%M%S").to_string())
        .unwrap_or_default();
    let filename = format!("dziennik-{stamp}.csv");
    st.record(log_event(
        &cu,
        Action::LogExport,
        Outcome::Success,
        format!(
            "eksport dziennika do pliku {filename} ({}; wpisów: {})",
            filter.describe(),
            rows.len()
        ),
    ))?;
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        csv,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{entry_line, parse_entry};

    #[test]
    fn csv_quotes_and_neutralises_formulas() {
        assert_eq!(csv_field("jan"), "\"jan\"");
        assert_eq!(csv_field("a \"b\", c"), "\"a \"\"b\"\", c\"");
        assert_eq!(csv_field("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_field("+48"), "\"'+48\"");
        assert_eq!(csv_field("-"), "\"-\"");
    }

    #[test]
    fn csv_has_bom_header_and_one_row_per_entry() {
        let e = parse_entry(
            1,
            &entry_line(
                5,
                &AuditEvent::new(Action::Login, Outcome::Failure)
                    .at(0)
                    .user("@evil")
                    .desc("x, y"),
            ),
        )
        .unwrap();
        let csv = to_csv([&e]);
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(lines[0], "\u{FEFF}nr,czas_utc,uzytkownik,ip,zdarzenie,wynik,opis");
        assert_eq!(
            lines[1],
            "\"5\",\"1970-01-01T00:00:00Z\",\"'@evil\",\"-\",\"LOGIN\",\"BŁĄD\",\"x, y\""
        );
        assert_eq!(lines.len(), 3);
    }
}
