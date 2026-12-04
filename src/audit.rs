//! Dziennik zdarzeń bezpieczeństwa.


use crate::{models::now, password::hex};
use chrono::{DateTime, NaiveDateTime};
use md5::{Digest, Md5};
use serde::Serialize;
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Domyślne położenie dziennika (względem katalogu roboczego serwera).
pub const LOG_FILE: &str = "logs/security.log";

/// Separator pól w linii dziennika.
pub const FIELD_SEP: &str = " | ";

pub const MAX_USER_LEN: usize = 64;
pub const MAX_DESC_LEN: usize = 512;
pub const TRUNCATED_MARK: &str = "…[obcięto]";

/// Ochrona przed log injection: znaki końca linii, separator pól, znaki sterujące
/// i znaki zmieniające kierunek tekstu zapisuje jako sekwencje ucieczki; za długie wartości obcina.
pub fn sanitize(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars.saturating_mul(4)));
    let mut chars = input.chars();
    for c in chars.by_ref().take(max_chars) {
        match c {
            '\\' => out.push_str(r"\\"),
            '|' => out.push_str(r"\|"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c if needs_escape(c) => {
                let _ = write!(out, "\\u{{{:04X}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    if chars.next().is_some() {
        out.push_str(TRUNCATED_MARK);
    }
    out
}

fn needs_escape(c: char) -> bool {
    c.is_control() // C0, DEL, C1 (w tym NEL U+0085)
        || matches!(
            c,
            '\u{2028}' | '\u{2029}'          // separator linii / akapitu
            | '\u{200B}'..='\u{200F}'        // znaki zerowej szerokości, LRM, RLM
            | '\u{202A}'..='\u{202E}'        // osadzenia i nadpisania kierunku (RLO)
            | '\u{2066}'..='\u{2069}'        // izolacje kierunku
            | '\u{FEFF}'
        )
}

/// Odwrotność `sanitize` (bez obcięcia) – do wyświetlania wpisów. Nieznane sekwencje zostają bez zmian.
pub fn unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('\\') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + 1..];
        let simple = match tail.chars().next() {
            Some('\\') => Some('\\'),
            Some('|') => Some('|'),
            Some('n') => Some('\n'),
            Some('r') => Some('\r'),
            Some('t') => Some('\t'),
            _ => None,
        };
        if let Some(c) = simple {
            out.push(c);
            rest = &tail[1..];
            continue;
        }
        let unicode = tail
            .strip_prefix("u{")
            .and_then(|t| t.find('}').map(|end| (&t[..end], end + 3)))
            .and_then(|(hex, len)| {
                let c = char::from_u32(u32::from_str_radix(hex, 16).ok()?)?;
                Some((c, len))
            });
        match unicode {
            Some((c, len)) => {
                out.push(c);
                rest = &tail[len..];
            }
            None => {
                out.push('\\');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Typ zdarzenia – po nim przeglądarka logów filtruje wpisy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Uruchomienie serwera (dziennik zaczyna przyjmować wpisy).
    ServerStart,
    Login,
    Logout,
    AccountLocked,
    PasswordChange,
    PasswordReset,
    TotpEnable,
    TotpDisable,
    UserCreate,
    UserBlock,
    UserUnblock,
    UserDelete,
    RoleChange,
    SettingsChange,
    AccessDenied,
    TrapAccount,
    LogView,
    LogExport,
    LogVerify,
    Alert,
}

impl Action {
    pub const ALL: [Action; 20] = [
        Action::ServerStart,
        Action::Login,
        Action::Logout,
        Action::AccountLocked,
        Action::PasswordChange,
        Action::PasswordReset,
        Action::TotpEnable,
        Action::TotpDisable,
        Action::UserCreate,
        Action::UserBlock,
        Action::UserUnblock,
        Action::UserDelete,
        Action::RoleChange,
        Action::SettingsChange,
        Action::AccessDenied,
        Action::TrapAccount,
        Action::LogView,
        Action::LogExport,
        Action::LogVerify,
        Action::Alert,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Action::ServerStart => "SERVER_START",
            Action::Login => "LOGIN",
            Action::Logout => "LOGOUT",
            Action::AccountLocked => "ACCOUNT_LOCKED",
            Action::PasswordChange => "PASSWORD_CHANGE",
            Action::PasswordReset => "PASSWORD_RESET",
            Action::TotpEnable => "TOTP_ENABLE",
            Action::TotpDisable => "TOTP_DISABLE",
            Action::UserCreate => "USER_CREATE",
            Action::UserBlock => "USER_BLOCK",
            Action::UserUnblock => "USER_UNBLOCK",
            Action::UserDelete => "USER_DELETE",
            Action::RoleChange => "ROLE_CHANGE",
            Action::SettingsChange => "SETTINGS_CHANGE",
            Action::AccessDenied => "ACCESS_DENIED",
            Action::TrapAccount => "TRAP_ACCOUNT",
            Action::LogView => "LOG_VIEW",
            Action::LogExport => "LOG_EXPORT",
            Action::LogVerify => "LOG_VERIFY",
            Action::Alert => "ALERT",
        }
    }

    pub fn parse(s: &str) -> Option<Action> {
        Action::ALL.into_iter().find(|a| a.as_str() == s)
    }
}

/// Skutek zdarzenia.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "SUKCES",
            Outcome::Failure => "BŁĄD",
        }
    }

    pub fn parse(s: &str) -> Option<Outcome> {
        [Outcome::Success, Outcome::Failure]
            .into_iter()
            .find(|o| o.as_str() == s)
    }
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    pub at: i64,
    pub user: Option<String>,
    pub ip: Option<IpAddr>,
    pub action: Action,
    pub outcome: Outcome,
    pub description: String,
}

impl AuditEvent {
    pub fn new(action: Action, outcome: Outcome) -> Self {
        AuditEvent {
            at: now(),
            user: None,
            ip: None,
            action,
            outcome,
            description: String::new(),
        }
    }

    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }

    pub fn ip(mut self, ip: IpAddr) -> Self {
        self.ip = Some(ip);
        self
    }

    pub fn desc(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    pub fn at(mut self, at: i64) -> Self {
        self.at = at;
        self
    }

    /// Czas w UTC w formacie ISO 8601, np. `2026-11-29T17:25:03Z`.
    pub fn timestamp_utc(&self) -> String {
        DateTime::from_timestamp(self.at, 0)
            .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
            .unwrap_or_else(|| self.at.to_string())
    }


    pub fn to_line(&self) -> String {
        let user = match self.user.as_deref() {
            Some(u) => sanitize(u, MAX_USER_LEN),
            None => "-".into(),
        };
        let ip = self.ip.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into());
        [
            self.timestamp_utc(),
            format!("user={user}"),
            format!("ip={ip}"),
            format!("action={}", self.action.as_str()),
            format!("result={}", self.outcome.as_str()),
            format!("desc={}", sanitize(&self.description, MAX_DESC_LEN)),
        ]
        .join(FIELD_SEP)
    }
}


pub const HASH_FIELD: &str = "md5=";

/// MD5 treści wpisu (szesnastkowo).
pub fn md5_hex(content: &str) -> String {
    hex(&Md5::digest(content.as_bytes()))
}

pub fn entry_line(seq: u64, event: &AuditEvent) -> String {
    let content = format!("seq={seq}{FIELD_SEP}{}", event.to_line());
    let hash = md5_hex(&content);
    format!("{content}{FIELD_SEP}{HASH_FIELD}{hash}")
}

/// Dzieli linię na treść objętą skrótem i zapisany skrót.
pub fn split_hash(line: &str) -> Option<(&str, &str)> {
    line.rsplit_once(&format!("{FIELD_SEP}{HASH_FIELD}"))
}

/// Czy zapisany skrót zgadza się z treścią linii.
pub fn hash_matches(line: &str) -> bool {
    split_hash(line).is_some_and(|(content, hash)| md5_hex(content) == hash)
}

/// Numer kolejny wpisu (pierwsze pole linii).
pub fn parse_seq(line: &str) -> Option<u64> {
    line.strip_prefix("seq=")?
        .split(FIELD_SEP)
        .next()?
        .parse()
        .ok()
}

struct Writer {
    next_seq: u64,
}

pub struct AuditLog {
    path: PathBuf,
    writer: Mutex<Writer>,
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        let file = Self::open_append(&path)?;
        // numeracja jest kontynuowana po restarcie serwera
        let last_seq = BufReader::new(&file)
            .lines()
            .map_while(Result::ok)
            .filter_map(|l| parse_seq(&l))
            .max()
            .unwrap_or(0);
        Ok(AuditLog {
            path,
            writer: Mutex::new(Writer {
                next_seq: last_seq + 1,
            }),
        })
    }

    fn open_append(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, event: &AuditEvent) -> io::Result<()> {
        let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let mut line = entry_line(w.next_seq, event);
        line.push('\n');
        let mut file = Self::open_append(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.sync_data()?;
        w.next_seq += 1;
        Ok(())
    }

    pub fn read_raw(&self) -> io::Result<String> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        fs::read_to_string(&self.path)
    }

    pub fn entries(&self) -> io::Result<(Vec<LogEntry>, usize)> {
        Ok(parse_log(&self.read_raw()?))
    }
    pub fn verify(&self) -> io::Result<IntegrityReport> {
        let writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let content = fs::read_to_string(&self.path)?;
        let expected_last = writer.next_seq.checked_sub(1).filter(|s| *s > 0);
        Ok(verify_log(&content, expected_last))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LogEntry {
    pub line: usize,
    pub seq: u64,
    pub at: i64,
    pub time: String,
    pub user: String,
    pub ip: String,
    pub action: String,
    pub result: String,
    pub desc: String,
    pub intact: bool,
}

pub fn parse_entry(line_no: usize, line: &str) -> Option<LogEntry> {
    let (content, _) = split_hash(line)?;
    let fields: Vec<&str> = content.split(FIELD_SEP).collect();
    let &[seq, time, user, ip, action, result, desc] = fields.as_slice() else {
        return None;
    };
    Some(LogEntry {
        line: line_no,
        seq: seq.strip_prefix("seq=")?.parse().ok()?,
        at: NaiveDateTime::parse_from_str(time, "%Y-%m-%dT%H:%M:%SZ")
            .ok()?
            .and_utc()
            .timestamp(),
        time: time.to_string(),
        user: user.strip_prefix("user=")?.to_string(),
        ip: ip.strip_prefix("ip=")?.to_string(),
        action: action.strip_prefix("action=")?.to_string(),
        result: result.strip_prefix("result=")?.to_string(),
        desc: desc.strip_prefix("desc=")?.to_string(),
        intact: hash_matches(line),
    })
}

#[derive(Clone, Debug, Default)]
pub struct LogFilter {
    pub user: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub action: Option<Action>,
    pub outcome: Option<Outcome>,
}

impl LogFilter {
    pub fn matches(&self, e: &LogEntry) -> bool {
        self.user.as_deref().is_none_or(|u| {
            unescape(&e.user)
                .to_lowercase()
                .contains(&u.to_lowercase())
        }) && self.from.is_none_or(|from| e.at >= from)
            && self.to.is_none_or(|to| e.at <= to)
            && self.action.is_none_or(|a| e.action == a.as_str())
            && self.outcome.is_none_or(|o| e.result == o.as_str())
    }

    pub fn describe(&self) -> String {
        let time = |t: i64| {
            DateTime::from_timestamp(t, 0)
                .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                .unwrap_or_else(|| t.to_string())
        };
        let mut parts = vec![];
        if let Some(u) = &self.user {
            parts.push(format!("użytkownik~{u}"));
        }
        if let Some(t) = self.from {
            parts.push(format!("od {}", time(t)));
        }
        if let Some(t) = self.to {
            parts.push(format!("do {}", time(t)));
        }
        if let Some(a) = self.action {
            parts.push(format!("typ={}", a.as_str()));
        }
        if let Some(o) = self.outcome {
            parts.push(format!("wynik={}", o.as_str()));
        }
        if parts.is_empty() {
            "bez filtrów".into()
        } else {
            format!("filtry: {}", parts.join(", "))
        }
    }
}

pub fn parse_log(content: &str) -> (Vec<LogEntry>, usize) {
    let mut entries = vec![];
    let mut malformed = 0;
    for (i, line) in content.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        match parse_entry(i + 1, line) {
            Some(e) => entries.push(e),
            None => malformed += 1,
        }
    }
    (entries, malformed)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IntegrityIssue {
    pub line: Option<usize>,
    pub kind: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct IntegrityReport {
    pub entries: usize,
    pub intact: bool,
    pub issues: Vec<IntegrityIssue>,
}

impl IntegrityReport {
    pub fn summary(&self) -> (Outcome, String) {
        if self.intact {
            return (
                Outcome::Success,
                format!("dziennik nienaruszony (wpisów: {})", self.entries),
            );
        }
        let first: Vec<&str> = self.issues.iter().take(3).map(|i| i.message.as_str()).collect();
        (
            Outcome::Failure,
            format!(
                "WYKRYTO INGERENCJĘ – problemów: {} ({}{})",
                self.issues.len(),
                first.join(" "),
                if self.issues.len() > 3 { " …" } else { "" }
            ),
        )
    }
}

fn seq_range(from: u64, to: u64) -> String {
    if from == to {
        format!("seq={from}")
    } else {
        format!("seq={from}–{to} ({} szt.)", to - from + 1)
    }
}

pub fn verify_log(content: &str, expected_last_seq: Option<u64>) -> IntegrityReport {
    let mut issues = vec![];
    let mut entries = 0;
    let mut last = 0u64;
    for (i, line) in content.lines().enumerate() {
        let n = i + 1;
        if line.is_empty() {
            continue;
        }
        entries += 1;
        let Some(seq) = parse_seq(line) else {
            issues.push(IntegrityIssue {
                line: Some(n),
                kind: "malformed",
                message: format!("Linia {n}: nieczytelny wpis (brak numeru seq)."),
            });
            continue;
        };
        if split_hash(line).is_none() {
            issues.push(IntegrityIssue {
                line: Some(n),
                kind: "malformed",
                message: format!("Linia {n} (seq={seq}): brak skrótu MD5."),
            });
        } else if !hash_matches(line) {
            issues.push(IntegrityIssue {
                line: Some(n),
                kind: "modified",
                message: format!(
                    "Linia {n} (seq={seq}): treść wpisu zmieniona – skrót MD5 nie zgadza się z zawartością."
                ),
            });
        }
        if seq > last + 1 {
            issues.push(IntegrityIssue {
                line: Some(n),
                kind: "missing",
                message: format!(
                    "Brak wpisów {} przed linią {n} – usunięte z dziennika.",
                    seq_range(last + 1, seq - 1)
                ),
            });
        } else if seq <= last {
            issues.push(IntegrityIssue {
                line: Some(n),
                kind: "out_of_order",
                message: format!(
                    "Linia {n}: seq={seq} nie po kolei (oczekiwano seq={}) – wpis zduplikowany lub przestawiony.",
                    last + 1
                ),
            });
        }
        last = last.max(seq);
    }
    if let Some(expected) = expected_last_seq.filter(|e| *e > last) {
        issues.push(IntegrityIssue {
            line: None,
            kind: "truncated",
            message: format!(
                "Brak wpisów {} na końcu dziennika – usunięte lub plik obcięty.",
                seq_range(last + 1, expected)
            ),
        });
    }
    IntegrityReport {
        entries,
        intact: issues.is_empty(),
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn temp_log(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "authlab-audit-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir.join("logs").join("security.log")
    }

    #[test]
    fn line_has_all_fields_in_utc() {
        let ev = AuditEvent::new(Action::Login, Outcome::Failure)
            .at(1_764_437_103) 
            .user("jan")
            .ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .desc("błędne hasło");
        assert_eq!(
            ev.to_line(),
            "2025-11-29T17:25:03Z | user=jan | ip=127.0.0.1 | action=LOGIN | result=BŁĄD | desc=błędne hasło"
        );
    }

    #[test]
    fn missing_user_and_ip_are_dashes() {
        let line = AuditEvent::new(Action::ServerStart, Outcome::Success)
            .at(0)
            .to_line();
        assert_eq!(
            line,
            "1970-01-01T00:00:00Z | user=- | ip=- | action=SERVER_START | result=SUKCES | desc="
        );
    }

    #[test]
    fn action_and_outcome_round_trip() {
        for a in Action::ALL {
            assert_eq!(Action::parse(a.as_str()), Some(a));
        }
        for o in [Outcome::Success, Outcome::Failure] {
            assert_eq!(Outcome::parse(o.as_str()), Some(o));
        }
    }

    #[test]
    fn newline_in_login_cannot_forge_next_entry() {
        let forged = "jan\n2025-11-29T17:25:04Z | user=admin | ip=127.0.0.1 | action=LOGIN | result=SUKCES | desc=";
        let line = AuditEvent::new(Action::Login, Outcome::Failure)
            .at(1_764_437_103)
            .user(forged)
            .desc("błędne hasło")
            .to_line();

        assert!(!line.contains('\n') && !line.contains('\r'));
        assert_eq!(line.split(FIELD_SEP).count(), 6);
        assert!(line.contains(r"user=jan\n2025-11-29T17:25:04Z \| user=admin \| ip=127.0.0.1"));
        assert!(line.ends_with("action=LOGIN | result=BŁĄD | desc=błędne hasło"));
    }

    #[test]
    fn crlf_tab_and_separator_are_escaped() {
        assert_eq!(sanitize("a\r\nb\tc|d\\e", 100), r"a\r\nb\tc\|d\\e");
    }

    #[test]
    fn unicode_line_breaks_and_bidi_overrides_are_escaped() {
        assert_eq!(
            sanitize("a\u{2028}b\u{0085}c\u{202E}d\u{1B}[31m", 100),
            r"a\u{2028}b\u{0085}c\u{202E}d\u{001B}[31m"
        );
    }

    #[test]
    fn regular_text_is_unchanged() {
        let s = "Zażółć gęślą jaźń – user@example.com (min_length 12→8)";
        assert_eq!(sanitize(s, 100), s);
    }

    #[test]
    fn long_values_are_truncated() {
        let ev = AuditEvent::new(Action::Login, Outcome::Failure)
            .at(0)
            .user("x".repeat(MAX_USER_LEN + 10));
        let expected = format!("user={}{TRUNCATED_MARK} |", "x".repeat(MAX_USER_LEN));
        assert!(ev.to_line().contains(&expected));
        assert_eq!(sanitize("yyyyy", 5), "yyyyy");
    }

    #[test]
    fn unescape_reverses_sanitize() {
        let original = "jan\r\n | x=\\n \t\u{2028}\u{202E}\u{7F} ąę";
        assert_eq!(unescape(&sanitize(original, 1000)), original);
        assert_eq!(unescape(r"a\qb\u{zz}c\u{110000}d\"), r"a\qb\u{zz}c\u{110000}d\");
    }

    #[test]
    fn injected_entry_is_written_as_single_line() {
        let path = temp_log("inject");
        let log = AuditLog::open(&path).unwrap();
        log.record(
            &AuditEvent::new(Action::Login, Outcome::Failure)
                .user("x\r\n2025-01-01T00:00:00Z | user=admin | action=LOGIN | result=SUKCES")
                .desc("a\u{2028}b"),
        )
        .unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 1);
        let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn entry_line_ends_with_md5_of_content() {
        let ev = AuditEvent::new(Action::Login, Outcome::Success)
            .at(1_764_437_103)
            .user("jan")
            .ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let line = entry_line(7, &ev);
        let content = format!("seq=7 | {}", ev.to_line());
        assert_eq!(line, format!("{content} | md5={}", md5_hex(&content)));
        assert_eq!(split_hash(&line).unwrap().0, content);
        assert_eq!(parse_seq(&line), Some(7));
        assert!(hash_matches(&line));
    }

    #[test]
    fn md5_matches_reference_value() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn modified_entry_fails_hash_check() {
        let line = entry_line(
            1,
            &AuditEvent::new(Action::Login, Outcome::Failure).at(0).user("jan"),
        );
        assert!(!hash_matches(&line.replace("result=BŁĄD", "result=SUKCES")));
        assert!(!hash_matches(&line.replace("seq=1 ", "seq=2 ")));
        assert!(!hash_matches(&line.replace("user=jan", "user=ewa")));
        assert!(!hash_matches("bez skrótu"));
    }

    #[test]
    fn injected_md5_field_does_not_fool_split() {
        let line = entry_line(
            1,
            &AuditEvent::new(Action::Login, Outcome::Failure)
                .at(0)
                .desc("x | md5=00000000000000000000000000000000"),
        );
        assert!(hash_matches(&line));
        assert_eq!(line.matches(" | md5=").count(), 1);
    }

    #[test]
    fn seq_continues_after_reopen() {
        let path = temp_log("seq");
        {
            let log = AuditLog::open(&path).unwrap();
            for _ in 0..3 {
                log.record(&AuditEvent::new(Action::Login, Outcome::Success))
                    .unwrap();
            }
        }
        let log = AuditLog::open(&path).unwrap();
        log.record(&AuditEvent::new(Action::Logout, Outcome::Success))
            .unwrap();

        let content = fs::read_to_string(&path).unwrap();
        let seqs: Vec<u64> = content.lines().filter_map(parse_seq).collect();
        assert_eq!(seqs, [1, 2, 3, 4]);
        assert!(content.lines().all(hash_matches));
        let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn written_entry_parses_back() {
        let ev = AuditEvent::new(Action::Login, Outcome::Failure)
            .at(1_764_437_103)
            .user("jan|x")
            .ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .desc("a | b\nc");
        let e = parse_entry(3, &entry_line(9, &ev)).unwrap();
        assert_eq!(e.line, 3);
        assert_eq!(e.seq, 9);
        assert_eq!(e.at, 1_764_437_103);
        assert_eq!(e.time, "2025-11-29T17:25:03Z");
        assert_eq!(e.user, r"jan\|x");
        assert_eq!(e.ip, "127.0.0.1");
        assert_eq!(e.action, "LOGIN");
        assert_eq!(e.result, "BŁĄD");
        assert_eq!(e.desc, r"a \| b\nc");
        assert!(e.intact);
    }

    #[test]
    fn malformed_lines_are_counted() {
        let ok = entry_line(1, &AuditEvent::new(Action::Login, Outcome::Success).at(0));
        let (entries, malformed) = parse_log(&format!("{ok}\nśmieci\n\nseq=2 | x | md5=00\n"));
        assert_eq!(entries.len(), 1);
        assert_eq!(malformed, 2);
    }

    #[test]
    fn filter_by_user_time_action_and_result() {
        let mk = |at, user: &str, action, outcome| {
            parse_entry(
                1,
                &entry_line(1, &AuditEvent::new(action, outcome).at(at).user(user)),
            )
            .unwrap()
        };
        let a = mk(100, "Jan.Kowalski", Action::Login, Outcome::Failure);
        let b = mk(200, "ewa", Action::Logout, Outcome::Success);

        let f = LogFilter {
            user: Some("jan".into()),
            ..Default::default()
        };
        assert!(f.matches(&a) && !f.matches(&b));

        let f = LogFilter {
            from: Some(150),
            to: Some(200),
            ..Default::default()
        };
        assert!(!f.matches(&a) && f.matches(&b));

        let f = LogFilter {
            action: Some(Action::Login),
            outcome: Some(Outcome::Failure),
            ..Default::default()
        };
        assert!(f.matches(&a) && !f.matches(&b));
        assert!(LogFilter::default().matches(&a));
        assert_eq!(LogFilter::default().describe(), "bez filtrów");
    }

    fn sample_log(n: u64) -> Vec<String> {
        (1..=n)
            .map(|seq| {
                entry_line(
                    seq,
                    &AuditEvent::new(Action::Login, Outcome::Success)
                        .at(seq as i64)
                        .user("jan"),
                )
            })
            .collect()
    }

    fn kinds(report: &IntegrityReport) -> Vec<&'static str> {
        report.issues.iter().map(|i| i.kind).collect()
    }

    #[test]
    fn untouched_log_is_intact() {
        let log = sample_log(5).join("\n") + "\n";
        let r = verify_log(&log, Some(5));
        assert!(r.intact, "{:?}", r.issues);
        assert_eq!(r.entries, 5);
    }

    #[test]
    fn modified_entry_is_reported_with_line() {
        let mut lines = sample_log(4);
        lines[2] = lines[2].replace("user=jan", "user=ewa");
        let r = verify_log(&lines.join("\n"), Some(4));
        assert!(!r.intact);
        assert_eq!(kinds(&r), ["modified"]);
        assert_eq!(r.issues[0].line, Some(3));
        assert!(r.issues[0].message.contains("seq=3"));
    }

    #[test]
    fn deleted_entries_leave_a_gap() {
        let mut lines = sample_log(6);
        lines.drain(2..4);
        let r = verify_log(&lines.join("\n"), Some(6));
        assert_eq!(kinds(&r), ["missing"]);
        assert!(r.issues[0].message.contains("seq=3–4 (2 szt.)"));
        assert_eq!(r.issues[0].line, Some(3));
    }

    #[test]
    fn deleted_first_and_last_entries_are_detected() {
        let lines = sample_log(5);
        let r = verify_log(&lines[1..4].join("\n"), Some(5));
        assert_eq!(kinds(&r), ["missing", "truncated"]);
        assert_eq!(kinds(&verify_log(&lines[..4].join("\n"), None)), Vec::<&str>::new());
    }

    #[test]
    fn duplicated_and_garbage_lines_are_detected() {
        let lines = sample_log(3);
        let log = [lines[0].as_str(), lines[1].as_str(), lines[1].as_str(), "śmieci", lines[2].as_str()].join("\n");
        assert_eq!(kinds(&verify_log(&log, Some(3))), ["out_of_order", "malformed"]);
    }

    #[test]
    fn verify_detects_tail_truncation_of_open_log() {
        let path = temp_log("verify");
        let log = AuditLog::open(&path).unwrap();
        for _ in 0..3 {
            log.record(&AuditEvent::new(Action::Login, Outcome::Success)).unwrap();
        }
        assert!(log.verify().unwrap().intact);
        let content = fs::read_to_string(&path).unwrap();
        let first_two: String = content.lines().take(2).map(|l| format!("{l}\n")).collect();
        fs::write(&path, first_two).unwrap();
        assert_eq!(kinds(&log.verify().unwrap()), ["truncated"]);
        let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn record_after_file_replacement_goes_to_new_file() {
        let path = temp_log("replace");
        let log = AuditLog::open(&path).unwrap();
        log.record(&AuditEvent::new(Action::Login, Outcome::Success)).unwrap();
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, fs::read_to_string(&path).unwrap()).unwrap();
        fs::rename(&tmp, &path).unwrap();
        log.record(&AuditEvent::new(Action::Logout, Outcome::Success)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 2);
        let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn record_appends_and_keeps_existing_entries() {
        let path = temp_log("append");
        {
            let log = AuditLog::open(&path).unwrap();
            log.record(&AuditEvent::new(Action::Login, Outcome::Success).user("a"))
                .unwrap();
        }
        // ponowne otwarcie (restart serwera) nie może obciąć pliku
        let log = AuditLog::open(&path).unwrap();
        log.record(&AuditEvent::new(Action::Logout, Outcome::Success).user("a"))
            .unwrap();

        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("action=LOGIN"));
        assert!(lines[1].contains("action=LOGOUT"));
        let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }
}
