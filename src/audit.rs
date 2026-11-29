//! Dziennik zdarzeń bezpieczeństwa.


use crate::models::now;
use chrono::DateTime;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Domyślne położenie dziennika (względem katalogu roboczego serwera).
pub const LOG_FILE: &str = "logs/security.log";

/// Separator pól w linii dziennika.
pub const FIELD_SEP: &str = " | ";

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
        let user = self.user.as_deref().unwrap_or("-");
        let ip = self.ip.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into());
        [
            self.timestamp_utc(),
            format!("user={user}"),
            format!("ip={ip}"),
            format!("action={}", self.action.as_str()),
            format!("result={}", self.outcome.as_str()),
            format!("desc={}", self.description),
        ]
        .join(FIELD_SEP)
    }
}


pub struct AuditLog {
    path: PathBuf,
    file: Mutex<File>,
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(AuditLog {
            path,
            file: Mutex::new(file),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, event: &AuditEvent) -> io::Result<()> {
        let mut line = event.to_line();
        line.push('\n');
        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        file.write_all(line.as_bytes())?;
        file.sync_data()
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
