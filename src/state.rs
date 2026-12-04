use crate::{
    alerts::{self, Alerts, Rule},
    audit::{Action, AuditEvent, AuditLog, Outcome},
    captcha::Captcha,
    ip_limit::IpLimiter,
};
use rusqlite::Connection;
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Clone)]
pub struct AppState {
    db: Arc<Mutex<Connection>>,
    captcha: Arc<Captcha>,
    ip_limiter: Arc<IpLimiter>,
    audit: Arc<AuditLog>,
    alerts: Arc<Alerts>,
}

impl AppState {
    pub fn new(conn: Connection, audit: AuditLog) -> Self {
        Self::with_rules(conn, audit, alerts::default_rules())
    }

    pub fn with_rules(conn: Connection, audit: AuditLog, rules: Vec<Box<dyn Rule>>) -> Self {
        AppState {
            db: Arc::new(Mutex::new(conn)),
            captcha: Arc::new(Captcha::from_env()),
            ip_limiter: Arc::new(IpLimiter::default()),
            audit: Arc::new(audit),
            alerts: Arc::new(Alerts::with_rules(rules)),
        }
    }


    pub fn captcha(&self) -> &Captcha {
        &self.captcha
    }

    pub fn ip_limiter(&self) -> &IpLimiter {
        &self.ip_limiter
    }

    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    pub fn alerts(&self) -> &Alerts {
        &self.alerts
    }

    /// Zapisuje zdarzenie bezpieczeństwa w dzienniku.
    pub fn record(&self, event: AuditEvent) -> std::io::Result<()> {
        self.audit.record(&event)?;
        for fired in self.alerts.detect(&event) {
            let alert = self.alerts.push(&fired, event.at);
            let mut entry = AuditEvent::new(Action::Alert, Outcome::Failure)
                .at(event.at)
                .desc(format!("alert #{} [{}]: {}", alert.id, alert.rule, alert.message));
            if let Some(user) = &fired.user {
                entry = entry.user(user.as_str());
            }
            if let Some(ip) = fired.ip {
                entry = entry.ip(ip);
            }
            eprintln!("ALERT #{} [{}]: {}", alert.id, alert.rule, alert.message);
            self.audit.record(&entry)?;
        }
        Ok(())
    }

    pub fn conn(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }
}
