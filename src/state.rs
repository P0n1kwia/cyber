use crate::{
    audit::{AuditEvent, AuditLog},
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
}

impl AppState {
    pub fn new(conn: Connection, audit: AuditLog) -> Self {
        AppState {
            db: Arc::new(Mutex::new(conn)),
            captcha: Arc::new(Captcha::from_env()),
            ip_limiter: Arc::new(IpLimiter::default()),
            audit: Arc::new(audit),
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

    /// Zapisuje zdarzenie bezpieczeństwa w dzienniku.
    pub fn record(&self, event: AuditEvent) -> std::io::Result<()> {
        self.audit.record(&event)
    }

    pub fn conn(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }
}
