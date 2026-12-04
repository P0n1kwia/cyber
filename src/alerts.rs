use crate::audit::AuditEvent;
use serde::Serialize;
use std::{net::IpAddr, sync::Mutex};

pub const MAX_ALERTS: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fired {
    pub rule: &'static str,
    pub user: Option<String>,
    pub ip: Option<IpAddr>,
    pub message: String,
}

pub trait Rule: Send {
    fn observe(&mut self, event: &AuditEvent) -> Option<Fired>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Alert {
    pub id: u64,
    pub at: i64,
    pub rule: String,
    pub user: Option<String>,
    pub ip: Option<String>,
    pub message: String,
    pub acknowledged_by: Option<String>,
    pub acknowledged_at: Option<i64>,
}

#[derive(Default)]
struct Store {
    alerts: Vec<Alert>,
    next_id: u64,
}

pub enum AckError {
    NotFound,
    AlreadyAcknowledged,
}

#[derive(Default)]
pub struct Alerts {
    rules: Mutex<Vec<Box<dyn Rule>>>,
    store: Mutex<Store>,
}

pub fn default_rules() -> Vec<Box<dyn Rule>> {
    vec![]
}

impl Alerts {
    pub fn with_rules(rules: Vec<Box<dyn Rule>>) -> Self {
        Alerts {
            rules: Mutex::new(rules),
            store: Mutex::default(),
        }
    }

    pub fn detect(&self, event: &AuditEvent) -> Vec<Fired> {
        let mut rules = self.rules.lock().unwrap_or_else(|e| e.into_inner());
        rules.iter_mut().filter_map(|r| r.observe(event)).collect()
    }

    pub fn push(&self, fired: &Fired, at: i64) -> Alert {
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        store.next_id += 1;
        let alert = Alert {
            id: store.next_id,
            at,
            rule: fired.rule.to_string(),
            user: fired.user.clone(),
            ip: fired.ip.map(|ip| ip.to_string()),
            message: fired.message.clone(),
            acknowledged_by: None,
            acknowledged_at: None,
        };
        store.alerts.push(alert.clone());
        if store.alerts.len() > MAX_ALERTS {
            if let Some(pos) = store
                .alerts
                .iter()
                .position(|a| a.acknowledged_by.is_some())
            {
                store.alerts.remove(pos);
            } else {
                store.alerts.remove(0);
            }
        }
        alert
    }

    pub fn list(&self) -> Vec<Alert> {
        let store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        store.alerts.iter().rev().cloned().collect()
    }

    pub fn acknowledge(&self, id: u64, by: &str, at: i64) -> Result<Alert, AckError> {
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let alert = store
            .alerts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or(AckError::NotFound)?;
        if alert.acknowledged_by.is_some() {
            return Err(AckError::AlreadyAcknowledged);
        }
        alert.acknowledged_by = Some(by.to_string());
        alert.acknowledged_at = Some(at);
        Ok(alert.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Action, Outcome};

    struct EveryFailure;

    impl Rule for EveryFailure {
        fn observe(&mut self, event: &AuditEvent) -> Option<Fired> {
            (event.outcome == Outcome::Failure).then(|| Fired {
                rule: "test",
                user: event.user.clone(),
                ip: event.ip,
                message: "błąd".into(),
            })
        }
    }

    fn fired(n: u64) -> Fired {
        Fired {
            rule: "r",
            user: None,
            ip: None,
            message: n.to_string(),
        }
    }

    #[test]
    fn rules_see_every_event() {
        let alerts = Alerts::with_rules(vec![Box::new(EveryFailure)]);
        let ok = AuditEvent::new(Action::Login, Outcome::Success);
        let bad = AuditEvent::new(Action::Login, Outcome::Failure).user("jan");
        assert!(alerts.detect(&ok).is_empty());
        let hits = alerts.detect(&bad);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].user.as_deref(), Some("jan"));
    }

    #[test]
    fn alerts_are_numbered_and_listed_newest_first() {
        let alerts = Alerts::default();
        assert_eq!(alerts.push(&fired(1), 10).id, 1);
        assert_eq!(alerts.push(&fired(2), 20).id, 2);
        let ids: Vec<u64> = alerts.list().iter().map(|a| a.id).collect();
        assert_eq!(ids, [2, 1]);
    }

    #[test]
    fn alert_can_be_acknowledged_once() {
        let alerts = Alerts::default();
        let id = alerts.push(&fired(1), 10).id;
        let acked = alerts.acknowledge(id, "ADMIN", 30).ok().unwrap();
        assert_eq!(acked.acknowledged_by.as_deref(), Some("ADMIN"));
        assert!(matches!(
            alerts.acknowledge(id, "ADMIN", 40),
            Err(AckError::AlreadyAcknowledged)
        ));
        assert!(matches!(
            alerts.acknowledge(99, "ADMIN", 40),
            Err(AckError::NotFound)
        ));
    }

    #[test]
    fn oldest_acknowledged_alert_is_dropped_first() {
        let alerts = Alerts::default();
        for n in 0..MAX_ALERTS as u64 {
            alerts.push(&fired(n), 0);
        }
        alerts.acknowledge(5, "ADMIN", 0).ok().unwrap();
        alerts.push(&fired(999), 0);
        let list = alerts.list();
        assert_eq!(list.len(), MAX_ALERTS);
        assert!(list.iter().all(|a| a.id != 5));
        assert!(list.iter().any(|a| a.id == 1));
    }
}
