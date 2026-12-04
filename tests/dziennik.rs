use authlab::{AppState, audit::AuditLog, build_router, db, models::Role, session};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use std::{fs, path::PathBuf};
use tower::ServiceExt;

struct Env {
    app: Router,
    state: AppState,
    log: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let dir = std::env::temp_dir().join(format!("authlab-it-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log = dir.join("security.log");
        let state = AppState::new(db::open_in_memory().unwrap(), AuditLog::open(&log).unwrap());
        Env {
            app: build_router(state.clone()),
            state,
            log,
        }
    }

    fn login_as(&self, username: &str, role: Role) -> String {
        let conn = self.state.conn();
        let id = db::insert_user(&conn, username, "", role, "x", 0, false).unwrap();
        db::set_password(&conn, id, "x", false, None).unwrap();
        format!("sid={}", session::create(&conn, id, false).unwrap())
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        json: Option<&str>,
    ) -> StatusCode {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        let body = match json {
            Some(j) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(j.to_string())
            }
            None => Body::empty(),
        };
        let res = self
            .app
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        res.into_body().collect().await.unwrap();
        status
    }

    fn log_content(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.log.parent().unwrap());
    }
}

#[tokio::test]
async fn log_cannot_be_modified_or_deleted_through_api() {
    let env = Env::new("readonly");
    let admin = env.login_as("admin2", Role::Administrator);
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        assert_eq!(
            env.send(method.clone(), "/api/admin/logs", Some(&admin), Some("{}"))
                .await,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} /api/admin/logs"
        );
    }
    for (method, uri) in [
        (Method::DELETE, "/api/admin/logs/export"),
        (Method::GET, "/api/admin/logs/verify"),
        (Method::DELETE, "/api/admin/logs/verify"),
    ] {
        assert_eq!(
            env.send(method.clone(), uri, Some(&admin), None).await,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {uri}"
        );
    }
    assert!(env.log_content().is_empty());
}

#[tokio::test]
async fn settings_have_no_switch_for_logging() {
    let env = Env::new("settings");
    let admin = env.login_as("admin2", Role::Administrator);
    let body = r#"{"min_length":15,"forbid_repeats":false,"password_max_age_days":0,
        "session_idle_minutes":15,"max_login_attempts":5,"audit_enabled":false,"logging":false}"#;
    assert_eq!(
        env.send(Method::PUT, "/api/admin/settings", Some(&admin), Some(body))
            .await,
        StatusCode::OK
    );
    assert_eq!(
        env.send(Method::POST, "/api/logout", Some(&admin), None)
            .await,
        StatusCode::OK
    );
    assert!(env.log_content().contains("action=LOGOUT"));
}

#[tokio::test]
async fn request_fails_when_event_cannot_be_logged() {
    let env = Env::new("failclosed");
    fs::remove_file(&env.log).unwrap();
    fs::create_dir(&env.log).unwrap();
    let status = env
        .send(
            Method::POST,
            "/api/login",
            None,
            Some(r#"{"username":"jan","password":"x","website":"bot"}"#),
        )
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn log_operations_are_logged() {
    let env = Env::new("ops");
    let admin = env.login_as("admin2", Role::Administrator);
    for (method, uri) in [
        (Method::GET, "/api/admin/logs"),
        (Method::GET, "/api/admin/logs/export"),
        (Method::POST, "/api/admin/logs/verify"),
    ] {
        assert_eq!(
            env.send(method, uri, Some(&admin), None).await,
            StatusCode::OK,
            "{uri}"
        );
    }
    let log = env.log_content();
    for action in ["LOG_VIEW", "LOG_EXPORT", "LOG_VERIFY"] {
        assert!(
            log.lines()
                .any(|l| l.contains("user=admin2") && l.contains(&format!("action={action}"))),
            "brak {action}:\n{log}"
        );
    }
    assert!(log.lines().all(authlab::audit::hash_matches));
}

#[tokio::test]
async fn non_admin_cannot_read_log_and_attempt_is_logged() {
    let env = Env::new("denied");
    let editor = env.login_as("redaktor9", Role::Redaktor);
    for (method, uri) in [
        (Method::GET, "/api/admin/logs"),
        (Method::GET, "/api/admin/logs/export"),
        (Method::POST, "/api/admin/logs/verify"),
    ] {
        assert_eq!(
            env.send(method, uri, Some(&editor), None).await,
            StatusCode::FORBIDDEN,
            "{uri}"
        );
    }
    let denied = env
        .log_content()
        .lines()
        .filter(|l| l.contains("user=redaktor9") && l.contains("action=ACCESS_DENIED"))
        .count();
    assert_eq!(denied, 3);
}
