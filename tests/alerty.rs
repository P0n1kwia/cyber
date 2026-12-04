use authlab::{
    AppState,
    alerts::{Fired, Rule},
    audit::{Action, AuditEvent, AuditLog},
    build_router, db,
    models::Role,
    session,
};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use serde_json::Value;
use std::{fs, path::PathBuf};
use tower::ServiceExt;

struct OnLogout;

impl Rule for OnLogout {
    fn observe(&mut self, event: &AuditEvent) -> Option<Fired> {
        (event.action == Action::Logout).then(|| Fired {
            rule: "test-wylogowanie",
            user: event.user.clone(),
            ip: event.ip,
            message: "wylogowanie".into(),
        })
    }
}

struct Env {
    app: Router,
    state: AppState,
    log: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let dir =
            std::env::temp_dir().join(format!("authlab-alerty-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log = dir.join("security.log");
        let state = AppState::with_rules(
            db::open_in_memory().unwrap(),
            AuditLog::open(&log).unwrap(),
            vec![Box::new(OnLogout)],
        );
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

    async fn send(&self, method: Method, uri: &str, cookie: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.log.parent().unwrap());
    }
}

#[tokio::test]
async fn fired_rule_shows_alert_in_admin_panel_and_log() {
    let env = Env::new("panel");
    let admin = env.login_as("admin2", Role::Administrator);
    let editor = env.login_as("redaktor9", Role::Redaktor);

    let (status, body) = env.send(Method::GET, "/api/admin/alerts", &admin).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["unacknowledged"], 0);

    env.send(Method::POST, "/api/logout", &editor).await;

    let (_, body) = env.send(Method::GET, "/api/admin/alerts", &admin).await;
    assert_eq!(body["unacknowledged"], 1);
    let alert = &body["alerts"][0];
    assert_eq!(alert["id"], 1);
    assert_eq!(alert["rule"], "test-wylogowanie");
    assert_eq!(alert["user"], "redaktor9");

    let log = fs::read_to_string(&env.log).unwrap();
    assert!(log.lines().any(|l| l.contains("user=redaktor9")
        && l.contains("action=ALERT")
        && l.contains("alert #1 [test-wylogowanie]")));

    let (status, body) = env
        .send(Method::POST, "/api/admin/alerts/1/ack", &admin)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["alert"]["acknowledged_by"], "admin2");
    let (status, _) = env
        .send(Method::POST, "/api/admin/alerts/1/ack", &admin)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = env
        .send(Method::POST, "/api/admin/alerts/7/ack", &admin)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, body) = env.send(Method::GET, "/api/admin/alerts", &admin).await;
    assert_eq!(body["unacknowledged"], 0);
    let log = fs::read_to_string(&env.log).unwrap();
    assert!(log.contains("potwierdzono alert #1 [test-wylogowanie]"));
}

#[tokio::test]
async fn only_admin_sees_alerts() {
    let env = Env::new("perm");
    let editor = env.login_as("redaktor9", Role::Redaktor);
    for (method, uri) in [
        (Method::GET, "/api/admin/alerts"),
        (Method::POST, "/api/admin/alerts/1/ack"),
    ] {
        assert_eq!(
            env.send(method, uri, &editor).await.0,
            StatusCode::FORBIDDEN
        );
    }
}
