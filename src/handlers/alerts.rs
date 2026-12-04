use crate::{
    alerts::AckError,
    audit::{Action, AuditEvent, Outcome},
    error::{AppError, AppResult},
    models::{Permission, now},
    session::CurrentUser,
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
};
use serde_json::{Value, json};

pub async fn list(State(st): State<AppState>, cu: CurrentUser) -> AppResult<Json<Value>> {
    cu.require(Permission::AlertsManage)?;
    let alerts = st.alerts().list();
    let open = alerts
        .iter()
        .filter(|a| a.acknowledged_by.is_none())
        .count();
    Ok(Json(json!({ "alerts": alerts, "unacknowledged": open })))
}

pub async fn acknowledge(
    State(st): State<AppState>,
    cu: CurrentUser,
    Path(id): Path<u64>,
) -> AppResult<Json<Value>> {
    cu.require(Permission::AlertsManage)?;
    let username = cu.user().username.as_str();
    let alert = match st.alerts().acknowledge(id, username, now()) {
        Ok(alert) => alert,
        Err(AckError::NotFound) => return Err(AppError::not_found()),
        Err(AckError::AlreadyAcknowledged) => {
            return Err(AppError::conflict(
                "already_acknowledged",
                "Alert został już potwierdzony.",
            ));
        }
    };
    st.record(
        AuditEvent::new(Action::Alert, Outcome::Success)
            .user(username)
            .ip(cu.ip())
            .desc(format!("potwierdzono alert #{} [{}]", alert.id, alert.rule)),
    )?;
    Ok(Json(json!({ "alert": alert })))
}
