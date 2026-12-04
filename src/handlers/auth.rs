use crate::{
    audit::{Action, AuditEvent, Outcome},
    canary,
    client_ip::ClientIp,
    db,
    error::{AppError, AppResult},
    models::now,
    password, policy,
    session::{self, RestrictedUser},
    settings,
    state::AppState,
    totp,
};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use rusqlite::OptionalExtension;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::IpAddr;

#[derive(Deserialize)]
pub struct LoginReq {
    username: String,
    password: String,
    /// Pole-pułapka człowiek go nie widzi, więc zostaje puste; bot je wypełnia.
    #[serde(default)]
    website: String,
    /// Token z widżetu reCAPTCHA; brak tokenu kończy się odrzuceniem (`captcha_failed`).
    #[serde(default)]
    captcha_token: String,
}

fn account_locked(secs_left: i64) -> AppError {
    AppError::too_many_requests(
        "account_locked",
        format!(
            "Konto jest zablokowane po zbyt wielu błędnych próbach. Spróbuj ponownie za {}:{:02}.",
            secs_left / 60,
            secs_left % 60
        ),
    )
    .with_extra(json!({ "retry_after_secs": secs_left }))
}

fn ip_limited(secs_left: i64) -> AppError {
    AppError::too_many_requests(
        "ip_limited",
        format!(
            "Zbyt wiele nieudanych prób logowania z tego adresu. Spróbuj ponownie za {}:{:02}.",
            secs_left / 60,
            secs_left % 60
        ),
    )
    .with_extra(json!({ "retry_after_secs": secs_left }))
}

/// Wpis dziennika o próbie logowania. Hasło ani kod TOTP nigdy nie trafiają do opisu.
fn login_event(outcome: Outcome, username: &str, ip: IpAddr, desc: impl Into<String>) -> AuditEvent {
    AuditEvent::new(Action::Login, outcome)
        .user(username)
        .ip(ip)
        .desc(desc)
}

/// POST /api/login – identyfikacja (login) i uwierzytelnienie (hasło).
pub async fn login(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<LoginReq>,
) -> AppResult<Response> {
    let username = req.username.trim();
    let failed = |desc: &str| login_event(Outcome::Failure, username, ip, desc);

    if username.eq_ignore_ascii_case(canary::TRAP_USERNAME) {
        let alert_sent = canary::trap_triggered(username);
        st.record(
            AuditEvent::new(Action::TrapAccount, Outcome::Failure)
                .user(username)
                .ip(ip)
                .desc(if alert_sent {
                    "próba logowania na konto-pułapkę – wysłano alert Canarytoken"
                } else {
                    "próba logowania na konto-pułapkę – brak CANARY_URL, alert niewysłany"
                }),
        )?;
    }

    // Wypełnione pole-pułapka = bot. Odrzucamy przed jakąkolwiek weryfikacją i nie zliczamy próby na koncie.
    if !req.website.trim().is_empty() {
        st.record(failed("wykryto bota – wypełnione ukryte pole formularza"))?;
        return Err(AppError::forbidden(
            "bot_detected",
            "Wykryto automatyczne żądanie. Logowanie odrzucone.",
        ));
    }

    
    if let Some(secs_left) = st.ip_limiter().blocked_for(ip, now()) {
        st.record(failed(&format!(
            "odrzucone – limit nieudanych prób z adresu IP (jeszcze {secs_left} s)"
        )))?;
        return Err(ip_limited(secs_left));
    }

    // CAPTCHA przed blokadą i hasłem: bot bez tokenu nie sprawdza haseł ani nie liczy hashy Argon2.
    if let Err(e) = st.captcha().require(&req.captcha_token).await {
        st.record(failed("weryfikacja CAPTCHA nieudana"))?;
        return Err(e);
    }

    let user = db::find_user_by_username(&st.conn(), username)?;
    let user_id = user.as_ref().map(|u| u.id);
    let t = now();

    // Konto zablokowane po zbyt wielu błędnych próbach: nie sprawdzamy hasła, podajemy czas do końca blokady.
    if let Some(u) = user.as_ref().filter(|u| u.locked_until > t) {
        st.record(failed(&format!(
            "konto zablokowane czasowo po błędnych próbach (jeszcze {} s)",
            u.locked_until - t
        )))?;
        return Err(account_locked(u.locked_until - t));
    }

    let password_ok = match &user {
        Some(u) => password::verify_async(req.password, u.password_hash.clone()).await,
        None => false,
    };

    // Ten sam komunikat dla nieistniejącego loginu i błędnego hasła.
    let Some(user) = user.filter(|_| password_ok) else {
        // Każde błędne logowanie (także na nieistniejący login) wlicza się do limitu adresu IP.
        st.ip_limiter().record_failure(ip, t);
        // W dzienniku rozróżniamy przypadki (do wykrywania ataków); użytkownik dostaje ten sam komunikat.
        let Some(id) = user_id else {
            st.record(failed("nieistniejący login"))?;
            return Err(AppError::unauthorized(
                "invalid_credentials",
                "Login lub hasło niepoprawne",
            ));
        };
        st.record(failed("błędne hasło"))?;
        // Błędne hasło do istniejącego konta wlicza się do limitu prób konta.
        {
            let conn = st.conn();
            let max_attempts = settings::load(&conn)?.max_login_attempts;
            let locked_until = db::register_failed_login(&conn, id, max_attempts, t)?;
            if locked_until > t {
                st.record(
                    AuditEvent::new(Action::AccountLocked, Outcome::Success)
                        .user(username)
                        .ip(ip)
                        .desc(format!(
                            "blokada konta na {} s po {max_attempts} nieudanych próbach logowania",
                            locked_until - t
                        )),
                )?;
                return Err(account_locked(locked_until - t));
            }
        }
        return Err(AppError::unauthorized(
            "invalid_credentials",
            "Login lub hasło niepoprawne",
        ));
    };

    if user.failed_attempts > 0 {
        db::reset_failed_logins(&st.conn(), user.id)?;
    }

    // Poniższe komunikaty zobaczy tylko ktoś, kto podał poprawne hasło.
    let failed = |desc: &str| login_event(Outcome::Failure, &user.username, ip, desc);
    if user.is_blocked {
        st.record(failed("poprawne hasło, ale konto zablokowane przez administratora"))?;
        return Err(AppError::forbidden(
            "account_blocked",
            "Konto jest zablokowane. Skontaktuj się z administratorem.",
        ));
    }
    if user.one_time_expires_at.is_some_and(|expires| t > expires) {
        st.record(failed("hasło jednorazowe wygasło"))?;
        return Err(AppError::forbidden(
            "one_time_expired",
            "Hasło jednorazowe wygasło. Poproś administratora o nowe.",
        ));
    }

    let conn = st.conn();
    let cfg = settings::load(&conn)?;
    let token = session::create(&conn, user.id, user.totp_enabled)?;
    st.record(login_event(
        Outcome::Success,
        &user.username,
        ip,
        if user.totp_enabled {
            "hasło poprawne – oczekiwanie na kod TOTP"
        } else {
            "zalogowano"
        },
    ))?;
    Ok((
        [(header::SET_COOKIE, session::cookie_set(&token))],
        Json(json!({
            "status": if user.totp_enabled { "totp_required" } else { "ok" },
            "must_change_password": session::needs_password_change(&user, &cfg, t),
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct TotpReq {
    code: String,
}

/// POST /api/login/totp – drugi krok logowania: kod z aplikacji.
pub async fn login_totp(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<TotpReq>,
) -> AppResult<Json<Value>> {
    let unauthenticated = || AppError::unauthorized("unauthenticated", "Wymagane logowanie.");
    let token = session::token_from_headers(&headers).ok_or_else(unauthenticated)?;
    let token_hash = session::hash_token(&token);
    let t = now();

    let conn = st.conn();
    let row: Option<(i64, i64, bool, i64)> = conn
        .query_row(
            "SELECT user_id, created_at, pending_totp, totp_attempts FROM sessions WHERE token_hash = ?1",
            [&token_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((user_id, created_at, pending, attempts)) = row else {
        return Err(unauthenticated());
    };
    if !pending || t - created_at > session::PENDING_TOTP_TTL {
        session::delete(&conn, &token_hash)?;
        return Err(unauthenticated());
    }
    let (user, secret) = match db::find_user_by_id(&conn, user_id)? {
        Some(u) if !u.is_blocked && u.totp_enabled && u.totp_secret.is_some() => {
            let secret = u.totp_secret.clone().unwrap();
            (u, secret)
        }
        _ => {
            session::delete(&conn, &token_hash)?;
            return Err(unauthenticated());
        }
    };

    let code: String = req.code.chars().filter(|c| !c.is_whitespace()).collect();
    match totp::verify(&secret, &user.username, &code, user.totp_last_step, t) {
        Some(step) => {
            conn.execute(
                "UPDATE users SET totp_last_step = ?1 WHERE id = ?2",
                rusqlite::params![step, user.id],
            )?;
            conn.execute(
                "UPDATE sessions SET pending_totp = 0, last_activity = ?1 WHERE token_hash = ?2",
                rusqlite::params![t, token_hash],
            )?;
            let cfg = settings::load(&conn)?;
            st.record(login_event(
                Outcome::Success,
                &user.username,
                ip,
                "zalogowano (kod TOTP poprawny)",
            ))?;
            Ok(Json(json!({
                "status": "ok",
                "must_change_password": session::needs_password_change(&user, &cfg, t),
            })))
        }
        None if attempts + 1 >= session::MAX_TOTP_ATTEMPTS => {
            session::delete(&conn, &token_hash)?; // po 5 błędach trzeba zacząć od hasła
            st.record(login_event(
                Outcome::Failure,
                &user.username,
                ip,
                format!(
                    "błędny kod TOTP ({}/{}) – logowanie przerwane",
                    attempts + 1,
                    session::MAX_TOTP_ATTEMPTS
                ),
            ))?;
            Err(AppError::unauthorized(
                "too_many_totp",
                "Zbyt wiele błędnych kodów. Zaloguj się ponownie.",
            ))
        }
        None => {
            conn.execute(
                "UPDATE sessions SET totp_attempts = totp_attempts + 1 WHERE token_hash = ?1",
                [&token_hash],
            )?;
            st.record(login_event(
                Outcome::Failure,
                &user.username,
                ip,
                format!(
                    "błędny kod TOTP ({}/{})",
                    attempts + 1,
                    session::MAX_TOTP_ATTEMPTS
                ),
            ))?;
            Err(AppError::unauthorized("invalid_totp", "Nieprawidłowy kod."))
        }
    }
}

/// GET /api/captcha-config – klucz publiczny reCAPTCHA dla widżetu we frontendzie.
pub async fn captcha_config(State(st): State<AppState>) -> Json<Value> {
    Json(json!({ "site_key": st.captcha().site_key() }))
}

/// POST /api/logout – usuwa sesję z bazy, więc token przestaje działać.
pub async fn logout(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> AppResult<Response> {
    if let Some(token) = session::token_from_headers(&headers) {
        let token_hash = session::hash_token(&token);
        let conn = st.conn();
        let username: Option<String> = conn
            .query_row(
                "SELECT u.username FROM sessions s JOIN users u ON u.id = s.user_id \
                 WHERE s.token_hash = ?1",
                [&token_hash],
                |r| r.get(0),
            )
            .optional()?;
        session::delete(&conn, &token_hash)?;
        if let Some(username) = username {
            st.record(
                AuditEvent::new(Action::Logout, Outcome::Success)
                    .user(username)
                    .ip(ip)
                    .desc("wylogowano"),
            )?;
        }
    }
    Ok((
        [(header::SET_COOKIE, session::cookie_clear())],
        Json(json!({ "ok": true })),
    )
        .into_response())
}

/// GET /api/me – kim jestem, jakie mam uprawnienia i czy muszę zmienić hasło.
pub async fn me(RestrictedUser(auth): RestrictedUser) -> Json<Value> {
    let user = &auth.user;
    let permissions: Vec<&str> = user.role.permissions().iter().map(|p| p.as_str()).collect();
    Json(json!({
        "username": user.username,
        "full_name": user.full_name,
        "role": user.role.as_str(),
        "permissions": permissions,
        "must_change_password": auth.needs_password_change,
        "totp_enabled": user.totp_enabled,
    }))
}

#[derive(Deserialize)]
pub struct ChangePasswordReq {
    old_password: String,
    new_password: String,
    new_password_confirm: String,
    /// Token z widżetu reCAPTCHA; brak tokenu kończy się odrzuceniem (`captcha_failed`).
    #[serde(default)]
    captcha_token: String,
}

/// POST /api/change-password – zmiana hasła, także wymuszona przy pierwszym logowaniu.
/// Wymaga starego hasła; nowe musi spełniać politykę i różnić się od wszystkich poprzednich.
pub async fn change_password(
    State(st): State<AppState>,
    RestrictedUser(auth): RestrictedUser,
    Json(req): Json<ChangePasswordReq>,
) -> AppResult<Json<Value>> {
    let user = auth.user;
    // Hasła (stare, nowe, ich długość) nigdy nie trafiają do dziennika – tylko powód odrzucenia.
    let event = |outcome, desc: &str| {
        AuditEvent::new(Action::PasswordChange, outcome)
            .user(user.username.as_str())
            .ip(auth.ip)
            .desc(desc)
    };
    let failed = |desc: &str| event(Outcome::Failure, desc);

    // CAPTCHA najpierw: bot bez tokenu nie zmusi serwera do liczenia hashy Argon2.
    if let Err(e) = st.captcha().require(&req.captcha_token).await {
        st.record(failed("weryfikacja CAPTCHA nieudana"))?;
        return Err(e);
    }

    if req.new_password != req.new_password_confirm {
        st.record(failed("nowe hasła nie są identyczne"))?;
        return Err(AppError::bad_request(
            "mismatch",
            "Nowe hasła nie są identyczne.",
        ));
    }
    if !password::verify_async(req.old_password, user.password_hash.clone()).await {
        st.record(failed("błędne obecne hasło"))?;
        return Err(AppError::bad_request(
            "invalid_old_password",
            "Obecne hasło jest niepoprawne.",
        ));
    }

    // Polityka haseł z aktualnych ustawień (admin może je zmieniać w trakcie pracy).
    let (cfg, history) = {
        let conn = st.conn();
        (
            settings::load(&conn)?,
            db::password_history(&conn, user.id)?,
        )
    };
    let violations = policy::validate(&req.new_password, &user.username, &cfg);
    if !violations.is_empty() {
        // Same komunikaty polityki zawierają m.in. długość hasła, więc zapisujemy tylko ich liczbę.
        st.record(failed(&format!(
            "nowe hasło niezgodne z polityką (liczba naruszeń: {})",
            violations.len()
        )))?;
        return Err(
            AppError::bad_request("weak_password", "Hasło nie spełnia wymagań polityki.")
                .with_extra(json!({ "violations": violations })),
        );
    }

    // Historia zawiera też hasło aktualne, więc nowe musi się różnić od każdego dotychczasowego.
    if password::matches_any_async(req.new_password.clone(), history).await {
        st.record(failed("nowe hasło było już używane"))?;
        return Err(AppError::bad_request(
            "password_reused",
            "Nowe hasło musi różnić się od poprzednich haseł.",
        ));
    }

    let new_hash = password::hash_async(req.new_password).await.map_err(|e| {
        eprintln!("błąd hashowania: {e}");
        AppError::internal()
    })?;
    db::set_password(&st.conn(), user.id, &new_hash, false, None)?;
    st.record(event(
        Outcome::Success,
        if auth.needs_password_change {
            "hasło zmienione (zmiana wymuszona)"
        } else {
            "hasło zmienione"
        },
    ))?;
    Ok(Json(json!({ "ok": true })))
}
