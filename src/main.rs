use authlab::{
    AppState,
    audit::{self, Action, AuditEvent, AuditLog, Outcome},
    bootstrap, db,
};

const DB_FILE: &str = "authlab.sqlite";
const ADDR: &str = "127.0.0.1:3000";

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("błąd: {msg}");
    std::process::exit(1);
}

#[tokio::main]
async fn main() {

    let command = std::env::args().nth(1).unwrap_or_else(|| "serve".into());
    if command != "serve" && command != "seed" {
        fail("nieznane polecenie – użyj `serve` albo `seed`");
    }

    let conn = db::open(DB_FILE).unwrap_or_else(|e| fail(format!("baza {DB_FILE}: {e}")));


    if let Some(one_time) = bootstrap::ensure_admin(&conn).unwrap_or_else(|e| fail(e)) {
        println!("Utworzono konto ADMIN, hasło jednorazowe: {one_time} (ważne 24 h)");
    }
    bootstrap::ensure_trap_account(&conn).unwrap_or_else(|e| fail(e));

    if command == "seed" {
        let created = bootstrap::seed_test_users(&conn).unwrap_or_else(|e| fail(e));
        if created.is_empty() {
            println!("Użytkownicy testowi już istnieją.");
        }
        for (login, role, one_time) in created {
            println!(
                "{login:<11} {:<9} hasło jednorazowe: {one_time}",
                role.as_str()
            );
        }
        return;
    }

    let audit_log = AuditLog::open(audit::LOG_FILE)
        .unwrap_or_else(|e| fail(format!("dziennik {}: {e}", audit::LOG_FILE)));
    let report = audit_log
        .verify()
        .unwrap_or_else(|e| fail(format!("odczyt dziennika {}: {e}", audit::LOG_FILE)));
    let (outcome, summary) = report.summary();
    if !report.intact {
        eprintln!("UWAGA: dziennik {} – {summary}", audit::LOG_FILE);
    }
    for event in [
        AuditEvent::new(Action::ServerStart, Outcome::Success)
            .desc(format!("uruchomienie serwera na {ADDR}")),
        AuditEvent::new(Action::LogVerify, outcome)
            .desc(format!("automatyczna weryfikacja przy starcie: {summary}")),
    ] {
        audit_log
            .record(&event)
            .unwrap_or_else(|e| fail(format!("zapis do dziennika {}: {e}", audit::LOG_FILE)));
    }

    let app = authlab::build_router(AppState::new(conn, audit_log));
    let listener = tokio::net::TcpListener::bind(ADDR)
        .await
        .unwrap_or_else(|e| fail(format!("nie można nasłuchiwać na {ADDR}: {e}")));
    println!("Serwer działa: http://{ADDR}");
    // Adres klienta (ConnectInfo) potrzebny do limitu prób logowania z jednego IP.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .unwrap_or_else(|e| fail(e));
}
