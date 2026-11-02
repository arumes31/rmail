//! Explicit bounded payload maintenance CLI, without an app DSN fallback.
//! The ignored contract requires a fresh disposable role-only PostgreSQL lab.
use std::process::{Command, Output};

const PRIVATE: &str = "private-reaper-secret-sentinel";

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mailtron"));
    for key in [
        "DATABASE_URL",
        "MIGRATION_DATABASE_URL",
        "HTTP_BIND",
        "HEALTH_BIND",
        "TLS_CERT_FILE",
        "TLS_KEY_FILE",
        "TLS_CHAIN_FILE",
        "TLS_RELOAD_INTERVAL",
        "NPM_CERT_SYNC_ENABLED",
        "NPM_CERT_SOURCE_DIR",
        "NPM_CERT_SYNC_INTERVAL",
    ] {
        command.env_remove(key);
    }
    command
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn failed_safely(output: &Output) -> String {
    assert!(
        !output.status.success(),
        "invalid maintenance request succeeded"
    );
    let text = text(output);
    assert!(
        text.contains("mailtron:"),
        "missing fixed CLI error wrapper"
    );
    for forbidden in [PRIVATE, "postgresql://", "SELECT ", "DELETE FROM "] {
        assert!(
            !text.contains(forbidden),
            "maintenance error disclosed private input/SQL"
        );
    }
    text
}

#[test]
fn reap_requires_migration_database_url_without_app_fallback() {
    for args in [
        vec!["reap-payloads"],
        vec!["reap-payloads", "1", "1", "65536"],
    ] {
        let output = command()
            .args(args)
            .env("DATABASE_URL", PRIVATE)
            .output()
            .expect("run actual maintenance CLI");
        let message = failed_safely(&output);
        assert!(
            message.contains("MIGRATION_DATABASE_URL is required"),
            "reaper did not enforce the dedicated maintenance DSN"
        );
    }
}

#[test]
fn reap_rejects_invalid_arity_numbers_and_bounds_before_database_io() {
    let invalid = [
        vec!["reap-payloads", "1"],
        vec!["reap-payloads", "1", "1"],
        vec!["reap-payloads", "1", "1", "65536", "extra"],
        vec!["reap-payloads", "", "1", "65536"],
        vec!["reap-payloads", "0", "1", "65536"],
        vec!["reap-payloads", "129", "1", "65536"],
        vec!["reap-payloads", "4294967296", "1", "65536"],
        vec!["reap-payloads", "-1", "1", "65536"],
        vec!["reap-payloads", "+1", "1", "65536"],
        vec!["reap-payloads", "01", "1", "65536"],
        vec!["reap-payloads", " 1", "1", "65536"],
        vec!["reap-payloads", "１", "1", "65536"],
        vec!["reap-payloads", "1", "0", "65536"],
        vec!["reap-payloads", "1", "4097", "65536"],
        vec!["reap-payloads", "1", "-1", "65536"],
        vec!["reap-payloads", "1", "01", "65536"],
        vec!["reap-payloads", "1", "1", "65535"],
        vec!["reap-payloads", "1", "1", "67108865"],
        vec!["reap-payloads", "1", "1", "18446744073709551616"],
        vec!["reap-payloads", "1", "1", "65536 "],
        vec!["reap-payloads", "1", "1", "065536"],
    ];
    for args in invalid {
        let output = command()
            .args(args)
            .env("MIGRATION_DATABASE_URL", PRIVATE)
            .output()
            .expect("run actual invalid-limit CLI");
        let message = failed_safely(&output);
        assert!(
            message.contains("invalid payload reaping limits"),
            "invalid CLI operands reached database configuration instead of limit validation"
        );
    }
}

#[test]
fn reap_rejects_malformed_maintenance_url_without_echoing_it() {
    let output = command()
        .arg("reap-payloads")
        .env("MIGRATION_DATABASE_URL", PRIVATE)
        .output()
        .expect("run actual malformed-configuration CLI");
    let message = failed_safely(&output);
    assert!(
        message.contains("invalid payload maintenance database configuration"),
        "malformed maintenance DSN did not produce a fixed configuration error"
    );
}

fn assert_batch(output: &Output, parents: u32, chunks: u32, bytes: u64, started: u32) {
    assert!(output.status.success(), "actual maintenance batch failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    for expected in [
        format!("parents_deleted={parents}"),
        format!("chunks_deleted={chunks}"),
        format!("bytes_deleted={bytes}"),
        format!("parents_started={started}"),
        "more_expired=false".to_owned(),
    ] {
        assert!(
            stdout
                .split_whitespace()
                .any(|word| word.trim_end_matches([',', ';']) == expected),
            "maintenance batch omitted an exact committed result field"
        );
    }
    assert!(!text(output).contains(PRIVATE));
}

#[tokio::test]
#[ignore = "requires fresh role-only PostgreSQL and MAILTRON_TEST_MIGRATOR_URL/MAILTRON_TEST_APP_URL"]
async fn queue_payload_reap_cli_postgres_contract() {
    use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
    use std::time::Duration;

    let url = std::env::var("MAILTRON_TEST_MIGRATOR_URL")
        .unwrap_or_else(|_| panic!("isolated reaper CLI fixture missing migrator URL"));
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated observer configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    let mut observer =
        tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
            .await
            .expect("isolated observer connection timeout")
            .unwrap_or_else(|_| panic!("isolated observer connection failed"));
    let missing: bool =
        sqlx::query_scalar("SELECT pg_catalog.to_regclass('mailtron._sqlx_migrations') IS NULL")
            .fetch_one(&mut observer)
            .await
            .expect("observe fresh fixture history");
    assert!(
        missing,
        "reaper CLI contract requires fresh role-only fixture, not an existing migrated database"
    );
    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n
         ON n.oid=c.relnamespace WHERE n.nspname='mailtron'",
    )
    .fetch_one(&mut observer)
    .await
    .unwrap();

    let missing_history = command()
        .arg("reap-payloads")
        .env("MIGRATION_DATABASE_URL", &url)
        .output()
        .expect("run reaper before migration");
    let _ = failed_safely(&missing_history);
    let after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n
         ON n.oid=c.relnamespace WHERE n.nspname='mailtron'",
    )
    .fetch_one(&mut observer)
    .await
    .unwrap();
    assert_eq!(after, before, "reaper implicitly created/repaired schema");
    let still_missing: bool =
        sqlx::query_scalar("SELECT pg_catalog.to_regclass('mailtron._sqlx_migrations') IS NULL")
            .fetch_one(&mut observer)
            .await
            .unwrap();
    assert!(still_missing, "reaper implicitly migrated the database");

    let migration = command()
        .arg("migrate")
        .env("MIGRATION_DATABASE_URL", &url)
        .output()
        .expect("run explicit fixture migration");
    assert!(
        migration.status.success(),
        "explicit fixture migration failed"
    );
    for args in [
        vec!["reap-payloads"],
        vec!["reap-payloads", "1", "1", "65536"],
    ] {
        let output = command()
            .args(args)
            .env("MIGRATION_DATABASE_URL", &url)
            .output()
            .expect("run actual empty reaper CLI batch");
        assert_batch(&output, 0, 0, 0, 0);
    }
    let app_url = std::env::var("MAILTRON_TEST_APP_URL")
        .unwrap_or_else(|_| panic!("isolated reaper CLI fixture missing app URL"));
    let app_options = app_url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated app configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    let mut app = tokio::time::timeout(
        Duration::from_secs(5),
        PgConnection::connect_with(&app_options),
    )
    .await
    .expect("isolated app connection timeout")
    .unwrap_or_else(|_| panic!("isolated app connection failed"));
    // Synthetic capability remains in process memory; only actual service
    // routines create/append the object. Owner SQL supplies expiry fault input.
    let capability = [0x63_u8; 32];
    let preparation: i64 = sqlx::query_scalar("SELECT mailtron.queue_payload_begin($1,$2,$3)")
        .bind(&capability[..])
        .bind(2_i64)
        .bind(1_i32)
        .fetch_one(&mut app)
        .await
        .expect("seed actual app preparation");
    let _: Vec<u8> = sqlx::query_scalar("SELECT mailtron.queue_payload_append($1,$2,$3,$4)")
        .bind(preparation)
        .bind(&capability[..])
        .bind(0_i64)
        .bind(b"gc".as_slice())
        .fetch_one(&mut app)
        .await
        .expect("seed actual app payload chunk");
    let usage: (i64, i64, i64) = sqlx::query_as(
        "SELECT used_preparations,used_chunks,used_bytes FROM mailtron.queue_payload_budget WHERE singleton",
    ).fetch_one(&mut observer).await.expect("observe seeded aggregate usage");
    assert_eq!(usage, (1, 1, 2));
    let expired = sqlx::query(
        "UPDATE mailtron.queue_payload_preparations
         SET expires_at=pg_catalog.clock_timestamp()-interval '1 second' WHERE id=$1",
    )
    .bind(preparation)
    .execute(&mut observer)
    .await
    .expect("expire isolated preparation");
    assert_eq!(expired.rows_affected(), 1);
    let reaped = command()
        .args(["reap-payloads", "1", "1", "65536"])
        .env("MIGRATION_DATABASE_URL", &url)
        .output()
        .expect("run actual nonempty reaper CLI batch");
    assert_batch(&reaped, 1, 1, 2, 1);
    let usage: (i64, i64, i64) = sqlx::query_as(
        "SELECT used_preparations,used_chunks,used_bytes FROM mailtron.queue_payload_budget WHERE singleton",
    ).fetch_one(&mut observer).await.expect("observe actual reclaimed aggregate usage");
    assert_eq!(usage, (0, 0, 0));
    let retained: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM mailtron.queue_payload_preparations WHERE id=$1)",
    )
    .bind(preparation)
    .fetch_one(&mut observer)
    .await
    .unwrap();
    assert!(
        !retained,
        "CLI reported parent deletion without deleting the actual object"
    );
    app.close().await.expect("close isolated app");
    observer.close().await.expect("close isolated observer");
}
