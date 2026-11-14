//! Independent PostgreSQL contract for bounded message-header snapshots.
//!
//! Run explicitly against a fresh isolated PostgreSQL with the real migrator,
//! app and dovecot roles:
//! `RMAIL_TEST_MIGRATOR_URL=... RMAIL_TEST_APP_URL=... cargo test ...`

use std::time::Duration;

use serde_json::json;
use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use tokio::time::timeout;

async fn connect(name: &str) -> PgConnection {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    let options = url
        .parse::<PgConnectOptions>()
        .expect("isolated fixture URL syntax")
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated connection timeout")
        .expect("isolated connection failed")
}

fn rejected<T>(result: Result<T, sqlx::Error>, code: &str, message: &str) {
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("restricted header operation unexpectedly succeeded"),
    };
    let database = error
        .as_database_error()
        .expect("expected PostgreSQL rejection");
    assert_eq!(database.code().as_deref(), Some(code), "SQLSTATE");
    assert_eq!(database.message(), message, "error message");
}

fn rejected_any<T>(result: Result<T, sqlx::Error>, code: &str) {
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("restricted header operation unexpectedly succeeded"),
    };
    let database = error
        .as_database_error()
        .expect("expected PostgreSQL rejection");
    assert_eq!(database.code().as_deref(), Some(code), "SQLSTATE");
}

async fn store(
    app: &mut PgConnection,
    sha: &[u8],
    headers: serde_json::Value,
    retention: i32,
) -> Result<sqlx::postgres::PgRow, sqlx::Error> {
    sqlx::query("SELECT * FROM rmail.message_headers_store($1,$2::jsonb,$3)")
        .bind(sha)
        .bind(serde_json::to_string(&headers).unwrap())
        .bind(retention)
        .fetch_one(&mut *app)
        .await
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and header service-role env"]
async fn message_headers_postgres_contract() {
    let migrator_url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator_url)
        .await
        .expect("migrations");
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    let mut app = connect("RMAIL_TEST_APP_URL").await;
    let mut dovecot = connect("RMAIL_TEST_DOVECOT_URL").await;

    for signature in [
        "rmail.message_headers_store(bytea,jsonb,integer)",
        "rmail.message_headers_get(bytea)",
    ] {
        let row = sqlx::query(
            "SELECT p.prosecdef,
                has_function_privilege('rmail_app',p.oid,'EXECUTE') AS app_execute,
                has_function_privilege('rmail_dovecot',p.oid,'EXECUTE') AS dovecot_execute,
                EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                    WHERE a.grantee=0 AND a.privilege_type='EXECUTE') AS public_execute
             FROM pg_proc p WHERE p.oid=to_regprocedure($1)",
        )
        .bind(signature)
        .fetch_one(&mut owner)
        .await
        .expect("inspect header function ACL");
        assert!(row.get::<bool, _>("prosecdef"), "{signature} definer");
        assert!(row.get::<bool, _>("app_execute"), "{signature} app");
        assert!(
            !row.get::<bool, _>("dovecot_execute"),
            "{signature} dovecot"
        );
        assert!(!row.get::<bool, _>("public_execute"), "{signature} public");
    }
    let expire_allowed: bool = sqlx::query_scalar(
        "SELECT has_function_privilege('rmail_app',
            'rmail.message_headers_expire(integer)','EXECUTE')",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(!expire_allowed, "expire must be migrator-only");

    for table in ["message_header_snapshots", "message_header_budget"] {
        for role in ["rmail_app", "rmail_dovecot"] {
            for privilege in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
                let allowed: bool = sqlx::query_scalar("SELECT has_table_privilege($1,$2,$3)")
                    .bind(role)
                    .bind(format!("rmail.{table}"))
                    .bind(privilege)
                    .fetch_one(&mut owner)
                    .await
                    .unwrap();
                assert!(!allowed, "{role} must not have {privilege} on {table}");
            }
        }
    }
    rejected_any(
        sqlx::query("SELECT count(*) FROM rmail.message_header_snapshots")
            .fetch_one(&mut app)
            .await,
        "42501",
    );

    let sha = [0x11u8; 32];
    let headers = json!([
        {"name": "Subject", "value": "bounded header snapshot"},
        {"name": "X-Test", "value": "1"}
    ]);
    let first = store(&mut app, &sha, headers.clone(), 3600)
        .await
        .expect("store headers");
    assert_eq!(first.get::<Vec<u8>, _>("message_sha256"), sha.to_vec());
    assert_eq!(first.get::<i32, _>("header_count"), 2);
    assert_eq!(first.get::<serde_json::Value, _>("headers"), headers);
    let first_bytes: i32 = first.get("header_bytes");
    assert!(first_bytes > 0);
    let used_bytes: i64 = sqlx::query_scalar("SELECT used_bytes FROM rmail.message_header_budget")
        .fetch_one(&mut owner)
        .await
        .unwrap();
    assert_eq!(used_bytes, i64::from(first_bytes));

    let again = store(&mut app, &sha, headers.clone(), 3600)
        .await
        .expect("idempotent store");
    assert_eq!(
        again.get::<i64, _>("created_at_unix"),
        first.get::<i64, _>("created_at_unix")
    );
    rejected(
        store(
            &mut app,
            &sha,
            json!([{"name": "Subject", "value": "different"}]),
            3600,
        )
        .await,
        "22023",
        "header snapshot conflict",
    );

    let got = sqlx::query("SELECT * FROM rmail.message_headers_get($1)")
        .bind(&sha[..])
        .fetch_one(&mut app)
        .await
        .expect("get headers");
    assert_eq!(got.get::<serde_json::Value, _>("headers"), headers);

    rejected_any(
        sqlx::query("SELECT * FROM rmail.message_headers_get($1)")
            .bind(&[0u8; 31][..])
            .fetch_one(&mut app)
            .await,
        "22023",
    );
    rejected_any(
        sqlx::query("SELECT * FROM rmail.message_headers_expire(8)")
            .fetch_one(&mut app)
            .await,
        "42501",
    );
    rejected_any(
        sqlx::query("SELECT * FROM rmail.message_headers_get($1)")
            .bind(&sha[..])
            .fetch_one(&mut dovecot)
            .await,
        "42501",
    );

    // Budget: one snapshot only.
    sqlx::query(
        "UPDATE rmail.message_header_budget
        SET max_snapshots=1,max_bytes=67108864 WHERE singleton",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    let second = [0x22u8; 32];
    rejected(
        store(
            &mut app,
            &second,
            json!([{"name": "Subject", "value": "second"}]),
            3600,
        )
        .await,
        "54000",
        "header snapshot budget exhausted",
    );

    // Too many headers for the SQL contract.
    let oversized: Vec<serde_json::Value> = (0..257)
        .map(|index| json!({"name": format!("X-{index}"), "value": "v"}))
        .collect();
    rejected(
        store(&mut app, &second, json!(oversized), 3600).await,
        "22023",
        "invalid header snapshot",
    );

    // Expiry is migrator-only, removes the row and restores the budget.
    sqlx::query(
        "UPDATE rmail.message_header_snapshots
        SET created_at=clock_timestamp()-interval '2 hours',
            expires_at=clock_timestamp()-interval '1 hour'
        WHERE message_sha256=$1",
    )
    .bind(&sha[..])
    .execute(&mut owner)
    .await
    .unwrap();
    let expired = sqlx::query("SELECT * FROM rmail.message_headers_expire(8)")
        .fetch_one(&mut owner)
        .await
        .expect("expire headers");
    assert_eq!(expired.get::<i64, _>("expired_snapshots"), 1);
    assert_eq!(
        expired.get::<i64, _>("bytes_deleted"),
        i64::from(first_bytes)
    );
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM rmail.message_header_snapshots")
        .fetch_one(&mut owner)
        .await
        .unwrap();
    assert_eq!(remaining, 0);
    let used: i64 =
        sqlx::query_scalar("SELECT used_snapshots+used_bytes FROM rmail.message_header_budget")
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(used, 0);
    let missing = sqlx::query("SELECT * FROM rmail.message_headers_get($1)")
        .bind(&sha[..])
        .fetch_optional(&mut app)
        .await
        .expect("get expired");
    assert!(missing.is_none());

    // Producer contract: bounded capture parses, digests and stores via the
    // real app-role pool (budget was restored by expiry above).
    let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let app_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&app_url)
        .await
        .expect("app pool");
    let message = b"Subject: captured\r\nX-Test: 1\r\n\r\nbody\r\n";
    let policy = rmail::header_capture::CapturePolicy {
        enabled: true,
        retention: Duration::from_secs(3600),
        ..rmail::header_capture::CapturePolicy::default()
    };
    let outcome = rmail::header_capture::capture(Some(&app_pool), policy, message)
        .await
        .expect("capture");
    let rmail::header_capture::CaptureOutcome::Stored(snapshot) = outcome else {
        panic!("capture unexpectedly disabled");
    };
    assert_eq!(snapshot.headers.len(), 2);
    assert_eq!(snapshot.headers[0].name, "Subject");
    assert_eq!(snapshot.headers[1].name, "X-Test");
    assert!(
        !snapshot
            .headers
            .iter()
            .any(|header| header.value.contains("body"))
    );
    let fetched = rmail::message_headers::get(
        &app_pool,
        snapshot.message_sha256,
        rmail::message_headers::MessageHeaderLimits {
            retention: Duration::from_secs(3600),
            operation_timeout: Duration::from_secs(5),
        },
    )
    .await
    .expect("get captured")
    .expect("captured snapshot");
    assert_eq!(fetched.headers, snapshot.headers);
}
