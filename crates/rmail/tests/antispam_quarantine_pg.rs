//! Independent SQL contract for durable antispam quarantine jobs.
//!
//! Run explicitly against a fresh isolated PostgreSQL lab with the real
//! `rmail_migrator`, `rmail_app` and `rmail_dovecot` roles:
//!
//! ```text
//! RMAIL_TEST_MIGRATOR_URL=... RMAIL_TEST_APP_URL=... \
//! RMAIL_TEST_DOVECOT_URL=... RMAIL_TEST_BOOTSTRAP_URL=... \
//! cargo test -p rmail --test antispam_quarantine_pg -- --ignored
//! ```

use sha2::{Digest, Sha256};
use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use std::time::Duration;
use tokio::time::timeout;

const FUNCTIONS: [&str; 4] = [
    "rmail.antispam_quarantine_enqueue(bigint,bytea,bytea,bytea,text,boolean,integer)",
    "rmail.antispam_quarantine_status(bigint,bytea)",
    "rmail.antispam_quarantine_release(bigint,bytea)",
    "rmail.antispam_quarantine_delete(bigint,bytea)",
];
const MAINTENANCE_FUNCTIONS: [&str; 2] = [
    "rmail.antispam_quarantine_expire(integer)",
    "rmail.antispam_quarantine_purge(integer,interval)",
];

async fn connect(name: &str) -> PgConnection {
    let url = std::env::var(name)
        .unwrap_or_else(|_| panic!("isolated quarantine fixture missing {name}"));
    let options = url
        .parse::<PgConnectOptions>()
        .expect("isolated fixture URL syntax")
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated quarantine connection timeout")
        .expect("isolated quarantine connection failed")
}

fn hash(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

fn initial_chain() -> Vec<u8> {
    hash(b"rmail-payload-v1")
}

fn next_chain(previous: &[u8], offset: i64, data: &[u8]) -> Vec<u8> {
    let mut digest = Sha256::new();
    digest.update(previous);
    digest.update(offset.to_be_bytes());
    digest.update(i32::try_from(data.len()).unwrap().to_be_bytes());
    digest.update(hash(data));
    digest.finalize().to_vec()
}

async fn sealed_payload(connection: &mut PgConnection, capability: &[u8; 32], body: &[u8]) -> i64 {
    let id: i64 = sqlx::query_scalar("SELECT rmail.queue_payload_begin($1,$2,$3)")
        .bind(&capability[..])
        .bind(65_536_i64)
        .bind(1_i32)
        .fetch_one(&mut *connection)
        .await
        .expect("begin sealed payload fixture");
    let chain: Vec<u8> = sqlx::query_scalar("SELECT rmail.queue_payload_append($1,$2,$3,$4)")
        .bind(id)
        .bind(&capability[..])
        .bind(0_i64)
        .bind(body)
        .fetch_one(&mut *connection)
        .await
        .expect("append sealed payload fixture");
    assert_eq!(
        chain,
        next_chain(&initial_chain(), 0, body),
        "payload chunk chain"
    );
    let sealed: bool = sqlx::query_scalar("SELECT rmail.queue_payload_seal($1,$2,$3,$4,$5,$6)")
        .bind(id)
        .bind(&capability[..])
        .bind(i64::try_from(body.len()).unwrap())
        .bind(1_i32)
        .bind(hash(body))
        .bind(&chain)
        .fetch_one(&mut *connection)
        .await
        .expect("seal payload fixture");
    assert!(sealed);
    id
}

#[allow(clippy::too_many_arguments)]
async fn enqueue(
    connection: &mut PgConnection,
    preparation_id: i64,
    capability: &[u8; 32],
    payload_sha256: &[u8],
    digest: &[u8; 32],
    reason: &str,
    flagged: bool,
    retention: i32,
) -> Result<sqlx::postgres::PgRow, sqlx::Error> {
    sqlx::query("SELECT * FROM rmail.antispam_quarantine_enqueue($1,$2,$3,$4,$5,$6,$7)")
        .bind(preparation_id)
        .bind(&capability[..])
        .bind(payload_sha256)
        .bind(&digest[..])
        .bind(reason)
        .bind(flagged)
        .bind(retention)
        .fetch_one(&mut *connection)
        .await
}

fn rejected<T>(result: Result<T, sqlx::Error>, code: &str, message: &str) {
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("invalid quarantine operation unexpectedly succeeded"),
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
        Ok(_) => panic!("restricted quarantine operation unexpectedly succeeded"),
    };
    let database = error
        .as_database_error()
        .expect("expected PostgreSQL rejection");
    assert_eq!(database.code().as_deref(), Some(code), "SQLSTATE");
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and quarantine service-role env"]
async fn antispam_quarantine_postgres_contract() {
    let url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("isolated quarantine migrator URL");
    rmail::migration::run(&url)
        .await
        .expect("isolated quarantine migrations");

    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    let mut app = connect("RMAIL_TEST_APP_URL").await;
    let mut dovecot = connect("RMAIL_TEST_DOVECOT_URL").await;
    let mut bootstrap = connect("RMAIL_TEST_BOOTSTRAP_URL").await;

    let app_role: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut app)
        .await
        .unwrap();
    assert_eq!(app_role, "rmail_app");

    // The migration is actually present and app-callable only through the
    // four service functions.
    for signature in FUNCTIONS {
        let row = sqlx::query(
            "SELECT p.prosecdef,p.proconfig,
                has_function_privilege('rmail_app',p.oid,'EXECUTE') AS app_execute,
                has_function_privilege('rmail_dovecot',p.oid,'EXECUTE') AS dovecot_execute,
                EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                    WHERE a.grantee=0 AND a.privilege_type='EXECUTE') AS public_execute
             FROM pg_proc p WHERE p.oid=to_regprocedure($1)",
        )
        .bind(signature)
        .fetch_one(&mut owner)
        .await
        .expect("inspect quarantine function ACL");
        assert!(
            row.get::<bool, _>("prosecdef"),
            "{signature} must be definer"
        );
        assert!(row.get::<bool, _>("app_execute"), "{signature} app grant");
        assert!(
            !row.get::<bool, _>("dovecot_execute"),
            "{signature} dovecot grant"
        );
        assert!(
            !row.get::<bool, _>("public_execute"),
            "{signature} public grant"
        );
        let config: Vec<String> = row.get("proconfig");
        assert!(
            config
                .iter()
                .any(|item| item.replace(' ', "") == "search_path=pg_catalog,pg_temp"),
            "{signature} search_path"
        );
    }
    for signature in MAINTENANCE_FUNCTIONS {
        let allowed: bool =
            sqlx::query_scalar("SELECT has_function_privilege('rmail_app',$1,'EXECUTE')")
                .bind(signature)
                .fetch_one(&mut owner)
                .await
                .unwrap();
        assert!(!allowed, "{signature} must be migrator-only");
    }
    for table in ["antispam_quarantine_jobs", "antispam_quarantine_budget"] {
        let qualified = format!("rmail.{table}");
        for role in ["rmail_app", "rmail_dovecot"] {
            for privilege in [
                "SELECT",
                "INSERT",
                "UPDATE",
                "DELETE",
                "TRUNCATE",
                "REFERENCES",
                "TRIGGER",
            ] {
                let allowed: bool = sqlx::query_scalar("SELECT has_table_privilege($1,$2,$3)")
                    .bind(role)
                    .bind(&qualified)
                    .bind(privilege)
                    .fetch_one(&mut owner)
                    .await
                    .unwrap();
                assert!(!allowed, "{role} has direct {privilege} on {qualified}");
            }
        }
    }

    // A direct table read is denied even though enqueue works.
    rejected_any(
        sqlx::query("SELECT count(*) FROM rmail.antispam_quarantine_jobs")
            .fetch_one(&mut app)
            .await,
        "42501",
    );
    rejected_any(
        sqlx::query("SELECT count(*) FROM rmail.antispam_quarantine_budget")
            .fetch_one(&mut app)
            .await,
        "42501",
    );
    // A non-service login cannot use the capability functions either.
    rejected_any(
        sqlx::query("SELECT * FROM rmail.antispam_quarantine_status(1,$1)")
            .bind(&[0u8; 32][..])
            .fetch_one(&mut bootstrap)
            .await,
        "42501",
    );

    // Budget: one pending job fills a deliberately tiny backlog.
    let cap_one = [0x11u8; 32];
    let body_one = b"Subject: first\r\n\r\nfirst payload";
    let prep_one = sealed_payload(&mut app, &cap_one, body_one).await;
    let digest_one = [0x31u8; 32];
    let first = enqueue(
        &mut app,
        prep_one,
        &cap_one,
        &hash(body_one),
        &digest_one,
        "spam",
        false,
        3600,
    )
    .await
    .expect("first quarantine enqueue");
    let job_one: i64 = first.get("job_id");
    assert_eq!(first.get::<String, _>("job_state"), "pending");
    assert_eq!(first.get::<i64, _>("prep_id"), prep_one);
    assert_eq!(
        first.get::<Vec<u8>, _>("snapshot_digest"),
        digest_one.to_vec()
    );

    // A pending quarantine job must block the generic payload abort path so a
    // stray abort cannot silently destroy the retained message.
    rejected(
        sqlx::query_scalar::<_, bool>("SELECT rmail.queue_payload_abort($1,$2)")
            .bind(prep_one)
            .bind(&cap_one[..])
            .fetch_one(&mut app)
            .await,
        "55000",
        "payload is quarantined",
    );

    sqlx::query(
        "UPDATE rmail.antispam_quarantine_budget
        SET max_pending=1,pending_jobs=1 WHERE singleton",
    )
    .execute(&mut owner)
    .await
    .expect("shrink quarantine backlog budget");

    let cap_two = [0x22u8; 32];
    let body_two = b"Subject: second\r\n\r\nsecond payload";
    let prep_two = sealed_payload(&mut app, &cap_two, body_two).await;
    rejected(
        enqueue(
            &mut app,
            prep_two,
            &cap_two,
            &hash(body_two),
            &[0x32u8; 32],
            "phishing",
            true,
            3600,
        )
        .await,
        "54000",
        "quarantine budget exhausted",
    );

    // Release is idempotent, decrements the pending budget exactly once, and
    // refuses a payload that was erased.
    let released = sqlx::query("SELECT * FROM rmail.antispam_quarantine_status($1,$2)")
        .bind(job_one)
        .bind(&cap_one[..])
        .fetch_one(&mut app)
        .await
        .expect("status pending");
    assert_eq!(released.get::<String, _>("job_state"), "pending");
    let released = sqlx::query("SELECT * FROM rmail.antispam_quarantine_release($1,$2)")
        .bind(job_one)
        .bind(&cap_one[..])
        .fetch_one(&mut app)
        .await
        .expect("release pending job");
    assert_eq!(released.get::<String, _>("job_state"), "released");
    let released_again = sqlx::query("SELECT * FROM rmail.antispam_quarantine_release($1,$2)")
        .bind(job_one)
        .bind(&cap_one[..])
        .fetch_one(&mut app)
        .await
        .expect("release is idempotent");
    assert_eq!(released_again.get::<String, _>("job_state"), "released");
    let pending: i64 =
        sqlx::query_scalar("SELECT pending_jobs FROM rmail.antispam_quarantine_budget")
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(pending, 0, "release decrements pending once");

    // The released row still backs a payload, so the payload reaper must skip
    // it. Backdate both expiries and run the real payload reaper.
    for preparation in [prep_one] {
        sqlx::query(
            "UPDATE rmail.queue_payload_preparations
            SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1",
        )
        .bind(preparation)
        .execute(&mut owner)
        .await
        .unwrap();
    }
    let reaped = sqlx::query("SELECT * FROM rmail.queue_payload_reap(8,1024,8388608)")
        .fetch_one(&mut owner)
        .await
        .expect("payload reaper skips a referenced parent");
    assert_eq!(reaped.get::<i64, _>("parents_deleted"), 0);
    let retained: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM rmail.queue_payload_preparations WHERE id=$1)",
    )
    .bind(prep_one)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(retained, "referenced payload must survive the reaper");

    // Delete erases the retained representation and is idempotent.
    let deleted = sqlx::query("SELECT * FROM rmail.antispam_quarantine_delete($1,$2)")
        .bind(job_one)
        .bind(&cap_one[..])
        .fetch_one(&mut app)
        .await
        .expect("delete released job");
    assert_eq!(deleted.get::<String, _>("job_state"), "deleted");
    let deleted_again = sqlx::query("SELECT * FROM rmail.antispam_quarantine_delete($1,$2)")
        .bind(job_one)
        .bind(&cap_one[..])
        .fetch_one(&mut app)
        .await
        .expect("delete is idempotent");
    assert_eq!(deleted_again.get::<String, _>("job_state"), "deleted");
    let chunks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.queue_payload_chunks WHERE preparation_id=$1",
    )
    .bind(prep_one)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(chunks, 0, "delete erases all retained chunks");
    rejected(
        sqlx::query_scalar::<_, Vec<u8>>("SELECT rmail.queue_payload_read($1,$2,$3)")
            .bind(prep_one)
            .bind(&cap_one[..])
            .bind(0_i32)
            .fetch_one(&mut app)
            .await,
        "22023",
        "invalid payload preparation",
    );
    // Keep the capability valid so the rejected enqueue proves the sealed-state
    // check, not merely the expiry check.
    sqlx::query(
        "UPDATE rmail.queue_payload_preparations
        SET expires_at=clock_timestamp()+interval '1 hour' WHERE id=$1",
    )
    .bind(prep_one)
    .execute(&mut owner)
    .await
    .unwrap();
    rejected(
        enqueue(
            &mut app,
            prep_one,
            &cap_one,
            &hash(body_one),
            &digest_one,
            "spam",
            false,
            3600,
        )
        .await,
        "22023",
        "invalid quarantine job",
    );
    // A different capability cannot inspect the job.
    rejected(
        sqlx::query("SELECT * FROM rmail.antispam_quarantine_status($1,$2)")
            .bind(job_one)
            .bind(&[0x99u8; 32][..])
            .fetch_one(&mut app)
            .await,
        "22023",
        "invalid quarantine job",
    );

    // Idempotent enqueue and conflict rejection use the second payload.
    let job_two_row = enqueue(
        &mut app,
        prep_two,
        &cap_two,
        &hash(body_two),
        &[0x32u8; 32],
        "phishing",
        true,
        3600,
    )
    .await
    .expect("enqueue after budget release");
    let job_two: i64 = job_two_row.get("job_id");
    assert_eq!(job_two_row.get::<String, _>("job_state"), "pending");
    let again = enqueue(
        &mut app,
        prep_two,
        &cap_two,
        &hash(body_two),
        &[0x32u8; 32],
        "phishing",
        true,
        3600,
    )
    .await
    .expect("idempotent enqueue");
    assert_eq!(again.get::<i64, _>("job_id"), job_two);
    rejected(
        enqueue(
            &mut app,
            prep_two,
            &cap_two,
            &hash(body_two),
            &[0x33u8; 32],
            "phishing",
            true,
            3600,
        )
        .await,
        "22023",
        "quarantine job conflict",
    );
    rejected(
        enqueue(
            &mut app,
            prep_two,
            &cap_two,
            &hash(body_two),
            &[0x32u8; 32],
            "spam",
            false,
            3600,
        )
        .await,
        "22023",
        "quarantine job conflict",
    );

    // Expiry is migrator-only, erases the payload, marks the job deleted and
    // decrements the pending budget.
    sqlx::query(
        "UPDATE rmail.antispam_quarantine_jobs
        SET created_at=clock_timestamp()-interval '2 hours',
            updated_at=clock_timestamp()-interval '1 hour',
            expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1",
    )
    .bind(job_two)
    .execute(&mut owner)
    .await
    .unwrap();
    rejected_any(
        sqlx::query("SELECT * FROM rmail.antispam_quarantine_expire(8)")
            .fetch_one(&mut app)
            .await,
        "42501",
    );
    let expired = sqlx::query("SELECT * FROM rmail.antispam_quarantine_expire(8)")
        .fetch_one(&mut owner)
        .await
        .expect("expire quarantine job");
    assert_eq!(expired.get::<i64, _>("expired_jobs"), 1);
    assert!(expired.get::<i64, _>("chunks_deleted") >= 1);
    let state: String =
        sqlx::query_scalar("SELECT state FROM rmail.antispam_quarantine_jobs WHERE id=$1")
            .bind(job_two)
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(state, "deleted");
    let chunks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.queue_payload_chunks WHERE preparation_id=$1",
    )
    .bind(prep_two)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(chunks, 0, "expiry erases the payload");
    let pending: i64 =
        sqlx::query_scalar("SELECT pending_jobs FROM rmail.antispam_quarantine_budget")
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(pending, 0, "expiry decrements pending once");

    // Tombstone purge is bounded and migrator-only; only deleted rows qualify.
    rejected_any(
        sqlx::query("SELECT rmail.antispam_quarantine_purge(8,interval '1 hour')")
            .fetch_one(&mut app)
            .await,
        "42501",
    );
    rejected(
        sqlx::query("SELECT rmail.antispam_quarantine_purge(8,interval '30 minutes')")
            .fetch_one(&mut owner)
            .await,
        "22023",
        "invalid quarantine maintenance limits",
    );
    sqlx::query(
        "UPDATE rmail.antispam_quarantine_jobs
        SET deleted_at=clock_timestamp()-interval '2 hours',
            updated_at=clock_timestamp()-interval '2 hours' WHERE id=$1",
    )
    .bind(job_two)
    .execute(&mut owner)
    .await
    .unwrap();
    let purged: i64 =
        sqlx::query_scalar("SELECT rmail.antispam_quarantine_purge(8,interval '1 hour')")
            .fetch_one(&mut owner)
            .await
            .expect("purge deleted tombstone");
    assert_eq!(purged, 1);
    let gone: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS(SELECT 1 FROM rmail.antispam_quarantine_jobs WHERE id=$1)",
    )
    .bind(job_two)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(gone, "purge removes the tombstone");

    // With the tombstone gone the payload parent is unreferenced. Backdate its
    // expiry and prove the real reaper can now remove it.
    sqlx::query(
        "UPDATE rmail.queue_payload_preparations
        SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1",
    )
    .bind(prep_two)
    .execute(&mut owner)
    .await
    .unwrap();
    let reaped = sqlx::query("SELECT * FROM rmail.queue_payload_reap(8,1024,8388608)")
        .fetch_one(&mut owner)
        .await
        .expect("payload reaper removes an unreferenced parent");
    assert!(reaped.get::<i64, _>("parents_deleted") >= 1);
    let gone: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS(SELECT 1 FROM rmail.queue_payload_preparations WHERE id=$1)",
    )
    .bind(prep_two)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(gone, "unreferenced parent is reaped");

    // Restore the default budget and prove dovecot cannot use any capability.
    sqlx::query(
        "UPDATE rmail.antispam_quarantine_budget
        SET max_pending=4096 WHERE singleton",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    rejected_any(
        sqlx::query("SELECT * FROM rmail.antispam_quarantine_status(1,$1)")
            .bind(&[0x11u8; 32][..])
            .fetch_one(&mut dovecot)
            .await,
        "42501",
    );
}
