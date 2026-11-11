//! PostgreSQL contract for the bounded quarantine retention worker.
//!
//! Run explicitly against a fresh isolated PostgreSQL lab with the real
//! migrator/app roles. The worker calls the existing migration-14
//! `expire`/`purge` functions; it does not deliver messages.

use std::time::Duration;

use rmail::antispam::quarantine_retention::{RetentionError, RetentionLimits, retain};
use sha2::{Digest, Sha256};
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
        .expect("begin payload");
    let chain: Vec<u8> = sqlx::query_scalar("SELECT rmail.queue_payload_append($1,$2,$3,$4)")
        .bind(id)
        .bind(&capability[..])
        .bind(0_i64)
        .bind(body)
        .fetch_one(&mut *connection)
        .await
        .expect("append payload");
    assert_eq!(chain, next_chain(&initial_chain(), 0, body));
    let sealed: bool = sqlx::query_scalar("SELECT rmail.queue_payload_seal($1,$2,$3,$4,$5,$6)")
        .bind(id)
        .bind(&capability[..])
        .bind(i64::try_from(body.len()).unwrap())
        .bind(1_i32)
        .bind(hash(body))
        .bind(&chain)
        .fetch_one(&mut *connection)
        .await
        .expect("seal payload");
    assert!(sealed);
    id
}

async fn expired_job(
    app: &mut PgConnection,
    owner: &mut PgConnection,
    capability: &[u8; 32],
    body: &[u8],
    digest: &[u8; 32],
) -> (i64, i64) {
    let prep = sealed_payload(app, capability, body).await;
    let row = sqlx::query("SELECT * FROM rmail.antispam_quarantine_enqueue($1,$2,$3,$4,$5,$6,$7)")
        .bind(prep)
        .bind(&capability[..])
        .bind(hash(body))
        .bind(&digest[..])
        .bind("spam")
        .bind(false)
        .bind(3600_i32)
        .fetch_one(&mut *app)
        .await
        .expect("enqueue quarantine");
    let job: i64 = row.get("job_id");
    sqlx::query(
        "UPDATE rmail.antispam_quarantine_jobs
        SET created_at=clock_timestamp()-interval '2 hours',
            updated_at=clock_timestamp()-interval '2 hours',
            expires_at=clock_timestamp()-interval '1 hour'
        WHERE id=$1",
    )
    .bind(job)
    .execute(&mut *owner)
    .await
    .expect("backdate quarantine job");
    (job, prep)
}

async fn job_state(owner: &mut PgConnection, job: i64) -> String {
    sqlx::query_scalar("SELECT state FROM rmail.antispam_quarantine_jobs WHERE id=$1")
        .bind(job)
        .fetch_one(&mut *owner)
        .await
        .expect("job state")
}

async fn chunks(owner: &mut PgConnection, prep: i64) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM rmail.queue_payload_chunks WHERE preparation_id=$1")
        .bind(prep)
        .fetch_one(&mut *owner)
        .await
        .expect("chunk count")
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and quarantine service-role env"]
async fn quarantine_retention_postgres_contract() {
    let migrator_url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator_url)
        .await
        .expect("migrations");
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    let mut app = connect("RMAIL_TEST_APP_URL").await;

    for signature in [
        "rmail.antispam_quarantine_expire(integer)",
        "rmail.antispam_quarantine_purge(integer,interval)",
    ] {
        let allowed: bool =
            sqlx::query_scalar("SELECT has_function_privilege('rmail_app',$1,'EXECUTE')")
                .bind(signature)
                .fetch_one(&mut owner)
                .await
                .unwrap();
        assert!(!allowed, "app must not execute {signature}");
    }

    let cap_a = [0x61u8; 32];
    let cap_b = [0x62u8; 32];
    let body_a = b"Subject: expire-a\r\n\r\nbody-a";
    let body_b = b"Subject: expire-b\r\n\r\nbody-b";
    let (job_a, prep_a) = expired_job(&mut app, &mut owner, &cap_a, body_a, &[0x71u8; 32]).await;
    let (job_b, prep_b) = expired_job(&mut app, &mut owner, &cap_b, body_b, &[0x72u8; 32]).await;

    let first = retain(
        &migrator_url,
        RetentionLimits {
            max_expire: 1,
            max_purge: 8,
            tombstone_age: Duration::from_secs(3600),
            ..RetentionLimits::default()
        },
    )
    .await
    .expect("first retention batch");
    assert_eq!(first.expired_jobs, 1);
    assert!(first.chunks_deleted >= 1);
    assert!(first.bytes_deleted > 0);
    assert_eq!(first.purged_tombstones, 0, "fresh tombstone is not purged");
    assert!(first.more_expired);

    let deleted = [
        job_state(&mut owner, job_a).await,
        job_state(&mut owner, job_b).await,
    ]
    .into_iter()
    .filter(|state| state == "deleted")
    .count();
    assert_eq!(deleted, 1);
    let pending = [
        job_state(&mut owner, job_a).await,
        job_state(&mut owner, job_b).await,
    ]
    .into_iter()
    .filter(|state| state == "pending")
    .count();
    assert_eq!(pending, 1);

    let second = retain(
        &migrator_url,
        RetentionLimits {
            max_expire: 8,
            max_purge: 8,
            tombstone_age: Duration::from_secs(3600),
            ..RetentionLimits::default()
        },
    )
    .await
    .expect("second retention batch");
    assert_eq!(second.expired_jobs, 1);
    assert!(!second.more_expired);
    assert_eq!(second.purged_tombstones, 0);
    assert_eq!(job_state(&mut owner, job_a).await, "deleted");
    assert_eq!(job_state(&mut owner, job_b).await, "deleted");
    assert_eq!(chunks(&mut owner, prep_a).await, 0);
    assert_eq!(chunks(&mut owner, prep_b).await, 0);

    // A released job is not an expired pending job and is never purged.
    let cap_released = [0x63u8; 32];
    let body_released = b"Subject: released\r\n\r\nkeep";
    let prep_released = sealed_payload(&mut app, &cap_released, body_released).await;
    let row = sqlx::query("SELECT * FROM rmail.antispam_quarantine_enqueue($1,$2,$3,$4,$5,$6,$7)")
        .bind(prep_released)
        .bind(&cap_released[..])
        .bind(hash(body_released))
        .bind(&[0x73u8; 32][..])
        .bind("spam")
        .bind(false)
        .bind(3600_i32)
        .fetch_one(&mut app)
        .await
        .expect("enqueue released");
    let job_released: i64 = row.get("job_id");
    sqlx::query("SELECT * FROM rmail.antispam_quarantine_release($1,$2)")
        .bind(job_released)
        .bind(&cap_released[..])
        .fetch_one(&mut app)
        .await
        .expect("release job");
    sqlx::query(
        "UPDATE rmail.antispam_quarantine_jobs
        SET updated_at=clock_timestamp()-interval '2 days' WHERE id=$1",
    )
    .bind(job_released)
    .execute(&mut owner)
    .await
    .unwrap();

    sqlx::query(
        "UPDATE rmail.antispam_quarantine_jobs
        SET deleted_at=clock_timestamp()-interval '2 hours',
            updated_at=clock_timestamp()-interval '2 hours'
        WHERE state='deleted'",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    let purged = retain(
        &migrator_url,
        RetentionLimits {
            max_expire: 8,
            max_purge: 8,
            tombstone_age: Duration::from_secs(3600),
            ..RetentionLimits::default()
        },
    )
    .await
    .expect("tombstone purge");
    assert_eq!(purged.expired_jobs, 0);
    assert_eq!(purged.purged_tombstones, 2);
    assert_eq!(job_state(&mut owner, job_released).await, "released");
    let gone: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS(SELECT 1 FROM rmail.antispam_quarantine_jobs WHERE id=$1)",
    )
    .bind(job_a)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(gone);

    // The app role cannot run the retention worker.
    let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let error = retain(&app_url, RetentionLimits::default())
        .await
        .expect_err("app role must be rejected");
    assert!(
        matches!(
            error,
            RetentionError::StorageContractMismatch
                | RetentionError::Database
                | RetentionError::InvalidConfiguration
        ),
        "app role must not run retention: {error:?}"
    );
}
