//! Recovery status contract for unpublished payload preparations (migration 19).
//! No publish right, receipt or SMTP authority is asserted here.

use rmail::queue_payload::{PayloadLimits, PreparationState, recover};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("isolated recovery fixture missing {name}"))
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and payload-preparation service-role env"]
async fn queue_payload_recovery_contract() {
    let migrator_url = required("RMAIL_TEST_MIGRATOR_URL");
    rmail::migration::run(&migrator_url)
        .await
        .expect("migrations");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&required("RMAIL_TEST_APP_URL"))
        .await
        .expect("app pool");

    let capability = [0x5a_u8; 32];
    let id: i64 = sqlx::query_scalar("SELECT rmail.queue_payload_begin($1,$2,$3)")
        .bind(&capability[..])
        .bind(1024_i64)
        .bind(16_i32)
        .fetch_one(&pool)
        .await
        .expect("begin");

    let uploading = recover(&pool, &capability, PayloadLimits::default())
        .await
        .expect("recover uploading")
        .expect("preparation exists");
    assert_eq!(uploading.id, id);
    assert_eq!(uploading.state, PreparationState::Uploading);
    assert!(!uploading.expired);
    assert!(uploading.can_continue());
    assert!(!uploading.is_sealed());
    assert_eq!(uploading.summary, None);

    let initial: Vec<u8> = Sha256::digest(b"rmail-payload-v1").to_vec();
    let raw: Vec<u8> = Sha256::digest(b"").to_vec();
    let sealed: bool = sqlx::query_scalar("SELECT rmail.queue_payload_seal($1,$2,$3,$4,$5,$6)")
        .bind(id)
        .bind(&capability[..])
        .bind(0_i64)
        .bind(0_i32)
        .bind(&raw)
        .bind(&initial)
        .fetch_one(&pool)
        .await
        .expect("seal");
    assert!(sealed);

    let sealed = recover(&pool, &capability, PayloadLimits::default())
        .await
        .expect("recover sealed")
        .expect("sealed preparation");
    assert_eq!(sealed.state, PreparationState::Sealed);
    assert!(sealed.is_sealed());
    assert!(!sealed.can_continue());
    let summary = sealed.summary.expect("sealed summary");
    assert_eq!(summary.bytes, 0);
    assert_eq!(summary.chunks, 0);
    assert_eq!(summary.sha256, <[u8; 32]>::try_from(raw).unwrap());
    assert_eq!(summary.chunk_chain, <[u8; 32]>::try_from(initial).unwrap());

    let aborted: bool = sqlx::query_scalar("SELECT rmail.queue_payload_abort($1,$2)")
        .bind(id)
        .bind(&capability[..])
        .fetch_one(&pool)
        .await
        .expect("abort");
    assert!(aborted);
    let aborted = recover(&pool, &capability, PayloadLimits::default())
        .await
        .expect("recover aborted")
        .expect("aborted preparation");
    assert_eq!(aborted.state, PreparationState::Aborted);
    assert!(!aborted.can_continue());
    assert!(!aborted.is_sealed());
    assert_eq!(aborted.summary, None);

    assert_eq!(
        recover(&pool, &[0x00_u8; 32], PayloadLimits::default())
            .await
            .expect("recover unknown"),
        None
    );
}
