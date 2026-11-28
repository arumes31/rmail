//! PostgreSQL contract for the instance lock: the app role can take it, only
//! one holder at a time, and a holder that goes away releases it.
//!
//! Runs only with the isolated lab role `RMAIL_TEST_APP_URL`.

use rmail::instance_lock::{InstanceLock, QUEUE_WORKER, SCAN_RETRY};
use sqlx::postgres::PgConnectOptions;
use std::time::Duration;

fn options() -> PgConnectOptions {
    std::env::var("RMAIL_TEST_APP_URL")
        .expect("RMAIL_TEST_APP_URL")
        .parse()
        .expect("valid RMAIL_TEST_APP_URL")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires isolated PostgreSQL and app role env"]
async fn one_instance_holds_the_lock_until_it_goes_away() {
    let mut first = InstanceLock::new(options(), QUEUE_WORKER);
    let mut second = InstanceLock::new(options(), QUEUE_WORKER);
    assert!(first.acquire().await);
    assert!(first.acquire().await, "the holder keeps running its cycles");
    assert!(!second.acquire().await, "a second instance skips");
    // Another loop's key is independent.
    assert!(InstanceLock::new(options(), SCAN_RETRY).acquire().await);

    drop(first);
    // The server notices the closed session shortly after.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !second.acquire().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "lock never released"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
