//! Fresh-PostgreSQL contract for webmail Web Push subscriptions (migration
//! 58): the device limit, one push per device and minute across instances,
//! and a 404/410 from the push service deleting the subscription.
//!
//! Runs only with the isolated lab roles:
//! `RMAIL_TEST_MIGRATOR_URL`, `RMAIL_TEST_APP_URL`, `RMAIL_TEST_DOVECOT_URL`.

use std::time::Duration;

use rmail::webmail::push::{
    MAX_DEVICES, Outcome, claim, record, registered, subscribe, unsubscribe,
};
use sqlx::postgres::PgPoolOptions;

async fn pool(name: &str) -> sqlx::PgPool {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&url)
        .await
        .expect("isolated pool")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and service-role env"]
async fn webmail_push_subscriptions_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let app = pool("RMAIL_TEST_APP_URL").await;
    let dovecot = pool("RMAIL_TEST_DOVECOT_URL").await;
    let alice = "alice@example.test";
    let endpoint = |n: i64| format!("https://push.example.net/send/{n}");

    // Up to the limit; registering the same browser again is fine.
    for n in 0..MAX_DEVICES {
        assert!(subscribe(&app, alice, &endpoint(n)).await.unwrap());
    }
    assert!(subscribe(&app, alice, &endpoint(0)).await.unwrap());
    assert!(
        !subscribe(&app, alice, &endpoint(MAX_DEVICES))
            .await
            .unwrap()
    );
    // Another account sharing a browser has its own row.
    assert!(
        subscribe(&app, "bob@example.test", &endpoint(0))
            .await
            .unwrap()
    );

    // One push per device and minute: a second claim (another instance) gets none.
    let first = claim(&app, alice).await.unwrap();
    assert_eq!(first.len() as i64, MAX_DEVICES);
    assert!(claim(&app, alice).await.unwrap().is_empty());
    assert_eq!(claim(&app, "bob@example.test").await.unwrap().len(), 1);

    // Gone (404/410) deletes; a failure is counted; a delivery resets it.
    record(&app, alice, &endpoint(1), Outcome::Gone)
        .await
        .unwrap();
    record(&app, alice, &endpoint(2), Outcome::Failed)
        .await
        .unwrap();
    let failures: i32 = sqlx::query_scalar(
        "SELECT failures FROM rmail.webmail_push_subscriptions WHERE address = $1 AND endpoint = $2",
    )
    .bind(alice)
    .bind(endpoint(2))
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(failures, 1);
    record(&app, alice, &endpoint(2), Outcome::Delivered)
        .await
        .unwrap();
    assert!(registered(&app, alice, &endpoint(3)).await.unwrap());
    unsubscribe(&app, alice, &endpoint(3)).await.unwrap();
    assert!(!registered(&app, alice, &endpoint(3)).await.unwrap());
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.webmail_push_subscriptions WHERE address = $1 AND failures = 0",
    )
    .bind(alice)
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(left, MAX_DEVICES - 2);

    // Dovecot's role cannot read the endpoints.
    assert!(
        sqlx::query("SELECT 1 FROM rmail.webmail_push_subscriptions")
            .fetch_all(&dovecot)
            .await
            .is_err()
    );
}
