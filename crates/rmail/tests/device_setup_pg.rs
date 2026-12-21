//! Fresh-PostgreSQL contract for device setup links (migration 51): the app
//! role stores sealed links, a download takes a link exactly once, expired
//! links are refused and Dovecot cannot touch the table.
//!
//! Runs only with the isolated lab roles:
//! `RMAIL_TEST_MIGRATOR_URL`, `RMAIL_TEST_APP_URL`, `RMAIL_TEST_DOVECOT_URL`.

use std::time::Duration;

use rmail::device_setup::{open, seal, store_link, take_link};
use sqlx::Connection;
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
async fn device_setup_links_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let mut owner = sqlx::PgConnection::connect(&migrator).await.expect("owner");
    let app = pool("RMAIL_TEST_APP_URL").await;
    let dovecot = pool("RMAIL_TEST_DOVECOT_URL").await;

    let token = "a".repeat(64);
    let sealed = seal(&token, "<plist>profile with app password</plist>").unwrap();
    assert!(
        store_link(&app, &token, "alice@example.test", &sealed)
            .await
            .unwrap()
    );

    // The row holds neither the token nor a readable profile.
    let (hash, stored): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT token_hash, sealed FROM rmail.device_setup_links")
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(hash.len(), 32);
    assert!(!String::from_utf8_lossy(&stored).contains("app password"));

    // Exactly once, and only with the right token.
    assert!(take_link(&app, &"b".repeat(64)).await.unwrap().is_none());
    let taken = take_link(&app, &token)
        .await
        .unwrap()
        .expect("first download");
    assert_eq!(
        open(&token, taken).as_deref(),
        Some("<plist>profile with app password</plist>")
    );
    assert!(take_link(&app, &token).await.unwrap().is_none());

    // Expired links are refused, and the next store deletes them.
    let old = "c".repeat(64);
    assert!(
        store_link(&app, &old, "alice@example.test", &sealed)
            .await
            .unwrap()
    );
    sqlx::query("UPDATE rmail.device_setup_links SET expires_at = now() - interval '1 second'")
        .execute(&mut owner)
        .await
        .unwrap();
    assert!(take_link(&app, &old).await.unwrap().is_none());
    assert!(
        store_link(&app, &token, "alice@example.test", &sealed)
            .await
            .unwrap()
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM rmail.device_setup_links")
        .fetch_one(&mut owner)
        .await
        .unwrap();
    assert_eq!(rows, 1);

    // Dovecot's role has no access.
    let error = sqlx::query("SELECT 1 FROM rmail.device_setup_links")
        .execute(&dovecot)
        .await
        .unwrap_err();
    let code = error
        .as_database_error()
        .and_then(|error| error.code())
        .map(|code| code.into_owned());
    assert_eq!(code.as_deref(), Some("42501"));
}
