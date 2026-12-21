//! Fresh-PostgreSQL contract for webmail Web Push subscriptions (migration
//! 58): the device limit, one push per device and minute across instances,
//! and a 404/410 from the push service deleting the subscription. Also
//! migration 62: a deleted mailbox takes its records with it and its address
//! stays reserved until the service ends the reservation.
//!
//! Runs only with the isolated lab roles:
//! `RMAIL_TEST_MIGRATOR_URL`, `RMAIL_TEST_APP_URL`, `RMAIL_TEST_DOVECOT_URL`.

use std::time::Duration;

use rmail::webmail::push::{
    MAX_DEVICES, Outcome, claim, record, registered, subscribe, unsubscribe,
};
use sqlx::Connection;
use sqlx::postgres::PgPoolOptions;

async fn pool(name: &str) -> sqlx::PgPool {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    PgPoolOptions::new()
        .max_connections(8)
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
    sqlx::query("SELECT rmail.admin_domain_upsert('example.test', false)")
        .execute(&app)
        .await
        .unwrap();
    let create =
        "SELECT rmail.admin_mailbox_upsert($1, NULL, '$6$synthetic', NULL, NULL, NULL, NULL)";
    for address in [alice, "bob@example.test", "carol@example.test"] {
        sqlx::query(create)
            .bind(address)
            .execute(&app)
            .await
            .unwrap();
    }
    // Only a mailbox registers a browser.
    assert!(
        !subscribe(&app, "nobody@example.test", &endpoint(0))
            .await
            .unwrap()
    );

    // Registrations racing for one mailbox never exceed the limit.
    let racing: Vec<_> = (0..3 * MAX_DEVICES)
        .map(|n| {
            let (app, endpoint) = (app.clone(), endpoint(n));
            tokio::spawn(async move { subscribe(&app, "carol@example.test", &endpoint).await })
        })
        .collect();
    let mut accepted = 0;
    for task in racing {
        accepted += i64::from(task.await.unwrap().unwrap());
    }
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.webmail_push_subscriptions WHERE address = 'carol@example.test'",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!((accepted, stored), (MAX_DEVICES, MAX_DEVICES));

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
        "SELECT failures FROM rmail.webmail_push_subscriptions \
         WHERE address = $1 AND endpoint_hash = encode(sha256(convert_to($2, 'UTF8')), 'hex')",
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

    // A deleted mailbox takes its subscriptions, preferences, lists and
    // annotations with it (migration 62); other mailboxes keep theirs.
    let prefs = "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)";
    let stored_prefs = serde_json::json!({
        "signature": "Alice", "trusted_senders": ["@shop.example"],
        "canned": [{ "name": "thanks", "text": "Thank you" }],
    });
    for key in [
        "user-prefs:alice@example.test",
        "user-prefs:bob@example.test",
    ] {
        sqlx::query(prefs)
            .bind(key)
            .bind(&stored_prefs)
            .execute(&app)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO rmail.sender_lists(owner, kind, pattern) VALUES \
         ('alice@example.test', 'allow', 'friend.example'), ('', 'block', 'spam.example')",
    )
    .execute(&app)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO rmail.imap_annotations(owner, mailbox, uidvalidity, uid, entry, viewer, value) \
         VALUES ('alice@example.test', 'INBOX', 1, 1, '/comment', '', 'x'), \
                ('bob@example.test', 'INBOX', 1, 1, '/comment', 'alice@example.test', 'y'), \
                ('bob@example.test', 'INBOX', 1, 1, '/comment', '', 'z')",
    )
    .execute(&app)
    .await
    .unwrap();
    let left = |app: sqlx::PgPool| async move {
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "SELECT (SELECT count(*) FROM rmail.webmail_push_subscriptions \
                     WHERE address = 'alice@example.test'), \
                    (SELECT count(*) FROM rmail.server_settings \
                     WHERE key = 'user-prefs:alice@example.test'), \
                    (SELECT count(*) FROM rmail.sender_lists WHERE owner = 'alice@example.test'), \
                    (SELECT count(*) FROM rmail.imap_annotations \
                     WHERE owner = 'alice@example.test' OR viewer = 'alice@example.test')",
        )
        .fetch_one(&app)
        .await
        .unwrap()
    };
    assert_eq!(left(app.clone()).await, (MAX_DEVICES - 2, 1, 1, 2));
    sqlx::query("SELECT rmail.admin_mailbox_delete($1)")
        .bind(alice)
        .execute(&app)
        .await
        .unwrap();
    assert_eq!(left(app.clone()).await, (0, 0, 0, 0));
    let others: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM rmail.webmail_push_subscriptions \
                 WHERE address = 'bob@example.test'), \
                (SELECT count(*) FROM rmail.server_settings \
                 WHERE key = 'user-prefs:bob@example.test'), \
                (SELECT count(*) FROM rmail.sender_lists WHERE owner = ''), \
                (SELECT count(*) FROM rmail.imap_annotations WHERE owner = 'bob@example.test')",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(others, (1, 1, 1, 1));
    // A session that outlived the delete registers nothing.
    assert!(!subscribe(&app, alice, &endpoint(0)).await.unwrap());

    // The address is reserved until the service has removed the stored data.
    let refused = sqlx::query(create)
        .bind(alice)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("55006")
    );
    // The app role ends a reservation; it cannot make one.
    assert!(
        sqlx::query(
            "INSERT INTO rmail.mailbox_pending_cleanup(address, home) VALUES ('x@example.test', '')"
        )
        .execute(&app)
        .await
        .is_err()
    );
    // Whatever was written for the address meanwhile is gone when a new
    // mailbox takes it.
    sqlx::query(prefs)
        .bind("user-prefs:alice@example.test")
        .bind(&stored_prefs)
        .execute(&app)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO rmail.webmail_push_subscriptions(address, endpoint, endpoint_hash) \
         VALUES ('alice@example.test', 'https://push.example.net/send/late', \
                 encode(sha256(convert_to('https://push.example.net/send/late', 'UTF8')), 'hex'))",
    )
    .execute(&app)
    .await
    .unwrap();
    sqlx::query("DELETE FROM rmail.mailbox_pending_cleanup WHERE address = $1")
        .bind(alice)
        .execute(&app)
        .await
        .unwrap();
    sqlx::query(create).bind(alice).execute(&app).await.unwrap();
    assert_eq!(left(app.clone()).await, (0, 0, 0, 0));
    assert!(claim(&app, alice).await.unwrap().is_empty());
    assert!(subscribe(&app, alice, &endpoint(0)).await.unwrap());

    // The migration's cleanup of records whose mailbox is gone (run again
    // here, as the schema owner): only those go.
    sqlx::query(prefs)
        .bind("user-prefs:gone@example.test")
        .bind(&stored_prefs)
        .execute(&app)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO rmail.webmail_push_subscriptions(address, endpoint, endpoint_hash) \
         VALUES ('gone@example.test', 'https://push.example.net/send/gone', \
                 encode(sha256(convert_to('https://push.example.net/send/gone', 'UTF8')), 'hex'))",
    )
    .execute(&app)
    .await
    .unwrap();
    const MIGRATION: &str = include_str!("../migrations/0062_mailbox_lifecycle.sql");
    let orphans: &'static str = &MIGRATION[MIGRATION.find("DO $$").expect("cleanup block")..];
    let mut owner = sqlx::PgConnection::connect(&migrator).await.expect("owner");
    sqlx::raw_sql(orphans).execute(&mut owner).await.unwrap();
    let kept: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM rmail.webmail_push_subscriptions), \
                (SELECT count(*) FROM rmail.server_settings WHERE key LIKE 'user-prefs:%'), \
                (SELECT count(*) FROM rmail.sender_lists), \
                (SELECT count(*) FROM rmail.imap_annotations)",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    // alice 1, bob 1, carol 10; bob's preferences; the admin-wide list; bob's note.
    assert_eq!(kept, (MAX_DEVICES + 2, 1, 1, 1));

    // Dovecot's role cannot read the endpoints.
    assert!(
        sqlx::query("SELECT 1 FROM rmail.webmail_push_subscriptions")
            .fetch_all(&dovecot)
            .await
            .is_err()
    );
}

/// The one-time cleanup at the end of migration 62, on a database with
/// mailboxes: only records whose address no mailbox has (as stored address
/// or as login, in any case; disabled mailboxes and aliases count) are
/// removed. The migration applies it to an empty database here, so its text
/// is run once more after seeding (it reads nothing the later migration adds).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and service-role env"]
async fn mailbox_lifecycle_orphan_cleanup_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let app = pool("RMAIL_TEST_APP_URL").await;
    let mut owner = sqlx::PgConnection::connect(&migrator).await.expect("owner");
    for domain in ["sweep.test", "other.test"] {
        sqlx::query("SELECT rmail.admin_domain_upsert($1, false)")
            .bind(domain)
            .execute(&app)
            .await
            .unwrap();
    }
    // (address, disabled, redirect only)
    for (address, disabled, alias) in [
        ("live@sweep.test", false, false),
        ("off@sweep.test", true, false),
        ("alias@sweep.test", false, true),
        ("mixed@sweep.test", false, false),
        ("login@sweep.test", false, false),
        ("nd@sweep.test", false, false),
        ("live@other.test", false, false),
    ] {
        sqlx::query("SELECT rmail.admin_mailbox_upsert($1, NULL, $2, $3, $4, $5, NULL)")
            .bind(address)
            .bind((!alias).then_some("$6$synthetic"))
            .bind(disabled)
            .bind(alias.then_some("live@sweep.test"))
            .bind(alias)
            .execute(&app)
            .await
            .unwrap();
    }
    // What an import leaves: an address stored in mixed case, one that is
    // not the login (login@ signs in, stored@ is the address), no domain.
    sqlx::raw_sql(
        "UPDATE rmail.identity_users SET address='Mixed@sweep.test' WHERE address='mixed@sweep.test';
         UPDATE rmail.identity_users SET address='stored@sweep.test' WHERE address='login@sweep.test';
         UPDATE rmail.identity_users SET domain_name=NULL WHERE address='nd@sweep.test'",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    let live = [
        "alias@sweep.test",
        "live@other.test",
        "live@sweep.test",
        "login@sweep.test",
        "mixed@sweep.test",
        "nd@sweep.test",
        "off@sweep.test",
        "stored@sweep.test",
    ];
    let mut seeded: Vec<&str> = live.to_vec();
    seeded.extend(["gone@sweep.test", "live@gone.test", "mixed@other.test"]);
    for sql in [
        "INSERT INTO rmail.server_settings(key, value) \
         SELECT 'user-prefs:'||k, '{}'::jsonb FROM unnest($1) k",
        "INSERT INTO rmail.webmail_push_subscriptions(address, endpoint, endpoint_hash) \
         SELECT k, 'https://push.example.net/send', \
                encode(sha256(convert_to('https://push.example.net/send', 'UTF8')), 'hex') \
         FROM unnest($1) k",
        "INSERT INTO rmail.jmap_push_subscriptions(id, address, device_client_id, url, \
            verification_code, expires_at, credential) \
         SELECT 'P'||left(md5(k), 24), k, 'device', 'https://push.example.net/jmap', md5(k), \
            clock_timestamp() + interval '1 day', 'session' FROM unnest($1) k",
        "INSERT INTO rmail.jmap_push_creates(address, window_start, creates) \
         SELECT k, clock_timestamp(), 1 FROM unnest($1) k",
        "INSERT INTO rmail.sender_lists(owner, kind, pattern) \
         SELECT k, 'allow', 'friend@example.org' FROM unnest($1) k \
         UNION ALL SELECT '', 'block', 'spam@example.org'",
        // Each owner's shared note, and private ones of a live and of a gone viewer.
        "INSERT INTO rmail.imap_annotations(owner, mailbox, uidvalidity, uid, entry, viewer, value) \
         SELECT k, 'INBOX', 1, 1, '/comment', '', '\\x00'::bytea FROM unnest($1) k \
         UNION ALL SELECT 'live@sweep.test', 'INBOX', 1, 1, '/comment', v, '\\x00'::bytea \
            FROM unnest(ARRAY['off@sweep.test', 'gone@sweep.test']) v",
    ] {
        sqlx::query(sql)
            .bind(&seeded)
            .execute(&mut owner)
            .await
            .unwrap();
    }

    const MIGRATION: &str = include_str!("../migrations/0062_mailbox_lifecycle.sql");
    let orphans: &'static str = &MIGRATION[MIGRATION.find("DO $$").expect("cleanup block")..];
    sqlx::raw_sql(orphans).execute(&mut owner).await.unwrap();

    for (what, sql) in [
        (
            "preferences",
            "SELECT substr(key, 12) FROM rmail.server_settings WHERE key LIKE 'user-prefs:%' ORDER BY 1",
        ),
        (
            "web push",
            "SELECT address FROM rmail.webmail_push_subscriptions ORDER BY 1",
        ),
        (
            "jmap push",
            "SELECT address FROM rmail.jmap_push_subscriptions ORDER BY 1",
        ),
        (
            "jmap creates",
            "SELECT address FROM rmail.jmap_push_creates ORDER BY 1",
        ),
        (
            "sender lists",
            "SELECT owner FROM rmail.sender_lists WHERE owner <> '' ORDER BY 1",
        ),
        (
            "annotations",
            "SELECT owner FROM rmail.imap_annotations WHERE viewer = '' ORDER BY 1",
        ),
    ] {
        let mut left: Vec<String> = sqlx::query_scalar(sql).fetch_all(&mut owner).await.unwrap();
        left.sort();
        assert_eq!(left, live, "{what}");
    }
    let (admin_wide, viewers): (i64, Vec<String>) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM rmail.sender_lists WHERE owner = ''), \
                ARRAY(SELECT viewer FROM rmail.imap_annotations WHERE viewer <> '' ORDER BY 1)",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(
        (admin_wide, viewers),
        (1, vec!["off@sweep.test".to_owned()])
    );
}
