//! Fresh-PostgreSQL contract for passkey storage (migration 44) and the
//! mailbox checks behind passkey sign-in.
//!
//! Runs only with the isolated lab roles:
//! `RMAIL_TEST_MIGRATOR_URL`, `RMAIL_TEST_APP_URL`, `RMAIL_TEST_DOVECOT_URL`.

use std::sync::Arc;
use std::time::Duration;

use rmail::admin_users::hash_password;
use rmail::passkeys::{Kind, PasskeyStore, PgPasskeys};
use serde_json::json;
use sqlx::Connection;
use sqlx::postgres::PgPoolOptions;
use webauthn_rs::prelude::Uuid;

async fn pool(name: &str) -> sqlx::PgPool {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&url)
        .await
        .expect("isolated pool")
}

fn code(error: sqlx::Error) -> String {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .map(|code| code.into_owned())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and service-role env"]
async fn passkeys_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let mut owner = sqlx::PgConnection::connect(&migrator).await.expect("owner");
    let app = pool("RMAIL_TEST_APP_URL").await;
    let dovecot = pool("RMAIL_TEST_DOVECOT_URL").await;

    sqlx::query("INSERT INTO rmail.admin_users(username,password_hash) VALUES('pk-admin',$1)")
        .bind(hash_password(b"contract admin password").unwrap())
        .execute(&mut owner)
        .await
        .unwrap();

    // No service role touches the tables; Dovecot cannot call the functions.
    for table in [
        "SELECT 1 FROM rmail.admin_passkeys",
        "SELECT 1 FROM rmail.mailbox_passkeys",
    ] {
        let error = sqlx::query(table).execute(&app).await.unwrap_err();
        assert_eq!(code(error), "42501", "{table}");
    }
    let error = sqlx::query("SELECT * FROM rmail.admin_passkey_list('pk-admin')")
        .execute(&dovecot)
        .await
        .unwrap_err();
    assert_eq!(code(error), "42501");
    let error = sqlx::query("SELECT * FROM rmail.mailbox_passkey_owner('a@b.test')")
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(code(error), "42501", "helper is not callable by the app");

    let store = PgPasskeys::new(app.clone());
    let record = json!({ "cred": { "counter": 0 } });
    let handle = Uuid::new_v4();

    // ---- admin passkeys
    assert!(
        store
            .add(
                Kind::Admin,
                "pk-admin",
                "Laptop",
                b"cred-1",
                handle,
                record.clone()
            )
            .await
            .unwrap()
    );
    assert!(
        !store
            .add(
                Kind::Admin,
                "pk-admin",
                "Again",
                b"cred-1",
                handle,
                record.clone()
            )
            .await
            .unwrap(),
        "duplicate credential"
    );
    assert!(
        !store
            .add(
                Kind::Admin,
                "nobody",
                "X",
                b"cred-x",
                handle,
                record.clone()
            )
            .await
            .unwrap(),
        "missing account"
    );
    let listed = store.list(Kind::Admin, "pk-admin").await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (listed[0].name.as_str(), listed[0].credential_id.as_slice()),
        ("Laptop", b"cred-1".as_slice())
    );
    assert!(listed[0].created_at > 0 && listed[0].last_used_at.is_none());
    let found = store.find(Kind::Admin, b"cred-1").await.unwrap().unwrap();
    assert_eq!(
        (found.owner.as_str(), found.user_handle),
        ("pk-admin", handle)
    );
    assert!(
        store
            .find(Kind::Mailbox, b"cred-1")
            .await
            .unwrap()
            .is_none()
    );

    // Counter: zero stays allowed while it is zero; afterwards it must grow.
    assert!(
        store
            .used(Kind::Admin, b"cred-1", record.clone(), 0)
            .await
            .unwrap()
    );
    assert!(
        store
            .used(Kind::Admin, b"cred-1", record.clone(), 5)
            .await
            .unwrap()
    );
    for stale in [5, 3, 0] {
        assert!(
            !store
                .used(Kind::Admin, b"cred-1", record.clone(), stale)
                .await
                .unwrap(),
            "{stale}"
        );
    }
    assert!(
        store.list(Kind::Admin, "pk-admin").await.unwrap()[0]
            .last_used_at
            .is_some()
    );

    // Rename and delete only the owner's own passkeys.
    let id = listed[0].id;
    sqlx::query("INSERT INTO rmail.admin_users(username,password_hash) VALUES('pk-other',$1)")
        .bind(hash_password(b"contract admin password").unwrap())
        .execute(&mut owner)
        .await
        .unwrap();
    assert!(
        !store
            .rename(Kind::Admin, "pk-other", id, "Mine")
            .await
            .unwrap()
    );
    assert!(!store.delete(Kind::Admin, "pk-other", id).await.unwrap());
    assert!(
        store
            .rename(Kind::Admin, "pk-admin", id, "Work")
            .await
            .unwrap()
    );
    let error = store.rename(Kind::Admin, "pk-admin", id, "").await;
    assert!(error.is_err(), "empty names violate the table check");

    // A new admin password drops the account's passkeys; other edits keep them.
    assert!(
        store
            .add(
                Kind::Admin,
                "pk-other",
                "Key",
                b"cred-o",
                handle,
                record.clone()
            )
            .await
            .unwrap()
    );
    let admin_upsert = "SELECT rmail.admin_users_upsert('pk-other',$1,NULL)";
    sqlx::query(admin_upsert)
        .bind(Option::<String>::None)
        .execute(&app)
        .await
        .unwrap();
    assert!(store.find(Kind::Admin, b"cred-o").await.unwrap().is_some());
    sqlx::query(admin_upsert)
        .bind(hash_password(b"a new admin password").unwrap())
        .execute(&app)
        .await
        .unwrap();
    assert!(store.find(Kind::Admin, b"cred-o").await.unwrap().is_none());
    assert!(
        store.find(Kind::Admin, b"cred-1").await.unwrap().is_some(),
        "other accounts keep theirs"
    );

    // At most 20 per account.
    for n in 2..=20u8 {
        assert!(
            store
                .add(
                    Kind::Admin,
                    "pk-admin",
                    "k",
                    &[b'c', n],
                    handle,
                    record.clone()
                )
                .await
                .unwrap()
        );
    }
    assert!(
        !store
            .add(
                Kind::Admin,
                "pk-admin",
                "k",
                b"cred-21",
                handle,
                record.clone()
            )
            .await
            .unwrap()
    );
    // Deleting the account deletes its passkeys.
    sqlx::query("DELETE FROM rmail.admin_users WHERE username='pk-admin'")
        .execute(&mut owner)
        .await
        .unwrap();
    assert!(store.find(Kind::Admin, b"cred-1").await.unwrap().is_none());

    // ---- mailbox passkeys
    let mailbox_hash = hash_password(b"correct horse battery").unwrap();
    sqlx::query("SELECT rmail.admin_domain_upsert('pk.test',false)")
        .execute(&app)
        .await
        .unwrap();
    let upsert = "SELECT rmail.admin_mailbox_upsert($1,'Ann',$2,$3,NULL,false,false)";
    sqlx::query(upsert)
        .bind("ann@pk.test")
        .bind(&mailbox_hash)
        .bind(false)
        .execute(&app)
        .await
        .unwrap();
    // The session address is lower-case; the stored row keeps its spelling.
    assert!(
        store
            .add(
                Kind::Mailbox,
                "Ann@PK.test",
                "Phone",
                b"mbox-1",
                handle,
                record.clone()
            )
            .await
            .unwrap()
    );
    assert!(
        !store
            .add(
                Kind::Mailbox,
                "nobody@pk.test",
                "X",
                b"mbox-x",
                handle,
                record.clone()
            )
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .list(Kind::Mailbox, "ann@pk.test")
            .await
            .unwrap()
            .len(),
        1
    );
    let found = store.find(Kind::Mailbox, b"mbox-1").await.unwrap().unwrap();
    assert_eq!(found.owner, "ann@pk.test");

    // Passkey sign-in: an enabled mailbox gets a session, a disabled one not.
    let dir = tempfile::tempdir().unwrap();
    let queue = Arc::new(
        rmail::alias_forward::QueueForwarder::new(
            rmail::queue_spool::QueueSpool::create(dir.path().join("queue")).unwrap(),
            rmail::queue_spool::QueuePolicy::default(),
        )
        .unwrap(),
    );
    let app_url = std::env::var("RMAIL_TEST_APP_URL").unwrap();
    let users = rmail::user_quarantine::UserQuarantineState::new(
        Arc::new(
            rmail::quarantine_store::QuarantineStore::open(&dir.path().join("q"), queue).unwrap(),
        ),
        // Busy CI hosts can exceed the 5 s production default; tests allow 30 s.
        rmail::smtp_auth::SmtpAuthenticator::new(
            &app_url,
            rmail::smtp_auth::SmtpAuthPolicy {
                total_timeout: Duration::from_secs(30),
                ..Default::default()
            },
        )
        .unwrap(),
        rmail::submit::default_throttle(),
    );
    let (token, address) = users
        .passkey_session(&found.owner)
        .await
        .unwrap()
        .expect("enabled mailbox signs in");
    assert_eq!((token.len(), address.as_str()), (64, "ann@pk.test"));
    assert_eq!(users.passkey_session("nobody@pk.test").await, Ok(None));
    // Starting a registration needs the mailbox's current password.
    let users = Arc::new(users);
    let service = Arc::new(
        rmail::passkeys::PasskeyService::new(
            "mail.example.test",
            "https://mail.example.test",
            Arc::new(PgPasskeys::new(app.clone())),
        )
        .unwrap(),
    );
    let router = Arc::new(rmail::passkeys::MailPasskeys::new(service, users.clone())).router();
    let options = |password: &str| {
        let request = axum::http::Request::post("/api/v1/user/passkeys/options")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({ "password": password }).to_string(),
            ))
            .unwrap();
        let router = router.clone();
        async move {
            tower::ServiceExt::oneshot(router, request)
                .await
                .unwrap()
                .status()
        }
    };
    assert_eq!(options("wrong password").await, 403);
    assert_eq!(options("correct horse battery").await, 200);
    // A password change (same function as the webmail and admin center)
    // drops the passkeys: one added with a stolen session does not outlive
    // the reset.
    sqlx::query(upsert)
        .bind("ann@pk.test")
        .bind(hash_password(b"another horse battery").unwrap())
        .bind(false)
        .execute(&app)
        .await
        .unwrap();
    assert!(
        store
            .find(Kind::Mailbox, b"mbox-1")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .add(
                Kind::Mailbox,
                "ann@pk.test",
                "Phone",
                b"mbox-1",
                handle,
                record.clone()
            )
            .await
            .unwrap()
    );
    // Changing other fields (here: enabled again with no new password) keeps them.
    sqlx::query(upsert)
        .bind("ann@pk.test")
        .bind(Option::<String>::None)
        .bind(false)
        .execute(&app)
        .await
        .unwrap();
    assert!(
        store
            .find(Kind::Mailbox, b"mbox-1")
            .await
            .unwrap()
            .is_some()
    );
    // Disabling the mailbox blocks passkey sign-in.
    sqlx::query(upsert)
        .bind("ann@pk.test")
        .bind(Option::<String>::None)
        .bind(true)
        .execute(&app)
        .await
        .unwrap();
    assert_eq!(users.passkey_session("ann@pk.test").await, Ok(None));

    // Deleting the mailbox deletes its passkeys; a new one never inherits them.
    sqlx::query("SELECT rmail.admin_mailbox_delete('ann@pk.test')")
        .execute(&app)
        .await
        .unwrap();
    assert!(
        store
            .find(Kind::Mailbox, b"mbox-1")
            .await
            .unwrap()
            .is_none()
    );
    // The service ends the address's reservation once the stored mail is moved away.
    sqlx::query("DELETE FROM rmail.mailbox_pending_cleanup WHERE address = 'ann@pk.test'")
        .execute(&app)
        .await
        .unwrap();
    sqlx::query(upsert)
        .bind("ann@pk.test")
        .bind(&mailbox_hash)
        .bind(false)
        .execute(&app)
        .await
        .unwrap();
    assert!(
        store
            .list(Kind::Mailbox, "ann@pk.test")
            .await
            .unwrap()
            .is_empty()
    );
}
