//! Fresh-PostgreSQL contract for dedicated admin accounts.
//!
//! Runs only with the isolated lab roles:
//! `RMAIL_TEST_MIGRATOR_URL`, `RMAIL_TEST_APP_URL`, `RMAIL_TEST_DOVECOT_URL`.

use std::time::Duration;

use rmail::admin_session::{
    AdminUserLookup, Role, SessionAuthorizer, SessionError, SessionLimits, SessionStore,
    verify_admin,
};
use rmail::admin_users::{PgAdminUsers, hash_password};
use rmail::login_passdb::{LoginCheck, PassdbPolicy, authenticate};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection};
use tokio::time::timeout;

const ADMIN: &str = "contract-admin";
const ADMIN_PASSWORD: &[u8] = b"contract admin password";
// Public synthetic mailbox fixture, also exercised against Dovecot.
const MAILBOX_PASSWORD: &[u8] = b"Rmail-synthetic-login-42";
const MAILBOX_HASH: &str = "$6$RmailTest$A0HFsx5HTY7xieXJ0p3aMY31hsWNK5ERSne/qOtV49iqc6XNG/omJ1r85z8gh/S5wltC15YoffoBdMMv3Ne5N.";

async fn connect(name: &str) -> PgConnection {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    let options = url
        .parse::<sqlx::postgres::PgConnectOptions>()
        .expect("isolated fixture URL syntax")
        .options([("statement_timeout", "30000"), ("lock_timeout", "3000")]);
    timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated connection timeout")
        .expect("isolated connection failed")
}

async fn pool(name: &str) -> sqlx::PgPool {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    PgPoolOptions::new()
        .max_connections(1)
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

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and service-role env"]
async fn admin_users_postgres_contract() {
    let migrator_url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator_url)
        .await
        .expect("migrations");
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    let mut app = connect("RMAIL_TEST_APP_URL").await;
    let mut dovecot = connect("RMAIL_TEST_DOVECOT_URL").await;

    sqlx::query("DELETE FROM rmail.admin_users WHERE username IN ($1,'mbox')")
        .bind(ADMIN)
        .execute(&mut owner)
        .await
        .unwrap();
    let hash = hash_password(ADMIN_PASSWORD).unwrap();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO rmail.admin_users(username,password_hash) VALUES($1,$2) RETURNING id",
    )
    .bind(ADMIN)
    .bind(&hash)
    .fetch_one(&mut owner)
    .await
    .expect("owner manages admin users");

    // Neither service role has any table privilege.
    for role in ["rmail_app", "rmail_dovecot"] {
        for privilege in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
            let allowed: bool =
                sqlx::query_scalar("SELECT has_table_privilege($1,'rmail.admin_users',$2)")
                    .bind(role)
                    .bind(privilege)
                    .fetch_one(&mut owner)
                    .await
                    .unwrap();
            assert!(!allowed, "{role} {privilege}");
        }
    }
    let error = sqlx::query("SELECT * FROM rmail.admin_users")
        .execute(&mut app)
        .await
        .unwrap_err();
    assert_eq!(code(error), "42501");
    let error =
        sqlx::query("INSERT INTO rmail.admin_users(username,password_hash) VALUES('x','$6$x')")
            .execute(&mut app)
            .await
            .unwrap_err();
    assert_eq!(code(error), "42501");

    // The app looks up exactly one account; dovecot and the owner cannot.
    let row: (i64, String, bool) =
        sqlx::query_as("SELECT id,password_hash,disabled FROM rmail.admin_user_lookup($1)")
            .bind(ADMIN)
            .fetch_one(&mut app)
            .await
            .expect("app lookup");
    assert_eq!(row, (id, hash.clone(), false));
    let error = sqlx::query("SELECT * FROM rmail.admin_user_lookup($1)")
        .bind(ADMIN)
        .execute(&mut dovecot)
        .await
        .unwrap_err();
    assert_eq!(code(error), "42501");
    let error = sqlx::query("SELECT rmail.admin_user_record_login($1)")
        .bind(id)
        .execute(&mut dovecot)
        .await
        .unwrap_err();
    assert_eq!(code(error), "42501");
    let error = sqlx::query("SELECT * FROM rmail.admin_user_lookup('x@example.test')")
        .execute(&mut app)
        .await
        .unwrap_err();
    assert_eq!(code(error), "22023");

    // Notice addresses (0056): the app writes through its function, the CLI
    // (owner) directly; both keep a hyphenated local part and refuse junk.
    let set: bool = sqlx::query_scalar("SELECT rmail.admin_users_set_notify_email($1,$2)")
        .bind(ADMIN)
        .bind("first-last@example.test")
        .fetch_one(&mut app)
        .await
        .expect("app sets a notice address");
    assert!(set);
    let listed: Vec<String> = sqlx::query_scalar("SELECT rmail.admin_notify_addresses()")
        .fetch_all(&mut app)
        .await
        .unwrap();
    assert_eq!(listed, ["first-last@example.test"]);
    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT username, notify_email FROM rmail.admin_notify_list()")
            .fetch_all(&mut app)
            .await
            .unwrap();
    assert!(rows.contains(&(ADMIN.to_owned(), Some("first-last@example.test".to_owned()))));
    for bad in [
        "a b@example.test",
        "x@y@example.test",
        "a@example.test
Bcc: c@x.test",
    ] {
        let error = sqlx::query("SELECT rmail.admin_users_set_notify_email($1,$2)")
            .bind(ADMIN)
            .bind(bad)
            .execute(&mut app)
            .await
            .unwrap_err();
        assert_eq!(code(error), "22023", "{bad:?}");
        let error = sqlx::query("UPDATE rmail.admin_users SET notify_email=$2 WHERE username=$1")
            .bind(ADMIN)
            .bind(bad)
            .execute(&mut owner)
            .await
            .unwrap_err();
        assert_eq!(code(error), "23514", "{bad:?}");
    }
    sqlx::query("UPDATE rmail.admin_users SET notify_email=NULLIF($2,'') WHERE username=$1")
        .bind(ADMIN)
        .bind("ops-team@example.test")
        .execute(&mut owner)
        .await
        .expect("CLI path keeps a hyphenated address");
    let error = sqlx::query("SELECT rmail.admin_notify_addresses()")
        .execute(&mut dovecot)
        .await
        .unwrap_err();
    assert_eq!(code(error), "42501");
    let cleared: bool = sqlx::query_scalar("SELECT rmail.admin_users_set_notify_email($1,'')")
        .bind(ADMIN)
        .fetch_one(&mut app)
        .await
        .unwrap();
    assert!(cleared);
    let listed: Vec<String> = sqlx::query_scalar("SELECT rmail.admin_notify_addresses()")
        .fetch_all(&mut app)
        .await
        .unwrap();
    assert!(listed.is_empty());

    // CHECK keeps mailbox-style and non-normalized names out of the table.
    for username in ["admin@example.test", "Admin", "", "a b"] {
        let error =
            sqlx::query("INSERT INTO rmail.admin_users(username,password_hash) VALUES($1,$2)")
                .bind(username)
                .bind(&hash)
                .execute(&mut owner)
                .await
                .unwrap_err();
        assert_eq!(code(error), "23514", "{username:?}");
    }
    let error = sqlx::query(
        "INSERT INTO rmail.admin_users(username,password_hash) VALUES('plain','{PLAIN}x')",
    )
    .execute(&mut owner)
    .await
    .unwrap_err();
    assert_eq!(code(error), "23514");

    // The production lookup verifies and records the login.
    let app_pool = pool("RMAIL_TEST_APP_URL").await;
    let lookup = PgAdminUsers::new(app_pool.clone());
    let identity = verify_admin(&lookup, ADMIN, ADMIN_PASSWORD)
        .await
        .unwrap()
        .expect("admin verified");
    assert_eq!(identity.id, id);
    assert_eq!(
        verify_admin(&lookup, ADMIN, b"wrong password").await,
        Ok(None)
    );
    let store = SessionStore::new(SessionLimits::default()).unwrap();
    store
        .login_with_code(&lookup, ADMIN, ADMIN_PASSWORD, None, 1_000, None)
        .await
        .expect("session login");
    let recorded: bool =
        sqlx::query_scalar("SELECT last_login_at IS NOT NULL FROM rmail.admin_users WHERE id=$1")
            .bind(id)
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert!(recorded);
    sqlx::query("UPDATE rmail.admin_users SET disabled=true WHERE id=$1")
        .bind(id)
        .execute(&mut owner)
        .await
        .unwrap();
    assert_eq!(
        store
            .login_with_code(&lookup, ADMIN, ADMIN_PASSWORD, None, 2_000, None)
            .await
            .unwrap_err(),
        SessionError::InvalidCredentials
    );
    assert!(lookup.lookup(ADMIN).await.unwrap().unwrap().disabled);

    // A real passdb mailbox credential never authenticates as an admin.
    install_mailbox(&mut owner).await;
    let dovecot_pool = pool("RMAIL_TEST_DOVECOT_URL").await;
    let policy = PassdbPolicy {
        default_domain: Some("example.test".into()),
        require_tls: false,
        ..PassdbPolicy::default()
    };
    assert_eq!(
        authenticate(
            &dovecot_pool,
            &policy,
            "mbox@example.test",
            MAILBOX_PASSWORD,
            true
        )
        .await
        .unwrap(),
        LoginCheck::Verified {
            username: "mbox".into(),
            domain: Some("example.test".into())
        },
        "the mailbox credential itself is valid"
    );
    let store = SessionStore::new(SessionLimits::default()).unwrap();
    assert_eq!(
        store
            .login_with_code(
                &lookup,
                "mbox@example.test",
                MAILBOX_PASSWORD,
                None,
                0,
                None
            )
            .await
            .unwrap_err(),
        SessionError::InvalidUsername
    );
    assert_eq!(
        store
            .login_with_code(&lookup, "mbox", MAILBOX_PASSWORD, None, 0, None)
            .await
            .unwrap_err(),
        SessionError::InvalidCredentials
    );
    // Even an admin account with the mailbox's local part keeps its own password.
    sqlx::query("INSERT INTO rmail.admin_users(username,password_hash) VALUES('mbox',$1)")
        .bind(hash_password(b"separate admin secret").unwrap())
        .execute(&mut owner)
        .await
        .unwrap();
    assert_eq!(
        store
            .login_with_code(&lookup, "mbox", MAILBOX_PASSWORD, None, 0, None)
            .await
            .unwrap_err(),
        SessionError::InvalidCredentials
    );
    store
        .login_with_code(&lookup, "mbox", b"separate admin secret", None, 0, None)
        .await
        .expect("admin password works");
    // Leave the identity tables as found for the other passdb contracts.
    remove_mailbox(&mut owner).await;

    // Admin accounts from the admin center (migration 32).
    let app = pool("RMAIL_TEST_APP_URL").await;
    // Managing admins needs a real admin session (not a machine token).
    let sessions = std::sync::Arc::new(SessionStore::new(SessionLimits::default()).unwrap());
    let (token, _, _) = sessions
        .login_with_code(
            &lookup,
            "mbox",
            b"separate admin secret",
            None,
            rmail::failure_throttle::now_ms(),
            None,
        )
        .await
        .expect("an enabled admin signs in");
    let tokens = rmail::admin_users::ApiTokens::new(app.clone(), sessions.clone());
    let router = std::sync::Arc::new(
        rmail::admin_users::AdminAccountsState::new(
            app.clone(),
            std::sync::Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin)),
        )
        .with_session_gate(sessions.clone(), tokens),
    )
    .router();
    let machine = std::sync::Arc::new(rmail::admin_users::AdminAccountsState::new(
        app.clone(),
        std::sync::Arc::new(rmail::admin_auth::StaticToken::new(API_TOKEN).unwrap()),
    ))
    .router();
    let (status, _) = api(
        &machine,
        API_TOKEN,
        "POST",
        "/api/v1/admin/admins",
        Some(r#"{"username":"token-made","password":"token made password"}"#),
    )
    .await;
    assert_eq!(status, 403, "a machine token cannot create admins");
    let (status, list) = api(&router, &token, "GET", "/api/v1/admin/admins", None).await;
    assert_eq!(status, 200);
    assert!(
        list["admins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["username"] == ADMIN)
    );
    // Generated per run so the test carries no fixed credential.
    let second_password = {
        let mut bytes = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let (status, _) = api(
        &router,
        &token,
        "POST",
        "/api/v1/admin/admins",
        Some(&format!(
            r#"{{"username":"Second-Admin","password":"{second_password}"}}"#
        )),
    )
    .await;
    assert_eq!(status, 201);
    let (status, _) = api(
        &router,
        &token,
        "POST",
        "/api/v1/admin/admins",
        Some(r#"{"username":"short","password":"short"}"#),
    )
    .await;
    assert_eq!(status, 400);
    store
        .login_with_code(
            &lookup,
            "second-admin",
            second_password.as_bytes(),
            None,
            0,
            None,
        )
        .await
        .expect("new admin can sign in");

    // Domain admins (migration 43): role + validated domain list.
    let (status, _) = api(
        &router,
        &token,
        "POST",
        "/api/v1/admin/admins",
        Some(r#"{"username":"dom-admin","password":"domain admin password","role":"domain","domains":["Own.test","b.example"]}"#),
    )
    .await;
    assert_eq!(status, 201);
    let (_, list) = api(&router, &token, "GET", "/api/v1/admin/admins", None).await;
    let entry = list["admins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["username"] == "dom-admin")
        .unwrap()
        .clone();
    assert_eq!(entry["role"], "domain");
    assert_eq!(
        entry["domains"],
        serde_json::json!(["own.test", "b.example"])
    );
    for body in [
        r#"{"username":"dom-admin","role":"domain","domains":[]}"#,
        r#"{"username":"dom-admin","role":"domain"}"#,
        r#"{"username":"dom-admin","role":"admin","domains":["own.test"]}"#,
        r#"{"username":"dom-admin","role":"domain","domains":["bad domain"]}"#,
        r#"{"username":"dom-admin","domains":["own.test"]}"#,
    ] {
        let (status, _) = api(&router, &token, "POST", "/api/v1/admin/admins", Some(body)).await;
        assert_eq!(status, 400, "{body}");
    }
    let domain_store = SessionStore::new(SessionLimits::default()).unwrap();
    let (domain_token, role, _) = domain_store
        .login_with_code(
            &lookup,
            "dom-admin",
            b"domain admin password",
            None,
            0,
            None,
        )
        .await
        .expect("domain admin signs in");
    assert_eq!(role, Role::Domain);
    let domain_headers = {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "authorization",
            format!("Bearer {domain_token}").parse().unwrap(),
        );
        headers
    };
    assert_eq!(
        domain_store.domain_scope(&domain_headers, 1),
        Some(vec!["own.test".to_owned(), "b.example".to_owned()])
    );
    assert_eq!(domain_store.session_admin(&domain_headers, 1), None);
    // A changed domain list ends the open session.
    let (status, _) = api(
        &router,
        &token,
        "POST",
        "/api/v1/admin/admins",
        Some(r#"{"username":"dom-admin","role":"domain","domains":["own.test"]}"#),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        domain_store
            .recheck(&lookup, &domain_headers, 2)
            .await
            .unwrap_err(),
        SessionError::Unauthorized
    );
    // The SQL functions validate on their own, for the app role only.
    {
        let mut app_conn = connect("RMAIL_TEST_APP_URL").await;
        for (role, domains) in [
            ("domain", "{}"),
            ("admin", "{own.test}"),
            ("domain", "{Own.test}"),
            ("domain", "{own.test,own.test}"),
            ("domain", "{own.test,NULL}"),
            ("domain", "{nodot}"),
            ("owner", "{}"),
        ] {
            let error = sqlx::query("SELECT rmail.admin_users_set_role('dom-admin',$1,$2::text[])")
                .bind(role)
                .bind(domains)
                .execute(&mut app_conn)
                .await
                .unwrap_err();
            assert_eq!(code(error), "22023", "{role} {domains}");
        }
        // The two-argument form still sets admin/viewer and clears the domains.
        let found: bool =
            sqlx::query_scalar("SELECT rmail.admin_users_set_role('dom-admin','viewer')")
                .fetch_one(&mut app_conn)
                .await
                .unwrap();
        assert!(found);
        let (role, domains): (String, Vec<String>) = sqlx::query_as(
            "SELECT role, domains FROM rmail.admin_users_list() WHERE username='dom-admin'",
        )
        .fetch_one(&mut app_conn)
        .await
        .unwrap();
        assert_eq!((role.as_str(), domains.len()), ("viewer", 0));
        let lookup_row: (String, Vec<String>) =
            sqlx::query_as("SELECT role, domains FROM rmail.admin_user_lookup('dom-admin')")
                .fetch_one(&mut app_conn)
                .await
                .unwrap();
        assert_eq!(lookup_row, ("viewer".to_owned(), Vec::new()));
        // API tokens work only while their owner is a full admin (migration 46).
        // ADMIN is a full admin but was disabled above; owner NULL is a legacy token.
        let (full_hash, demoted_hash) = ("a".repeat(64), "b".repeat(64));
        let (disabled_hash, legacy_hash) = ("c".repeat(64), "d".repeat(64));
        for (hash, owner_name) in [
            (&full_hash, Some("mbox")),
            (&demoted_hash, Some("dom-admin")),
            (&disabled_hash, Some(ADMIN)),
            (&legacy_hash, None),
        ] {
            sqlx::query(
                "INSERT INTO rmail.admin_api_tokens(name,token_hash,owner) VALUES('role test',$1,$2)",
            )
            .bind(hash)
            .bind(owner_name)
            .execute(&mut app_conn)
            .await
            .unwrap();
        }
        let valid: Vec<String> =
            sqlx::query_scalar("SELECT token_hash FROM rmail.admin_api_tokens_valid()")
                .fetch_all(&mut app_conn)
                .await
                .unwrap();
        assert!(
            valid.contains(&full_hash),
            "a full admin's token stays valid"
        );
        assert!(
            !valid.contains(&demoted_hash),
            "a demoted owner's token is suspended"
        );
        assert!(
            !valid.contains(&disabled_hash),
            "a disabled owner's token is suspended"
        );
        assert!(
            valid.contains(&legacy_hash),
            "an ownerless legacy token is not tied to a role"
        );
        sqlx::query("DELETE FROM rmail.admin_api_tokens WHERE name='role test'")
            .execute(&mut app_conn)
            .await
            .unwrap();
        let error = sqlx::query("SELECT rmail.admin_users_set_role('dom-admin','viewer')")
            .execute(&mut dovecot)
            .await
            .unwrap_err();
        assert_eq!(code(error), "42501");
        // The last enabled full admin cannot be demoted (no lockout): demote
        // all full admins but one, inside a transaction that is undone.
        sqlx::query("BEGIN").execute(&mut app_conn).await.unwrap();
        let full: Vec<String> = sqlx::query_scalar(
            "SELECT username FROM rmail.admin_users_list() WHERE role='admin' AND NOT disabled",
        )
        .fetch_all(&mut app_conn)
        .await
        .unwrap();
        let (last, others) = full.split_last().expect("at least one full admin");
        for other in others {
            sqlx::query("SELECT rmail.admin_users_set_role($1,'viewer')")
                .bind(other)
                .execute(&mut app_conn)
                .await
                .unwrap();
        }
        let error = sqlx::query("SELECT rmail.admin_users_set_role($1,'viewer')")
            .bind(last)
            .execute(&mut app_conn)
            .await
            .unwrap_err();
        assert_eq!(code(error), "23514");
        sqlx::query("ROLLBACK")
            .execute(&mut app_conn)
            .await
            .unwrap();
    }
    // The table CHECK holds for the owner too.
    for statement in [
        "UPDATE rmail.admin_users SET role='admin', domains='{own.test}' WHERE username='dom-admin'",
        "UPDATE rmail.admin_users SET role='domain', domains='{}' WHERE username='dom-admin'",
        "UPDATE rmail.admin_users SET role='domain', domains='{bad_domain.test}' WHERE username='dom-admin'",
        "UPDATE rmail.admin_users SET role='root' WHERE username='dom-admin'",
    ] {
        let error = sqlx::query(statement)
            .execute(&mut owner)
            .await
            .unwrap_err();
        assert_eq!(code(error), "23514", "{statement}");
    }
    // Leave only the accounts the checks below expect.
    let (status, _) = api(
        &router,
        &token,
        "DELETE",
        "/api/v1/admin/admins/dom-admin",
        None,
    )
    .await;
    assert_eq!(status, 204);

    // Disable everyone but one; the last enabled admin stays. An admin who
    // disables their own account is signed out at once.
    let (second, _, _) = sessions
        .login_with_code(
            &lookup,
            "second-admin",
            second_password.as_bytes(),
            None,
            rmail::failure_throttle::now_ms(),
            None,
        )
        .await
        .unwrap();
    for user in [ADMIN, "mbox"] {
        let body = format!(r#"{{"username":"{user}","disabled":true}}"#);
        let (status, _) = api(&router, &token, "POST", "/api/v1/admin/admins", Some(&body)).await;
        assert_eq!(status, 200);
    }
    let (status, _) = api(&router, &token, "GET", "/api/v1/admin/admins", None).await;
    assert_eq!(status, 401, "the self-disabled admin's own session ended");
    let token = second;
    let (status, _) = api(
        &router,
        &token,
        "POST",
        "/api/v1/admin/admins",
        Some(r#"{"username":"second-admin","disabled":true}"#),
    )
    .await;
    assert_eq!(status, 409);
    let (status, _) = api(
        &router,
        &token,
        "DELETE",
        "/api/v1/admin/admins/second-admin",
        None,
    )
    .await;
    assert_eq!(status, 409);
    let (status, _) = api(&router, &token, "DELETE", "/api/v1/admin/admins/mbox", None).await;
    assert_eq!(status, 204);
}

const API_TOKEN: &str = "admin-accounts-contract-token-0123456789";

async fn api(
    router: &axum::Router,
    token: &str,
    method: &str,
    uri: &str,
    body: Option<&str>,
) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(axum::body::Body::empty, |b| {
            axum::body::Body::from(b.to_owned())
        }))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// Undo [`install_mailbox`]; other contracts insert users for every generation.
async fn remove_mailbox(owner: &mut PgConnection) {
    for statement in [
        "UPDATE rmail.identity_activation SET generation_id=NULL",
        "DELETE FROM rmail.identity_users WHERE import_id IN
            (SELECT id FROM rmail.identity_imports WHERE source_key='admin-users-contract')",
        "DELETE FROM rmail.identity_generations WHERE import_id IN
            (SELECT id FROM rmail.identity_imports WHERE source_key='admin-users-contract')",
        "DELETE FROM rmail.identity_import_rows WHERE import_id IN
            (SELECT id FROM rmail.identity_imports WHERE source_key='admin-users-contract')",
        "DELETE FROM rmail.identity_imports WHERE source_key='admin-users-contract'",
    ] {
        sqlx::query(statement)
            .execute(&mut *owner)
            .await
            .expect("mailbox fixture cleanup");
    }
}

/// One active passdb mailbox `mbox@example.test` (same fixture shape as
/// `login_passdb_pg.rs`, under its own source key).
async fn install_mailbox(owner: &mut PgConnection) {
    remove_mailbox(owner).await;
    {
        for statement in [
            "INSERT INTO rmail.identity_imports
                (source_key,codec_version,descriptor,fingerprint,table_count,row_count)
             VALUES('admin-users-contract',1,decode('00','hex'),decode(repeat('00',32),'hex'),1,1)",
            "INSERT INTO rmail.identity_import_rows(import_id,table_ordinal,ordinal,payload)
             SELECT i.id,0,n,decode('00','hex')
                FROM rmail.identity_imports i CROSS JOIN generate_series(0,10) n
                WHERE i.source_key='admin-users-contract'",
            "INSERT INTO rmail.identity_generations
                (import_id,mapping,projection_version,domain_count,user_count,status)
             SELECT id,decode('00','hex'),1,1,1,'active'
                FROM rmail.identity_imports WHERE source_key='admin-users-contract'",
        ] {
            sqlx::query(statement)
                .execute(&mut *owner)
                .await
                .expect("mailbox fixture");
        }
        sqlx::query(
            "INSERT INTO rmail.identity_users
                (generation_id,import_id,source_table_ordinal,source_row_ordinal,address,
                 username,password,home,uid,domain_name,disabled)
             SELECT g.id,g.import_id,0,0,'mbox@example.test','mbox',$1,'/synthetic',10001,
                    'example.test',false
                FROM rmail.identity_generations g
                JOIN rmail.identity_imports i ON i.id=g.import_id
                WHERE i.source_key='admin-users-contract'",
        )
        .bind(MAILBOX_HASH)
        .execute(&mut *owner)
        .await
        .expect("mailbox user");
    }
    sqlx::query(
        "UPDATE rmail.identity_activation
            SET generation_id=(SELECT id FROM rmail.identity_generations
                WHERE import_id=(SELECT id FROM rmail.identity_imports
                    WHERE source_key='admin-users-contract'))",
    )
    .execute(&mut *owner)
    .await
    .expect("mailbox activation");
}

/// Secrets stored before a secret key was configured are sealed in place
/// (migration 63): admin two-factor seeds, relay passwords and the VAPID
/// private key. Counting changes nothing, a second run finds none, and every
/// value still opens.
#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and service-role env"]
async fn stored_plaintext_secrets_are_sealed_postgres_contract() {
    use rmail::secret_box::{SecretBox, is_sealed, legacy_plaintext_with};
    let migrator_url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator_url)
        .await
        .expect("migrations");
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    let app = pool("RMAIL_TEST_APP_URL").await;
    let mut dovecot = connect("RMAIL_TEST_DOVECOT_URL").await;

    let seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    sqlx::query(
        "INSERT INTO rmail.admin_users(username,password_hash,totp_secret) \
         VALUES('seeded',$1,$2),('without',$1,NULL)",
    )
    .bind(MAILBOX_HASH)
    .bind(seed)
    .execute(&mut owner)
    .await
    .unwrap();
    let routes = serde_json::json!({ "routes": [
        { "domain": "", "host": "relay.example.net", "port": 587, "username": "u",
          "password": "relay-plain", "disabled": false },
        { "domain": "a.example", "host": "mx.example.net", "port": 25, "username": "",
          "password": null, "disabled": true },
    ] });
    sqlx::query("INSERT INTO rmail.server_settings(key, value) VALUES('smtp-routes', $1)")
        .bind(&routes)
        .execute(&app)
        .await
        .unwrap();
    sqlx::query("INSERT INTO rmail.jmap_vapid_key(private_key) VALUES('cGxhaW4gdmFwaWQga2V5')")
        .execute(&app)
        .await
        .unwrap();

    let key = SecretBox::from_key_bytes(&[7u8; 32]).unwrap();
    assert_eq!(legacy_plaintext_with(&app, None).await, Ok(3));
    assert_eq!(legacy_plaintext_with(&app, None).await, Ok(3));
    assert_eq!(legacy_plaintext_with(&app, Some(&key)).await, Ok(3));
    assert_eq!(legacy_plaintext_with(&app, Some(&key)).await, Ok(0));
    assert_eq!(legacy_plaintext_with(&app, None).await, Ok(0));

    let (totp, without): (String, Option<String>) = sqlx::query_as(
        "SELECT (SELECT totp_secret FROM rmail.admin_users WHERE username='seeded'), \
                (SELECT totp_secret FROM rmail.admin_users WHERE username='without')",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(is_sealed(&totp) && without.is_none());
    assert_eq!(key.open("admin-totp", &totp).unwrap(), seed);
    let (stored, revision): (serde_json::Value, i64) = sqlx::query_as(
        "SELECT value, revision FROM rmail.server_settings WHERE key = 'smtp-routes'",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    let password = stored["routes"][0]["password"].as_str().unwrap();
    assert!(is_sealed(password));
    assert_eq!(key.open("relay-password", password).unwrap(), "relay-plain");
    // Nothing else of the routes changed.
    let mut expected = routes.clone();
    expected["routes"][0]["password"] = password.into();
    assert_eq!((stored.clone(), revision), (expected, 2));
    let vapid: String = sqlx::query_scalar("SELECT private_key FROM rmail.jmap_vapid_key")
        .fetch_one(&app)
        .await
        .unwrap();
    assert!(is_sealed(&vapid));
    assert_eq!(
        key.open("jmap-vapid", &vapid).unwrap(),
        "cGxhaW4gdmFwaWQga2V5"
    );

    // Only a plaintext value is swapped, and only for a sealed one.
    let swapped: bool = sqlx::query_scalar("SELECT rmail.admin_totp_reseal('seeded', $1, $2)")
        .bind(&totp)
        .bind(key.seal("admin-totp", "AAAAAAAAAAAAAAAA").unwrap())
        .fetch_one(&app)
        .await
        .unwrap();
    assert!(!swapped);
    let swapped: bool = sqlx::query_scalar("SELECT rmail.jmap_vapid_reseal($1, 'plain')")
        .bind(&vapid)
        .fetch_one(&app)
        .await
        .unwrap();
    assert!(!swapped);
    // Dovecot's role reaches none of it.
    for sql in [
        "SELECT * FROM rmail.admin_totp_unsealed()",
        "SELECT rmail.admin_totp_reseal('seeded', 'a', 'v1:b')",
        "SELECT rmail.jmap_vapid_reseal('a', 'v1:b')",
        "SELECT rmail.mailbox_forget('a@example.test')",
        "SELECT 1 FROM rmail.mailbox_pending_cleanup",
    ] {
        assert!(
            sqlx::query(sql).execute(&mut dovecot).await.is_err(),
            "{sql}"
        );
    }
    // The app role cannot forget a mailbox's records on its own.
    assert!(
        sqlx::query("SELECT rmail.mailbox_forget('a@example.test')")
            .execute(&app)
            .await
            .is_err()
    );
}
