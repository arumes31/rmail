//! Current account context must be read in the same snapshot as its grant check.
//! All writes affect only the disposable synthetic fixture. App reads require
//! committed changes; private snapshots restore legacy data with fresh tokens.
use mailtron::smtp_auth::{
    SenderContext, SmtpAuthError, SmtpAuthGrant, SmtpAuthPolicy, SmtpAuthenticator,
};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};

const ADDRESS: &str = "a@example.invalid";
const MAIN_PASSWORD: &[u8] = b"Mailtron-synthetic-login-42";
const MAIN_HASH: &str = "$6$MailtronTest$CDf1EsS1JQHCMCbqPlUbCYMDvVHvCbIo02hJ7CCAeX10fLrxtIekp8Q65jIo2hNeOYHzMcjUDELXa1.Dwn8s60";
const SESSION_PASSWORD: &[u8] = b"Mailtron-session-login-42";
const SESSION_HASH: &str = "$6$MailtronSess$fRxKt1Jozh25Lzw9pVi9xesfQiKFP3756xGwMMziA6uFTM3di4yVT4q2dsuQg5ZvlAvhpEvqRPYmeSG2LFBer.";

async fn execute(owner: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(owner)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "sender context fixture write failed, SQLSTATE {:?}",
                error.as_database_error().and_then(|error| error.code())
            )
        });
}

async fn connect(name: &str) -> PgConnection {
    let url = std::env::var(name).expect("isolated sender context URL required");
    let options = url
        .parse::<PgConnectOptions>()
        .expect("isolated sender context URL")
        .options([("statement_timeout", "5000")])
        .disable_statement_logging();
    PgConnection::connect_with(&options)
        .await
        .expect("isolated sender context connection")
}

async fn check(owner: &mut PgConnection, sql: &'static str, message: &'static str) {
    let value: bool = sqlx::query_scalar(sql)
        .fetch_one(owner)
        .await
        .expect("sender context metadata query");
    assert!(value, "{message}");
}

async fn grant(auth: &SmtpAuthenticator, password: &[u8]) -> SmtpAuthGrant {
    auth.authenticate_grant(ADDRESS, password)
        .await
        .unwrap_or_else(|error| panic!("sender context grant failed: {error:?}"))
        .unwrap_or_else(|| panic!("synthetic sender context grant missing"))
}

async fn context(auth: &SmtpAuthenticator, proof: &SmtpAuthGrant) -> SenderContext {
    auth.read_sender_context(proof)
        .await
        .unwrap_or_else(|error| panic!("sender context lookup failed: {error:?}"))
        .unwrap_or_else(|| panic!("current grant did not yield sender context"))
}

async fn absent(auth: &SmtpAuthenticator, proof: &SmtpAuthGrant) {
    let result = auth
        .read_sender_context(proof)
        .await
        .unwrap_or_else(|error| panic!("sender context rejection failed: {error:?}"));
    assert!(
        result.is_none(),
        "invalid grant exposed account policy context"
    );
}

/// Run before the existing grant probe; its own setup/restoration remains valid.
pub async fn run(owner: &mut PgConnection, generation: i64) {
    check(owner, "SELECT coalesce(reloptions @> ARRAY['security_barrier=true'],false) FROM pg_class WHERE oid='mailtron.identity_sender_accounts'::regclass", "sender account view must be a security barrier").await;
    check(owner, "SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['address','disabled','strict_from_disabled','domain_name','generation_id','user_revision','account_auth_version','generation_auth_version','activation_auth_version']::text[] FROM pg_attribute WHERE attrelid='mailtron.identity_sender_accounts'::regclass AND attnum>0 AND NOT attisdropped", "sender context view must expose only the documented non-password columns").await;
    check(owner, "SELECT has_table_privilege('mailtron_app','mailtron.identity_sender_accounts','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron.identity_sender_accounts','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_table_privilege('mailtron_dovecot','mailtron.identity_sender_accounts','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')", "sender view must be app-only and read-only").await;
    let mut app = connect("MAILTRON_TEST_APP_URL").await;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_sender_accounts WHERE address='a@example.invalid' AND generation_id=$1")
        .bind(generation).fetch_one(&mut app).await.expect("app sender context read");
    assert_eq!(count, 1, "active exact-address sender row required");
    let mut dovecot = connect("MAILTRON_TEST_DOVECOT_URL").await;
    let denied = sqlx::query("SELECT * FROM mailtron.identity_sender_accounts")
        .execute(&mut dovecot)
        .await;
    assert!(
        matches!(denied, Err(sqlx::Error::Database(ref error)) if error.code().as_deref()==Some("42501")),
        "Dovecot must not read sender policy"
    );
    let denied = sqlx::query("SELECT * FROM mailtron.identity_users")
        .execute(&mut app)
        .await;
    assert!(
        matches!(denied, Err(sqlx::Error::Database(ref error)) if error.code().as_deref()==Some("42501")),
        "app must not read private users"
    );

    execute(owner, "BEGIN; CREATE TABLE mailtron.sender_probe_user AS SELECT * FROM mailtron.identity_users WHERE address='a@example.invalid'; CREATE TABLE mailtron.sender_probe_sessions AS SELECT * FROM mailtron.identity_webauthn; UPDATE mailtron.identity_users SET disabled=false,strict_from_disabled=false WHERE address='a@example.invalid'; UPDATE mailtron.identity_webauthn SET session_password=NULL; COMMIT").await;
    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(MAIN_HASH)
        .execute(&mut *owner)
        .await
        .expect("synthetic sender main password");
    sqlx::query("UPDATE mailtron.identity_webauthn SET box_address='a@example.invalid',session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11").bind(SESSION_HASH).execute(&mut *owner).await.expect("synthetic sender session password");
    let url = std::env::var("MAILTRON_TEST_APP_URL").expect("isolated sender app URL");
    let auth = SmtpAuthenticator::new(&url, SmtpAuthPolicy::default())
        .expect("synthetic sender authenticator");
    let main = grant(&auth, MAIN_PASSWORD).await;
    let initial = context(&auth, &main).await;
    assert_eq!(
        initial.address(),
        ADDRESS,
        "context must retain the exact grant address"
    );
    assert_eq!(initial.disabled(), Some(false));
    assert_eq!(initial.strict_from_disabled(), Some(false));
    let expected: (Option<String>, i64) = sqlx::query_as("SELECT domain_name,revision FROM mailtron.identity_users WHERE address='a@example.invalid'").fetch_one(&mut *owner).await.expect("synthetic sender expected metadata");
    assert!(
        initial.domain_name() == expected.0.as_deref(),
        "sender domain metadata changed"
    );
    assert_eq!(
        initial.user_revision(),
        expected.1,
        "sender user revision changed"
    );
    for flag in [Some(true), None, Some(false)] {
        sqlx::query("UPDATE mailtron.identity_users SET strict_from_disabled=$1 WHERE address='a@example.invalid'").bind(flag).execute(&mut *owner).await.expect("synthetic sender policy flag");
        let fresh = context(&auth, &main).await;
        assert_eq!(
            fresh.strict_from_disabled(),
            flag,
            "policy changes must be freshly visible without reauthentication"
        );
    }
    execute(
        owner,
        "UPDATE mailtron.identity_users SET domain_name=NULL WHERE address='a@example.invalid'",
    )
    .await;
    let without_domain = context(&auth, &main).await;
    assert!(
        without_domain.domain_name().is_none(),
        "NULL domain must remain distinct metadata"
    );
    execute(owner, "UPDATE mailtron.identity_users SET domain_name=repeat('x',1024) WHERE address='a@example.invalid'").await;
    assert_eq!(
        context(&auth, &main).await.domain_name().map(str::len),
        Some(1024),
        "domain byte boundary must remain readable"
    );
    execute(owner, "UPDATE mailtron.identity_users SET domain_name=repeat('x',1025) WHERE address='a@example.invalid'").await;
    let oversized = auth.read_sender_context(&main).await;
    assert!(
        matches!(oversized, Err(SmtpAuthError::LimitExceeded)),
        "oversized policy field must fail closed"
    );
    execute(owner, "UPDATE mailtron.identity_users SET domain_name=(SELECT domain_name FROM mailtron.sender_probe_user) WHERE address='a@example.invalid'").await;
    let independent = SmtpAuthenticator::new(&url, SmtpAuthPolicy::default())
        .expect("independent sender authenticator");
    absent(&independent, &main).await;
    let cloned = auth.clone();
    context(&cloned, &main).await;

    // Policy reads must use the selected current credential and all grant gates.
    let session = grant(&auth, SESSION_PASSWORD).await;
    execute(
        owner,
        "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy=NULL WHERE id=11",
    )
    .await;
    absent(&auth, &session).await;
    context(&auth, &main).await;
    execute(owner, "UPDATE mailtron.identity_users SET password='synthetic revoked sender password' WHERE address='a@example.invalid'").await;
    absent(&auth, &main).await;
    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(MAIN_HASH)
        .execute(&mut *owner)
        .await
        .expect("synthetic sender password restore");
    absent(&auth, &main).await; // A-B-A cannot revive context access.
    let current = grant(&auth, MAIN_PASSWORD).await;
    for state in [Some(true), None] {
        sqlx::query(
            "UPDATE mailtron.identity_users SET disabled=$1 WHERE address='a@example.invalid'",
        )
        .bind(state)
        .execute(&mut *owner)
        .await
        .expect("synthetic sender status");
        absent(&auth, &current).await;
    }
    execute(
        owner,
        "UPDATE mailtron.identity_users SET disabled=false WHERE address='a@example.invalid'",
    )
    .await;
    absent(&auth, &current).await;
    let current = grant(&auth, MAIN_PASSWORD).await;
    execute(
        owner,
        "REVOKE SELECT ON mailtron.identity_sender_accounts FROM mailtron_app",
    )
    .await;
    let unavailable = auth.read_sender_context(&current).await;
    execute(
        owner,
        "GRANT SELECT ON mailtron.identity_sender_accounts TO mailtron_app",
    )
    .await;
    assert!(
        matches!(unavailable, Err(SmtpAuthError::Unavailable)),
        "sender policy lookup failure must not expose context"
    );
    context(&auth, &current).await;

    // Restore legacy data exactly; database-issued auth tokens stay fresh.
    execute(owner, "BEGIN; DELETE FROM mailtron.identity_webauthn; INSERT INTO mailtron.identity_webauthn SELECT * FROM mailtron.sender_probe_sessions; DELETE FROM mailtron.identity_users WHERE address='a@example.invalid'; INSERT INTO mailtron.identity_users SELECT * FROM mailtron.sender_probe_user; DROP TABLE mailtron.sender_probe_user,mailtron.sender_probe_sessions; COMMIT").await;
}
