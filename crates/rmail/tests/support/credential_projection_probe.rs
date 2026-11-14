//! Credential provenance is storage evidence, not an authorization grant.
use sqlx::PgConnection;

async fn execute(db: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(db)
        .await
        .unwrap_or_else(|_| panic!("credential projection fixture SQL failed"));
}

async fn check(db: &mut PgConnection, sql: &'static str, message: &'static str) {
    let matches: bool = sqlx::query_scalar(sql)
        .fetch_one(db)
        .await
        .unwrap_or_else(|_| panic!("credential projection query failed"));
    assert!(matches, "{message}");
}

async fn denied(db: &mut PgConnection, sql: &'static str) {
    let result = sqlx::raw_sql(sql).execute(db).await;
    assert!(
        matches!(result, Err(sqlx::Error::Database(ref error))
        if error.code().as_deref() == Some("42501")),
        "credential projection access was not denied"
    );
}

/// Run before the password backend process probe: it may deliberately sever
/// existing database connections. All synthetic mutations below are rolled back.
pub async fn run(owner: &mut PgConnection, app: &mut PgConnection, dovecot: &mut PgConnection) {
    // A missing view is an intentional RED, not silently skipped coverage.
    check(
        owner,
        "SELECT count(*) > 0 FROM rmail.identity_smtp_credentials",
        "active credential rows required",
    )
    .await;
    check(owner, "SELECT coalesce(reloptions @> ARRAY['security_barrier=true'],false) FROM pg_class WHERE oid='rmail.identity_smtp_credentials'::regclass", "credential view security barrier required").await;
    check(owner, "SELECT NOT has_table_privilege('rmail_app','rmail.identity_smtp_credentials','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND has_function_privilege('rmail_app','rmail.identity_smtp_credentials_for(text)','EXECUTE')", "app reads credentials only per address").await;
    denied(dovecot, "SELECT * FROM rmail.identity_smtp_credentials").await;
    denied(app, "SELECT * FROM rmail.identity_webauthn").await;
    denied(app, "SELECT * FROM rmail.identity_users").await;

    execute(owner, "BEGIN; UPDATE rmail.identity_webauthn SET session_password_expires_legacy=NULL; UPDATE rmail.identity_users SET password='synthetic-equal-hash',revision=41,disabled=NULL WHERE address='a@example.invalid'; UPDATE rmail.identity_webauthn SET session_password='synthetic-equal-hash',session_password_expires_legacy='2099-01-01 00:00:00',box_address='a@example.invalid',revision=73,id=-11 WHERE id=11; UPDATE rmail.identity_activation SET revision=97").await;
    check(owner, "SELECT count(*)=2 AND count(*) FILTER(WHERE credential_kind='main' AND credential_id IS NULL AND credential_revision=41 AND expires_legacy IS NULL)=1 AND count(*) FILTER(WHERE credential_kind='session' AND credential_id=-11 AND credential_revision=73 AND expires_legacy='2099-01-01 00:00:00')=1 AND bool_and(user_revision=41 AND activation_revision=97 AND password='synthetic-equal-hash' AND disabled IS NULL) FROM rmail.identity_smtp_credentials WHERE address='a@example.invalid'", "equal hashes must retain distinct provenance, signed IDs and stored revisions").await;
    check(
        owner,
        "SELECT count(*)=1 FROM rmail.identity_smtp_candidates WHERE address='a@example.invalid'",
        "legacy UNION candidate contract must remain unchanged",
    )
    .await;
    check(owner, "SELECT bool_and(c.generation_id=a.generation_id) FROM rmail.identity_smtp_credentials c CROSS JOIN rmail.identity_activation a WHERE c.address='a@example.invalid' AND a.singleton", "credential generation must match activation").await;

    execute(owner, "UPDATE rmail.identity_webauthn SET session_password_expires_legacy='2000-01-01 00:00:00' WHERE id=-11").await;
    check(owner, "SELECT count(*)=1 AND bool_and(credential_kind='main' AND expires_legacy IS NULL) FROM rmail.identity_smtp_credentials WHERE address='a@example.invalid'", "expired session must not hide main credential").await;
    execute(
        owner,
        "UPDATE rmail.identity_webauthn SET session_password_expires_legacy=NULL WHERE id=-11",
    )
    .await;
    check(
        owner,
        "SELECT count(*)=1 FROM rmail.identity_smtp_credentials WHERE address='a@example.invalid'",
        "NULL expiry must not expose session",
    )
    .await;
    execute(owner, "UPDATE rmail.identity_webauthn SET session_password_expires_legacy='2099-01-01 00:00:00',session_password=NULL WHERE id=-11").await;
    check(owner, "SELECT count(*)=1 FROM rmail.identity_smtp_credentials WHERE address='a@example.invalid' AND credential_kind='session' AND password IS NULL", "nullable session password remains raw projection evidence").await;
    execute(
        owner,
        "UPDATE rmail.identity_activation SET generation_id=NULL",
    )
    .await;
    check(
        owner,
        "SELECT count(*)=0 FROM rmail.identity_smtp_credentials",
        "inactive generation must not expose credentials",
    )
    .await;
    execute(owner, "ROLLBACK").await;
}
