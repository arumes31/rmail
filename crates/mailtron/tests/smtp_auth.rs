//! Synthetic PostgreSQL contract for SMTP password candidates, not relay grants.
#[path = "support/auth_upgrade_probe.rs"]
mod auth_upgrade_probe;
#[path = "support/auth_version_probe.rs"]
mod auth_version_probe;
#[path = "support/credential_projection_probe.rs"]
mod credential_projection_probe;
#[path = "support/projection_fixture.rs"]
mod fixture;
#[path = "support/recipient_context_probe.rs"]
mod recipient_context_probe;
#[path = "support/recipient_resolver_probe.rs"]
mod recipient_resolver_probe;
#[path = "support/recipient_source_probe.rs"]
mod recipient_source_probe;
#[path = "support/sender_context_probe.rs"]
mod sender_context_probe;
#[path = "support/sender_policy_context_probe.rs"]
mod sender_policy_context_probe;
#[path = "support/sender_preflight_probe.rs"]
mod sender_preflight_probe;
#[path = "support/smtp_grant_probe.rs"]
mod smtp_grant_probe;
#[path = "support/submission_probe.rs"]
mod submission_probe;
#[allow(dead_code)]
#[path = "support/webauthn_fixture.rs"]
mod webauthn_fixture;

use mailtron::{
    identity_import::{ImportLimits, capture_identity_snapshot},
    identity_projection::{
        ActivationOutcome, ActivationPolicy, StageLimits,
        activate_initial_identity_generation_with_credentials, stage_identity_projection,
    },
    smtp_auth::{SmtpAuthError, SmtpAuthPolicy, SmtpAuthenticator, SmtpPasswordCheck},
    webauthn_projection::stage_webauthn_projection,
};
use mailtron_legacy::{
    descriptor::{DescriptorLimits, validate_descriptor},
    identity_projection::{ProjectionLimits, RawOnlyTable, prepare_identity_projection},
    webauthn_projection::{WebauthnProjectionLimits, prepare_webauthn_projection},
};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::time::Duration;

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("isolated SMTP fixture missing {name}"))
}

async fn connect(url: &str) -> PgConnection {
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated DB configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated connection timeout")
        .unwrap_or_else(|_| panic!("isolated connection failed"))
}

async fn execute(db: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(db)
        .await
        .unwrap_or_else(|_| panic!("isolated SMTP fixture SQL failed"));
}

async fn count(db: &mut PgConnection, address: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_smtp_candidates WHERE address=$1")
        .bind(address)
        .fetch_one(db)
        .await
        .unwrap_or_else(|_| panic!("SMTP candidate view unavailable"))
}

async fn denied(db: &mut PgConnection, sql: &'static str) {
    let result = sqlx::raw_sql(sql).execute(db).await;
    assert!(
        matches!(result, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("42501")),
        "private SMTP storage access was not denied"
    );
}

#[tokio::test]
#[ignore = "requires scripts/test-identity-import.ps1 -Contract smtp-auth and disposable PostgreSQL"]
async fn smtp_auth_postgres_contract() {
    let url = required("MAILTRON_TEST_MIGRATOR_URL");
    mailtron::migration::run(&url)
        .await
        .expect("isolated migrations");
    let mut owner = connect(&url).await;
    let mut app = connect(&required("MAILTRON_TEST_APP_URL")).await;
    let mut dovecot = connect(&required("MAILTRON_TEST_DOVECOT_URL")).await;
    // This is intentionally the first assertion: absent migration is a real RED.
    assert_eq!(count(&mut app, "a@example.invalid").await, 0);
    let barrier: bool = sqlx::query_scalar("SELECT coalesce(reloptions @> ARRAY['security_barrier=true'],false) FROM pg_class WHERE oid='mailtron.identity_smtp_candidates'::regclass")
        .fetch_one(&mut owner).await.expect("view security query");
    assert!(barrier, "SMTP view must be a security barrier");
    let read_only: bool = sqlx::query_scalar("SELECT has_table_privilege('mailtron_app','mailtron.identity_smtp_candidates','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron.identity_smtp_candidates','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')")
        .fetch_one(&mut owner).await.expect("view privilege query");
    assert!(read_only, "SMTP application view must be read-only");
    denied(
        &mut dovecot,
        "SELECT * FROM mailtron.identity_smtp_candidates",
    )
    .await;
    for sql in [
        "SELECT * FROM mailtron.identity_users",
        "SELECT * FROM mailtron.identity_webauthn",
        "SELECT * FROM mailtron.identity_import_rows",
        "UPDATE mailtron.identity_users SET disabled=false",
        "DELETE FROM mailtron.identity_webauthn",
    ] {
        denied(&mut app, sql).await;
    }

    let snapshot = webauthn_fixture::candidate();
    let descriptor = webauthn_fixture::expected();
    let validated =
        validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).unwrap();
    let raw = [
        RawOnlyTable {
            name: "other",
            reason: "unrelated synthetic source",
        },
        RawOnlyTable {
            name: "webauthn",
            reason: "separate credential projection",
        },
    ];
    let mut mapping = fixture::mapping(&descriptor);
    mapping.raw_only = &raw;
    let identities =
        prepare_identity_projection(&validated, &mapping, ProjectionLimits::default()).unwrap();
    let web_mapping = webauthn_fixture::mapping(&descriptor);
    let credentials = prepare_webauthn_projection(
        &validated,
        &web_mapping,
        WebauthnProjectionLimits::default(),
    )
    .unwrap();
    let limits = StageLimits {
        batch_rows: 2,
        ..StageLimits::default()
    };
    capture_identity_snapshot(&url, "smtp-fixture", &validated, ImportLimits::default())
        .await
        .expect("capture fixture");
    stage_identity_projection(&url, "smtp-fixture", &identities, limits)
        .await
        .expect("stage identities");
    stage_webauthn_projection(&url, "smtp-fixture", &credentials, limits)
        .await
        .expect("stage credentials");
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        0,
        "staged candidates became visible"
    );
    let activated = activate_initial_identity_generation_with_credentials(
        &url,
        "smtp-fixture",
        &identities,
        &credentials,
        1,
        ActivationPolicy {
            min_uid: 8,
            max_uid: 1004,
            min_gid: 8,
            max_gid: 1004,
            home_root: "/data/domains",
            allow_empty: false,
        },
        limits,
    )
    .await
    .expect("complete activation");
    let generation = match activated {
        ActivationOutcome::Activated { generation_id, .. } => generation_id,
        _ => panic!("expected initial activation"),
    };

    // Address is authoritative; username/domain strings have different values/case.
    assert_eq!(count(&mut app, "a@example.invalid").await, 2);
    assert_eq!(count(&mut app, "Active@ExAmPle.invalid").await, 0);
    assert_eq!(count(&mut app, "A@example.invalid").await, 0);
    assert_eq!(count(&mut app, "absent@example.invalid").await, 0);
    // Disabled/unknown accounts and missing or disabled domains are not filtered.
    for address in [
        "z@example.invalid",
        "m@example.invalid",
        "o@missing.invalid",
    ] {
        assert_eq!(count(&mut app, address).await, 2);
    }
    assert_eq!(count(&mut app, "n@null.invalid").await, 1);
    let metadata: bool = sqlx::query_scalar("SELECT count(*)=9 AND bool_and(generation_id=$1 AND user_revision=1) AND count(*) FILTER (WHERE address='z@example.invalid' AND disabled IS TRUE)=2 AND count(*) FILTER (WHERE address='m@example.invalid' AND disabled IS NULL)=2 FROM mailtron.identity_smtp_candidates")
        .bind(generation).fetch_one(&mut app).await.expect("candidate metadata query");
    assert!(metadata, "candidate account metadata changed");

    // Reassign existing synthetic orphan rows so no raw source FK is fabricated.
    execute(&mut owner, "UPDATE mailtron.identity_webauthn SET box_address='a@example.invalid', session_password=CASE id WHEN 15 THEN 'second-session' ELSE 'third-session' END WHERE id IN (15,16)").await;
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        4,
        "multiple valid sessions were lost"
    );
    execute(&mut owner, "UPDATE mailtron.identity_webauthn SET session_password=(SELECT password FROM mailtron.identity_users WHERE address='a@example.invalid' AND generation_id=identity_webauthn.generation_id) WHERE id=15; UPDATE mailtron.identity_webauthn SET session_password=(SELECT session_password FROM mailtron.identity_webauthn WHERE id=11) WHERE id=16").await;
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        2,
        "UNION did not deduplicate equal password/account pairs"
    );
    execute(
        &mut owner,
        "UPDATE mailtron.identity_webauthn SET session_password=NULL WHERE id IN (15,16)",
    )
    .await;
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        3,
        "NULL candidate deduplication changed"
    );
    execute(&mut owner, "UPDATE mailtron.identity_users SET password=(SELECT session_password FROM mailtron.identity_webauthn WHERE id=11),revision=2 WHERE address='a@example.invalid'; UPDATE mailtron.identity_webauthn SET session_password='' WHERE id=16").await;
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        3,
        "empty and NULL passwords must remain distinct candidates"
    );
    let null_empty: bool = sqlx::query_scalar("SELECT count(*) FILTER (WHERE password IS NULL)=1 AND count(*) FILTER (WHERE password='')=1 AND bool_and(user_revision=2) FROM mailtron.identity_smtp_candidates WHERE address='a@example.invalid'")
        .fetch_one(&mut app).await.expect("nullable candidate query");
    assert!(null_empty, "NULL/empty hash or revision was not preserved");

    // Expiry is strict raw TEXT against UTC seconds, including NULL exclusion.
    execute(&mut owner, "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy='2000-01-01 00:00:00' WHERE id=11; UPDATE mailtron.identity_webauthn SET session_password_expires_legacy=NULL WHERE id=15").await;
    let mut equality_observed = false;
    for _ in 0..3 {
        execute(&mut owner, "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy=to_char(statement_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') WHERE id=16").await;
        // Both comparisons use the SELECT statement's UTC second. A boundary
        // crossing is retried, never misreported as proof of strict equality.
        let (equal, excluded): (bool, bool) = sqlx::query_as("SELECT session_password_expires_legacy=to_char(statement_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'), NOT EXISTS(SELECT 1 FROM mailtron.identity_smtp_candidates WHERE address='a@example.invalid' AND password='') FROM mailtron.identity_webauthn WHERE id=16")
            .fetch_one(&mut owner).await.expect("exact expiry boundary query");
        if equal {
            assert!(excluded, "session expiring exactly now must be excluded");
            equality_observed = true;
            break;
        }
    }
    assert!(
        equality_observed,
        "exact UTC expiry boundary was not observed within three attempts"
    );
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        1,
        "expired/equal/NULL expiry exposed sessions"
    );
    execute(
        &mut owner,
        "UPDATE mailtron.identity_users SET password='' WHERE address='a@example.invalid'",
    )
    .await;
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        1,
        "empty main password candidate was filtered"
    );

    // Both the active singleton and active generation state are required.
    execute(
        &mut owner,
        "BEGIN; UPDATE mailtron.identity_activation SET generation_id=NULL",
    )
    .await;
    assert_eq!(count(&mut owner, "a@example.invalid").await, 0);
    execute(
        &mut owner,
        "ROLLBACK; BEGIN; UPDATE mailtron.identity_generations SET status='staged'",
    )
    .await;
    assert_eq!(count(&mut owner, "a@example.invalid").await, 0);
    execute(&mut owner, "ROLLBACK").await;
    recipient_context_probe::run(&mut owner, &mut app, &mut dovecot).await;
    recipient_resolver_probe::run(&mut owner, generation).await;
    recipient_source_probe::run(&mut owner).await;
    auth_upgrade_probe::run(&mut owner).await;
    auth_version_probe::run(&mut owner, &mut app, &mut dovecot).await;
    credential_projection_probe::run(&mut owner, &mut app, &mut dovecot).await;
    sender_policy_context_probe::run(&mut owner, generation).await;
    sender_preflight_probe::run(&mut owner, generation).await;
    sender_context_probe::run(&mut owner, generation).await;
    smtp_grant_probe::run(&mut owner, generation).await;
    password_backend_contract(&mut owner, generation).await;
}

async fn verified(
    auth: &SmtpAuthenticator,
    login: &str,
    password: &[u8],
    address: &str,
    disabled: Option<bool>,
    generation: i64,
    revision: i64,
) {
    let result = auth.authenticate(login, password).await;
    if let Err(error) = &result {
        panic!("SMTP proof backend returned {error:?}");
    }
    assert!(
        matches!(result, Ok(SmtpPasswordCheck::PasswordVerified {
        address: ref actual, disabled: state, generation_id, user_revision
    }) if actual == address && state == disabled && generation_id == generation && user_revision == revision),
        "SMTP password proof did not preserve the account snapshot"
    );
}

async fn rejected(auth: &SmtpAuthenticator, login: &str, password: &[u8]) {
    assert!(
        matches!(
            auth.authenticate(login, password).await,
            Ok(SmtpPasswordCheck::Rejected)
        ),
        "invalid SMTP password proof was not rejected"
    );
}

async fn password_backend_contract(owner: &mut PgConnection, generation: i64) {
    const MAIN_PASSWORD: &[u8] = b"Mailtron-synthetic-login-42";
    const MAIN_HASH: &str = "$6$MailtronTest$CDf1EsS1JQHCMCbqPlUbCYMDvVHvCbIo02hJ7CCAeX10fLrxtIekp8Q65jIo2hNeOYHzMcjUDELXa1.Dwn8s60";
    let app_url = required("MAILTRON_TEST_APP_URL");
    sqlx::query("UPDATE mailtron.identity_users SET password=$1")
        .bind(MAIN_HASH)
        .execute(&mut *owner)
        .await
        .expect("install synthetic main verifier fixture");
    sqlx::query("UPDATE mailtron.identity_webauthn SET session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11")
        .bind(webauthn_fixture::HASH).execute(&mut *owner).await.expect("restore synthetic session verifier fixture");
    execute(
        owner,
        "UPDATE mailtron.identity_webauthn SET box_address=NULL WHERE id IN (15,16)",
    )
    .await;
    let auth = SmtpAuthenticator::new(&app_url, SmtpAuthPolicy::default())
        .expect("SMTP authenticator configuration");
    verified(
        &auth,
        "a@example.invalid",
        MAIN_PASSWORD,
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;
    verified(
        &auth,
        "a@example.invalid",
        webauthn_fixture::PASSWORD.as_bytes(),
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;
    for (address, state) in [
        ("z@example.invalid", Some(true)),
        ("m@example.invalid", None),
    ] {
        verified(&auth, address, MAIN_PASSWORD, address, state, generation, 1).await;
        verified(
            &auth,
            address,
            webauthn_fixture::PASSWORD.as_bytes(),
            address,
            state,
            generation,
            1,
        )
        .await;
    }
    for login in [
        "Active@ExAmPle.invalid",
        "A@example.invalid",
        "a@EXAMPLE.invalid",
        "a@example.invalid ",
        " a@example.invalid",
        "a",
        "absent@example.invalid",
    ] {
        rejected(&auth, login, MAIN_PASSWORD).await;
    }
    for password in [
        b"wrong".as_slice(),
        b" Mailtron-synthetic-login-42",
        b"Mailtron-synthetic-login-42 ",
        b"",
    ] {
        rejected(&auth, "a@example.invalid", password).await;
    }
    let default_domain = SmtpAuthenticator::new(
        &app_url,
        SmtpAuthPolicy {
            default_domain: Some("example.invalid".into()),
            ..Default::default()
        },
    )
    .expect("default-domain authenticator configuration");
    verified(
        &default_domain,
        "a",
        MAIN_PASSWORD,
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;
    verified(
        &default_domain,
        "a@example.invalid",
        MAIN_PASSWORD,
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;
    rejected(&default_domain, "a@other.invalid", MAIN_PASSWORD).await;
    rejected(&default_domain, " a", MAIN_PASSWORD).await;
    let limited = SmtpAuthenticator::new(
        &app_url,
        SmtpAuthPolicy {
            max_candidates: 1,
            ..Default::default()
        },
    )
    .expect("bounded authenticator configuration");
    assert!(
        matches!(
            limited
                .authenticate("a@example.invalid", MAIN_PASSWORD)
                .await,
            Err(SmtpAuthError::LimitExceeded)
        ),
        "candidate limit must reject before a partial password search"
    );
    execute(
        owner,
        "REVOKE SELECT ON mailtron.identity_smtp_candidates FROM mailtron_app",
    )
    .await;
    assert!(
        matches!(
            auth.authenticate("a@example.invalid", MAIN_PASSWORD).await,
            Err(SmtpAuthError::Unavailable)
        ),
        "database permission failures must remain distinguishable from wrong passwords"
    );
    execute(
        owner,
        "GRANT SELECT ON mailtron.identity_smtp_candidates TO mailtron_app",
    )
    .await;
    verified(
        &auth,
        "a@example.invalid",
        MAIN_PASSWORD,
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;

    // Two different valid session hashes remain independently usable when the
    // main password is empty; this proves all candidate rows are examined.
    sqlx::query("UPDATE mailtron.identity_webauthn SET box_address='a@example.invalid',session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=15")
        .bind(MAIN_HASH).execute(&mut *owner).await.expect("install second synthetic session");
    execute(
        owner,
        "UPDATE mailtron.identity_users SET password='' WHERE address='a@example.invalid'",
    )
    .await;
    verified(
        &auth,
        "a@example.invalid",
        MAIN_PASSWORD,
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;
    verified(
        &auth,
        "a@example.invalid",
        webauthn_fixture::PASSWORD.as_bytes(),
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;
    execute(owner, "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy='2000-01-01 00:00:00' WHERE id=15").await;
    rejected(&auth, "a@example.invalid", MAIN_PASSWORD).await;
    execute(owner, "UPDATE mailtron.identity_webauthn SET session_password=NULL WHERE id=11; UPDATE mailtron.identity_webauthn SET session_password='',session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=15").await;
    for password in [MAIN_PASSWORD, webauthn_fixture::PASSWORD.as_bytes(), b""] {
        rejected(&auth, "a@example.invalid", password).await;
    }

    // An unsupported alternative is not evidence against another valid proof.
    // These precede cost/error probes so a fail-fast parser regression is clear.
    eprintln!("Checking mixed supported and unsupported password candidates");
    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(MAIN_HASH)
        .execute(&mut *owner)
        .await
        .expect("restore valid synthetic main candidate");
    execute(owner, "UPDATE mailtron.identity_webauthn SET session_password='invalid-synthetic-session-hash' WHERE id=11").await;
    verified(
        &auth,
        "a@example.invalid",
        MAIN_PASSWORD,
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;
    execute(owner, "UPDATE mailtron.identity_users SET password='invalid-synthetic-main-hash' WHERE address='a@example.invalid'").await;
    sqlx::query("UPDATE mailtron.identity_webauthn SET session_password=$1 WHERE id=11")
        .bind(webauthn_fixture::HASH)
        .execute(&mut *owner)
        .await
        .expect("restore valid synthetic session candidate");
    verified(
        &auth,
        "a@example.invalid",
        webauthn_fixture::PASSWORD.as_bytes(),
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;
    assert!(
        matches!(
            auth.authenticate("a@example.invalid", b"wrong-synthetic-password")
                .await,
            Err(SmtpAuthError::UnsupportedCredential)
        ),
        "no matching known candidate plus an unsupported hash must report incomplete verification"
    );
    execute(
        owner,
        "UPDATE mailtron.identity_webauthn SET session_password=NULL WHERE id=11",
    )
    .await;
    execute(owner, "UPDATE mailtron.identity_users SET password='invalid-synthetic-hash' WHERE address='a@example.invalid'").await;
    assert!(
        matches!(
            auth.authenticate("a@example.invalid", MAIN_PASSWORD).await,
            Err(SmtpAuthError::UnsupportedCredential)
        ),
        "an unsupported stored credential must not be reported as a wrong password"
    );
    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind("x".repeat(1025))
        .execute(&mut *owner)
        .await
        .expect("install oversized synthetic hash");
    assert!(
        matches!(
            auth.authenticate("a@example.invalid", MAIN_PASSWORD).await,
            Err(SmtpAuthError::LimitExceeded)
        ),
        "oversized stored hash must be bounded before decoding"
    );

    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(MAIN_HASH)
        .execute(&mut *owner)
        .await
        .expect("restore synthetic main hash");
    sqlx::query("UPDATE mailtron.identity_webauthn SET session_password=$1 WHERE id=11")
        .bind(webauthn_fixture::HASH)
        .execute(&mut *owner)
        .await
        .expect("restore second cost candidate");
    let cost_limited = SmtpAuthenticator::new(
        &app_url,
        SmtpAuthPolicy {
            max_rounds_total: 5_000,
            ..Default::default()
        },
    )
    .expect("combined-cost authenticator configuration");
    assert!(
        matches!(
            cost_limited
                .authenticate("a@example.invalid", MAIN_PASSWORD)
                .await,
            Err(SmtpAuthError::LimitExceeded)
        ),
        "two individually admissible hashes must obey the combined rounds budget"
    );

    // SQL keeps these byte-distinct encodings; both verify the same secret.
    // The backend still returns one account proof, never one grant per hash.
    sqlx::query("UPDATE mailtron.identity_webauthn SET session_password=$1 WHERE id=11")
        .bind(format!("{{CRYPT}}{MAIN_HASH}"))
        .execute(&mut *owner)
        .await
        .expect("install equivalent synthetic encoding");
    verified(
        &auth,
        "a@example.invalid",
        MAIN_PASSWORD,
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;
    submission_probe::run(owner, &app_url, MAIN_HASH, MAIN_PASSWORD).await;
}
