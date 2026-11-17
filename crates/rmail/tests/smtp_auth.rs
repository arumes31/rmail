//! Synthetic PostgreSQL contract for SMTP password candidates, not relay grants.
#[path = "support/auth_upgrade_probe.rs"]
mod auth_upgrade_probe;
#[path = "support/auth_version_probe.rs"]
mod auth_version_probe;
#[path = "support/credential_projection_probe.rs"]
mod credential_projection_probe;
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
#[path = "support/smtp_grant_probe.rs"]
mod smtp_grant_probe;
use rmail::smtp_auth::{SmtpAuthError, SmtpAuthPolicy, SmtpAuthenticator, SmtpPasswordCheck};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::time::Duration;

/// Synthetic session password and its SHA512-CRYPT hash; never production data.
const SESSION_PASSWORD: &str = "Rmail-session-login-42";
const SESSION_HASH: &str = "$6$RmailSess$/Xj0SO8felA4OmR3vGUTNjfcIcDOT7dNvo4u1f8oZX2gHmayiN2DBR5D8E3hDh1ytfCCKRpzqJKEc6.KFv3HK1";

/// Staged (not yet active) identity generation: 2 domains, 5 users and 6
/// session credentials with NULL, orphan and noncanonical legacy values.
/// Table ordinals: 0 domains, 1 other (raw only), 2 users, 3 webauthn.
const STAGE_SQL: &str = "
INSERT INTO rmail.identity_imports(source_key,codec_version,descriptor,fingerprint,table_count,row_count)
    VALUES('smtp-fixture',1,decode('00','hex'),decode(repeat('00',32),'hex'),4,14);
INSERT INTO rmail.identity_import_rows(import_id,table_ordinal,ordinal,payload)
    SELECT i.id,s.t,n,decode('00','hex') FROM rmail.identity_imports i
    CROSS JOIN (VALUES(0,2),(1,1),(2,5),(3,6)) s(t,total)
    CROSS JOIN LATERAL generate_series(0,s.total-1) n WHERE i.source_key='smtp-fixture';
INSERT INTO rmail.identity_generations(import_id,mapping,projection_version,domain_count,user_count)
    SELECT id,decode('00','hex'),1,2,5 FROM rmail.identity_imports WHERE source_key='smtp-fixture';
INSERT INTO rmail.identity_domains(generation_id,import_id,source_table_ordinal,source_row_ordinal,name,
        created_legacy,updated_legacy,domain_bin,forward,force_route,disabled,domain_bin_address,
        forward_domain,force_route_host,outbound_ip,outbound_ehlo,reference_id)
    SELECT g.id,g.import_id,0,d.* FROM rmail.identity_generations g CROSS JOIN (VALUES
        (0,'Other.invalid',NULL,'2026-01-02',true,false,true,NULL,'',NULL,'','',NULL,'same'),
        (1,'ExAmPle.invalid','0000-00-00','',false,true,NULL,true,'bin@example.invalid','target.invalid','relay.invalid','192.0.2.1','ehlo.invalid','same')
    ) d;
INSERT INTO rmail.identity_users(generation_id,import_id,source_table_ordinal,source_row_ordinal,address,
        username,home,domain_name,uid,gid,name,reference_id,disabled,domain_admin,super_admin,
        strict_from_disabled,redirect_only,discard,internal_only,copy_to_sent,created_legacy,
        updated_legacy,redirect_to_legacy,quota_legacy,password)
    SELECT g.id,g.import_id,2,u.*,'$6$synthetic$'||repeat('a',85)||'.' FROM rmail.identity_generations g CROSS JOIN (VALUES
        (0,'a@example.invalid','Active','/data/domains/example.invalid/active','ExAmPle.invalid',8,NULL,'','same',false,true,false,NULL,true,false,true,NULL,'0000-00-00','','a,,a','00042'),
        (1,'m@example.invalid','Unknown','/data/domains/example.invalid/unknown','ExAmPle.invalid',1002,1002,'Unknown',NULL,NULL,NULL,NULL,false,NULL,NULL,NULL,false,'','',NULL,NULL),
        (2,'n@null.invalid','NoDomain','/data/domains/null.invalid/nullable',NULL,1004,NULL,NULL,NULL,false,NULL,false,NULL,true,NULL,false,NULL,NULL,NULL,NULL,NULL),
        (3,'o@missing.invalid','Orphan','/data/domains/missing.invalid/orphan','Missing.invalid',1003,999,'Orphan','same',false,false,false,false,false,false,false,false,NULL,NULL,'',NULL),
        (4,'z@example.invalid','Disabled','/data/domains/example.invalid/disabled','ExAmPle.invalid',1001,1001,NULL,'',true,false,true,true,false,true,false,true,NULL,'2026-01-02',NULL,'0')
    ) u;
INSERT INTO rmail.identity_webauthn_projections(generation_id,mapping,credential_count)
    SELECT id,decode('00','hex'),6 FROM rmail.identity_generations;
INSERT INTO rmail.identity_webauthn(generation_id,import_id,source_table_ordinal,source_row_ordinal,id,
        box_address,credential_id,public_key,sign_count,session_password_expires_legacy,aaguid,
        created_legacy,updated_legacy,last_used_legacy)
    SELECT g.id,g.import_id,3,w.n,w.id,w.box,'credential-'||w.id,'synthetic-public-key',-2,
        '2099-01-01 00:00:00',NULL,'0000-00-00','','unchanged'
    FROM rmail.identity_generations g CROSS JOIN (VALUES
        (0,11,'a@example.invalid'),(1,12,'z@example.invalid'),(2,13,'m@example.invalid'),
        (3,14,'o@missing.invalid'),(4,15,NULL),(5,16,'absent@example.invalid')
    ) w(n,id,box)";

/// Mirrors the initial activation: generation active, pointer set, revision bumped.
const ACTIVATE_SQL: &str = "UPDATE rmail.identity_generations SET status='active'; UPDATE rmail.identity_activation SET generation_id=(SELECT id FROM rmail.identity_generations),revision=revision+1,activation_intent=decode('00','hex') WHERE singleton";

/// The production default allows 5 s per authentication; a busy CI host can
/// exceed that and turn a correct rejection into a timeout. Tests allow 30 s.
fn test_policy() -> SmtpAuthPolicy {
    SmtpAuthPolicy {
        total_timeout: std::time::Duration::from_secs(30),
        ..SmtpAuthPolicy::default()
    }
}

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
        .unwrap_or_else(|error| panic!("isolated SMTP fixture SQL failed: {error}"));
}

async fn count(db: &mut PgConnection, address: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM rmail.identity_smtp_candidates_for($1) WHERE address=$1",
    )
    .bind(address)
    .fetch_one(db)
    .await
    .unwrap_or_else(|_| panic!("SMTP candidate view unavailable"))
}

/// Owner-side count: the `_for(text)` lookup is reserved to `rmail_app`.
async fn owner_count(db: &mut PgConnection, address: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM rmail.identity_smtp_candidates WHERE address=$1")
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
#[ignore = "requires scripts/test-smtp-recovery.ps1 and disposable PostgreSQL"]
async fn smtp_auth_postgres_contract() {
    let url = required("RMAIL_TEST_MIGRATOR_URL");
    rmail::migration::run(&url)
        .await
        .expect("isolated migrations");
    let mut owner = connect(&url).await;
    let mut app = connect(&required("RMAIL_TEST_APP_URL")).await;
    let mut dovecot = connect(&required("RMAIL_TEST_DOVECOT_URL")).await;
    // This is intentionally the first assertion: absent migration is a real RED.
    assert_eq!(count(&mut app, "a@example.invalid").await, 0);
    let barrier: bool = sqlx::query_scalar("SELECT coalesce(reloptions @> ARRAY['security_barrier=true'],false) FROM pg_class WHERE oid='rmail.identity_smtp_candidates'::regclass")
        .fetch_one(&mut owner).await.expect("view security query");
    assert!(barrier, "SMTP view must be a security barrier");
    let read_only: bool = sqlx::query_scalar("SELECT NOT has_table_privilege('rmail_app','rmail.identity_smtp_candidates','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND has_function_privilege('rmail_app','rmail.identity_smtp_candidates_for(text)','EXECUTE')")
        .fetch_one(&mut owner).await.expect("view privilege query");
    assert!(read_only, "SMTP application view must be read-only");
    denied(&mut dovecot, "SELECT * FROM rmail.identity_smtp_candidates").await;
    for sql in [
        "SELECT * FROM rmail.identity_users",
        "SELECT * FROM rmail.identity_webauthn",
        "SELECT * FROM rmail.identity_import_rows",
        "UPDATE rmail.identity_users SET disabled=false",
        "DELETE FROM rmail.identity_webauthn",
    ] {
        denied(&mut app, sql).await;
    }

    execute(&mut owner, STAGE_SQL).await;
    sqlx::query("UPDATE rmail.identity_webauthn SET session_password=$1")
        .bind(SESSION_HASH)
        .execute(&mut owner)
        .await
        .expect("install synthetic session verifier fixture");
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        0,
        "staged candidates became visible"
    );
    execute(&mut owner, ACTIVATE_SQL).await;
    let generation: i64 = sqlx::query_scalar("SELECT id FROM rmail.identity_generations")
        .fetch_one(&mut owner)
        .await
        .expect("activated synthetic generation");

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
    let metadata: bool = sqlx::query_scalar("SELECT count(*)=9 AND bool_and(generation_id=$1 AND user_revision=1) AND count(*) FILTER (WHERE address='z@example.invalid' AND disabled IS TRUE)=2 AND count(*) FILTER (WHERE address='m@example.invalid' AND disabled IS NULL)=2 FROM rmail.identity_smtp_candidates")
        .bind(generation).fetch_one(&mut owner).await.expect("candidate metadata query");
    assert!(metadata, "candidate account metadata changed");

    // Reassign existing synthetic orphan rows so no raw source FK is fabricated.
    execute(&mut owner, "UPDATE rmail.identity_webauthn SET box_address='a@example.invalid', session_password=CASE id WHEN 15 THEN 'second-session' ELSE 'third-session' END WHERE id IN (15,16)").await;
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        4,
        "multiple valid sessions were lost"
    );
    execute(&mut owner, "UPDATE rmail.identity_webauthn SET session_password=(SELECT password FROM rmail.identity_users WHERE address='a@example.invalid' AND generation_id=identity_webauthn.generation_id) WHERE id=15; UPDATE rmail.identity_webauthn SET session_password=(SELECT session_password FROM rmail.identity_webauthn WHERE id=11) WHERE id=16").await;
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        2,
        "UNION did not deduplicate equal password/account pairs"
    );
    execute(
        &mut owner,
        "UPDATE rmail.identity_webauthn SET session_password=NULL WHERE id IN (15,16)",
    )
    .await;
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        3,
        "NULL candidate deduplication changed"
    );
    execute(&mut owner, "UPDATE rmail.identity_users SET password=(SELECT session_password FROM rmail.identity_webauthn WHERE id=11),revision=2 WHERE address='a@example.invalid'; UPDATE rmail.identity_webauthn SET session_password='' WHERE id=16").await;
    assert_eq!(
        count(&mut app, "a@example.invalid").await,
        3,
        "empty and NULL passwords must remain distinct candidates"
    );
    let null_empty: bool = sqlx::query_scalar("SELECT count(*) FILTER (WHERE password IS NULL)=1 AND count(*) FILTER (WHERE password='')=1 AND bool_and(user_revision=2) FROM rmail.identity_smtp_candidates WHERE address='a@example.invalid'")
        .fetch_one(&mut owner).await.expect("nullable candidate query");
    assert!(null_empty, "NULL/empty hash or revision was not preserved");

    // Expiry is strict raw TEXT against UTC seconds, including NULL exclusion.
    execute(&mut owner, "UPDATE rmail.identity_webauthn SET session_password_expires_legacy='2000-01-01 00:00:00' WHERE id=11; UPDATE rmail.identity_webauthn SET session_password_expires_legacy=NULL WHERE id=15").await;
    let mut equality_observed = false;
    for _ in 0..3 {
        execute(&mut owner, "UPDATE rmail.identity_webauthn SET session_password_expires_legacy=to_char(statement_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') WHERE id=16").await;
        // Both comparisons use the SELECT statement's UTC second. A boundary
        // crossing is retried, never misreported as proof of strict equality.
        let (equal, excluded): (bool, bool) = sqlx::query_as("SELECT session_password_expires_legacy=to_char(statement_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'), NOT EXISTS(SELECT 1 FROM rmail.identity_smtp_candidates WHERE address='a@example.invalid' AND password='') FROM rmail.identity_webauthn WHERE id=16")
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
        "UPDATE rmail.identity_users SET password='' WHERE address='a@example.invalid'",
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
        "BEGIN; UPDATE rmail.identity_activation SET generation_id=NULL",
    )
    .await;
    assert_eq!(owner_count(&mut owner, "a@example.invalid").await, 0);
    execute(
        &mut owner,
        "ROLLBACK; BEGIN; UPDATE rmail.identity_generations SET status='staged'",
    )
    .await;
    assert_eq!(owner_count(&mut owner, "a@example.invalid").await, 0);
    execute(&mut owner, "ROLLBACK").await;
    recipient_context_probe::run(&mut owner, &mut app, &mut dovecot).await;
    recipient_resolver_probe::run(&mut owner, generation).await;
    recipient_source_probe::run(&mut owner).await;
    auth_upgrade_probe::run(&mut owner).await;
    auth_version_probe::run(&mut owner, &mut app, &mut dovecot).await;
    credential_projection_probe::run(&mut owner, &mut app, &mut dovecot).await;
    sender_policy_context_probe::run(&mut owner, generation).await;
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
    let shown = match &result {
        Ok(SmtpPasswordCheck::PasswordVerified {
            disabled,
            generation_id,
            user_revision,
            ..
        }) => format!("disabled={disabled:?} generation={generation_id} revision={user_revision}"),
        _ => "not verified".into(),
    };
    assert!(
        matches!(result, Ok(SmtpPasswordCheck::PasswordVerified {
        address: ref actual, disabled: state, generation_id, user_revision
    }) if actual == address && state == disabled && generation_id == generation && user_revision == revision),
        "SMTP password proof did not preserve the account snapshot for {login} (password of {} bytes): {shown}",
        password.len()
    );
}

async fn rejected(auth: &SmtpAuthenticator, login: &str, password: &[u8]) {
    let shown = match auth.authenticate(login, password).await {
        Ok(SmtpPasswordCheck::Rejected) => return,
        Ok(SmtpPasswordCheck::PasswordVerified { .. }) => "verified".to_owned(),
        Err(error) => format!("{error:?}"),
    };
    panic!("invalid SMTP password proof for {login:?} was not rejected: {shown}");
}

async fn password_backend_contract(owner: &mut PgConnection, generation: i64) {
    const MAIN_PASSWORD: &[u8] = b"Rmail-synthetic-login-42";
    const MAIN_HASH: &str = "$6$RmailTest$A0HFsx5HTY7xieXJ0p3aMY31hsWNK5ERSne/qOtV49iqc6XNG/omJ1r85z8gh/S5wltC15YoffoBdMMv3Ne5N.";
    let app_url = required("RMAIL_TEST_APP_URL");
    sqlx::query("UPDATE rmail.identity_users SET password=$1")
        .bind(MAIN_HASH)
        .execute(&mut *owner)
        .await
        .expect("install synthetic main verifier fixture");
    // The main-password update above revoked these sessions (migration 29).
    sqlx::query("UPDATE rmail.identity_webauthn SET session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id IN (11,12,13)")
        .bind(SESSION_HASH).execute(&mut *owner).await.expect("restore synthetic session verifier fixture");
    execute(
        owner,
        "UPDATE rmail.identity_webauthn SET box_address=NULL WHERE id IN (15,16)",
    )
    .await;
    let auth =
        SmtpAuthenticator::new(&app_url, test_policy()).expect("SMTP authenticator configuration");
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
        SESSION_PASSWORD.as_bytes(),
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
            SESSION_PASSWORD.as_bytes(),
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
        b" Rmail-synthetic-login-42",
        b"Rmail-synthetic-login-42 ",
        b"",
    ] {
        rejected(&auth, "a@example.invalid", password).await;
    }
    let default_domain = SmtpAuthenticator::new(
        &app_url,
        SmtpAuthPolicy {
            default_domain: Some("example.invalid".into()),
            ..test_policy()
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
            ..test_policy()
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
        "REVOKE EXECUTE ON FUNCTION rmail.identity_smtp_candidates_for(text) FROM rmail_app",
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
        "GRANT EXECUTE ON FUNCTION rmail.identity_smtp_candidates_for(text) TO rmail_app",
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
    // Emptying main revokes the sessions (migration 29), so install them after.
    execute(
        owner,
        "UPDATE rmail.identity_users SET password='' WHERE address='a@example.invalid'",
    )
    .await;
    sqlx::query("UPDATE rmail.identity_webauthn SET box_address='a@example.invalid',session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=15")
        .bind(MAIN_HASH).execute(&mut *owner).await.expect("install second synthetic session");
    sqlx::query("UPDATE rmail.identity_webauthn SET session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11")
        .bind(SESSION_HASH).execute(&mut *owner).await.expect("reinstall first synthetic session");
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
        SESSION_PASSWORD.as_bytes(),
        "a@example.invalid",
        Some(false),
        generation,
        2,
    )
    .await;
    execute(owner, "UPDATE rmail.identity_webauthn SET session_password_expires_legacy='2000-01-01 00:00:00' WHERE id=15").await;
    rejected(&auth, "a@example.invalid", MAIN_PASSWORD).await;
    execute(owner, "UPDATE rmail.identity_webauthn SET session_password=NULL WHERE id=11; UPDATE rmail.identity_webauthn SET session_password='',session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=15").await;
    for password in [MAIN_PASSWORD, SESSION_PASSWORD.as_bytes(), b""] {
        rejected(&auth, "a@example.invalid", password).await;
    }

    // An unsupported alternative is not evidence against another valid proof.
    // These precede cost/error probes so a fail-fast parser regression is clear.
    eprintln!("Checking mixed supported and unsupported password candidates");
    sqlx::query("UPDATE rmail.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(MAIN_HASH)
        .execute(&mut *owner)
        .await
        .expect("restore valid synthetic main candidate");
    execute(owner, "UPDATE rmail.identity_webauthn SET session_password='invalid-synthetic-session-hash',session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11").await;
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
    execute(owner, "UPDATE rmail.identity_users SET password='invalid-synthetic-main-hash' WHERE address='a@example.invalid'").await;
    sqlx::query("UPDATE rmail.identity_webauthn SET session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11")
        .bind(SESSION_HASH)
        .execute(&mut *owner)
        .await
        .expect("restore valid synthetic session candidate");
    verified(
        &auth,
        "a@example.invalid",
        SESSION_PASSWORD.as_bytes(),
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
        "UPDATE rmail.identity_webauthn SET session_password=NULL WHERE id=11",
    )
    .await;
    execute(owner, "UPDATE rmail.identity_users SET password='invalid-synthetic-hash' WHERE address='a@example.invalid'").await;
    assert!(
        matches!(
            auth.authenticate("a@example.invalid", MAIN_PASSWORD).await,
            Err(SmtpAuthError::UnsupportedCredential)
        ),
        "an unsupported stored credential must not be reported as a wrong password"
    );
    sqlx::query("UPDATE rmail.identity_users SET password=$1 WHERE address='a@example.invalid'")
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

    sqlx::query("UPDATE rmail.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(MAIN_HASH)
        .execute(&mut *owner)
        .await
        .expect("restore synthetic main hash");
    sqlx::query("UPDATE rmail.identity_webauthn SET session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11")
        .bind(SESSION_HASH)
        .execute(&mut *owner)
        .await
        .expect("restore second cost candidate");
    let cost_limited = SmtpAuthenticator::new(
        &app_url,
        SmtpAuthPolicy {
            max_rounds_total: 5_000,
            ..test_policy()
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
    sqlx::query("UPDATE rmail.identity_webauthn SET session_password=$1 WHERE id=11")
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
}
