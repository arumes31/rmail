//! Future opaque SMTP-grant contract on the disposable, committed fixture.
//!
//! Deliberately not wired until authenticate_grant/revalidate exist. This helper
//! must run after the other fixture contracts (or before they establish grants).
//! App connections require committed mutations. Private snapshot tables restore
//! all legacy row values afterwards; auth tokens intentionally remain fresh.
//! A failing assertion leaves only the disposable database for harness cleanup.
use mailtron::smtp_auth::{SmtpAuthGrant, SmtpAuthPolicy, SmtpAuthenticator};
use sqlx::PgConnection;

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
                "SMTP grant fixture write failed, SQLSTATE {:?}",
                error.as_database_error().and_then(|e| e.code())
            )
        });
}

async fn grant(auth: &SmtpAuthenticator, password: &[u8]) -> SmtpAuthGrant {
    auth.authenticate_grant(ADDRESS, password)
        .await
        .unwrap_or_else(|error| panic!("SMTP grant lookup failed: {error:?}"))
        .unwrap_or_else(|| panic!("valid synthetic password did not yield a grant"))
}

async fn rejected(auth: &SmtpAuthenticator, password: &[u8]) {
    let result = auth
        .authenticate_grant(ADDRESS, password)
        .await
        .unwrap_or_else(|error| panic!("SMTP grant rejection lookup failed: {error:?}"));
    assert!(
        result.is_none(),
        "invalid current credential produced a grant"
    );
}

async fn valid(auth: &SmtpAuthenticator, proof: &SmtpAuthGrant, expected: bool) {
    let actual = auth
        .revalidate(proof)
        .await
        .unwrap_or_else(|error| panic!("SMTP grant revalidation failed: {error:?}"));
    assert_eq!(actual, expected, "unexpected current credential validity");
}

async fn set_main(owner: &mut PgConnection, hash: &'static str) {
    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(hash)
        .execute(owner)
        .await
        .expect("synthetic main credential update");
}

/// Committed changes are confined to the fresh synthetic fixture. Snapshot
/// restoration preserves legacy fields and revision values, but cannot and must
/// not rewind DB-issued auth versions. No identity/hash values are logged.
pub async fn run(owner: &mut PgConnection, generation: i64) {
    let active: Option<i64> = sqlx::query_scalar(
        "SELECT generation_id FROM mailtron.identity_activation WHERE singleton",
    )
    .fetch_one(&mut *owner)
    .await
    .expect("synthetic active generation");
    assert_eq!(
        active,
        Some(generation),
        "grant probe needs its active fixture"
    );
    execute(owner, "BEGIN; CREATE TABLE mailtron.grant_probe_user AS SELECT * FROM mailtron.identity_users WHERE address='a@example.invalid'; CREATE TABLE mailtron.grant_probe_sessions AS SELECT * FROM mailtron.identity_webauthn; CREATE TABLE mailtron.grant_probe_activation AS SELECT * FROM mailtron.identity_activation; CREATE TABLE mailtron.grant_probe_generations AS SELECT id,status FROM mailtron.identity_generations; UPDATE mailtron.identity_users SET disabled=false WHERE address='a@example.invalid'; UPDATE mailtron.identity_webauthn SET session_password=NULL; COMMIT").await;
    set_main(owner, MAIN_HASH).await;
    sqlx::query("UPDATE mailtron.identity_webauthn SET box_address='a@example.invalid',session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11")
        .bind(SESSION_HASH).execute(&mut *owner).await.expect("synthetic selected session");
    sqlx::query("UPDATE mailtron.identity_webauthn SET box_address='a@example.invalid',session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=15")
        .bind(MAIN_HASH).execute(&mut *owner).await.expect("synthetic independent session");
    let url = std::env::var("MAILTRON_TEST_APP_URL").expect("isolated SMTP app URL required");
    let auth = SmtpAuthenticator::new(&url, SmtpAuthPolicy::default())
        .expect("synthetic grant authenticator");

    let main = grant(&auth, MAIN_PASSWORD).await;
    let session = grant(&auth, SESSION_PASSWORD).await;
    valid(&auth, &main, true).await;
    valid(&auth, &session, true).await;
    rejected(&auth, b"wrong synthetic password").await;

    // The documented deterministic selection chooses main before an equal
    // session password. Revalidation never silently switches the source.
    set_main(owner, "").await;
    valid(&auth, &main, false).await;
    let independent = grant(&auth, MAIN_PASSWORD).await; // session15 only
    valid(&auth, &session, true).await;
    valid(&auth, &independent, true).await;
    set_main(owner, MAIN_HASH).await;
    valid(&auth, &main, false).await; // main A-B-A cannot revive it
    valid(&auth, &independent, true).await;

    execute(owner,"UPDATE mailtron.identity_users SET name='synthetic grant display change' WHERE address='a@example.invalid'; UPDATE mailtron.identity_webauthn SET sign_count=sign_count+1 WHERE id IN (11,15)").await;
    valid(&auth, &session, true).await;
    valid(&auth, &independent, true).await;
    execute(
        owner,
        "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy=NULL WHERE id=11",
    )
    .await;
    valid(&auth, &session, false).await;
    valid(&auth, &independent, true).await;
    rejected(&auth, SESSION_PASSWORD).await;
    execute(owner,"UPDATE mailtron.identity_webauthn SET session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11").await;
    valid(&auth, &session, false).await; // expiry A-B-A cannot revive it
    let fresh_session = grant(&auth, SESSION_PASSWORD).await;

    // Identical credential bytes and legacy ID after delete/reinsert still
    // represent a new incarnation. Preserve all source/provenance fields.
    execute(owner,"BEGIN; CREATE TABLE mailtron.grant_probe_current11 AS SELECT * FROM mailtron.identity_webauthn WHERE id=11; DELETE FROM mailtron.identity_webauthn WHERE id=11; INSERT INTO mailtron.identity_webauthn SELECT * FROM mailtron.grant_probe_current11; DROP TABLE mailtron.grant_probe_current11; COMMIT").await;
    valid(&auth, &fresh_session, false).await;
    valid(&auth, &independent, true).await;
    // Equal session passwords select the smaller signed legacy ID (11 before
    // 15). Revoking it cannot switch an issued grant, while fresh AUTH may use
    // the other source whose password was also genuinely verified.
    sqlx::query("UPDATE mailtron.identity_webauthn SET session_password=$1 WHERE id=15")
        .bind(SESSION_HASH)
        .execute(&mut *owner)
        .await
        .expect("synthetic equal session source");
    let preferred = grant(&auth, SESSION_PASSWORD).await;
    execute(
        owner,
        "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy=NULL WHERE id=11",
    )
    .await;
    valid(&auth, &preferred, false).await;
    let remaining_source = grant(&auth, SESSION_PASSWORD).await;
    valid(&auth, &remaining_source, true).await;
    execute(owner,"UPDATE mailtron.identity_webauthn SET session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11").await;
    valid(&auth, &preferred, false).await;
    valid(&auth, &remaining_source, true).await;
    sqlx::query("UPDATE mailtron.identity_webauthn SET session_password=$1 WHERE id=15")
        .bind(MAIN_HASH)
        .execute(&mut *owner)
        .await
        .expect("restore independent synthetic session");
    let current_main = grant(&auth, MAIN_PASSWORD).await;
    let current_session = grant(&auth, SESSION_PASSWORD).await;

    execute(
        owner,
        "UPDATE mailtron.identity_users SET disabled=true WHERE address='a@example.invalid'",
    )
    .await;
    rejected(&auth, MAIN_PASSWORD).await;
    rejected(&auth, SESSION_PASSWORD).await;
    valid(&auth, &current_main, false).await;
    valid(&auth, &current_session, false).await;
    execute(
        owner,
        "UPDATE mailtron.identity_users SET disabled=NULL WHERE address='a@example.invalid'",
    )
    .await;
    rejected(&auth, MAIN_PASSWORD).await;
    rejected(&auth, SESSION_PASSWORD).await;
    execute(
        owner,
        "UPDATE mailtron.identity_users SET disabled=false WHERE address='a@example.invalid'",
    )
    .await;
    valid(&auth, &current_main, false).await;
    valid(&auth, &current_session, false).await;

    let before_account_reinsert = grant(&auth, SESSION_PASSWORD).await;
    execute(owner,"BEGIN; CREATE TABLE mailtron.grant_probe_current_user AS SELECT * FROM mailtron.identity_users WHERE address='a@example.invalid'; DELETE FROM mailtron.identity_users WHERE address='a@example.invalid'; INSERT INTO mailtron.identity_users SELECT * FROM mailtron.grant_probe_current_user; DROP TABLE mailtron.grant_probe_current_user; COMMIT").await;
    valid(&auth, &before_account_reinsert, false).await;
    let before_activation = grant(&auth, SESSION_PASSWORD).await;
    execute(owner,"UPDATE mailtron.identity_activation SET generation_id=NULL; UPDATE mailtron.identity_activation SET generation_id=(SELECT generation_id FROM mailtron.grant_probe_activation)").await;
    valid(&auth, &before_activation, false).await;
    let before_generation_status = grant(&auth, SESSION_PASSWORD).await;
    execute(owner,"UPDATE mailtron.identity_generations SET status='staged' WHERE id=(SELECT generation_id FROM mailtron.grant_probe_activation); UPDATE mailtron.identity_generations SET status='active' WHERE id=(SELECT generation_id FROM mailtron.grant_probe_activation)").await;
    valid(&auth, &before_generation_status, false).await;
    let before_expiry = grant(&auth, SESSION_PASSWORD).await;
    execute(owner,"UPDATE mailtron.identity_webauthn SET session_password_expires_legacy='2000-01-01 00:00:00' WHERE id=11").await;
    valid(&auth, &before_expiry, false).await;
    rejected(&auth, SESSION_PASSWORD).await;
    let main_while_expired = grant(&auth, MAIN_PASSWORD).await;
    valid(&auth, &main_while_expired, true).await;

    // Restore all legacy rows exactly. Trigger-generated tokens remain newer,
    // so no old grant can be revived by this fixture cleanup.
    execute(owner,"BEGIN; DELETE FROM mailtron.identity_webauthn; INSERT INTO mailtron.identity_webauthn SELECT * FROM mailtron.grant_probe_sessions; DELETE FROM mailtron.identity_users WHERE address='a@example.invalid'; INSERT INTO mailtron.identity_users SELECT * FROM mailtron.grant_probe_user; UPDATE mailtron.identity_activation a SET generation_id=s.generation_id,revision=s.revision,activation_intent=s.activation_intent FROM mailtron.grant_probe_activation s WHERE a.singleton=s.singleton; UPDATE mailtron.identity_generations g SET status=s.status FROM mailtron.grant_probe_generations s WHERE g.id=s.id; DROP TABLE mailtron.grant_probe_user,mailtron.grant_probe_sessions,mailtron.grant_probe_activation,mailtron.grant_probe_generations; COMMIT").await;
}
