//! Database-issued SMTP versions: synthetic direct writes must not resurrect proofs.
use sqlx::PgConnection;
use std::sync::atomic::{AtomicUsize, Ordering};

async fn execute(db: &mut PgConnection, sql: &'static str) {
    static STEP: AtomicUsize = AtomicUsize::new(0);
    let step = STEP.fetch_add(1, Ordering::Relaxed);
    sqlx::raw_sql(sql)
        .execute(db)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "auth version fixture SQL failed at step {step}, SQLSTATE {:?}",
                error.as_database_error().and_then(|e| e.code())
            )
        });
}

async fn check(db: &mut PgConnection, sql: &'static str, message: &'static str) {
    let matches: bool = sqlx::query_scalar(sql)
        .fetch_one(db)
        .await
        .unwrap_or_else(|_| panic!("auth version contract query failed"));
    assert!(matches, "{message}");
}

async fn denied(db: &mut PgConnection, sql: &'static str) {
    let result = sqlx::raw_sql(sql).execute(db).await;
    assert!(
        matches!(result, Err(sqlx::Error::Database(ref error))
        if error.code().as_deref() == Some("42501")),
        "auth version sequence access was not denied"
    );
}

// Account, main password, selected session, independent session, generation,
// activation. No password/hash values are copied into Rust or failure output.
async fn versions(db: &mut PgConnection) -> Vec<i64> {
    sqlx::query_scalar("SELECT ARRAY[u.account_auth_version,u.password_auth_version,w.auth_version,w2.auth_version,g.auth_version,a.auth_version] FROM mailtron.identity_users u JOIN mailtron.identity_generations g ON g.id=u.generation_id JOIN mailtron.identity_activation a ON a.generation_id=g.id JOIN mailtron.identity_webauthn w ON w.generation_id=g.id AND w.id=11 JOIN mailtron.identity_webauthn w2 ON w2.generation_id=g.id AND w2.id=12 WHERE u.address='a@example.invalid'")
        .fetch_one(db).await.unwrap_or_else(|_| panic!("auth version snapshot query failed"))
}

async fn changed(db: &mut PgConnection, before: &[i64], expected: &[usize]) -> Vec<i64> {
    let after = versions(db).await;
    assert_eq!(after.len(), 6, "all version dimensions required");
    for index in 0..6 {
        if expected.contains(&index) {
            assert!(
                after[index] > before[index],
                "changed auth field did not receive a fresh version at dimension {index}"
            );
        } else {
            assert_eq!(
                after[index], before[index],
                "unrelated auth dimension changed at {index}"
            );
        }
    }
    after
}

/// All row mutations roll back. Sequence allocations intentionally do not, which
/// is necessary to prevent aborted values from being reused by future grants.
pub async fn run(owner: &mut PgConnection, app: &mut PgConnection, dovecot: &mut PgConnection) {
    // Intentional RED against ledger 6: the view must expose the new versions.
    check(app, "SELECT count(*)>0 AND bool_and(account_auth_version>0 AND credential_auth_version>0 AND generation_auth_version>0 AND activation_auth_version>0) FROM mailtron.identity_smtp_credentials", "all visible candidates require positive auth versions").await;
    check(owner, "WITH versions AS (SELECT account_auth_version AS v FROM mailtron.identity_users UNION ALL SELECT password_auth_version FROM mailtron.identity_users UNION ALL SELECT auth_version FROM mailtron.identity_webauthn UNION ALL SELECT auth_version FROM mailtron.identity_generations UNION ALL SELECT auth_version FROM mailtron.identity_activation) SELECT count(*)>0 AND count(*)=count(DISTINCT v) AND bool_and(v>0) FROM versions", "backfilled and inserted auth tokens must be positive and unique").await;
    check(owner, "SELECT seqtypid='bigint'::regtype AND NOT seqcycle AND seqincrement=1 FROM pg_sequence WHERE seqrelid='mailtron.identity_auth_version_seq'::regclass", "auth sequence must be noncycling bigint").await;
    check(owner, "SELECT NOT has_sequence_privilege('mailtron_app','mailtron.identity_auth_version_seq','USAGE,SELECT,UPDATE') AND NOT has_sequence_privilege('mailtron_dovecot','mailtron.identity_auth_version_seq','USAGE,SELECT,UPDATE')", "service roles must not access auth sequence").await;
    check(owner, "SELECT count(*)>0 AND bool_and(NOT has_function_privilege('mailtron_app',t.tgfoid,'EXECUTE') AND NOT has_function_privilege('mailtron_dovecot',t.tgfoid,'EXECUTE')) FROM pg_trigger t WHERE NOT t.tgisinternal AND t.tgrelid IN ('mailtron.identity_users'::regclass,'mailtron.identity_webauthn'::regclass,'mailtron.identity_generations'::regclass,'mailtron.identity_activation'::regclass)", "auth trigger functions must not be executable by service roles").await;
    denied(app, "SELECT nextval('mailtron.identity_auth_version_seq')").await;
    denied(
        dovecot,
        "SELECT nextval('mailtron.identity_auth_version_seq')",
    )
    .await;

    execute(owner, "BEGIN; CREATE TABLE mailtron.saved_auth_user AS SELECT * FROM mailtron.identity_users WHERE address='a@example.invalid'; CREATE TABLE mailtron.saved_auth_session AS SELECT * FROM mailtron.identity_webauthn WHERE id=11; CREATE TABLE mailtron.saved_auth_activation AS SELECT * FROM mailtron.identity_activation").await;
    let mut old = versions(owner).await;

    // Caller-supplied token changes and irrelevant updates cannot reset or churn
    // versions. Current SMTP auth is full-address based; domain/username changes
    // require a separate future IMAP/admin/policy contract.
    execute(owner, "UPDATE mailtron.identity_users SET account_auth_version=1,password_auth_version=1,revision=revision+1,name='synthetic display name' WHERE address='a@example.invalid'; UPDATE mailtron.identity_webauthn SET auth_version=1,revision=revision+1,sign_count=sign_count+1,updated_legacy='synthetic metadata' WHERE id=11; UPDATE mailtron.identity_generations SET auth_version=1,status=status; UPDATE mailtron.identity_activation SET auth_version=1,revision=revision+1").await;
    old = changed(owner, &old, &[]).await;
    execute(owner, "UPDATE mailtron.identity_users SET password=password,account_auth_version=NULL,password_auth_version=NULL WHERE address='a@example.invalid'; UPDATE mailtron.identity_webauthn SET session_password=session_password,auth_version=NULL WHERE id=11; UPDATE mailtron.identity_generations SET auth_version=NULL; UPDATE mailtron.identity_activation SET auth_version=NULL").await;
    old = changed(owner, &old, &[]).await;

    execute(owner, "UPDATE mailtron.identity_users SET password='synthetic auth version change',password_auth_version=1 WHERE address='a@example.invalid'").await;
    old = changed(owner, &old, &[1]).await;
    execute(owner, "UPDATE mailtron.identity_users SET password=(SELECT password FROM mailtron.saved_auth_user) WHERE address='a@example.invalid'").await;
    old = changed(owner, &old, &[1]).await;
    execute(
        owner,
        "UPDATE mailtron.identity_users SET disabled=TRUE WHERE address='a@example.invalid'",
    )
    .await;
    old = changed(owner, &old, &[0]).await;
    execute(
        owner,
        "UPDATE mailtron.identity_users SET disabled=NULL WHERE address='a@example.invalid'",
    )
    .await;
    old = changed(owner, &old, &[0]).await;
    execute(owner, "UPDATE mailtron.identity_users SET disabled=(SELECT disabled FROM mailtron.saved_auth_user) WHERE address='a@example.invalid'").await;
    old = changed(owner, &old, &[0]).await;

    execute(owner, "UPDATE mailtron.identity_webauthn SET session_password='synthetic changed session',auth_version=1 WHERE id=11").await;
    old = changed(owner, &old, &[2]).await;
    execute(owner, "UPDATE mailtron.identity_webauthn SET session_password=(SELECT session_password FROM mailtron.saved_auth_session) WHERE id=11").await;
    old = changed(owner, &old, &[2]).await;
    execute(
        owner,
        "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy=NULL WHERE id=11",
    )
    .await;
    old = changed(owner, &old, &[2]).await;
    execute(owner, "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy=(SELECT session_password_expires_legacy FROM mailtron.saved_auth_session) WHERE id=11").await;
    old = changed(owner, &old, &[2]).await;
    execute(
        owner,
        "UPDATE mailtron.identity_webauthn SET box_address=NULL WHERE id=11",
    )
    .await;
    old = changed(owner, &old, &[2]).await;
    execute(owner, "UPDATE mailtron.identity_webauthn SET box_address=(SELECT box_address FROM mailtron.saved_auth_session) WHERE id=11").await;
    old = changed(owner, &old, &[2]).await;

    // Rename away/back and signed session ID changes cannot resurrect old tokens.
    execute(owner, "UPDATE mailtron.identity_users SET address='renamed-auth@example.invalid' WHERE address='a@example.invalid'; UPDATE mailtron.identity_users SET address='a@example.invalid' WHERE address='renamed-auth@example.invalid'").await;
    old = changed(owner, &old, &[0, 1]).await;
    execute(owner, "UPDATE mailtron.identity_webauthn SET id=-11 WHERE id=11; UPDATE mailtron.identity_webauthn SET id=11 WHERE id=-11").await;
    old = changed(owner, &old, &[2]).await;
    execute(owner, "UPDATE mailtron.identity_generations SET status='staged'; UPDATE mailtron.identity_generations SET status='active'").await;
    old = changed(owner, &old, &[4]).await;
    execute(owner, "UPDATE mailtron.identity_activation SET generation_id=NULL; UPDATE mailtron.identity_activation SET generation_id=(SELECT generation_id FROM mailtron.saved_auth_activation)").await;
    old = changed(owner, &old, &[5]).await;

    // Switch to a genuinely different generation and back, preserving account
    // rows while changing the activation incarnation twice.
    execute(owner, "WITH new_import AS (INSERT INTO mailtron.identity_imports(source_key,codec_version,descriptor,fingerprint,table_count,row_count) SELECT 'auth-version-second-generation',codec_version,descriptor,fingerprint,table_count,row_count FROM mailtron.identity_imports ORDER BY id LIMIT 1 RETURNING id) INSERT INTO mailtron.identity_generations(import_id,mapping,projection_version,domain_count,user_count,status) SELECT n.id,g.mapping,g.projection_version,0,0,'active' FROM new_import n CROSS JOIN mailtron.identity_generations g WHERE g.id=(SELECT generation_id FROM mailtron.saved_auth_activation); UPDATE mailtron.identity_activation SET generation_id=(SELECT id FROM mailtron.identity_generations WHERE import_id=(SELECT id FROM mailtron.identity_imports WHERE source_key='auth-version-second-generation')); UPDATE mailtron.identity_activation SET generation_id=(SELECT generation_id FROM mailtron.saved_auth_activation)").await;
    old = changed(owner, &old, &[5]).await;
    // Identical legacy IDs, bytes and supplied OLD tokens still get new tokens.
    execute(owner, "DELETE FROM mailtron.identity_webauthn WHERE id=11; INSERT INTO mailtron.identity_webauthn SELECT * FROM mailtron.saved_auth_session").await;
    old = changed(owner, &old, &[2]).await;
    execute(owner, "DELETE FROM mailtron.identity_users WHERE address='a@example.invalid'; INSERT INTO mailtron.identity_users SELECT * FROM mailtron.saved_auth_user").await;
    old = changed(owner, &old, &[0, 1]).await;
    execute(owner, "DELETE FROM mailtron.identity_activation; INSERT INTO mailtron.identity_activation SELECT * FROM mailtron.saved_auth_activation").await;
    old = changed(owner, &old, &[5]).await;

    execute(owner, "SAVEPOINT auth_version_abort; UPDATE mailtron.identity_users SET password='synthetic aborted update' WHERE address='a@example.invalid'").await;
    let aborted = changed(owner, &old, &[1]).await;
    execute(owner, "ROLLBACK TO SAVEPOINT auth_version_abort").await;
    changed(owner, &old, &[]).await;
    execute(owner, "UPDATE mailtron.identity_users SET password='synthetic later update' WHERE address='a@example.invalid'").await;
    let later = changed(owner, &old, &[1]).await;
    assert!(
        later[1] > aborted[1],
        "rollback must not recycle issued auth versions"
    );

    execute(owner, "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=11").await;
    check(owner, "SELECT count(*)=2 AND bool_and(c.account_auth_version=u.account_auth_version AND c.generation_auth_version=g.auth_version AND c.activation_auth_version=a.auth_version AND c.credential_auth_version=CASE c.credential_kind WHEN 'main' THEN u.password_auth_version ELSE w.auth_version END) FROM mailtron.identity_smtp_credentials c JOIN mailtron.identity_users u ON u.address=c.address AND u.generation_id=c.generation_id JOIN mailtron.identity_generations g ON g.id=c.generation_id JOIN mailtron.identity_activation a ON a.generation_id=g.id LEFT JOIN mailtron.identity_webauthn w ON w.generation_id=c.generation_id AND w.id=c.credential_id WHERE c.address='a@example.invalid' AND (c.credential_kind='main' OR c.credential_id=11)", "credential view must map each auth token to its precise source").await;
    execute(owner, "ROLLBACK").await;
}
