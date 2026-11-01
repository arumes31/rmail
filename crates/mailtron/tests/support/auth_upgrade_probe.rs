//! Populated schema upgrade and noncycling sequence exhaustion on synthetic data.
use sqlx::PgConnection;

const SNAPSHOT: &str = "jsonb_build_object('users',(SELECT jsonb_agg(to_jsonb(u)-'account_auth_version'-'password_auth_version' ORDER BY generation_id,address) FROM mailtron.identity_users u),'sessions',(SELECT jsonb_agg(to_jsonb(w)-'auth_version' ORDER BY generation_id,id) FROM mailtron.identity_webauthn w),'generations',(SELECT jsonb_agg(to_jsonb(g)-'auth_version' ORDER BY id) FROM mailtron.identity_generations g),'activation',(SELECT jsonb_agg(to_jsonb(a)-'auth_version' ORDER BY singleton) FROM mailtron.identity_activation a))";

// SQL is test-owned migration text, constants, or formatted numeric sequence bounds.
// No external identifier, credential or user input is interpolated.
async fn execute(db: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(db)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "auth upgrade fixture SQL failed, SQLSTATE {:?}",
                error.as_database_error().and_then(|e| e.code())
            )
        });
}

async fn check(db: &mut PgConnection, sql: &str, message: &'static str) {
    let matches: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_one(db)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "auth upgrade assertion SQL failed, SQLSTATE {:?}",
                error.as_database_error().and_then(|e| e.code())
            )
        });
    assert!(matches, "{message}");
}

/// Reconstruct only the migration-6 objects inside a rollback transaction, then
/// run the exact embedded migration bytes against the already populated fixture.
/// This exercises SQL upgrade/backfill, not a second migration-ledger/CLI run.
pub async fn run(owner: &mut PgConnection) {
    let original_tokens: Vec<i64> = sqlx::query_scalar("WITH versions AS (SELECT account_auth_version AS v FROM mailtron.identity_users UNION ALL SELECT password_auth_version FROM mailtron.identity_users UNION ALL SELECT auth_version FROM mailtron.identity_webauthn UNION ALL SELECT auth_version FROM mailtron.identity_generations UNION ALL SELECT auth_version FROM mailtron.identity_activation) SELECT array_agg(v ORDER BY v) FROM versions").fetch_one(&mut *owner).await.expect("synthetic pre-upgrade tokens");
    execute(owner, "BEGIN").await;
    check(owner, "SELECT (SELECT count(*)>0 FROM mailtron.identity_users) AND (SELECT count(*)>0 FROM mailtron.identity_webauthn) AND (SELECT count(*)>0 FROM mailtron.identity_generations) AND (SELECT count(*)=1 FROM mailtron.identity_activation)", "upgrade needs populated identity and credential tables").await;
    execute(
        owner,
        &format!("CREATE TABLE mailtron.auth_upgrade_snapshot AS SELECT {SNAPSHOT} AS contents"),
    )
    .await;
    execute(owner, "DROP VIEW mailtron.identity_sender_accounts; DROP VIEW mailtron.identity_smtp_credentials; DROP TRIGGER identity_users_auth_versions ON mailtron.identity_users; DROP TRIGGER identity_webauthn_auth_version ON mailtron.identity_webauthn; DROP TRIGGER identity_generations_auth_version ON mailtron.identity_generations; DROP TRIGGER identity_activation_auth_version ON mailtron.identity_activation; DROP FUNCTION mailtron.identity_users_auth_versions(),mailtron.identity_webauthn_auth_version(),mailtron.identity_generations_auth_version(),mailtron.identity_activation_auth_version(); ALTER TABLE mailtron.identity_users DROP COLUMN account_auth_version,DROP COLUMN password_auth_version; ALTER TABLE mailtron.identity_webauthn DROP COLUMN auth_version; ALTER TABLE mailtron.identity_generations DROP COLUMN auth_version; ALTER TABLE mailtron.identity_activation DROP COLUMN auth_version; DROP SEQUENCE mailtron.identity_auth_version_seq").await;
    execute(
        owner,
        include_str!("../../migrations/0006_smtp_credentials.sql"),
    )
    .await;
    check(owner, "SELECT NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='mailtron.identity_users'::regclass AND attname IN ('account_auth_version','password_auth_version') AND NOT attisdropped)", "pre-upgrade schema must lack version columns").await;
    execute(
        owner,
        include_str!("../../migrations/0007_auth_versions.sql"),
    )
    .await;
    check(
        owner,
        &format!("SELECT contents=({SNAPSHOT}) FROM mailtron.auth_upgrade_snapshot"),
        "backfill changed legacy values or row multiplicity",
    )
    .await;
    check(owner, "WITH versions AS (SELECT account_auth_version AS v FROM mailtron.identity_users UNION ALL SELECT password_auth_version FROM mailtron.identity_users UNION ALL SELECT auth_version FROM mailtron.identity_webauthn UNION ALL SELECT auth_version FROM mailtron.identity_generations UNION ALL SELECT auth_version FROM mailtron.identity_activation) SELECT count(*)>0 AND count(*)=count(DISTINCT v) AND bool_and(v>0) FROM versions", "every existing row requires positive distinct backfilled versions").await;
    check(owner, "SELECT count(*)>0 AND bool_and(c.account_auth_version=u.account_auth_version AND c.generation_auth_version=g.auth_version AND c.activation_auth_version=a.auth_version AND c.credential_auth_version=CASE c.credential_kind WHEN 'main' THEN u.password_auth_version ELSE w.auth_version END) FROM mailtron.identity_smtp_credentials c JOIN mailtron.identity_users u ON u.generation_id=c.generation_id AND u.address=c.address JOIN mailtron.identity_generations g ON g.id=c.generation_id JOIN mailtron.identity_activation a ON a.generation_id=g.id LEFT JOIN mailtron.identity_webauthn w ON w.generation_id=c.generation_id AND w.id=c.credential_id", "upgraded view tokens must match their sources").await;
    check(owner, "SELECT has_table_privilege('mailtron_app','mailtron.identity_smtp_credentials','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron.identity_smtp_credentials','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_table_privilege('mailtron_dovecot','mailtron.identity_smtp_credentials','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_sequence_privilege('mailtron_app','mailtron.identity_auth_version_seq','USAGE,SELECT,UPDATE') AND NOT has_sequence_privilege('mailtron_dovecot','mailtron.identity_auth_version_seq','USAGE,SELECT,UPDATE')", "upgrade must preserve isolated view and sequence rights").await;
    execute(owner, "ROLLBACK").await;

    let restored_tokens: Vec<i64> = sqlx::query_scalar("WITH versions AS (SELECT account_auth_version AS v FROM mailtron.identity_users UNION ALL SELECT password_auth_version FROM mailtron.identity_users UNION ALL SELECT auth_version FROM mailtron.identity_webauthn UNION ALL SELECT auth_version FROM mailtron.identity_generations UNION ALL SELECT auth_version FROM mailtron.identity_activation) SELECT array_agg(v ORDER BY v) FROM versions").fetch_one(&mut *owner).await.expect("synthetic restored upgrade tokens");
    assert!(
        original_tokens == restored_tokens,
        "upgrade simulation rollback must restore every original auth token"
    );
    // Lowering MAXVALUE is transactional; no setval/reset is used. The exhausted
    // nextval must reject the complete row update and never cycle to an old token.
    execute(owner, "BEGIN; CREATE TABLE mailtron.auth_exhaustion_snapshot AS SELECT to_jsonb(u) AS contents FROM mailtron.identity_users u WHERE address='a@example.invalid'").await;
    let last: i64 = sqlx::query_scalar("SELECT last_value FROM mailtron.identity_auth_version_seq")
        .fetch_one(&mut *owner)
        .await
        .expect("synthetic sequence last value");
    execute(owner, &format!("ALTER SEQUENCE mailtron.identity_auth_version_seq MAXVALUE {last}; SAVEPOINT exhausted_update")).await;
    let failed = sqlx::query("UPDATE mailtron.identity_users SET password=password || 'synthetic-exhaustion-change' WHERE address='a@example.invalid'").execute(&mut *owner).await;
    assert!(
        matches!(failed, Err(sqlx::Error::Database(ref error)) if error.code().as_deref()==Some("2200H")),
        "exhausted auth sequence must fail closed with sequence-limit SQLSTATE"
    );
    execute(owner, "ROLLBACK TO SAVEPOINT exhausted_update").await;
    check(owner, "SELECT count(*)=1 AND bool_and(s.contents=to_jsonb(u)) FROM mailtron.auth_exhaustion_snapshot s CROSS JOIN mailtron.identity_users u WHERE u.address='a@example.invalid'", "failed allocation must leave password and all versions unchanged").await;
    execute(owner, "ROLLBACK; BEGIN").await;
    let before: i64 = sqlx::query_scalar("SELECT password_auth_version FROM mailtron.identity_users WHERE address='a@example.invalid'").fetch_one(&mut *owner).await.expect("synthetic pre-recovery token");
    execute(owner, "UPDATE mailtron.identity_users SET password=password || 'synthetic-after-exhaustion' WHERE address='a@example.invalid'").await;
    let after: i64 = sqlx::query_scalar("SELECT password_auth_version FROM mailtron.identity_users WHERE address='a@example.invalid'").fetch_one(&mut *owner).await.expect("synthetic recovered token");
    assert!(
        after > before && after > last,
        "restored sequence bound must issue a fresh token"
    );
    execute(owner, "ROLLBACK").await;
}
