//! One snapshot binds the current grant, account, explicit policy and alias row.
//! Only the disposable PostgreSQL fixture is mutated; committed snapshots are
//! restored because authenticator reads use separate application connections.
use rmail::{
    redirect_membership::MatchProfile,
    smtp_auth::{
        SenderPolicyContext, SmtpAuthError, SmtpAuthGrant, SmtpAuthPolicy, SmtpAuthenticator,
    },
};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};

const ADDRESS: &str = "a@example.invalid";
const ALIAS: &str = "z@example.invalid";
const PASSWORD: &[u8] = b"Rmail-synthetic-login-42";
const HASH: &str = "$6$RmailTest$A0HFsx5HTY7xieXJ0p3aMY31hsWNK5ERSne/qOtV49iqc6XNG/omJ1r85z8gh/S5wltC15YoffoBdMMv3Ne5N.";

async fn execute(owner: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(owner)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "sender policy fixture write failed, SQLSTATE {:?}",
                error.as_database_error().and_then(|e| e.code())
            )
        });
}
async fn check(owner: &mut PgConnection, sql: &'static str, message: &'static str) {
    let yes: bool = sqlx::query_scalar(sql)
        .fetch_one(owner)
        .await
        .expect("sender policy metadata assertion query");
    assert!(yes, "{message}");
}
async fn denied(db: &mut PgConnection, sql: &'static str) {
    let result = sqlx::raw_sql(sql).execute(db).await;
    assert!(
        matches!(result, Err(sqlx::Error::Database(ref e)) if e.code().as_deref()==Some("42501")),
        "private sender policy access was not denied"
    );
}
async fn connect(name: &str) -> PgConnection {
    let url = std::env::var(name).expect("isolated sender policy URL required");
    let options = url
        .parse::<PgConnectOptions>()
        .expect("isolated sender policy URL")
        .options([("statement_timeout", "5000")])
        .disable_statement_logging();
    PgConnection::connect_with(&options)
        .await
        .expect("isolated sender policy connection")
}
async fn grant(auth: &SmtpAuthenticator) -> SmtpAuthGrant {
    auth.authenticate_grant(ADDRESS, PASSWORD)
        .await
        .unwrap_or_else(|error| panic!("sender policy grant failed: {error:?}"))
        .unwrap_or_else(|| panic!("synthetic sender policy grant missing"))
}
async fn context(
    auth: &SmtpAuthenticator,
    proof: &SmtpAuthGrant,
    candidate: Option<&str>,
) -> SenderPolicyContext {
    auth.read_sender_policy_context(proof, candidate)
        .await
        .unwrap_or_else(|error| panic!("sender policy context failed: {error:?}"))
        .unwrap_or_else(|| panic!("valid sender policy grant did not yield context"))
}
async fn version(owner: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT policy_version FROM rmail.smtp_sender_policy WHERE singleton")
        .fetch_one(owner)
        .await
        .expect("synthetic sender policy version")
}
async fn fresh_version(owner: &mut PgConnection, old: i64) -> i64 {
    let next = version(owner).await;
    assert!(
        next > old,
        "policy change did not produce a fresh monotonic version"
    );
    next
}

pub async fn run(owner: &mut PgConnection, generation: i64) {
    // This first query is deliberately unavailable before migration 9.
    check(
        owner,
        "SELECT count(*)=0 FROM rmail.smtp_sender_policy_settings",
        "migration must not invent an effective sender policy",
    )
    .await;
    check(
        owner,
        "SELECT count(*)=0 FROM rmail.smtp_sender_policy",
        "private policy table must start empty",
    )
    .await;
    check(owner, "SELECT count(*)=2 AND bool_and(coalesce(reloptions @> ARRAY['security_barrier=true'],false)) FROM pg_class WHERE oid IN ('rmail.smtp_sender_policy_settings'::regclass,'rmail.identity_sender_aliases'::regclass)", "both sender policy views require security barriers").await;
    check(owner, "SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['enabled','alias_profile','address_profile','source_key','policy_version']::text[] FROM pg_attribute WHERE attrelid='rmail.smtp_sender_policy_settings'::regclass AND attnum>0 AND NOT attisdropped", "policy view columns must remain minimal and non-secret").await;
    check(owner, "SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['generation_id','address','redirect_to_legacy']::text[] FROM pg_attribute WHERE attrelid='rmail.identity_sender_aliases'::regclass AND attnum>0 AND NOT attisdropped", "alias view must expose only raw direct candidates").await;
    check(owner, "SELECT has_table_privilege('rmail_app','rmail.smtp_sender_policy_settings','SELECT') AND has_table_privilege('rmail_app','rmail.identity_sender_aliases','SELECT') AND NOT has_table_privilege('rmail_app','rmail.smtp_sender_policy','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_table_privilege('rmail_app','rmail.smtp_sender_policy_settings','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_table_privilege('rmail_app','rmail.identity_sender_aliases','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_table_privilege('rmail_dovecot','rmail.smtp_sender_policy_settings','SELECT') AND NOT has_table_privilege('rmail_dovecot','rmail.identity_sender_aliases','SELECT')", "only the app may read policy views; private policy and writes stay inaccessible").await;
    check(owner, "SELECT seqtypid='bigint'::regtype AND NOT seqcycle AND seqincrement=1 FROM pg_sequence WHERE seqrelid='rmail.smtp_sender_policy_version_seq'::regclass", "sender policy sequence must be private noncycling bigint").await;
    check(owner, "SELECT NOT has_sequence_privilege('rmail_app','rmail.smtp_sender_policy_version_seq','USAGE,SELECT,UPDATE') AND NOT has_sequence_privilege('rmail_dovecot','rmail.smtp_sender_policy_version_seq','USAGE,SELECT,UPDATE') AND (SELECT count(*)=1 AND bool_and(NOT has_function_privilege('rmail_app',tgfoid,'EXECUTE') AND NOT has_function_privilege('rmail_dovecot',tgfoid,'EXECUTE')) FROM pg_trigger WHERE tgrelid='rmail.smtp_sender_policy'::regclass AND NOT tgisinternal)", "service roles must not manipulate policy versions or call its trigger function").await;
    let mut app = connect("RMAIL_TEST_APP_URL").await;
    let mut dovecot = connect("RMAIL_TEST_DOVECOT_URL").await;
    denied(&mut app, "SELECT * FROM rmail.smtp_sender_policy").await;
    denied(
        &mut app,
        "SELECT nextval('rmail.smtp_sender_policy_version_seq')",
    )
    .await;
    denied(
        &mut app,
        "UPDATE rmail.smtp_sender_policy SET enabled=false",
    )
    .await;
    denied(
        &mut dovecot,
        "SELECT * FROM rmail.smtp_sender_policy_settings",
    )
    .await;
    denied(&mut dovecot, "SELECT * FROM rmail.identity_sender_aliases").await;
    denied(
        &mut dovecot,
        "SELECT nextval('rmail.smtp_sender_policy_version_seq')",
    )
    .await;

    execute(owner, "BEGIN; CREATE TABLE rmail.policy_probe_users AS SELECT * FROM rmail.identity_users; UPDATE rmail.identity_users SET disabled=false,strict_from_disabled=false WHERE address='a@example.invalid'; UPDATE rmail.identity_users SET disabled=true,redirect_only=true,redirect_to_legacy=' first@example.invalid,a@example.invalid,last@example.invalid ' WHERE address='z@example.invalid'; UPDATE rmail.identity_users SET redirect_to_legacy='other@example.invalid' WHERE address='m@example.invalid'; COMMIT").await;
    sqlx::query("UPDATE rmail.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(HASH)
        .execute(&mut *owner)
        .await
        .expect("synthetic policy main password");
    let url = std::env::var("RMAIL_TEST_APP_URL").expect("isolated sender policy app URL");
    let auth = SmtpAuthenticator::new(&url, SmtpAuthPolicy::default())
        .expect("synthetic sender policy authenticator");
    let proof = grant(&auth).await;
    let unset = context(&auth, &proof, None).await;
    assert!(
        unset.settings().is_none(),
        "absent policy must remain distinct from an invented enabled/profile default"
    );
    assert!(
        unset.alias_address().is_none() && unset.alias_redirect().is_none(),
        "no candidate means no alias lookup result"
    );
    assert_eq!(unset.account().address(), ADDRESS);
    // ALIAS is a disabled forward-only row: since migration 36 a disabled
    // alias grants no send-as, so the exact lookup finds nothing.
    let exact = context(&auth, &proof, Some(ALIAS)).await;
    assert!(exact.settings().is_none());
    assert!(
        exact.alias_address().is_none() && exact.alias_redirect().is_none(),
        "a disabled alias must not grant send-as"
    );
    let different_case = context(&auth, &proof, Some("Z@example.invalid")).await;
    assert!(
        different_case.alias_address().is_none(),
        "candidate identity must stay exact, not case-folded"
    );
    let missing = context(&auth, &proof, Some("missing@example.invalid")).await;
    assert!(missing.alias_address().is_none() && missing.alias_redirect().is_none());
    // m@ has redirect_only unknown (NULL): only rows marked forward-only grant
    // send-as (migration 36), and no other alias row is substituted for it.
    let other = context(&auth, &proof, Some("m@example.invalid")).await;
    assert!(
        other.alias_address().is_none() && other.alias_redirect().is_none(),
        "only enabled forward-only rows grant send-as; nothing is substituted"
    );
    let active: i64 = sqlx::query_scalar("SELECT count(*) FROM rmail.identity_sender_aliases WHERE generation_id=$1 AND address='z@example.invalid'")
        .bind(generation).fetch_one(&mut app).await.expect("active disabled alias candidate");
    assert_eq!(
        active, 0,
        "send-as aliases are enabled forward-only rows; a disabled alias grants nothing"
    );

    execute(owner, "INSERT INTO rmail.smtp_sender_policy(singleton,enabled,alias_profile,address_profile,source_key,policy_version) VALUES(true,true,'LegacySqliteLikeV1','HarakaJavascriptV1','synthetic-policy',-1)").await;
    let mut old = version(owner).await;
    assert!(
        old > 0,
        "INSERT must replace the supplied invalid policy token"
    );
    let configured = context(&auth, &proof, Some(ALIAS)).await;
    let settings = configured
        .settings()
        .expect("explicit policy should be visible");
    assert!(settings.enabled());
    assert_eq!(settings.alias_profile(), MatchProfile::LegacySqliteLike);
    assert_eq!(settings.address_profile(), "HarakaJavascriptV1");
    assert_eq!(settings.source_key(), "synthetic-policy");
    assert_eq!(settings.version(), old);
    execute(
        owner,
        "UPDATE rmail.smtp_sender_policy SET enabled=enabled,policy_version=NULL",
    )
    .await;
    assert_eq!(
        version(owner).await,
        old,
        "no-op or spoofed token must preserve its incarnation"
    );
    execute(
        owner,
        "UPDATE rmail.smtp_sender_policy SET enabled=false,policy_version=1",
    )
    .await;
    old = fresh_version(owner, old).await;
    assert!(
        !context(&auth, &proof, None)
            .await
            .settings()
            .unwrap()
            .enabled(),
        "policy changes must be visible without new AUTH"
    );
    execute(owner, "UPDATE rmail.smtp_sender_policy SET enabled=true").await;
    old = fresh_version(owner, old).await;
    execute(
        owner,
        "UPDATE rmail.smtp_sender_policy SET alias_profile='LiteralListV1'",
    )
    .await;
    old = fresh_version(owner, old).await;
    assert_eq!(
        context(&auth, &proof, Some(ALIAS))
            .await
            .settings()
            .unwrap()
            .alias_profile(),
        MatchProfile::Literal
    );
    execute(
        owner,
        "UPDATE rmail.smtp_sender_policy SET alias_profile='LegacySqliteLikeV1'",
    )
    .await;
    old = fresh_version(owner, old).await;
    execute(
        owner,
        "UPDATE rmail.smtp_sender_policy SET source_key='synthetic-policy-updated'",
    )
    .await;
    old = fresh_version(owner, old).await;
    assert_eq!(
        context(&auth, &proof, None)
            .await
            .settings()
            .unwrap()
            .source_key(),
        "synthetic-policy-updated"
    );
    execute(owner, "DELETE FROM rmail.smtp_sender_policy; INSERT INTO rmail.smtp_sender_policy(singleton,enabled,alias_profile,address_profile,source_key,policy_version) VALUES(true,true,'LegacySqliteLikeV1','HarakaJavascriptV1','synthetic-policy',1)").await;
    old = fresh_version(owner, old).await;
    assert_eq!(
        context(&auth, &proof, None)
            .await
            .settings()
            .unwrap()
            .version(),
        old
    );

    execute(owner, "UPDATE rmail.identity_users SET strict_from_disabled=true,redirect_to_legacy=NULL WHERE address='a@example.invalid'; UPDATE rmail.identity_users SET disabled=false,redirect_to_legacy=NULL WHERE address='z@example.invalid'").await;
    let changed = context(&auth, &proof, Some(ALIAS)).await;
    assert_eq!(changed.account().strict_from_disabled(), Some(true));
    assert_eq!(changed.alias_address(), Some(ALIAS));
    assert!(
        changed.alias_redirect().is_none(),
        "NULL raw list is distinct from absent alias row"
    );
    execute(owner, "UPDATE rmail.identity_users SET redirect_to_legacy=repeat('x',65536) WHERE address='z@example.invalid'").await;
    assert_eq!(
        context(&auth, &proof, Some(ALIAS))
            .await
            .alias_redirect()
            .map(str::len),
        Some(65_536)
    );
    execute(owner, "UPDATE rmail.identity_users SET redirect_to_legacy=repeat('x',65537) WHERE address='z@example.invalid'").await;
    assert!(
        matches!(
            auth.read_sender_policy_context(&proof, Some(ALIAS)).await,
            Err(SmtpAuthError::LimitExceeded)
        ),
        "oversize raw redirect must be an error, not missing membership"
    );
    context(&auth, &proof, None).await; // Unselected rows must not cause field errors.
    execute(owner, "UPDATE rmail.identity_users SET redirect_to_legacy='a@example.invalid' WHERE address='z@example.invalid'").await;
    let overlong = "x".repeat(321);
    for invalid in [
        "",
        "a\r@example.invalid",
        "a\0@example.invalid",
        overlong.as_str(),
    ] {
        assert!(
            matches!(
                auth.read_sender_policy_context(&proof, Some(invalid)).await,
                Err(SmtpAuthError::InvalidInput)
            ),
            "invalid candidate must not become an alias policy read"
        );
    }
    let independent = SmtpAuthenticator::new(&url, SmtpAuthPolicy::default())
        .expect("independent sender policy authenticator");
    assert!(
        independent
            .read_sender_policy_context(&proof, None)
            .await
            .expect("foreign policy grant check")
            .is_none()
    );
    context(&auth.clone(), &proof, Some(ALIAS)).await;

    for view in [
        "rmail.smtp_sender_policy_settings",
        "rmail.identity_sender_aliases",
    ] {
        let revoke = format!("REVOKE SELECT ON {view} FROM rmail_app");
        sqlx::raw_sql(sqlx::AssertSqlSafe(revoke))
            .execute(&mut *owner)
            .await
            .expect("synthetic policy view revoke");
        let unavailable = auth.read_sender_policy_context(&proof, Some(ALIAS)).await;
        let restore = format!("GRANT SELECT ON {view} TO rmail_app");
        sqlx::raw_sql(sqlx::AssertSqlSafe(restore))
            .execute(&mut *owner)
            .await
            .expect("synthetic policy view restore");
        assert!(
            matches!(unavailable, Err(SmtpAuthError::Unavailable)),
            "policy read failure must not expose context"
        );
    }
    context(&auth, &proof, Some(ALIAS)).await;
    execute(owner, "UPDATE rmail.identity_users SET password='synthetic-policy-password-revoked' WHERE address='a@example.invalid'").await;
    assert!(
        auth.read_sender_policy_context(&proof, Some(ALIAS))
            .await
            .expect("revoked policy grant check")
            .is_none(),
        "revoked credential must hide every policy field"
    );

    // Restore every legacy user row. Triggers intentionally allocate new tokens.
    execute(owner, "BEGIN; DELETE FROM rmail.smtp_sender_policy; DELETE FROM rmail.identity_users; INSERT INTO rmail.identity_users SELECT * FROM rmail.policy_probe_users; DROP TABLE rmail.policy_probe_users; COMMIT").await;
}
