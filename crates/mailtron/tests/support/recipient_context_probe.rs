//! Actual disposable PostgreSQL recipient schema contract; not a relay grant.
use mailtron::smtp_auth::{SmtpAuthPolicy, SmtpAuthenticator};
use sqlx::PgConnection;

// Dynamic SQL below contains only test-owned identifiers/assignments. Neither
// production/user input nor credential values are interpolated into SQL.
async fn execute(db: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(db)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "recipient fixture write failed, SQLSTATE {:?}",
                error.as_database_error().and_then(|e| e.code())
            )
        });
}

async fn check(db: &mut PgConnection, sql: &str, message: &str) {
    let matches: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_one(db)
        .await
        .expect("recipient metadata query");
    assert!(matches, "{message}");
}

async fn denied(db: &mut PgConnection, sql: &str) {
    let result = sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(db).await;
    let state = result
        .as_ref()
        .err()
        .and_then(|error| error.as_database_error())
        .and_then(|error| error.code());
    assert!(
        matches!(result,
        Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501")),
        "recipient private object ACL refusal must be42501; actualSQLSTATE={state:?}"
    );
}

async fn nonupdatable_delete(db: &mut PgConnection, sql: &str) {
    // PostgreSQL rejects these two join views during rewrite, before checking
    // DELETE ACLs. Independent catalogue assertions still require NO writer
    // rights;55000 alone would not establish that privilege boundary.
    let result = sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(db).await;
    let state = result
        .as_ref()
        .err()
        .and_then(|error| error.as_database_error())
        .and_then(|error| error.code());
    assert!(
        matches!(result, Err(sqlx::Error::Database(ref error)) if error.code().as_deref()==Some("55000")),
        "nonupdatable recipient join view must reject DELETE with55000; actualSQLSTATE={state:?}"
    );
}

async fn route_version(db: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT routing_version FROM mailtron.smtp_recipient_routing_state")
        .fetch_one(db)
        .await
        .expect("recipient routing token")
}

async fn policy_version(db: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT policy_version FROM mailtron.smtp_recipient_policy_settings")
        .fetch_one(db)
        .await
        .expect("recipient policy token")
}

pub async fn run(owner: &mut PgConnection, app: &mut PgConnection, dovecot: &mut PgConnection) {
    check(
        owner,
        "SELECT NOT has_database_privilege(current_user,current_database(),'TEMP')",
        "disposable migrator must keep its restricted no-TEMP database privileges",
    )
    .await;
    // Requires the actual migration10 relation; the registry RED is recorded
    // separately and is not evidence of an executed PostgreSQL failure.
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailtron.smtp_recipient_policy_settings")
            .fetch_one(&mut *owner)
            .await
            .expect("recipient policy view must exist after migration10");
    assert_eq!(count, 0, "migration must not invent recipient/relay policy");
    check(owner, "SELECT count(*)=4 AND bool_and(coalesce(reloptions @> ARRAY['security_barrier=true'],false)) FROM pg_class WHERE oid IN ('mailtron.smtp_recipient_policy_settings'::regclass,'mailtron.smtp_recipient_routing_state'::regclass,'mailtron.identity_recipient_domains'::regclass,'mailtron.identity_recipient_users'::regclass)", "four recipient views require security barriers").await;
    for (view, columns) in [
        (
            "smtp_recipient_policy_settings",
            "enabled,profile,source_key,authenticated_relay,policy_version",
        ),
        ("smtp_recipient_routing_state", "routing_version"),
        (
            "identity_recipient_domains",
            "generation_id,name,disabled,forward,forward_domain,force_route,force_route_host,domain_bin,domain_bin_address,outbound_ip,outbound_ehlo,source_table_ordinal,source_row_ordinal",
        ),
        (
            "identity_recipient_users",
            "generation_id,address,username,domain_name,disabled,redirect_only,redirect_to_legacy,discard,internal_only,source_table_ordinal,source_row_ordinal",
        ),
    ] {
        let actual: String = sqlx::query_scalar("SELECT string_agg(attname::text,',' ORDER BY attnum) FROM pg_attribute WHERE attrelid=$1::regclass AND attnum>0 AND NOT attisdropped")
            .bind(format!("mailtron.{view}")).fetch_one(&mut *owner).await.expect("recipient column list");
        assert_eq!(actual, columns, "recipient view exposes unexpected columns");
        check(owner, &format!("SELECT has_table_privilege('mailtron_app','mailtron.{view}','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron.{view}','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_table_privilege('mailtron_dovecot','mailtron.{view}','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"), "recipient views must be app read-only").await;
        denied(dovecot, &format!("SELECT * FROM mailtron.{view}")).await;
        if matches!(
            view,
            "identity_recipient_domains" | "identity_recipient_users"
        ) {
            check(
                owner,
                &format!("SELECT pg_relation_is_updatable('mailtron.{view}'::regclass,false)=0"),
                "recipient join view must be structurally nonupdatable",
            )
            .await;
            nonupdatable_delete(app, &format!("DELETE FROM mailtron.{view}")).await;
        } else {
            denied(app, &format!("DELETE FROM mailtron.{view}")).await;
        }
    }
    for role in [&mut *app, &mut *dovecot] {
        for table in [
            "smtp_recipient_policy",
            "smtp_recipient_routing",
            "identity_users",
            "identity_domains",
        ] {
            denied(role, &format!("SELECT * FROM mailtron.{table}")).await;
            denied(role, &format!("DELETE FROM mailtron.{table}")).await;
        }
        for sequence in [
            "smtp_recipient_policy_version_seq",
            "smtp_recipient_routing_version_seq",
        ] {
            denied(role, &format!("SELECT nextval('mailtron.{sequence}')")).await;
        }
        for function in [
            "smtp_recipient_policy_version",
            "smtp_recipient_routing_version",
            "identity_recipient_domains_changed",
            "identity_recipient_users_changed",
            "smtp_recipient_routing_truncated",
        ] {
            denied(role, &format!("SELECT mailtron.{function}()")).await;
        }
    }
    check(owner, "SELECT count(*)=2 AND bool_and(seqtypid='bigint'::regtype AND NOT seqcycle AND seqincrement=1 AND seqmin=1) FROM pg_sequence WHERE seqrelid IN ('mailtron.smtp_recipient_policy_version_seq'::regclass,'mailtron.smtp_recipient_routing_version_seq'::regclass)", "recipient sequences require noncycling bigint tokens").await;
    check(owner, "SELECT count(*)=4 AND bool_and(NOT has_sequence_privilege(r.role_name,s.sequence_name,'USAGE,SELECT,UPDATE')) FROM (VALUES('mailtron_app'),('mailtron_dovecot')) AS r(role_name) CROSS JOIN (VALUES('mailtron.smtp_recipient_policy_version_seq'),('mailtron.smtp_recipient_routing_version_seq')) AS s(sequence_name)", "service roles must have no recipient sequence authority").await;
    check(owner, "SELECT count(*)=4 AND bool_and(NOT has_table_privilege(r.role_name,t.table_name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')) FROM (VALUES('mailtron_app'),('mailtron_dovecot')) AS r(role_name) CROSS JOIN (VALUES('mailtron.smtp_recipient_policy'),('mailtron.smtp_recipient_routing')) AS t(table_name)", "service roles must have no private recipient table authority").await;
    check(owner, "SELECT count(*)=5 AND bool_and(NOT prosecdef AND proconfig=ARRAY['search_path=pg_catalog']::text[] AND NOT has_function_privilege('mailtron_app',oid,'EXECUTE') AND NOT has_function_privilege('mailtron_dovecot',oid,'EXECUTE')) FROM pg_proc WHERE pronamespace='mailtron'::regnamespace AND proname IN ('smtp_recipient_policy_version','smtp_recipient_routing_version','identity_recipient_domains_changed','identity_recipient_users_changed','smtp_recipient_routing_truncated')", "recipient functions must be private invokers with fixed search_path").await;
    assert!(
        route_version(app).await > 0,
        "initial routing epoch must exist"
    );
    visibility_and_tokens(owner).await;
    auth_survives_routing_change(owner).await;
}

async fn visibility_and_tokens(owner: &mut PgConnection) {
    execute(owner, "BEGIN").await;
    check(owner, "SELECT (SELECT count(*) FROM mailtron.identity_recipient_users)=(SELECT count(*) FROM mailtron.identity_users u JOIN mailtron.identity_activation a ON a.generation_id=u.generation_id) AND (SELECT count(*) FROM mailtron.identity_recipient_domains)=(SELECT count(*) FROM mailtron.identity_domains d JOIN mailtron.identity_activation a ON a.generation_id=d.generation_id)", "recipient views must preserve all active flags/rows").await;
    execute(owner, "SAVEPOINT visible; UPDATE mailtron.identity_users SET disabled=NULL,redirect_only=NULL,redirect_to_legacy=NULL,discard=NULL,internal_only=NULL; UPDATE mailtron.identity_domains SET disabled=NULL,forward=NULL,force_route=NULL,domain_bin=NULL,forward_domain=NULL,force_route_host=NULL,domain_bin_address=NULL,outbound_ip=NULL,outbound_ehlo=NULL").await;
    check(owner, "SELECT (SELECT count(*)>0 AND bool_and(disabled IS NULL AND redirect_only IS NULL AND redirect_to_legacy IS NULL AND discard IS NULL AND internal_only IS NULL) FROM mailtron.identity_recipient_users) AND (SELECT count(*)>0 AND bool_and(disabled IS NULL AND forward IS NULL AND force_route IS NULL AND domain_bin IS NULL AND forward_domain IS NULL AND force_route_host IS NULL AND domain_bin_address IS NULL AND outbound_ip IS NULL AND outbound_ehlo IS NULL) FROM mailtron.identity_recipient_domains)", "recipient views must preserve nullable raw fields without disabled filtering").await;
    execute(
        owner,
        "UPDATE mailtron.identity_activation SET generation_id=NULL",
    )
    .await;
    check(owner, "SELECT NOT EXISTS(SELECT 1 FROM mailtron.identity_recipient_users) AND NOT EXISTS(SELECT 1 FROM mailtron.identity_recipient_domains)", "inactive recipient rows must not be exposed").await;
    execute(
        owner,
        "ROLLBACK TO visible; UPDATE mailtron.identity_generations SET status='staged'",
    )
    .await;
    check(owner, "SELECT NOT EXISTS(SELECT 1 FROM mailtron.identity_recipient_users) AND NOT EXISTS(SELECT 1 FROM mailtron.identity_recipient_domains)", "staged recipient rows must not be exposed").await;
    execute(owner, "ROLLBACK TO visible").await;
    let before = route_version(owner).await;
    execute(owner, "UPDATE mailtron.identity_users SET disabled=disabled,redirect_to_legacy=redirect_to_legacy,name='recipient display metadata'; UPDATE mailtron.identity_domains SET forward=forward,disabled=disabled,reference_id='recipient domain metadata'").await;
    assert_eq!(
        route_version(owner).await,
        before,
        "no-op and nonrouting metadata must preserve routing epoch"
    );
    for assignment in [
        "disabled=NOT coalesce(disabled,false)",
        "forward=NOT coalesce(forward,false)",
        "force_route=NOT coalesce(force_route,false)",
        "domain_bin=NOT coalesce(domain_bin,false)",
        "forward_domain=coalesce(forward_domain,'')||'.recipient-probe'",
        "force_route_host=coalesce(force_route_host,'')||'.recipient-probe'",
        "domain_bin_address=coalesce(domain_bin_address,'')||'.recipient-probe'",
        "outbound_ip=coalesce(outbound_ip,'')||'.recipient-probe'",
        "outbound_ehlo=coalesce(outbound_ehlo,'')||'.recipient-probe'",
        "name=name||'.recipient-probe'",
    ] {
        execute(owner, "SAVEPOINT domain_change").await;
        let before = route_version(owner).await;
        execute(
            owner,
            &format!("UPDATE mailtron.identity_domains SET {assignment}"),
        )
        .await;
        assert!(
            route_version(owner).await > before,
            "domain routing mutation failed to invalidate epoch: {assignment}"
        );
        execute(owner, "ROLLBACK TO domain_change; RELEASE domain_change").await;
    }
    for assignment in [
        "disabled=NOT coalesce(disabled,false)",
        "redirect_only=NOT coalesce(redirect_only,false)",
        "discard=NOT coalesce(discard,false)",
        "internal_only=NOT coalesce(internal_only,false)",
        "redirect_to_legacy=coalesce(redirect_to_legacy,'')||'.recipient-probe'",
        "domain_name=coalesce(domain_name,'')||'.recipient-probe'",
        "address=address||'.recipient-probe'",
        "username=username||'.recipient-probe'",
    ] {
        execute(owner, "SAVEPOINT user_change").await;
        let before = route_version(owner).await;
        execute(
            owner,
            &format!("UPDATE mailtron.identity_users SET {assignment}"),
        )
        .await;
        assert!(
            route_version(owner).await > before,
            "user routing mutation failed to invalidate epoch: {assignment}"
        );
        execute(owner, "ROLLBACK TO user_change; RELEASE user_change").await;
    }
    let before = route_version(owner).await;
    execute(owner, "CREATE TABLE mailtron.recipient_route_aba AS SELECT generation_id,address,redirect_to_legacy FROM mailtron.identity_users; UPDATE mailtron.identity_users SET redirect_to_legacy='recipient-aba@remote.invalid'").await;
    let middle = route_version(owner).await;
    execute(owner, "UPDATE mailtron.identity_users u SET redirect_to_legacy=p.redirect_to_legacy FROM mailtron.recipient_route_aba p WHERE u.generation_id=p.generation_id AND u.address=p.address").await;
    let restored = route_version(owner).await;
    assert!(
        middle > before && restored > middle,
        "routing A-B-A must allocate a fresh token"
    );
    execute(owner, "ROLLBACK TO visible; UPDATE mailtron.identity_users SET redirect_to_legacy='recipient-aba-2@remote.invalid'").await;
    assert!(
        route_version(owner).await > restored,
        "routing token must not recycle across rollback"
    );
    for table in ["identity_domains", "identity_users"] {
        execute(owner, "SAVEPOINT reincarnation").await;
        execute(
            owner,
            &format!(
                "CREATE TABLE mailtron.recipient_reincarnation AS SELECT * FROM mailtron.{table}"
            ),
        )
        .await;
        let before = route_version(owner).await;
        execute(owner, &format!("DELETE FROM mailtron.{table}")).await;
        let deleted = route_version(owner).await;
        assert!(deleted > before, "recipient DELETE must invalidate epoch");
        execute(
            owner,
            &format!("INSERT INTO mailtron.{table} SELECT * FROM mailtron.recipient_reincarnation"),
        )
        .await;
        assert!(
            route_version(owner).await > deleted,
            "recipient INSERT must invalidate epoch"
        );
        execute(owner, &format!("TRUNCATE mailtron.{table}")).await;
        let truncated = route_version(owner).await;
        execute(owner, &format!("TRUNCATE mailtron.{table}")).await;
        assert!(
            route_version(owner).await > truncated,
            "even empty TRUNCATE must invalidate epoch"
        );
        execute(owner, "ROLLBACK TO reincarnation; RELEASE reincarnation").await;
    }
    let before = route_version(owner).await;
    execute(
        owner,
        "UPDATE mailtron.smtp_recipient_routing SET routing_version=1",
    )
    .await;
    assert!(
        route_version(owner).await > before,
        "private epoch write must not reset token"
    );
    let before = route_version(owner).await;
    execute(owner, "DELETE FROM mailtron.smtp_recipient_routing; INSERT INTO mailtron.smtp_recipient_routing(singleton,routing_version) VALUES(true,1)").await;
    assert!(
        route_version(owner).await > before,
        "epoch delete/reinsert must not reset token"
    );
    for sql in [
        "UPDATE mailtron.identity_domains SET forward=NOT coalesce(forward,false)",
        "UPDATE mailtron.identity_users SET redirect_only=NOT coalesce(redirect_only,false)",
        "TRUNCATE mailtron.identity_domains",
        "TRUNCATE mailtron.identity_users",
    ] {
        execute(
            owner,
            "SAVEPOINT missing_epoch; DELETE FROM mailtron.smtp_recipient_routing",
        )
        .await;
        assert!(
            matches!(sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut *owner).await,
            Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("55000")),
            "routing mutation must fail if private epoch row is missing"
        );
        execute(owner, "ROLLBACK TO missing_epoch; RELEASE missing_epoch").await;
    }
    policy_tokens(owner).await;
    execute(owner, "ROLLBACK").await;
}

async fn policy_tokens(owner: &mut PgConnection) {
    const INSERT: &str = "INSERT INTO mailtron.smtp_recipient_policy(singleton,enabled,profile,source_key,authenticated_relay,policy_version) VALUES(true,true,'LegacyRecipientV1','synthetic-recipient-policy',false,1)";
    execute(owner, INSERT).await;
    let initial = policy_version(owner).await;
    assert!(initial > 0);
    execute(owner, "UPDATE mailtron.smtp_recipient_policy SET policy_version=NULL,enabled=enabled,authenticated_relay=authenticated_relay").await;
    assert_eq!(
        policy_version(owner).await,
        initial,
        "policy token tamper/no-op must preserve current version"
    );
    for sql in [
        "UPDATE mailtron.smtp_recipient_policy SET authenticated_relay=true",
        "UPDATE mailtron.smtp_recipient_policy SET authenticated_relay=false",
        "UPDATE mailtron.smtp_recipient_policy SET enabled=false",
        "UPDATE mailtron.smtp_recipient_policy SET enabled=true",
        "UPDATE mailtron.smtp_recipient_policy SET source_key='changed-policy-source'",
        "UPDATE mailtron.smtp_recipient_policy SET source_key='synthetic-recipient-policy'",
    ] {
        let before = policy_version(owner).await;
        execute(owner, sql).await;
        assert!(
            policy_version(owner).await > before,
            "effective policy change/ABA must allocate fresh token"
        );
    }
    let before = policy_version(owner).await;
    execute(owner, "DELETE FROM mailtron.smtp_recipient_policy").await;
    check(
        owner,
        "SELECT NOT EXISTS(SELECT 1 FROM mailtron.smtp_recipient_policy_settings)",
        "deleted policy must be absent, not defaulted",
    )
    .await;
    execute(owner, INSERT).await;
    assert!(
        policy_version(owner).await > before,
        "policy reincarnation must allocate fresh token"
    );
    let before = policy_version(owner).await;
    execute(owner, "TRUNCATE mailtron.smtp_recipient_policy").await;
    check(
        owner,
        "SELECT NOT EXISTS(SELECT 1 FROM mailtron.smtp_recipient_policy_settings)",
        "truncated policy must be absent",
    )
    .await;
    execute(owner, INSERT).await;
    assert!(
        policy_version(owner).await > before,
        "policy truncate/reinsert must allocate fresh token"
    );
}

async fn auth_survives_routing_change(owner: &mut PgConnection) {
    const HASH: &str = "$6$MailtronTest$CDf1EsS1JQHCMCbqPlUbCYMDvVHvCbIo02hJ7CCAeX10fLrxtIekp8Q65jIo2hNeOYHzMcjUDELXa1.Dwn8s60";
    execute(owner, "BEGIN; CREATE TABLE mailtron.recipient_auth_probe AS SELECT generation_id,address,password,disabled,redirect_to_legacy FROM mailtron.identity_users WHERE address='a@example.invalid'; UPDATE mailtron.identity_users SET disabled=false WHERE address='a@example.invalid'").await;
    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(HASH)
        .execute(&mut *owner)
        .await
        .expect("synthetic recipient credential setup");
    execute(owner, "COMMIT").await;
    let auth = SmtpAuthenticator::new(
        &std::env::var("MAILTRON_TEST_APP_URL").expect("isolated recipient URL"),
        SmtpAuthPolicy::default(),
    )
    .expect("recipient auth backend");
    let grant = auth
        .authenticate_grant("a@example.invalid", b"Mailtron-synthetic-login-42")
        .await
        .expect("recipient synthetic password check")
        .expect("recipient synthetic grant");
    let before = route_version(owner).await;
    execute(owner, "UPDATE mailtron.identity_users SET redirect_to_legacy=coalesce(redirect_to_legacy,'')||',recipient-auth-probe@remote.invalid' WHERE address='a@example.invalid'").await;
    assert!(
        route_version(owner).await > before,
        "actual committed routing edit must invalidate route observation"
    );
    assert!(
        auth.revalidate(&grant)
            .await
            .expect("recipient grant revalidation"),
        "routing-only edit must preserve independent AUTH grant"
    );
    execute(owner, "BEGIN; UPDATE mailtron.identity_users u SET password=p.password,disabled=p.disabled,redirect_to_legacy=p.redirect_to_legacy FROM mailtron.recipient_auth_probe p WHERE u.generation_id=p.generation_id AND u.address=p.address; DROP TABLE mailtron.recipient_auth_probe; COMMIT").await;
}
