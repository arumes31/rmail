//! Real M13 SQL capabilities and atomic bookkeeping, not SMTP authorization.
//! Each run requires its own fresh disposable PostgreSQL database and roles.
use sqlx::{
    ConnectOptions, Connection, PgConnection, Postgres, Transaction, postgres::PgConnectOptions,
};
use std::time::Duration;
use tokio::time::timeout;

const AUTHORITY: i64 = 0x4d54_524f_4e41_5554;
const WAIT: Duration = Duration::from_secs(5);

async fn connect(name: &str) -> PgConnection {
    let url = std::env::var(name)
        .unwrap_or_else(|_| panic!("isolated Submission store fixture missing {name}"));
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated store configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(WAIT, PgConnection::connect_with(&options))
        .await
        .expect("isolated store connection timeout")
        .unwrap_or_else(|_| panic!("isolated store connection failed"))
}

fn refused<T>(result: Result<T, sqlx::Error>, code: &str) {
    let error = match result {
        Ok(_) => panic!("forbidden Submission bookkeeping succeeded"),
        Err(error) => error,
    };
    assert_eq!(
        error
            .as_database_error()
            .expect("actual PostgreSQL refusal")
            .code()
            .as_deref(),
        Some(code)
    );
}

#[derive(Clone, Copy)]
enum Guard {
    None,
    Shared,
    Wrong,
    Exclusive,
}

async fn begin(db: &mut PgConnection, guard: Guard, repeatable: bool) -> Transaction<'_, Postgres> {
    let mut transaction = if repeatable {
        db.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ").await
    } else {
        db.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await
    }
    .expect("isolated bookkeeping transaction");
    match guard {
        Guard::None => {}
        Guard::Shared => {
            sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock_shared($1)")
                .bind(AUTHORITY)
                .execute(&mut *transaction)
                .await
                .unwrap();
        }
        Guard::Wrong | Guard::Exclusive => {
            let key = if matches!(guard, Guard::Wrong) {
                AUTHORITY + 1
            } else {
                AUTHORITY
            };
            sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
                .bind(key)
                .execute(&mut *transaction)
                .await
                .unwrap();
        }
    }
    transaction
}

async fn hit(
    db: &mut PgConnection,
    key: Option<&str>,
    version: Option<i64>,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT rmail.smtp_submission_guard_hit($1,$2)")
        .bind(key)
        .bind(version)
        .execute(db)
        .await
        .map(|_| ())
}

async fn hit_committed(app: &mut PgConnection, key: &str, version: i64) -> Result<(), sqlx::Error> {
    let mut transaction = begin(app, Guard::Exclusive, false).await;
    let result = hit(&mut transaction, Some(key), Some(version)).await;
    if result.is_ok() {
        transaction.commit().await?;
    } else {
        transaction
            .rollback()
            .await
            .expect("rollback rejected guard hit");
    }
    result
}

async fn effect(
    db: &mut PgConnection,
    version: i64,
    target: &str,
    subject: &str,
    block: bool,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT rmail.smtp_submission_limit_effect($1,'*',$2,$3,$4,NULL,'store contract',true,true,$5)")
        .bind(version).bind(target).bind(subject).bind(block).bind(subject == "box")
        .fetch_one(db).await
}

async fn effect_committed(
    app: &mut PgConnection,
    version: i64,
    target: &str,
    subject: &str,
    block: bool,
) -> Result<bool, sqlx::Error> {
    let mut transaction = begin(app, Guard::Exclusive, false).await;
    let result = effect(&mut transaction, version, target, subject, block).await;
    if result.is_ok() {
        transaction.commit().await?;
    } else {
        transaction
            .rollback()
            .await
            .expect("rollback rejected limit effect");
    }
    result
}

async fn notice_claim(
    app: &mut PgConnection,
    guard: Guard,
    version: i64,
    scope: &str,
) -> Result<Option<String>, sqlx::Error> {
    let mut transaction = begin(app, guard, false).await;
    let resets = sqlx::query_scalar("SELECT rmail.smtp_submission_limit_notice_claim($1,$2)")
        .bind(version)
        .bind(scope)
        .fetch_one(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(resets)
}

async fn configure(owner: &mut PgConnection, enabled: bool, caps: (i64, i64, i64)) -> i64 {
    let mut transaction = begin(owner, Guard::Exclusive, false).await;
    let version = sqlx::query_scalar("UPDATE rmail.smtp_submission_limits_profile SET enabled=$1,max_events=$2,max_state_rows=$3,max_payload_bytes=$4 WHERE singleton RETURNING policy_version")
        .bind(enabled).bind(caps.0).bind(caps.1).bind(caps.2)
        .fetch_one(&mut *transaction).await.unwrap();
    transaction.commit().await.unwrap();
    version
}

async fn seed_guard(owner: &mut PgConnection, key: &str, fields: serde_json::Value, expired: bool) {
    let mut transaction = begin(owner, Guard::Exclusive, false).await;
    sqlx::query("INSERT INTO rmail.smtp_submission_guards(guard_key,fields,expires_at) VALUES($1,$2::jsonb,CASE WHEN $3 THEN clock_timestamp()-interval '1 second' ELSE clock_timestamp()+interval '1 hour' END) ON CONFLICT(guard_key) DO UPDATE SET fields=EXCLUDED.fields,expires_at=EXCLUDED.expires_at")
        .bind(key).bind(fields.to_string()).bind(expired)
        .execute(&mut *transaction).await.unwrap();
    transaction.commit().await.unwrap();
}

async fn guard(owner: &mut PgConnection, key: &str) -> (serde_json::Value, Option<String>) {
    let (fields, expiry): (String, Option<String>) = sqlx::query_as(
        "SELECT fields::text,expires_at::text FROM rmail.smtp_submission_guards WHERE guard_key=$1",
    )
    .bind(key)
    .fetch_one(owner)
    .await
    .unwrap();
    (serde_json::from_str(&fields).unwrap(), expiry)
}

async fn snapshot(owner: &mut PgConnection) -> String {
    sqlx::query_scalar("SELECT jsonb_build_object('guards',(SELECT coalesce(jsonb_agg(to_jsonb(g) ORDER BY guard_key),'[]'::jsonb) FROM rmail.smtp_submission_guards g),'counters',(SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY counter_key),'[]'::jsonb) FROM rmail.smtp_submission_counters c),'notices',(SELECT coalesce(jsonb_agg(to_jsonb(n) ORDER BY notice_key),'[]'::jsonb) FROM rmail.smtp_submission_notices n),'events',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY id),'[]'::jsonb) FROM rmail.smtp_submission_limit_events e))::text")
        .fetch_one(owner).await.unwrap()
}

async fn events(owner: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM rmail.smtp_submission_limit_events")
        .fetch_one(owner)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and real M13 service roles"]
async fn submission_limits_store_postgres_contract() {
    // M12 intentionally requires quiescence; do not open the app before migrate.
    let url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("isolated migrator URL");
    rmail::migration::run(&url)
        .await
        .expect("actual store migrations");
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    // The first pg_timezone_names access can exceed the generic 5 s test budget
    // on a fresh cluster while PostgreSQL loads the timezone catalog.
    sqlx::query("SET statement_timeout='30000'")
        .execute(&mut owner)
        .await
        .expect("owner statement timeout");
    // Migration 47 seeds an enabled profile whose `*` rules the service's
    // box/domain lookups (same queries as check_scope) select for anyone.
    let enabled: bool = sqlx::query_scalar(
        "SELECT enabled FROM rmail.smtp_submission_limits_settings WHERE singleton",
    )
    .fetch_one(&mut owner)
    .await
    .expect("seeded profile");
    assert!(enabled);
    let (selector, limit, block, admin): (String, Option<i64>, bool, bool) = sqlx::query_as(
        "SELECT identifier,day_limit,block,notify_admin
         FROM rmail.smtp_submission_box_limits_settings
         WHERE identifier=$1 OR identifier=$2 OR identifier='*'
         ORDER BY CASE WHEN identifier=$1 THEN 0 WHEN identifier=$2 THEN 1 ELSE 2 END LIMIT 1",
    )
    .bind("anyone@example.test")
    .bind("*@example.test")
    .fetch_one(&mut owner)
    .await
    .expect("seeded box rule");
    assert_eq!(
        (selector.as_str(), limit, block, admin),
        ("*", Some(500), false, true)
    );
    let (selector, limit): (String, Option<i64>) = sqlx::query_as(
        "SELECT identifier,day_limit FROM rmail.smtp_submission_domain_limits_settings
         WHERE identifier=$1 OR identifier='*'
         ORDER BY CASE WHEN identifier=$1 THEN 0 ELSE 1 END LIMIT 1",
    )
    .bind("example.test")
    .fetch_one(&mut owner)
    .await
    .expect("seeded domain rule");
    assert_eq!((selector.as_str(), limit), ("*", Some(2000)));
    // This contract starts from no profile, not the seeded defaults.
    for sql in [
        "DELETE FROM rmail.smtp_submission_box_limits",
        "DELETE FROM rmail.smtp_submission_domain_limits",
        "DELETE FROM rmail.smtp_submission_limits_profile",
    ] {
        sqlx::query(sql)
            .execute(&mut owner)
            .await
            .expect("drop seeded limits");
    }
    let mut bootstrap = connect("RMAIL_TEST_BOOTSTRAP_URL").await;
    let mut app = connect("RMAIL_TEST_APP_URL").await;

    for table in [
        "smtp_submission_limits_profile",
        "smtp_submission_box_limits",
        "smtp_submission_domain_limits",
        "smtp_submission_guards",
        "smtp_submission_counters",
        "smtp_submission_notices",
        "smtp_submission_limit_events",
    ] {
        let name = format!("rmail.{table}");
        for role in ["rmail_app", "rmail_dovecot"] {
            let rights: bool = sqlx::query_scalar(
                "SELECT has_table_privilege($1,$2,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')",
            )
            .bind(role)
            .bind(&name)
            .fetch_one(&mut bootstrap)
            .await
            .unwrap();
            assert!(!rights, "raw table capability for {role} on {name}");
        }
    }
    for view in [
        "smtp_submission_limits_settings",
        "smtp_submission_box_limits_settings",
        "smtp_submission_domain_limits_settings",
        "smtp_submission_guards_state",
        "smtp_submission_counters_state",
        "smtp_submission_notices_state",
    ] {
        let name = format!("rmail.{view}");
        let (app_read, app_write, dovecot_read): (bool, bool, bool) = sqlx::query_as("SELECT has_table_privilege('rmail_app',$1,'SELECT'),has_table_privilege('rmail_app',$1,'INSERT,UPDATE,DELETE'),has_table_privilege('rmail_dovecot',$1,'SELECT')")
            .bind(&name).fetch_one(&mut bootstrap).await.unwrap();
        assert!(app_read);
        assert!(!app_write && !dovecot_read);
    }
    for sequence in [
        "rmail.smtp_submission_limits_version_seq",
        "rmail.smtp_submission_limit_events_id_seq",
    ] {
        let allowed: bool = sqlx::query_scalar(
            "SELECT has_sequence_privilege('rmail_app',$1,'USAGE,SELECT,UPDATE')",
        )
        .bind(sequence)
        .fetch_one(&mut bootstrap)
        .await
        .unwrap();
        assert!(!allowed);
    }
    for function in [
        "rmail.smtp_submission_guard_hit(text,bigint)",
        "rmail.smtp_submission_limit_effect(bigint,text,text,text,boolean,text,text,boolean,boolean,boolean)",
    ] {
        let (app_exec, dovecot_exec): (bool, bool) = sqlx::query_as("SELECT has_function_privilege('rmail_app',$1,'EXECUTE'),has_function_privilege('rmail_dovecot',$1,'EXECUTE')")
            .bind(function).fetch_one(&mut bootstrap).await.unwrap();
        assert!(app_exec && !dovecot_exec);
    }
    for helper in [
        "rmail.smtp_submission_limits_entry(bigint)",
        "rmail.smtp_submission_limits_budget(rmail.smtp_submission_limits_profile)",
        "rmail.smtp_submission_guard_fields_valid(jsonb)",
    ] {
        let allowed: bool =
            sqlx::query_scalar("SELECT has_function_privilege('rmail_app',$1,'EXECUTE')")
                .bind(helper)
                .fetch_one(&mut bootstrap)
                .await
                .unwrap();
        assert!(!allowed, "private helper exposed: {helper}");
    }
    refused(
        sqlx::query("SELECT * FROM rmail.smtp_submission_guards")
            .execute(&mut app)
            .await,
        "42501",
    );
    refused(sqlx::query("INSERT INTO rmail.smtp_submission_guards(guard_key,fields) VALUES('guard|forbidden','{}')").execute(&mut app).await, "42501");
    refused(
        sqlx::query("SELECT nextval('rmail.smtp_submission_limit_events_id_seq')")
            .execute(&mut app)
            .await,
        "42501",
    );

    // A correct lock does not invent a missing configured profile.
    refused(hit_committed(&mut app, "guard|missing", 1).await, "22023");
    let empty = snapshot(&mut owner).await;
    let mut setup = begin(&mut owner, Guard::Exclusive, false).await;
    let first: i64 = sqlx::query_scalar("INSERT INTO rmail.smtp_submission_limits_profile(singleton,enabled,profile,source_key,timezone,policy_version) VALUES(true,true,'RmailSubmissionLimitsV1','isolated-store-contract','UTC',1) RETURNING policy_version")
        .fetch_one(&mut *setup).await.unwrap();
    setup.commit().await.unwrap();

    for (mode, repeatable) in [
        (Guard::None, false),
        (Guard::Shared, false),
        (Guard::Wrong, false),
        (Guard::Exclusive, true),
    ] {
        let mut transaction = begin(&mut app, mode, repeatable).await;
        refused(
            hit(&mut transaction, Some("guard|invalid-entry"), Some(first)).await,
            "42501",
        );
        transaction.rollback().await.unwrap();
    }
    assert_eq!(snapshot(&mut owner).await, empty);
    let disabled = configure(&mut owner, false, (4096, 100000, 67108864)).await;
    refused(
        hit_committed(&mut app, "guard|disabled", disabled).await,
        "22023",
    );
    let mut version = configure(&mut owner, true, (4096, 100000, 67108864)).await;
    refused(hit_committed(&mut app, "guard|stale", first).await, "22023");
    for (key, supplied) in [(None, Some(version)), (Some("guard|null-version"), None)] {
        let mut transaction = begin(&mut app, Guard::Exclusive, false).await;
        refused(hit(&mut transaction, key, supplied).await, "22023");
        transaction.rollback().await.unwrap();
    }
    let mut transaction = begin(&mut app, Guard::Exclusive, false).await;
    refused(sqlx::query("SELECT rmail.smtp_submission_limit_effect($1,'*','null@example.invalid','box',NULL,NULL,'probe',false,false,false)")
        .bind(version).execute(&mut *transaction).await, "22023");
    transaction.rollback().await.unwrap();

    // Rule writes invalidate the actual profile; a nullable rule stays NULL.
    let previous = version;
    let mut setup = begin(&mut owner, Guard::Exclusive, false).await;
    sqlx::query("INSERT INTO rmail.smtp_submission_box_limits(identifier,day_limit,block,notify_admin,notify_domain_admin,notify_box) VALUES('*',NULL,false,false,false,false)")
        .execute(&mut *setup).await.unwrap();
    setup.commit().await.unwrap();
    version = sqlx::query_scalar(
        "SELECT policy_version FROM rmail.smtp_submission_limits_profile WHERE singleton",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(version > previous);
    let raw_limit: Option<i64> = sqlx::query_scalar(
        "SELECT day_limit FROM rmail.smtp_submission_box_limits_settings WHERE identifier='*'",
    )
    .fetch_one(&mut app)
    .await
    .unwrap();
    assert_eq!(raw_limit, None);
    refused(
        hit_committed(&mut app, "guard|old-rule-version", previous).await,
        "22023",
    );

    // Test data remains real DML in the actual schema; no mock table/function.
    let mut setup = begin(&mut owner, Guard::Exclusive, false).await;
    sqlx::query("INSERT INTO rmail.smtp_submission_counters(counter_key,raw_value,expires_at) VALUES('limit|raw|20261102',$1,clock_timestamp()+interval '45 days')")
        .bind(&b"  +7junk\x00"[..]).execute(&mut *setup).await.unwrap();
    setup.commit().await.unwrap();
    let raw_counter: (Vec<u8>, String) = sqlx::query_as("SELECT raw_value,expires_at::text FROM rmail.smtp_submission_counters_state WHERE counter_key='limit|raw|20261102'")
        .fetch_one(&mut app).await.unwrap();
    assert_eq!(raw_counter.0, b"  +7junk\x00");

    hit_committed(&mut app, "guard|new", version).await.unwrap();
    assert_eq!(
        guard(&mut owner, "guard|new").await,
        (serde_json::json!({"hits":"1"}), None)
    );
    seed_guard(
        &mut owner,
        "guard|active",
        serde_json::json!({"hits":"4","block":"false","other":"keep"}),
        false,
    )
    .await;
    let active_expiry = guard(&mut owner, "guard|active").await.1;
    hit_committed(&mut app, "guard|active", version)
        .await
        .unwrap();
    let (fields, expiry) = guard(&mut owner, "guard|active").await;
    assert_eq!(
        fields,
        serde_json::json!({"hits":"5","block":"false","other":"keep"})
    );
    assert_eq!(expiry, active_expiry);
    seed_guard(
        &mut owner,
        "guard|expired",
        serde_json::json!({"hits":"invalid","block":"true"}),
        true,
    )
    .await;
    hit_committed(&mut app, "guard|expired", version)
        .await
        .unwrap();
    assert_eq!(
        guard(&mut owner, "guard|expired").await,
        (serde_json::json!({"hits":"1"}), None)
    );
    for invalid in ["01", "+1", "-0", "1x", "9223372036854775807"] {
        seed_guard(
            &mut owner,
            "guard|integer",
            serde_json::json!({"hits":invalid}),
            false,
        )
        .await;
        let before = snapshot(&mut owner).await;
        refused(
            hit_committed(&mut app, "guard|integer", version).await,
            "22023",
        );
        assert_eq!(snapshot(&mut owner).await, before);
    }
    seed_guard(
        &mut owner,
        "guard|integer",
        serde_json::json!({"hits":"-9223372036854775808"}),
        false,
    )
    .await;
    hit_committed(&mut app, "guard|integer", version)
        .await
        .unwrap();
    assert_eq!(
        guard(&mut owner, "guard|integer").await.0["hits"],
        "-9223372036854775807"
    );
    let mut setup = begin(&mut owner, Guard::Exclusive, false).await;
    refused(sqlx::query("INSERT INTO rmail.smtp_submission_guards(guard_key,fields) VALUES('guard|wrong-type','{\"block\":true}')")
        .execute(&mut *setup).await, "23514");
    setup.rollback().await.unwrap();

    assert!(
        effect_committed(&mut app, version, "notice@example.invalid", "box", false)
            .await
            .unwrap()
    );
    let notice: (Vec<u8>, String) = sqlx::query_as("SELECT raw_value,expires_at::text FROM rmail.smtp_submission_notices WHERE notice_key='notice|notice@example.invalid'")
        .fetch_one(&mut owner).await.unwrap();
    assert_eq!(notice.0, b"box");
    let queued = events(&mut owner).await;
    assert!(
        !effect_committed(&mut app, version, "notice@example.invalid", "box", false)
            .await
            .unwrap()
    );
    assert_eq!(events(&mut owner).await, queued);
    let unchanged: (Vec<u8>, String) = sqlx::query_as("SELECT raw_value,expires_at::text FROM rmail.smtp_submission_notices WHERE notice_key='notice|notice@example.invalid'")
        .fetch_one(&mut owner).await.unwrap();
    assert_eq!(unchanged, notice, "suppression refreshed the notice TTL");
    for expired in [true, false] {
        let mut setup = begin(&mut owner, Guard::Exclusive, false).await;
        sqlx::query("UPDATE rmail.smtp_submission_notices SET raw_value=$1,expires_at=CASE WHEN $2 THEN clock_timestamp()-interval '1 second' ELSE clock_timestamp()+interval '1 hour' END WHERE notice_key='notice|notice@example.invalid'")
            .bind(if expired { &b"box"[..] } else { &b""[..] }).bind(expired)
            .execute(&mut *setup).await.unwrap();
        setup.commit().await.unwrap();
        assert!(
            effect_committed(&mut app, version, "notice@example.invalid", "box", false)
                .await
                .unwrap()
        );
        let valid_ttl: bool = sqlx::query_scalar("SELECT raw_value=convert_to('box','UTF8') AND expires_at>clock_timestamp()+interval '23 hours 59 minutes' AND expires_at<=clock_timestamp()+interval '24 hours' FROM rmail.smtp_submission_notices WHERE notice_key='notice|notice@example.invalid'")
            .fetch_one(&mut owner).await.unwrap();
        assert!(valid_ttl);
    }

    seed_guard(
        &mut owner,
        "guard|@example.invalid",
        serde_json::json!({"hits":"9","other":"keep","reverse":"older.invalid"}),
        false,
    )
    .await;
    let block_expiry = guard(&mut owner, "guard|@example.invalid").await.1;
    let queued = events(&mut owner).await;
    for _ in 0..2 {
        assert!(
            effect_committed(&mut app, version, "@example.invalid", "domain", true)
                .await
                .unwrap()
        );
    }
    assert_eq!(
        events(&mut owner).await,
        queued + 2,
        "block effects were notice-throttled"
    );
    let (fields, expiry) = guard(&mut owner, "guard|@example.invalid").await;
    assert_eq!(
        fields,
        serde_json::json!({"hits":"0","other":"keep","comment":"store contract","block":"true","automatic":"true"})
    );
    assert_eq!(expiry, block_expiry);
    let wrong_key: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM rmail.smtp_submission_guards WHERE guard_key='guard|example.invalid')")
        .fetch_one(&mut owner).await.unwrap();
    assert!(!wrong_key, "domain target was silently normalized");
    let valid_events: bool = sqlx::query_scalar("SELECT count(*)=2 AND bool_and(kind='limit-hit' AND subject_kind='domain' AND notify_admin AND notify_domain_admin AND NOT notify_box AND reverse IS NULL) FROM rmail.smtp_submission_limit_events WHERE target='@example.invalid'")
        .fetch_one(&mut owner).await.unwrap();
    assert!(
        valid_events,
        "durable block event lost its actual subject or notice flags"
    );

    // Each real budget exception must undo all effects of that function call.
    // Make the next block overwrite different existing fields; a count-only
    // assertion would miss a partial mutation of this retained guard.
    seed_guard(&mut owner, "guard|@example.invalid", serde_json::json!({"hits":"19","block":"false","reverse":"rollback.invalid","other":"keep"}), false).await;
    let retained_events = events(&mut owner).await;
    let retained_states: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM rmail.smtp_submission_guards)+(SELECT count(*) FROM rmail.smtp_submission_counters)+(SELECT count(*) FROM rmail.smtp_submission_notices)")
        .fetch_one(&mut owner).await.unwrap();
    for (caps, target, subject, block) in [
        (
            (retained_events, 100000, 67108864),
            "@example.invalid",
            "domain",
            true,
        ),
        (
            (4096, retained_states, 67108864),
            "state-cap@example.invalid",
            "box",
            false,
        ),
        ((4096, 100000, 1), "byte-cap@example.invalid", "box", false),
    ] {
        version = configure(&mut owner, true, caps).await;
        let before = snapshot(&mut owner).await;
        refused(
            effect_committed(&mut app, version, target, subject, block).await,
            "54000",
        );
        assert_eq!(
            snapshot(&mut owner).await,
            before,
            "budget error left partial Guard/Notice/Event state"
        );
    }
    configure(&mut owner, true, (4096, 100000, 67108864)).await;
    let unchanged: (Vec<u8>, String) = sqlx::query_as("SELECT raw_value,expires_at::text FROM rmail.smtp_submission_counters WHERE counter_key='limit|raw|20261102'")
        .fetch_one(&mut owner).await.unwrap();
    assert_eq!(
        unchanged, raw_counter,
        "bookkeeping charged a pre-DATA counter"
    );

    // Limit notice mail claims (migration 45): one per scope and local day.
    let version = configure(&mut owner, true, (4096, 100000, 67108864)).await;
    let scope = "user|box|notice@example.invalid";
    let first = notice_claim(&mut app, Guard::Exclusive, version, scope)
        .await
        .unwrap();
    assert!(
        first.as_deref().is_some_and(|r| r.ends_with(" 00:00 UTC")),
        "{first:?}"
    );
    assert_eq!(
        notice_claim(&mut app, Guard::Exclusive, version, scope)
            .await
            .unwrap(),
        None,
        "second notice in the same window"
    );
    assert!(
        notice_claim(
            &mut app,
            Guard::Exclusive,
            version,
            "admin|box|example.invalid"
        )
        .await
        .unwrap()
        .is_some(),
        "the admin copy has its own claim"
    );
    // The next local day: the claim expired, so a new notice goes out.
    let mut transaction = begin(&mut owner, Guard::Exclusive, false).await;
    sqlx::query("UPDATE rmail.smtp_submission_notices SET expires_at=clock_timestamp()-interval '1 second' WHERE notice_key=$1")
        .bind(format!("mail|{scope}"))
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    assert!(
        notice_claim(&mut app, Guard::Exclusive, version, scope)
            .await
            .unwrap()
            .is_some(),
        "new window sends again"
    );
    refused(
        notice_claim(&mut app, Guard::None, version, scope).await,
        "42501",
    );
    refused(
        notice_claim(&mut app, Guard::Exclusive, version + 1, scope).await,
        "22023",
    );

    app.close().await.unwrap();
    owner.close().await.unwrap();
    bootstrap.close().await.unwrap();
}
