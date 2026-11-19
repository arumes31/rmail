//! Fresh-PostgreSQL contract for relay-scoped Submission limits (migration 17).

use std::time::Duration;

use rmail::submission_relay_limits::{
    RelayGate, RelayLimits, evaluate_relay, load_rule, record_effect,
};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use tokio::time::timeout;

async fn connect(name: &str) -> PgConnection {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    let options = url
        .parse::<PgConnectOptions>()
        .expect("isolated fixture URL syntax")
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated connection timeout")
        .expect("isolated connection failed")
}

fn rejected<T>(result: Result<T, sqlx::Error>, code: &str, message: &str) {
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("restricted relay operation unexpectedly succeeded"),
    };
    let database = error
        .as_database_error()
        .expect("expected PostgreSQL rejection");
    assert_eq!(database.code().as_deref(), Some(code), "SQLSTATE");
    assert_eq!(database.message(), message, "error message");
}

fn rejected_any<T>(result: Result<T, sqlx::Error>, code: &str) {
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("restricted relay operation unexpectedly succeeded"),
    };
    let database = error
        .as_database_error()
        .expect("expected PostgreSQL rejection");
    assert_eq!(database.code().as_deref(), Some(code), "SQLSTATE");
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and submission service-role env"]
async fn submission_relay_limits_postgres_contract() {
    let migrator_url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator_url)
        .await
        .expect("migrations");
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    let mut app = connect("RMAIL_TEST_APP_URL").await;
    let mut dovecot = connect("RMAIL_TEST_DOVECOT_URL").await;
    // The first pg_timezone_names access can exceed the generic 5 s test budget
    // on a fresh cluster while PostgreSQL loads the timezone catalog.
    sqlx::query("SET statement_timeout='30000'")
        .execute(&mut owner)
        .await
        .expect("owner statement timeout");
    // This contract configures its own limits instead of the seeded defaults.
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
    let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&app_url)
        .await
        .expect("app pool");

    // App may read only the security-barrier settings view, not the rule table.
    let table_allowed: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('rmail_app',
            'rmail.smtp_submission_relay_limits','SELECT')",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(!table_allowed);
    let view_allowed: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('rmail_app',
            'rmail.smtp_submission_relay_limits_settings','SELECT')",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(view_allowed);

    sqlx::query(
        "INSERT INTO rmail.smtp_submission_limits_profile
         (singleton,enabled,profile,source_key,timezone,policy_version)
         VALUES(true,true,'RmailSubmissionLimitsV1','relay-contract','UTC',1)",
    )
    .execute(&mut owner)
    .await
    .expect("limits profile");
    sqlx::query(
        "INSERT INTO rmail.smtp_submission_relay_limits
         (identifier,day_limit,block,notify_admin)
         VALUES('relay.example.test',10,true,true)",
    )
    .execute(&mut owner)
    .await
    .expect("relay rule");
    sqlx::query(
        "INSERT INTO rmail.smtp_submission_relay_limits
         (identifier,day_limit,block,notify_admin)
         VALUES('*',3,false,true)",
    )
    .execute(&mut owner)
    .await
    .expect("wildcard rule");

    let exact = load_rule(&pool, "relay.example.test", RelayLimits::default())
        .await
        .expect("load exact rule")
        .expect("exact rule present");
    assert_eq!(exact.identifier, "relay.example.test");
    assert_eq!(exact.day_limit, Some(10));
    assert!(exact.block);
    assert_eq!(evaluate_relay(&exact, 9, 1).unwrap(), RelayGate::Allow);
    assert_eq!(
        evaluate_relay(&exact, 9, 2).unwrap(),
        RelayGate::Deny {
            multi_recipient: true
        }
    );

    let wildcard = load_rule(&pool, "other.example.test", RelayLimits::default())
        .await
        .expect("load wildcard rule")
        .expect("wildcard rule present");
    assert_eq!(wildcard.identifier, "*");
    assert_eq!(wildcard.day_limit, Some(3));

    assert!(
        record_effect(
            &pool,
            "user@example.test",
            "relay.example.test",
            false,
            "relay limit notice",
            true,
            RelayLimits::default(),
        )
        .await
        .expect("notice effect")
    );
    assert!(
        !record_effect(
            &pool,
            "user@example.test",
            "relay.example.test",
            false,
            "relay limit notice",
            true,
            RelayLimits::default(),
        )
        .await
        .expect("notice dedupe")
    );
    assert!(
        record_effect(
            &pool,
            "user@example.test",
            "relay.example.test",
            true,
            "relay limit hit",
            true,
            RelayLimits::default(),
        )
        .await
        .expect("block effect")
    );
    let kind: String = sqlx::query_scalar(
        "SELECT subject_kind FROM rmail.smtp_submission_limit_events
         WHERE target='relay.example.test' AND kind='limit-hit'",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(kind, "relay");
    let guard: String = sqlx::query_scalar(
        "SELECT fields_json FROM rmail.smtp_submission_guards_state
         WHERE guard_key='guard|relay|relay.example.test'",
    )
    .fetch_one(&mut app)
    .await
    .expect("app can read the guard view");
    assert!(guard.contains("\"block\": \"true\""), "{guard}");
    assert!(guard.contains("\"automatic\": \"true\""), "{guard}");

    // Relay effects cannot request domain/box notices. The effect function
    // requires the writer entry even for a rejected shape.
    let version: i64 = sqlx::query_scalar(
        "SELECT policy_version FROM rmail.smtp_submission_limits_settings WHERE singleton",
    )
    .fetch_one(&mut app)
    .await
    .unwrap();
    let mut tx = app.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(0x4d54_524f_4e41_5554_i64)
        .execute(&mut *tx)
        .await
        .unwrap();
    rejected(
        sqlx::query_scalar::<_, bool>(
            "SELECT rmail.smtp_submission_limit_effect($1,'user@example.test',
                'relay.example.test','relay',false,NULL,'bad',true,true,false)",
        )
        .bind(version)
        .fetch_one(&mut *tx)
        .await,
        "22023",
        "invalid Submission limits effect",
    );
    let _ = tx.rollback().await;
    // The replaced effect function still accepts the existing box/domain kinds.
    let mut kinds = app.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *kinds)
        .await
        .unwrap();
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(0x4d54_524f_4e41_5554_i64)
        .execute(&mut *kinds)
        .await
        .unwrap();
    let box_ok: bool = sqlx::query_scalar(
        "SELECT rmail.smtp_submission_limit_effect($1,'user@example.test',
            'user@example.test','box',false,NULL,'box regression',true,false,true)",
    )
    .bind(version)
    .fetch_one(&mut *kinds)
    .await
    .expect("box effect remains valid");
    assert!(box_ok);
    let domain_ok: bool = sqlx::query_scalar(
        "SELECT rmail.smtp_submission_limit_effect($1,'example.test',
            '@example.test','domain',false,NULL,'domain regression',true,true,false)",
    )
    .bind(version)
    .fetch_one(&mut *kinds)
    .await
    .expect("domain effect remains valid");
    assert!(domain_ok);
    kinds.commit().await.unwrap();

    rejected_any(
        sqlx::query_scalar::<_, bool>(
            "SELECT rmail.smtp_submission_limit_effect($1,'user@example.test',
                'relay.example.test','relay',false,NULL,'dovecot',true,false,false)",
        )
        .bind(version)
        .fetch_one(&mut dovecot)
        .await,
        "42501",
    );

    // New subject kind is accepted by the event constraint.
    let observed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.smtp_submission_limit_events WHERE subject_kind='relay'",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(observed >= 2, "{observed}");

    // Relay counter charging: app-only, bounded, keyed `limit|relay|<id>|<day>`.
    let mut charge = app.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *charge)
        .await
        .unwrap();
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(0x4d54_524f_4e41_5554_i64)
        .execute(&mut *charge)
        .await
        .unwrap();
    let first: i64 = sqlx::query_scalar(
        "SELECT rmail.smtp_submission_relay_counter_charge($1,'UTC','relay.example.test',2)",
    )
    .bind(version)
    .fetch_one(&mut *charge)
    .await
    .expect("first relay charge");
    assert_eq!(first, 2);
    let second: i64 = sqlx::query_scalar(
        "SELECT rmail.smtp_submission_relay_counter_charge($1,'UTC','relay.example.test',3)",
    )
    .bind(version)
    .fetch_one(&mut *charge)
    .await
    .expect("second relay charge");
    assert_eq!(second, 5);
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT raw_value FROM rmail.smtp_submission_counters_state
         WHERE counter_key LIKE 'limit|relay|relay.example.test|%'",
    )
    .fetch_one(&mut *charge)
    .await
    .expect("app reads the charged counter");
    assert_eq!(std::str::from_utf8(&stored).unwrap(), "5");
    charge.commit().await.unwrap();

    // Day counters expire after their local day, and charging purges expired
    // relay rows so retained days cannot exhaust the storage budget.
    let bounded: bool = sqlx::query_scalar(
        "SELECT bool_and(expires_at>clock_timestamp()
            AND expires_at<=clock_timestamp()+interval '25 hours 1 minute')
         FROM rmail.smtp_submission_counters WHERE counter_key LIKE 'limit|relay|%'",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert!(bounded, "relay counter rows must carry a bounded expiry");
    sqlx::query(
        "INSERT INTO rmail.smtp_submission_counters(counter_key,raw_value,expires_at)
         VALUES('limit|relay|old.example.test|20000101',convert_to('9','UTF8'),
            clock_timestamp()-interval '1 day')",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE rmail.smtp_submission_counters SET expires_at=clock_timestamp()-interval '1 second'
         WHERE counter_key LIKE 'limit|relay|relay.example.test|%'",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    let mut purge = app.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *purge)
        .await
        .unwrap();
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(0x4d54_524f_4e41_5554_i64)
        .execute(&mut *purge)
        .await
        .unwrap();
    let fresh: i64 = sqlx::query_scalar(
        "SELECT rmail.smtp_submission_relay_counter_charge($1,'UTC','relay.example.test',1)",
    )
    .bind(version)
    .fetch_one(&mut *purge)
    .await
    .expect("charge after expiry");
    assert_eq!(fresh, 1, "an expired counter must restart from zero");
    purge.commit().await.unwrap();
    let remaining: Vec<String> = sqlx::query_scalar(
        "SELECT counter_key FROM rmail.smtp_submission_counters
         WHERE counter_key LIKE 'limit|relay|%' ORDER BY counter_key",
    )
    .fetch_all(&mut owner)
    .await
    .unwrap();
    assert_eq!(remaining.len(), 1, "{remaining:?}");
    assert!(remaining[0].starts_with("limit|relay|relay.example.test|"));

    for amount in [0_i64, -1, 4097] {
        let mut invalid = app.begin().await.unwrap();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *invalid)
            .await
            .unwrap();
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(0x4d54_524f_4e41_5554_i64)
            .execute(&mut *invalid)
            .await
            .unwrap();
        rejected_any(
            sqlx::query_scalar::<_, i64>(
                "SELECT rmail.smtp_submission_relay_counter_charge($1,'UTC','relay.example.test',$2)",
            )
            .bind(version)
            .bind(amount)
            .fetch_one(&mut *invalid)
            .await,
            "22023",
        );
        let _ = invalid.rollback().await;
    }

    let mut zone = app.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *zone)
        .await
        .unwrap();
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(0x4d54_524f_4e41_5554_i64)
        .execute(&mut *zone)
        .await
        .unwrap();
    rejected_any(
        sqlx::query_scalar::<_, i64>(
            "SELECT rmail.smtp_submission_relay_counter_charge($1,'Not/AZone','relay.example.test',1)",
        )
        .bind(version)
        .fetch_one(&mut *zone)
        .await,
        "22023",
    );
    let _ = zone.rollback().await;

    rejected_any(
        sqlx::query_scalar::<_, i64>(
            "SELECT rmail.smtp_submission_relay_counter_charge($1,'UTC','relay.example.test',1)",
        )
        .bind(version)
        .fetch_one(&mut dovecot)
        .await,
        "42501",
    );
}
