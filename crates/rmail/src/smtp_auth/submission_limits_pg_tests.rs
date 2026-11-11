//! Path-registered inside submission: actual AUTH235, live actor and PostgreSQL.
//! These decisions do not authorize DATA354, charge counters or deliver notices.
#![cfg(target_os = "linux")]

use super::envelope_core_tests::fixture;
#[allow(dead_code)]
#[path = "../../tests/support/webauthn_fixture.rs"]
mod webauthn_fixture;
pub(super) use webauthn_fixture::PASSWORD as SESSION_PASSWORD;

use super::{
    CoreBackend, Limits, MailRcptCoreServices, State,
    envelope_core_tests::{PASSWORD, USER, core_config, prepare_database},
};
use crate::{
    header_decode::HeaderDecodeFactory,
    message_stream::SpoolService,
    mime_body::{BodyFactory, BodyLimits, BodyProfile},
    smtp_auth::{
        SmtpAuthGrant, SubmissionLimitDecision as Decision, SubmissionLimitError as Error,
        SubmissionLimitVerdict as Verdict,
    },
    smtp_data::ConnectionIoActor,
    submission_relay_limits::RelayIdentifier,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    time::{Instant, sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(10);
const AUTHORITY: i64 = 0x4d54_524f_4e41_5554;

async fn connect(variable: &str) -> PgConnection {
    let options = std::env::var(variable)
        .expect("isolated limits database URL required")
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated database URL"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(WAIT, PgConnection::connect_with(&options))
        .await
        .expect("limits fixture connection timeout")
        .unwrap_or_else(|_| panic!("limits fixture connection failed"))
}

async fn execute(db: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(db)
        .await
        .expect("actual limits fixture SQL");
}

async fn counts(db: &mut PgConnection) -> (i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM rmail.smtp_submission_guards),
        (SELECT count(*) FROM rmail.smtp_submission_notices),
        (SELECT count(*) FROM rmail.smtp_submission_limit_events),
        (SELECT count(*) FROM rmail.smtp_submission_counters)",
    )
    .fetch_one(db)
    .await
    .unwrap()
}

async fn counters(db: &mut PgConnection) -> String {
    sqlx::query_scalar(
        "SELECT coalesce(string_agg(counter_key||':'||encode(raw_value,'hex')
        ||':'||coalesce(expires_at::text,'NULL'),'|' ORDER BY counter_key),'')
        FROM rmail.smtp_submission_counters",
    )
    .fetch_one(db)
    .await
    .unwrap()
}

async fn clear_state(db: &mut PgConnection) {
    execute(
        db,
        "DELETE FROM rmail.smtp_submission_guards;
        DELETE FROM rmail.smtp_submission_notices;
        DELETE FROM rmail.smtp_submission_limit_events;
        DELETE FROM rmail.smtp_submission_counters;
        DELETE FROM rmail.smtp_submission_box_limits;
        DELETE FROM rmail.smtp_submission_domain_limits",
    )
    .await;
}

async fn box_rule(db: &mut PgConnection, limit: i64, block: bool) {
    sqlx::query(
        "INSERT INTO rmail.smtp_submission_box_limits
        (identifier,day_limit,block,notify_admin,notify_domain_admin,notify_box)
        VALUES($1,$2,$3,true,false,true) ON CONFLICT(identifier)
        DO UPDATE SET day_limit=EXCLUDED.day_limit,block=EXCLUDED.block",
    )
    .bind(USER)
    .bind(limit)
    .bind(block)
    .execute(db)
    .await
    .unwrap();
}

async fn domain_rule(db: &mut PgConnection, limit: i64, block: bool) {
    sqlx::query(
        "INSERT INTO rmail.smtp_submission_domain_limits
        (identifier,day_limit,block,notify_admin,notify_domain_admin)
        VALUES('example.invalid',$1,$2,false,true)",
    )
    .bind(limit)
    .bind(block)
    .execute(db)
    .await
    .unwrap();
}

async fn denied_sql(db: &mut PgConnection, sql: &'static str) {
    let error = sqlx::raw_sql(sql)
        .execute(db)
        .await
        .expect_err("forbidden SQL succeeded");
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
}

async fn hold_entry(db: &mut PgConnection) {
    execute(db, "BEGIN").await;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUTHORITY)
        .execute(db)
        .await
        .unwrap();
}

async fn wait_at_entry<F: Future>(future: &mut Pin<Box<F>>, observer: &mut PgConnection) -> i32 {
    let observation = async {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            let pids: Vec<i32> = sqlx::query_scalar(
                "SELECT a.pid FROM pg_catalog.pg_stat_activity a
                JOIN pg_catalog.pg_locks l ON l.pid=a.pid
                WHERE a.datname=current_database() AND a.usename='rmail_app'
                AND l.locktype='advisory' AND l.classid::bigint=$1 AND l.objid::bigint=$2
                AND l.objsubid=1 AND l.mode='ExclusiveLock' AND NOT l.granted",
            )
            .bind(AUTHORITY >> 32)
            .bind(AUTHORITY & 0xffff_ffff)
            .fetch_all(&mut *observer)
            .await
            .unwrap();
            if let [pid] = pids.as_slice() {
                let touched: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks l
                    JOIN pg_catalog.pg_class c ON c.oid=l.relation
                    JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                    WHERE l.pid=$1 AND n.nspname='rmail')",
                )
                .bind(pid)
                .fetch_one(&mut *observer)
                .await
                .unwrap();
                assert!(
                    !touched,
                    "limits read Rmail relations before common entry guard"
                );
                return *pid;
            }
            assert!(
                pids.is_empty(),
                "ambiguous limits waiter in isolated fixture"
            );
            assert!(
                Instant::now() < until,
                "limits service never reached actual authority wait"
            );
            sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        biased;
        _ = future.as_mut() => panic!("limits service completed while common guard was held"),
        pid = observation => pid,
    }
}

async fn backend_gone(db: &mut PgConnection, pid: i32) {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let present: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
            WHERE pid=$1 AND datname=current_database())",
        )
        .bind(pid)
        .fetch_one(&mut *db)
        .await
        .unwrap();
        if !present {
            return;
        }
        assert!(
            Instant::now() < until,
            "cancelled limits backend retained after lock release"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL, actual AUTH and Linux codec services"]
async fn submission_limits_postgres_component_contract() {
    let auth = prepare_database().await;
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    let mut observer = connect("RMAIL_TEST_BOOTSTRAP_URL").await;
    let factory = Arc::new(HeaderDecodeFactory::new().await.unwrap());
    let body = BodyFactory::new(
        Arc::clone(&factory),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let spool = SpoolService::new(directory.path().to_path_buf(), 4).unwrap();
    let services = Arc::new(MailRcptCoreServices::new(body, spool, core_config()).unwrap());
    let backend = CoreBackend {
        auth: auth.clone(),
        services: Arc::clone(&services),
    };
    let (mut peer, stream) = tokio::io::duplex(512);
    let mut actor = ConnectionIoActor::new(stream);
    let mut plain = vec![0];
    plain.extend_from_slice(USER.as_bytes());
    plain.push(0);
    plain.extend_from_slice(PASSWORD);
    let args = format!("PLAIN {}", STANDARD.encode(plain));
    let authenticate = super::authenticate(
        &mut actor,
        &args,
        &backend,
        Limits::default(),
        Instant::now() + WAIT,
    );
    let read_reply = async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n") {
            assert!(
                bytes.len() < 512,
                "bounded actual AUTH response exceeded limit"
            );
            bytes.push(peer.read_u8().await.unwrap());
        }
        assert!(bytes.starts_with(b"235 "), "actual credential AUTH failed");
    };
    let (selection, ()) = timeout(WAIT, async { tokio::join!(authenticate, read_reply) })
        .await
        .unwrap();
    let mut state = State::<SmtpAuthGrant>::default();
    state.bind_transport(&actor);
    state
        .install_selection(&backend, selection.unwrap(), &mut actor)
        .unwrap();
    let origin = Arc::clone(&state.core_binding.as_ref().unwrap().origin);
    assert!(origin.is_live());

    let foreign = crate::smtp_auth::SmtpAuthenticator::new(
        &std::env::var("RMAIL_TEST_APP_URL").unwrap(),
        crate::smtp_auth::SmtpAuthPolicy::default(),
    )
    .unwrap();
    assert_eq!(
        foreign.inspect_submission_limits(&origin, 1).await,
        Err(Error::InvalidOrigin)
    );

    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Err(Error::MissingPolicy)
    );
    assert_eq!(counts(&mut owner).await, (0, 0, 0, 0));
    execute(
        &mut owner,
        "INSERT INTO rmail.smtp_submission_limits_profile
        (singleton,enabled,profile,source_key,timezone,policy_version)
        VALUES(true,true,'LegacySubmissionLimitsV1','limits-component','UTC',1)",
    )
    .await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 2).await,
        Ok(Decision::Allowed)
    );
    execute(
        &mut owner,
        "UPDATE rmail.smtp_submission_limits_profile SET enabled=false",
    )
    .await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Err(Error::InvalidPolicy)
    );
    execute(
        &mut owner,
        "UPDATE rmail.smtp_submission_limits_profile SET enabled=true",
    )
    .await;
    // Selection is exact user, then domain wildcard, then global wildcard.
    execute(
        &mut owner,
        "INSERT INTO rmail.smtp_submission_box_limits
        (identifier,day_limit,block,notify_admin,notify_domain_admin,notify_box)
        VALUES('*',0,false,false,false,false),('*@example.invalid',2,false,false,false,false)",
    )
    .await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 2).await,
        Ok(Decision::Allowed)
    );
    box_rule(&mut owner, 0, false).await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 2).await,
        Ok(Decision::DeniedBox)
    );
    execute(
        &mut owner,
        "DELETE FROM rmail.smtp_submission_box_limits WHERE identifier<>'*'",
    )
    .await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 2).await,
        Ok(Decision::DeniedBox)
    );
    execute(&mut owner, "DELETE FROM rmail.smtp_submission_box_limits").await;
    box_rule(&mut owner, 1, false).await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 2).await,
        Ok(Decision::DeniedBox)
    );
    assert_eq!(
        counts(&mut owner).await,
        (0, 0, 0, 0),
        "multi-RCPT early reject wrote effects"
    );
    box_rule(&mut owner, 2, false).await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 2).await,
        Ok(Decision::Allowed)
    );
    assert_eq!(counts(&mut owner).await, (0, 0, 0, 0));

    // Absent count is Source zero. A single excess creates durable bookkeeping,
    // with target-wide 24h suppression; it never means a notice was delivered.
    box_rule(&mut owner, 0, false).await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::DeniedBox)
    );
    assert_eq!(counts(&mut owner).await, (0, 1, 1, 0));
    let notice: (Vec<u8>, bool) = sqlx::query_as(
        "SELECT raw_value,expires_at>clock_timestamp()
        FROM rmail.smtp_submission_notices WHERE notice_key=$1",
    )
    .bind(format!("notice|{USER}"))
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(notice, (b"box".to_vec(), true));
    let comment: String =
        sqlx::query_scalar("SELECT comment FROM rmail.smtp_submission_limit_events")
            .fetch_one(&mut owner)
            .await
            .unwrap();
    assert_eq!(comment, format!("Hit account/{USER} relay limit"));
    let event: (String, String, String, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT kind,selector,target,
        notify_admin,notify_domain_admin,notify_box,delivered_at IS NULL
        FROM rmail.smtp_submission_limit_events",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(
        event,
        (
            "limit-notice".into(),
            USER.into(),
            USER.into(),
            true,
            false,
            true,
            true
        )
    );
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::DeniedBox)
    );
    assert_eq!(counts(&mut owner).await, (0, 1, 1, 0));
    execute(
        &mut owner,
        "UPDATE rmail.smtp_submission_notices SET expires_at=clock_timestamp()-interval '1 second'",
    )
    .await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::DeniedBox)
    );
    assert_eq!(counts(&mut owner).await, (0, 1, 2, 0));

    clear_state(&mut owner).await;
    box_rule(&mut owner, 0, false).await;
    execute(
        &mut owner,
        "UPDATE rmail.smtp_submission_limits_profile SET max_events=0",
    )
    .await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Err(Error::Resource)
    );
    assert_eq!(
        counts(&mut owner).await,
        (0, 0, 0, 0),
        "budget error left marker/event partial commit"
    );
    execute(
        &mut owner,
        "UPDATE rmail.smtp_submission_limits_profile SET max_events=4096",
    )
    .await;
    box_rule(&mut owner, 0, true).await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::DeniedBox)
    );
    let guard: (String,String,String,bool) = sqlx::query_as("SELECT fields->>'block',fields->>'automatic',
        fields->>'hits',NOT(fields ? 'reverse') FROM rmail.smtp_submission_guards WHERE guard_key=$1")
        .bind(format!("guard|{USER}")).fetch_one(&mut owner).await.unwrap();
    assert_eq!(guard, ("true".into(), "true".into(), "0".into(), true));
    // Source tests the string's truthiness, including the nonempty 'false'.
    sqlx::query("UPDATE rmail.smtp_submission_guards SET fields=jsonb_build_object('block','false','hits','7') WHERE guard_key=$1")
        .bind(format!("guard|{USER}")).execute(&mut owner).await.unwrap();
    box_rule(&mut owner, 100, false).await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::DeniedBox)
    );
    let hits: String = sqlx::query_scalar(
        "SELECT fields->>'hits' FROM rmail.smtp_submission_guards WHERE guard_key=$1",
    )
    .bind(format!("guard|{USER}"))
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(hits, "8");
    assert_eq!(counts(&mut owner).await, (1, 0, 1, 0));
    execute(
        &mut owner,
        "UPDATE rmail.smtp_submission_guards SET expires_at=clock_timestamp()-interval '1 second'",
    )
    .await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::Allowed)
    );

    clear_state(&mut owner).await;
    domain_rule(&mut owner, 0, true).await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 2).await,
        Ok(Decision::DeniedDomain)
    );
    assert_eq!(counts(&mut owner).await, (0, 0, 0, 0));
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::DeniedDomain)
    );
    let key: String = sqlx::query_scalar("SELECT guard_key FROM rmail.smtp_submission_guards")
        .fetch_one(&mut owner)
        .await
        .unwrap();
    assert_eq!(key, "guard|@example.invalid");
    execute(
        &mut owner,
        "UPDATE rmail.smtp_submission_domain_limits SET day_limit=100",
    )
    .await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::Allowed),
        "Source reads domain guard without @"
    );
    execute(&mut owner,"INSERT INTO rmail.smtp_submission_guards(guard_key,fields) VALUES('guard|example.invalid','{\"block\":\"true\",\"hits\":\"0\"}')").await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::DeniedDomain)
    );

    // A relay block written by an earlier relay hit keeps denying until it
    // expires, with the same guard semantics as box/domain.
    clear_state(&mut owner).await;
    execute(&mut owner,"INSERT INTO rmail.smtp_submission_guards(guard_key,fields) VALUES('guard|relay|relay.example.invalid','{\"block\":\"true\",\"hits\":\"0\"}')").await;
    let relay = RelayIdentifier::parse("relay.example.invalid").unwrap();
    assert_eq!(
        auth.inspect_submission_limits_relay(&origin, 1, Some(&relay))
            .await,
        Ok(Verdict::DeniedRelay)
    );
    let hits: String = sqlx::query_scalar(
        "SELECT fields->>'hits' FROM rmail.smtp_submission_guards
        WHERE guard_key='guard|relay|relay.example.invalid'",
    )
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(hits, "1");
    let other = RelayIdentifier::parse("other.example.invalid").unwrap();
    assert_eq!(
        auth.inspect_submission_limits_relay(&origin, 1, Some(&other))
            .await,
        Ok(Verdict::Allowed)
    );
    execute(
        &mut owner,
        "UPDATE rmail.smtp_submission_guards SET expires_at=clock_timestamp()-interval '1 second'",
    )
    .await;
    assert_eq!(
        auth.inspect_submission_limits_relay(&origin, 1, Some(&relay))
            .await,
        Ok(Verdict::Allowed)
    );

    clear_state(&mut owner).await;
    box_rule(&mut owner, 12, false).await;
    // Cover neighbouring UTC days so the witness remains valid over midnight.
    execute(&mut owner,"INSERT INTO rmail.smtp_submission_counters(counter_key,raw_value,expires_at)
        SELECT 'limit|a@example.invalid|'||to_char((clock_timestamp() AT TIME ZONE 'UTC')+n*interval '1 day','YYYYMMDD'),
        convert_to('12tail','UTF8'),clock_timestamp()+interval '45 days' FROM generate_series(-1,1) n").await;
    let before_counters = counters(&mut owner).await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::DeniedBox)
    );
    assert_eq!(
        counters(&mut owner).await,
        before_counters,
        "DATA check charged or refreshed counters"
    );
    execute(&mut owner,"UPDATE rmail.smtp_submission_counters SET expires_at=clock_timestamp()-interval '1 second'").await;
    let expired_counters = counters(&mut owner).await;
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::Allowed)
    );
    assert_eq!(counters(&mut owner).await, expired_counters);

    // App can read the bounded views, but cannot mutate counters/events/guards
    // or deliver notices. Functions reject callers missing the actual entry lock.
    let mut app = connect("RMAIL_TEST_APP_URL").await;
    let _: i64 = sqlx::query_scalar("SELECT count(*) FROM rmail.smtp_submission_counters_state")
        .fetch_one(&mut app)
        .await
        .unwrap();
    for sql in [
        "SELECT * FROM rmail.smtp_submission_limit_events",
        "UPDATE rmail.smtp_submission_limit_events SET delivered_at=clock_timestamp()",
        "DELETE FROM rmail.smtp_submission_counters",
        "DELETE FROM rmail.smtp_submission_guards",
        "DELETE FROM rmail.smtp_submission_notices",
        "SELECT rmail.smtp_submission_guard_hit('guard|a@example.invalid',(SELECT policy_version FROM rmail.smtp_submission_limits_settings))",
        "SELECT rmail.smtp_submission_limit_effect((SELECT policy_version FROM rmail.smtp_submission_limits_settings),'a','a','box',false,NULL,'test',false,false,false)",
    ] {
        denied_sql(&mut app, sql).await;
    }
    app.close().await.unwrap();
    let mut dovecot = connect("RMAIL_TEST_DOVECOT_URL").await;
    denied_sql(
        &mut dovecot,
        "SELECT * FROM rmail.smtp_submission_notices_state",
    )
    .await;
    denied_sql(
        &mut dovecot,
        "SELECT rmail.smtp_submission_guard_hit('guard|a',1)",
    )
    .await;
    dovecot.close().await.unwrap();

    // Cancellation is driven by real pg_locks, not a scheduling sleep.
    clear_state(&mut owner).await;
    box_rule(&mut owner, 0, false).await;
    hold_entry(&mut owner).await;
    let mut pending = Box::pin(auth.inspect_submission_limits(&origin, 1));
    let pid = wait_at_entry(&mut pending, &mut observer).await;
    drop(pending);
    execute(&mut owner, "COMMIT").await;
    backend_gone(&mut observer, pid).await;
    assert_eq!(counts(&mut owner).await, (0, 0, 0, 0));
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Ok(Decision::DeniedBox)
    );

    // Fresh identity must be checked after the actual common-lock wait.
    clear_state(&mut owner).await;
    box_rule(&mut owner, 0, false).await;
    hold_entry(&mut owner).await;
    let mut pending = Box::pin(auth.inspect_submission_limits(&origin, 1));
    let pid = wait_at_entry(&mut pending, &mut observer).await;
    sqlx::query("UPDATE rmail.identity_users SET disabled=true WHERE address=$1")
        .bind(USER)
        .execute(&mut owner)
        .await
        .unwrap();
    execute(&mut owner, "COMMIT").await;
    assert_eq!(
        timeout(WAIT, pending).await.unwrap(),
        Err(Error::InvalidOrigin)
    );
    backend_gone(&mut observer, pid).await;
    assert_eq!(
        counts(&mut owner).await,
        (0, 0, 0, 0),
        "revoked credential wrote limits effects"
    );
    sqlx::query("UPDATE rmail.identity_users SET disabled=false WHERE address=$1")
        .bind(USER)
        .execute(&mut owner)
        .await
        .unwrap();
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Err(Error::InvalidOrigin),
        "reenabling an account resurrected the previously selected credential version"
    );
    actor.close();
    assert!(!origin.is_live());
    assert_eq!(
        auth.inspect_submission_limits(&origin, 1).await,
        Err(Error::InvalidOrigin)
    );
    drop(origin);
    drop(state);
    drop(actor);
    drop(peer);
    drop(backend);
    drop(auth);
    owner.close().await.unwrap();
    observer.close().await.unwrap();
    let mut services = Arc::try_unwrap(services)
        .unwrap_or_else(|_| panic!("limits fixture retained core services"));
    services.shutdown().await.unwrap();
    drop(services);
    factory.close().await.unwrap();
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}

pub(super) async fn prepare_session_database() -> crate::smtp_auth::SmtpAuthenticator {
    use crate::{
        identity_import::{ImportLimits, capture_identity_snapshot},
        identity_projection::{
            ActivationPolicy, StageLimits, activate_initial_identity_generation,
            stage_identity_projection,
        },
        webauthn_projection::stage_webauthn_projection,
    };
    use rmail_legacy::{
        descriptor::{DescriptorLimits, validate_descriptor},
        identity_projection::{ProjectionLimits, RawOnlyTable, prepare_identity_projection},
        webauthn_projection::{WebauthnProjectionLimits, prepare_webauthn_projection},
    };
    let url = std::env::var("RMAIL_TEST_MIGRATOR_URL").unwrap();
    crate::migration::run(&url).await.unwrap();
    // Reuse the real synthetic capture/identity/WebAuthn projection path. This
    // test creates no PG schema objects and inserts no invented credential row.
    let snapshot = webauthn_fixture::candidate();
    let descriptor = webauthn_fixture::expected();
    let validated =
        validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).unwrap();
    let mapping = webauthn_fixture::mapping(&descriptor);
    let credentials =
        prepare_webauthn_projection(&validated, &mapping, WebauthnProjectionLimits::default())
            .unwrap();
    let mut identities_mapping = fixture::mapping(&descriptor);
    identities_mapping.raw_only = &[
        RawOnlyTable {
            name: "other",
            reason: "existing synthetic unrelated payload",
        },
        RawOnlyTable {
            name: "webauthn",
            reason: "actual separately staged credential projection",
        },
    ];
    let identities =
        prepare_identity_projection(&validated, &identities_mapping, ProjectionLimits::default())
            .unwrap();
    const SOURCE: &str = "limits-session-expiry-fixture";
    capture_identity_snapshot(&url, SOURCE, &validated, ImportLimits::default())
        .await
        .unwrap();
    stage_identity_projection(&url, SOURCE, &identities, StageLimits::default())
        .await
        .unwrap();
    stage_webauthn_projection(&url, SOURCE, &credentials, StageLimits::default())
        .await
        .unwrap();
    activate_initial_identity_generation(
        &url,
        SOURCE,
        &identities,
        1,
        ActivationPolicy {
            min_uid: 8,
            max_uid: 1004,
            min_gid: 8,
            max_gid: 1004,
            home_root: "/data/domains",
            allow_empty: false,
        },
        StageLimits::default(),
    )
    .await
    .unwrap();
    crate::smtp_auth::SmtpAuthenticator::new(
        &std::env::var("RMAIL_TEST_APP_URL").unwrap(),
        crate::smtp_auth::SmtpAuthPolicy {
            total_timeout: Duration::from_secs(20),
            ..Default::default()
        },
    )
    .unwrap()
}

async fn wait_at_notice<F: Future>(
    future: &mut Pin<Box<F>>,
    observer: &mut PgConnection,
    holder: i32,
) -> i32 {
    let observation = async {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            let pids: Vec<i32> = sqlx::query_scalar(
                "SELECT DISTINCT a.pid FROM pg_catalog.pg_stat_activity a
                JOIN pg_catalog.pg_locks l ON l.pid=a.pid
                WHERE a.datname=current_database() AND a.usename='rmail_app'
                AND $1=ANY(pg_catalog.pg_blocking_pids(a.pid))
                AND position('smtp_submission_limit_effect' in a.query)>0
                AND l.locktype IN ('transactionid','tuple') AND NOT l.granted",
            )
            .bind(holder)
            .fetch_all(&mut *observer)
            .await
            .unwrap();
            if let [pid] = pids.as_slice() {
                let entry_held: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks
                    WHERE pid=$1 AND locktype='advisory' AND classid::bigint=$2 AND objid::bigint=$3
                    AND objsubid=1 AND mode='ExclusiveLock' AND granted)",
                )
                .bind(pid)
                .bind(AUTHORITY >> 32)
                .bind(AUTHORITY & 0xffff_ffff)
                .fetch_one(&mut *observer)
                .await
                .unwrap();
                assert!(
                    entry_held,
                    "late notice waiter did not already hold actual common entry"
                );
                return *pid;
            }
            assert!(pids.is_empty(), "ambiguous late notice waiter");
            assert!(
                Instant::now() < until,
                "actual session never waited inside notice effect"
            );
            sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        biased;
        _ = future.as_mut() => panic!("limits inspection completed before held notice row was released"),
        pid = observation => pid,
    }
}

#[tokio::test]
#[ignore = "requires separate fresh PostgreSQL, actual session AUTH and Linux codec services"]
async fn submission_limits_session_expiry_postgres_contract() {
    let auth = prepare_session_database().await;
    let mut owner = connect("RMAIL_TEST_MIGRATOR_URL").await;
    let mut observer = connect("RMAIL_TEST_BOOTSTRAP_URL").await;
    let factory = Arc::new(HeaderDecodeFactory::new().await.unwrap());
    let body = BodyFactory::new(
        Arc::clone(&factory),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let spool = SpoolService::new(directory.path().to_path_buf(), 4).unwrap();
    let services = Arc::new(MailRcptCoreServices::new(body, spool, core_config()).unwrap());
    let backend = CoreBackend {
        auth: auth.clone(),
        services: Arc::clone(&services),
    };
    sqlx::query("UPDATE rmail.identity_users SET password='',disabled=false WHERE address=$1")
        .bind(USER)
        .execute(&mut owner)
        .await
        .unwrap();
    // Set expiry ONCE, after fixture/codecs are ready and before actual AUTH.
    // It is never updated while inspecting; the credential expires by DB time.
    let immutable: (String,i64) = sqlx::query_as("UPDATE rmail.identity_webauthn
        SET session_password_expires_legacy=to_char((clock_timestamp() AT TIME ZONE 'UTC')+interval '10 seconds','YYYY-MM-DD HH24:MI:SS')
        WHERE id=11 AND box_address=$1 RETURNING session_password_expires_legacy,auth_version")
        .bind(USER).fetch_one(&mut owner).await.unwrap();
    let credential: (String, Option<i64>) = sqlx::query_as(
        "SELECT credential_kind,credential_id
        FROM rmail.identity_smtp_credentials WHERE address=$1 AND password IS NOT NULL AND password<>''",
    )
    .bind(USER)
    .fetch_one(&mut observer)
    .await
    .unwrap();
    assert_eq!(
        credential,
        ("session".into(), Some(11)),
        "AUTH must select the actual session, not Main"
    );
    let (mut peer, stream) = tokio::io::duplex(512);
    let mut actor = ConnectionIoActor::new(stream);
    let mut plain = vec![0];
    plain.extend_from_slice(USER.as_bytes());
    plain.push(0);
    plain.extend_from_slice(SESSION_PASSWORD.as_bytes());
    let args = format!("PLAIN {}", STANDARD.encode(plain));
    let authenticate = super::authenticate(
        &mut actor,
        &args,
        &backend,
        Limits::default(),
        Instant::now() + WAIT,
    );
    let read_reply = async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n") {
            assert!(bytes.len() < 512);
            bytes.push(peer.read_u8().await.unwrap());
        }
        assert!(
            bytes.starts_with(b"235 "),
            "real session credential did not achieve AUTH235"
        );
    };
    let (selection, ()) = timeout(WAIT, async { tokio::join!(authenticate, read_reply) })
        .await
        .unwrap();
    let mut state = State::<SmtpAuthGrant>::default();
    state.bind_transport(&actor);
    state
        .install_selection(&backend, selection.unwrap(), &mut actor)
        .unwrap();
    let origin = Arc::clone(&state.core_binding.as_ref().unwrap().origin);
    assert!(origin.is_live());
    assert_eq!(auth.revalidate(origin.grant()).await, Ok(true));
    execute(
        &mut owner,
        "INSERT INTO rmail.smtp_submission_limits_profile
        (singleton,enabled,profile,source_key,timezone,policy_version)
        VALUES(true,true,'LegacySubmissionLimitsV1','limits-session-expiry','UTC',1)",
    )
    .await;
    box_rule(&mut owner, 0, false).await;
    sqlx::query(
        "INSERT INTO rmail.smtp_submission_notices(notice_key,raw_value)
        VALUES($1,''::bytea)",
    )
    .bind(format!("notice|{USER}"))
    .execute(&mut owner)
    .await
    .unwrap();
    execute(&mut owner, "BEGIN").await;
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut owner)
        .await
        .unwrap();
    sqlx::query(
        "SELECT raw_value FROM rmail.smtp_submission_notices WHERE notice_key=$1 FOR UPDATE",
    )
    .bind(format!("notice|{USER}"))
    .fetch_one(&mut owner)
    .await
    .unwrap();
    let mut pending = Box::pin(auth.inspect_submission_limits(&origin, 1));
    let pid = wait_at_notice(&mut pending, &mut observer, holder).await;
    let expiry_observation = async {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            let expired: bool = sqlx::query_scalar(
                "SELECT session_password_expires_legacy<=
                to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') COLLATE \"C\"
                FROM rmail.identity_webauthn WHERE id=11 AND box_address=$1",
            )
            .bind(USER)
            .fetch_one(&mut observer)
            .await
            .unwrap();
            if expired {
                break;
            }
            assert!(
                Instant::now() < until,
                "session did not expire according to actual PostgreSQL clock"
            );
            sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        biased;
        _ = pending.as_mut() => panic!("session inspection completed while effect row remained locked"),
        () = expiry_observation => (),
    }
    execute(&mut owner, "COMMIT").await;
    assert_eq!(
        timeout(WAIT, pending).await.unwrap(),
        Err(Error::InvalidOrigin),
        "session expiry during a late SQL wait committed effects or accepted its old credential snapshot"
    );
    backend_gone(&mut observer, pid).await;
    assert!(
        origin.is_live(),
        "this witness concerns DB expiry, not a closed transport"
    );
    assert_eq!(auth.revalidate(origin.grant()).await, Ok(false));
    let after: (String, i64) = sqlx::query_as(
        "SELECT session_password_expires_legacy,auth_version
        FROM rmail.identity_webauthn WHERE id=11 AND box_address=$1",
    )
    .bind(USER)
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(
        after, immutable,
        "expiry witness changed the credential while the operation waited"
    );
    assert_eq!(
        counts(&mut owner).await,
        (0, 1, 0, 0),
        "expired session left partial bookkeeping"
    );
    let marker: (Vec<u8>, bool) = sqlx::query_as(
        "SELECT raw_value,expires_at IS NULL
        FROM rmail.smtp_submission_notices WHERE notice_key=$1",
    )
    .bind(format!("notice|{USER}"))
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(
        marker,
        (Vec::new(), true),
        "expired session refreshed the notice marker"
    );
    drop(origin);
    drop(state);
    drop(actor);
    drop(peer);
    drop(backend);
    drop(auth);
    owner.close().await.unwrap();
    observer.close().await.unwrap();
    let mut services =
        Arc::try_unwrap(services).unwrap_or_else(|_| panic!("session fixture retained services"));
    services.shutdown().await.unwrap();
    drop(services);
    factory.close().await.unwrap();
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}
