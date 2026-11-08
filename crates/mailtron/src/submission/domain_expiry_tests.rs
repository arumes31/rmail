//! Real selected Session AUTH and PostgreSQL relation-wait/clock witness.
//! No new schema, credential fixture, origin constructor or sender authority.
#![cfg(target_os = "linux")]

use super::{
    CoreBackend, Limits, MailRcptCoreServices, State,
    envelope_core_tests::{USER, core_config},
    submission_limits_pg_tests::{SESSION_PASSWORD, prepare_session_database},
};
use crate::{
    header_decode::HeaderDecodeFactory,
    message_stream::SpoolService,
    mime_body::{BodyFactory, BodyLimits, BodyProfile},
    smtp_auth::{SmtpAuthError, SmtpAuthGrant},
    smtp_data::ConnectionIoActor,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    time::{Instant, sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(10);

async fn connect(variable: &str) -> PgConnection {
    let options = std::env::var(variable)
        .expect("isolated domain-expiry database URL required")
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated domain-expiry database configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(WAIT, PgConnection::connect_with(&options))
        .await
        .expect("domain-expiry connection timeout")
        .unwrap_or_else(|_| panic!("domain-expiry connection failed"))
}

async fn backend_gone(observer: &mut PgConnection, pid: i32) {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity
             WHERE datname=current_database() AND pid=$1)",
        )
        .bind(pid)
        .fetch_one(&mut *observer)
        .await
        .unwrap();
        if !live {
            return;
        }
        assert!(
            Instant::now() < end,
            "domain lookup backend survived completion"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL, actual session AUTH235 and pinned Linux codec services"]
async fn submission_domain_session_expiry_postgres_contract() {
    let auth = prepare_session_database().await;
    let mut owner = connect("MAILTRON_TEST_MIGRATOR_URL").await;
    let mut observer = connect("MAILTRON_TEST_BOOTSTRAP_URL").await;
    let factory = Arc::new(
        HeaderDecodeFactory::new()
            .await
            .expect("actual pinned codec factory"),
    );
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

    // Only configure the existing genuinely projected credential fixture.
    // No credential changes are made after the actual lookup starts waiting.
    sqlx::query("UPDATE mailtron.identity_users SET password='',disabled=false WHERE address=$1")
        .bind(USER)
        .execute(&mut owner)
        .await
        .unwrap();
    let immutable: (String,i64) = sqlx::query_as(
        "UPDATE mailtron.identity_webauthn SET session_password_expires_legacy=
         to_char((clock_timestamp() AT TIME ZONE 'UTC')+interval '10 seconds','YYYY-MM-DD HH24:MI:SS')
         WHERE id=11 AND box_address=$1 RETURNING session_password_expires_legacy,auth_version",
    ).bind(USER).fetch_one(&mut owner).await.unwrap();
    let selected_credential: (String, Option<i64>) = sqlx::query_as(
        "SELECT credential_kind,credential_id FROM mailtron.identity_smtp_credentials
         WHERE address=$1 AND password IS NOT NULL AND password<>''",
    )
    .bind(USER)
    .fetch_one(&mut observer)
    .await
    .unwrap();
    assert_eq!(
        selected_credential,
        ("session".into(), Some(11)),
        "fixture must select Session, not Main"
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
            assert!(bytes.len() < 512, "bounded actual AUTH reply");
            bytes.push(peer.read_u8().await.unwrap());
        }
        assert!(
            bytes.starts_with(b"235 "),
            "actual Session credential did not achieve AUTH235"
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

    // Domains only: AUTH/credential tables remain readable. The actual helper
    // must start before expiry and wait for AccessShareLock on this relation.
    sqlx::raw_sql("BEGIN; LOCK TABLE mailtron.identity_domains IN ACCESS EXCLUSIVE MODE")
        .execute(&mut owner)
        .await
        .unwrap();
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut owner)
        .await
        .unwrap();
    let mut pending = Box::pin(auth.submission_sender_domain_is_local(&origin, "example.invalid"));
    let at_relation = async {
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            let rows: Vec<(i32, bool)> = sqlx::query_as(
                "SELECT DISTINCT a.pid,a.query_start < ($2::timestamp AT TIME ZONE 'UTC')
                 FROM pg_catalog.pg_stat_activity a JOIN pg_catalog.pg_locks l ON l.pid=a.pid
                 WHERE a.datname=current_database() AND a.usename='mailtron_app'
                 AND a.wait_event_type='Lock' AND l.locktype='relation'
                 AND l.relation='mailtron.identity_domains'::regclass
                 AND l.mode='AccessShareLock' AND NOT l.granted
                 AND $1=ANY(pg_catalog.pg_blocking_pids(a.pid))
                 AND a.query LIKE '%identity_recipient_domains%'
                 AND a.query LIKE '%identity_smtp_credentials%'",
            )
            .bind(holder)
            .bind(&immutable.0)
            .fetch_all(&mut observer)
            .await
            .unwrap();
            if let [(pid, before_expiry)] = rows.as_slice() {
                assert!(
                    *before_expiry,
                    "actual domain query did not begin before Session expiry"
                );
                return *pid;
            }
            assert!(rows.is_empty(), "ambiguous actual domain relation waiter");
            assert!(
                Instant::now() < end,
                "domain helper did not reach its actual relation-lock wait"
            );
            sleep(Duration::from_millis(10)).await;
        }
    };
    let pid = tokio::select! {
        biased;
        _=pending.as_mut()=>panic!("domain helper completed before actual relation-wait witness"),
        pid=at_relation=>pid,
    };
    let expiry = async {
        let end = Instant::now() + Duration::from_secs(15);
        loop {
            let expired: bool = sqlx::query_scalar(
                "SELECT session_password_expires_legacy<=
                 to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') COLLATE \"C\"
                 FROM mailtron.identity_webauthn WHERE id=11 AND box_address=$1",
            )
            .bind(USER)
            .fetch_one(&mut observer)
            .await
            .unwrap();
            if expired {
                return;
            }
            assert!(
                Instant::now() < end,
                "Session failed to expire by actual PostgreSQL clock"
            );
            sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        biased;
        _=pending.as_mut()=>panic!("domain helper completed while its actual relation lock remained held"),
        ()=expiry=>(),
    }
    sqlx::raw_sql("COMMIT").execute(&mut owner).await.unwrap();
    let observed = timeout(WAIT, pending)
        .await
        .expect("domain lookup did not resume after lock release");
    backend_gone(&mut observer, pid).await;
    let transport_live = origin.is_live();
    let revalidation = auth.revalidate(origin.grant()).await;
    let after: (String, i64) = sqlx::query_as(
        "SELECT session_password_expires_legacy,auth_version FROM mailtron.identity_webauthn
         WHERE id=11 AND box_address=$1",
    )
    .bind(USER)
    .fetch_one(&mut owner)
    .await
    .unwrap();

    // Always complete known resource cleanup before the desired semantic RED
    // assertion; an old helper returns Ok(true) here, not an expected I/O error.
    drop(origin);
    drop(state);
    drop(actor);
    drop(peer);
    drop(backend);
    drop(auth);
    owner.close().await.unwrap();
    observer.close().await.unwrap();
    let mut services =
        Arc::try_unwrap(services).unwrap_or_else(|_| panic!("domain fixture retained services"));
    services.shutdown().await.unwrap();
    drop(services);
    factory.close().await.expect("actual codec worker reaped");
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
    assert!(
        transport_live,
        "witness must concern DB time expiry, not transport revocation"
    );
    assert_eq!(revalidation, Ok(false));
    assert_eq!(after, immutable, "credential changed while lookup waited");
    assert_eq!(
        observed,
        Err(SmtpAuthError::InvalidInput),
        "DOMAIN_SESSION_EXPIRY_AFTER_RELATION_WAIT: helper accepted pre-wait statement_timestamp after actual Session expiry"
    );
}
