//! Actual acknowledged AUTH selections and private origin/plan boundaries.
//! No grant, selection, origin stamp or accepted state is fabricated here.
#![cfg(target_os = "linux")]

use super::{
    AuthenticatedSelection, AuthenticatedSubmissionOrigin, CoreBackend, Limits,
    MailRcptCoreServices, State,
    envelope_core_tests::{PASSWORD, USER, core_config, prepare_database},
};
use crate::{
    envelope_address::{EnvelopeProfile, parse_envelope},
    header_decode::HeaderDecodeFactory,
    message_stream::SpoolService,
    mime_body::{BodyFactory, BodyLimits, BodyProfile},
    smtp_auth::{
        RecipientError, RecipientLimits, RecipientPlan, RecipientResolution, RecipientTargetKind,
        SmtpAuthGrant, SmtpAuthPolicy, SmtpAuthenticator,
    },
    smtp_data::ConnectionIoActor,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::{
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    time::{Instant, timeout},
};

const WAIT: Duration = Duration::from_secs(10);

fn auth_args() -> String {
    let mut input = Vec::new();
    input.push(0);
    input.extend_from_slice(USER.as_bytes());
    input.push(0);
    input.extend_from_slice(PASSWORD);
    format!("PLAIN {}", STANDARD.encode(input))
}

async fn actual_selection(
    backend: &CoreBackend,
) -> (
    AuthenticatedSelection<SmtpAuthGrant>,
    ConnectionIoActor<DuplexStream>,
    DuplexStream,
) {
    let (mut peer, stream) = tokio::io::duplex(512);
    let mut actor = ConnectionIoActor::new(stream);
    let selected = selection_on_actor(backend, &mut actor, &mut peer).await;
    (selected, actor, peer)
}

async fn selection_on_actor(
    backend: &CoreBackend,
    actor: &mut ConnectionIoActor<DuplexStream>,
    peer: &mut DuplexStream,
) -> AuthenticatedSelection<SmtpAuthGrant> {
    let args = auth_args();
    let deadline = Instant::now() + WAIT;
    let authenticate = super::authenticate(actor, &args, backend, Limits::default(), deadline);
    let response = async {
        let mut bytes = Vec::new();
        loop {
            assert!(
                bytes.len() < 512,
                "bounded actual AUTH reply exceeded limit"
            );
            let byte = peer.read_u8().await.expect("read actual AUTH reply");
            bytes.push(byte);
            if bytes.ends_with(b"\r\n") {
                break;
            }
        }
        assert!(
            bytes.starts_with(b"235 "),
            "actual credential AUTH did not succeed"
        );
    };
    let (selected, ()) = timeout(WAIT, async { tokio::join!(authenticate, response) })
        .await
        .expect("actual AUTH selection timeout");
    selected
        .expect("actual AUTH exchange failed")
        .expect("actual AUTH selection absent")
}

async fn submission_plan(
    auth: &SmtpAuthenticator,
    origin: &AuthenticatedSubmissionOrigin,
    recipient: &str,
) -> RecipientPlan {
    let input = parse_envelope(recipient, EnvelopeProfile::Strict).unwrap();
    match auth
        .inspect_submission_recipient(
            origin,
            &input,
            EnvelopeProfile::Strict,
            RecipientLimits::default(),
        )
        .await
        .expect("actual origin recipient inspection")
    {
        RecipientResolution::Resolved(plan) => plan,
        _ => panic!("actual acknowledged Submission origin did not resolve recipient"),
    }
}

async fn set_recipient_policy_enabled(enabled: bool) {
    let options = std::env::var("MAILTRON_TEST_MIGRATOR_URL")
        .expect("isolated policy maintenance URL required")
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated policy maintenance configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    timeout(WAIT, async {
        let mut maintenance = PgConnection::connect_with(&options)
            .await
            .unwrap_or_else(|_| panic!("isolated policy maintenance connection failed"));
        let changed =
            sqlx::query("UPDATE mailtron.smtp_recipient_policy SET enabled=$1 WHERE singleton")
                .bind(enabled)
                .execute(&mut maintenance)
                .await
                .expect("actual isolated policy update failed");
        assert_eq!(changed.rows_affected(), 1);
        maintenance
            .close()
            .await
            .expect("close policy maintenance connection");
    })
    .await
    .expect("isolated policy maintenance operation timeout");
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL, actual AUTH and Linux codec services"]
async fn authenticated_origin_component_postgres_contract() {
    let auth = prepare_database().await;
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
    let mut state = State::<SmtpAuthGrant>::default();

    let (selection, mut selected_actor, mut selected_peer) = actual_selection(&backend).await;
    state.bind_transport(&selected_actor);
    state
        .install_selection(&backend, Some(selection), &mut selected_actor)
        .unwrap();
    let first = Arc::clone(
        &state
            .core_binding
            .as_ref()
            .expect("installed actual core binding")
            .origin,
    );
    let first_grant = Arc::clone(state.grant.as_ref().expect("installed actual credential"));
    assert!(first.is_live());
    assert!(first.matches(&first_grant, state.transport.as_ref().unwrap()));
    // Actual MAIL-domain observation for Source SRS: domain existence is
    // independent of the authenticated mailbox and external RCPT plans.
    assert!(
        auth.submission_sender_domain_is_local(&first, "example.invalid")
            .await
            .unwrap()
    );
    assert!(
        !auth
            .submission_sender_domain_is_local(&first, "absent.invalid")
            .await
            .unwrap()
    );
    assert!(matches!(
        auth.submission_sender_domain_is_local(&first, &"x".repeat(1025))
            .await,
        Err(crate::smtp_auth::SmtpAuthError::LimitExceeded)
    ));

    // Only another real actor can supply the foreign transport identity.
    let (other_peer, other_stream) = tokio::io::duplex(512);
    let mut other_actor = ConnectionIoActor::new(other_stream);
    assert!(!first.matches(&first_grant, &other_actor.transport_identity()));

    let remote = parse_envelope("outside@external.invalid", EnvelopeProfile::Strict).unwrap();
    assert!(
        matches!(
            auth.inspect_recipient(
                first.grant(),
                &remote,
                EnvelopeProfile::Strict,
                RecipientLimits::default()
            )
            .await
            .expect("real observation-only remote decision"),
            RecipientResolution::NotLocal
        ),
        "fixture observation policy must remain nonrelaying"
    );
    let first_plan = submission_plan(&auth, &first, "outside@external.invalid").await;
    assert_eq!(first_plan.targets().len(), 1);
    assert_eq!(first_plan.targets()[0].kind(), RecipientTargetKind::Remote);
    assert!(
        !auth
            .recipient_plan_is_current(first.grant(), &first_plan)
            .await
            .unwrap(),
        "public observation freshness accepted a Submission-origin plan"
    );
    assert!(
        auth.submission_recipient_plan_is_current(&first, &first_plan)
            .await
            .unwrap()
    );

    // A real Submission origin overrides only the observation relay setting.
    // Disabling the actual policy still denies lookup and invalidates plans,
    // without revoking the acknowledged connection's authentication origin.
    set_recipient_policy_enabled(false).await;
    assert!(first.is_live());
    assert!(first.matches(&first_grant, state.transport.as_ref().unwrap()));
    assert!(matches!(
        auth.inspect_submission_recipient(
            &first,
            &remote,
            EnvelopeProfile::Strict,
            RecipientLimits::default(),
        )
        .await,
        Err(RecipientError::PolicyDisabled)
    ));
    assert!(
        !auth
            .submission_recipient_plan_is_current(&first, &first_plan)
            .await
            .unwrap()
    );
    set_recipient_policy_enabled(true).await;
    assert!(first.is_live());
    assert!(
        !auth
            .submission_recipient_plan_is_current(&first, &first_plan)
            .await
            .unwrap(),
        "reenabling policy rehabilitated an old policy-version plan"
    );
    // Refresh after the real version trigger so subsequent issuer/context/
    // stamp rejection witnesses cannot pass merely because the plan is stale.
    let first_plan = submission_plan(&auth, &first, "outside@external.invalid").await;
    assert!(
        auth.submission_recipient_plan_is_current(&first, &first_plan)
            .await
            .unwrap()
    );

    let local = parse_envelope(USER, EnvelopeProfile::Strict).unwrap();
    let observed = match auth
        .inspect_recipient(
            first.grant(),
            &local,
            EnvelopeProfile::Strict,
            RecipientLimits::default(),
        )
        .await
        .unwrap()
    {
        RecipientResolution::Resolved(plan) => plan,
        _ => panic!("actual local observation did not resolve"),
    };
    assert!(
        auth.recipient_plan_is_current(first.grant(), &observed)
            .await
            .unwrap()
    );
    assert!(
        !auth
            .submission_recipient_plan_is_current(&first, &observed)
            .await
            .unwrap(),
        "Submission freshness accepted an observation-only plan"
    );

    let foreign = SmtpAuthenticator::new(
        &std::env::var("MAILTRON_TEST_APP_URL").expect("isolated app URL"),
        SmtpAuthPolicy::default(),
    )
    .unwrap();
    assert!(matches!(
        foreign
            .submission_sender_domain_is_local(&first, "example.invalid")
            .await,
        Err(crate::smtp_auth::SmtpAuthError::InvalidInput)
    ));
    assert!(matches!(
        foreign
            .inspect_submission_recipient(
                &first,
                &remote,
                EnvelopeProfile::Strict,
                RecipientLimits::default()
            )
            .await,
        Err(RecipientError::InvalidGrant)
    ));
    assert!(
        !foreign
            .submission_recipient_plan_is_current(&first, &first_plan)
            .await
            .unwrap()
    );

    state.reset_envelope();
    assert!(
        first.is_live(),
        "RSET-style envelope reset revoked connection AUTH origin"
    );
    assert!(first.matches(&first_grant, state.transport.as_ref().unwrap()));
    assert!(
        auth.submission_recipient_plan_is_current(&first, &first_plan)
            .await
            .unwrap()
    );

    // A second real235 for identical credential data is a new incarnation,
    // not authority to consume an earlier origin's plan.
    let selection = selection_on_actor(&backend, &mut selected_actor, &mut selected_peer).await;
    state
        .install_selection(&backend, Some(selection), &mut selected_actor)
        .unwrap();
    let second = Arc::clone(&state.core_binding.as_ref().unwrap().origin);
    let second_grant = Arc::clone(state.grant.as_ref().unwrap());
    assert!(!Weak::ptr_eq(&first.stamp(), &second.stamp()));
    assert!(!second.matches(&first_grant, state.transport.as_ref().unwrap()));
    assert!(second.matches(&second_grant, state.transport.as_ref().unwrap()));
    assert!(
        !auth
            .submission_recipient_plan_is_current(&second, &first_plan)
            .await
            .unwrap()
    );
    assert!(
        !first.is_live(),
        "replaced selection left old AUTH origin live"
    );
    assert!(matches!(
        auth.submission_sender_domain_is_local(&first, "example.invalid")
            .await,
        Err(crate::smtp_auth::SmtpAuthError::InvalidInput)
    ));
    let second_plan = submission_plan(&auth, &second, "outside@external.invalid").await;
    assert!(
        auth.submission_recipient_plan_is_current(&second, &second_plan)
            .await
            .unwrap()
    );
    state.clear_authority();
    assert!(state.grant.is_none() && state.core_binding.is_none() && state.envelope.is_none());
    assert!(!second.is_live());
    assert!(
        !auth
            .submission_recipient_plan_is_current(&second, &second_plan)
            .await
            .unwrap()
    );

    let selection = selection_on_actor(&backend, &mut selected_actor, &mut selected_peer).await;
    state
        .install_selection(&backend, Some(selection), &mut selected_actor)
        .unwrap();
    let third = Arc::clone(&state.core_binding.as_ref().unwrap().origin);
    let third_plan = submission_plan(&auth, &third, "outside@external.invalid").await;
    third.revoke();
    assert!(!third.is_live());
    assert!(!third.matches(
        state.grant.as_ref().unwrap(),
        state.transport.as_ref().unwrap()
    ));
    assert!(matches!(
        auth.inspect_submission_recipient(
            &third,
            &remote,
            EnvelopeProfile::Strict,
            RecipientLimits::default()
        )
        .await,
        Err(RecipientError::InvalidGrant)
    ));
    assert!(
        !auth
            .submission_recipient_plan_is_current(&third, &third_plan)
            .await
            .unwrap()
    );
    state.clear_authority();

    let selection = selection_on_actor(&backend, &mut selected_actor, &mut selected_peer).await;
    state
        .install_selection(&backend, Some(selection), &mut selected_actor)
        .unwrap();
    let fourth = Arc::clone(&state.core_binding.as_ref().unwrap().origin);
    let fourth_plan = submission_plan(&auth, &fourth, "outside@external.invalid").await;
    let old_transport = state.transport.as_ref().unwrap().clone();
    state.reset_transport();
    assert!(state.transport.is_none());
    assert!(old_transport.same_as(&selected_actor.transport_identity()));
    assert!(state.grant.is_none() && state.core_binding.is_none() && state.envelope.is_none());
    assert!(!fourth.is_live());
    assert!(
        !auth
            .submission_recipient_plan_is_current(&fourth, &fourth_plan)
            .await
            .unwrap()
    );

    // A delayed completed AUTH cannot replace a later acknowledged selection
    // on the very same actual actor. Its old write ACK is no longer current.
    let delayed = selection_on_actor(&backend, &mut selected_actor, &mut selected_peer).await;
    let latest = selection_on_actor(&backend, &mut selected_actor, &mut selected_peer).await;
    let mut delayed_state = State::<SmtpAuthGrant>::default();
    delayed_state.bind_transport(&selected_actor);
    delayed_state
        .install_selection(&backend, Some(latest), &mut selected_actor)
        .unwrap();
    let latest_origin = Arc::clone(&delayed_state.core_binding.as_ref().unwrap().origin);
    let latest_grant = Arc::clone(delayed_state.grant.as_ref().unwrap());
    let latest_epoch = Arc::clone(&delayed_state.epoch);
    assert!(latest_origin.is_live());
    assert!(
        delayed_state
            .install_selection(&backend, Some(delayed), &mut selected_actor)
            .is_err()
    );
    assert!(latest_origin.is_live());
    assert!(Arc::ptr_eq(
        &latest_origin,
        &delayed_state.core_binding.as_ref().unwrap().origin,
    ));
    assert!(Arc::ptr_eq(
        &latest_grant,
        delayed_state.grant.as_ref().unwrap(),
    ));
    assert!(Arc::ptr_eq(&latest_epoch, &delayed_state.epoch));

    // A real selection from A cannot attach to state bound to actual actor B,
    // even when that B is the actor passed to installation. Reject before any
    // authority/epoch mutation; no token or identity field is fabricated.
    let cross_selection =
        selection_on_actor(&backend, &mut selected_actor, &mut selected_peer).await;
    let mut cross_state = State::<SmtpAuthGrant>::default();
    cross_state.bind_transport(&other_actor);
    let cross_epoch = Arc::clone(&cross_state.epoch);
    let cross_transport = cross_state.transport.as_ref().unwrap().clone();
    assert!(!cross_transport.same_as(&selected_actor.transport_identity()));
    assert!(other_actor.command_transport_available());
    assert!(
        cross_state
            .install_selection(&backend, Some(cross_selection), &mut other_actor)
            .is_err()
    );
    assert!(
        cross_state.grant.is_none()
            && cross_state.core_binding.is_none()
            && cross_state.envelope.is_none()
    );
    assert!(Arc::ptr_eq(&cross_epoch, &cross_state.epoch));
    assert!(
        cross_state
            .transport
            .as_ref()
            .unwrap()
            .same_as(&cross_transport)
    );

    let (closed_selection, mut closed_actor, closed_peer) = actual_selection(&backend).await;
    let mut closed_state = State::<SmtpAuthGrant>::default();
    closed_state.bind_transport(&closed_actor);
    let closed_epoch = Arc::clone(&closed_state.epoch);
    let closed_transport = closed_state.transport.as_ref().unwrap().clone();
    closed_actor.close();
    assert!(closed_transport.same_as(&closed_actor.transport_identity()));
    assert!(!closed_actor.command_transport_available());
    assert!(
        closed_state
            .install_selection(&backend, Some(closed_selection), &mut closed_actor)
            .is_err()
    );
    assert!(
        closed_state.grant.is_none()
            && closed_state.core_binding.is_none()
            && closed_state.envelope.is_none()
    );
    assert!(Arc::ptr_eq(&closed_epoch, &closed_state.epoch));
    assert!(
        closed_state
            .transport
            .as_ref()
            .unwrap()
            .same_as(&closed_transport)
    );

    // Actual235 write reaches a one-byte channel and cannot finish. The
    // concrete caller would install only the returned opaque selection.
    let (mut peer, stream) = tokio::io::duplex(1);
    let mut actor = ConnectionIoActor::new(stream);
    let mut cancelled_state = State::<SmtpAuthGrant>::default();
    cancelled_state.bind_transport(&actor);
    let transport_before = cancelled_state.transport.as_ref().unwrap().clone();
    let epoch_before = Arc::clone(&cancelled_state.epoch);
    let args = auth_args();
    let mut pending = Box::pin(async {
        let selected = super::authenticate(
            &mut actor,
            &args,
            &backend,
            Limits::default(),
            Instant::now() + WAIT,
        )
        .await?;
        cancelled_state.install_selection(&backend, selected, &mut actor)?;
        Ok::<(), ()>(())
    });
    timeout(WAIT, async {
        tokio::select! {
            _ = pending.as_mut() => panic!("actual partial235 unexpectedly produced a completed selection"),
            first_byte = peer.read_u8() => assert_eq!(first_byte.expect("observe actual partial235"), b'2'),
        }
    }).await.expect("actual partial235 was never written");
    drop(pending);
    assert!(
        cancelled_state.grant.is_none()
            && cancelled_state.core_binding.is_none()
            && cancelled_state.envelope.is_none()
    );
    assert!(
        cancelled_state
            .transport
            .as_ref()
            .unwrap()
            .same_as(&transport_before)
    );
    assert!(Arc::ptr_eq(&epoch_before, &cancelled_state.epoch));
    assert!(
        actor.into_inner().is_err(),
        "cancelled actual AUTH reply left transport reusable"
    );

    drop(state);
    drop(delayed_state);
    drop(selected_actor);
    drop(selected_peer);
    drop(cross_state);
    drop(other_actor);
    drop(other_peer);
    drop(closed_state);
    drop(closed_actor);
    drop(closed_peer);
    drop(cancelled_state);
    drop(backend);
    let mut services = Arc::try_unwrap(services).unwrap_or_else(|_| {
        panic!("component test retained core services after authority cleanup")
    });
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
