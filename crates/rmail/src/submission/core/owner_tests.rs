//! Real PG/AUTH/codec/owner component contract; transport is bounded duplex.
//! MAIL/RCPT-only: no declared DATA, active spool file, wire354 or publication.
#![cfg(target_os = "linux")]

use super::super::{
    ConnectionIoActor, CoreBackend, EnvelopeCommand, Limits, State, authenticate,
    envelope_core_tests::{PASSWORD, USER, core_config, prepare_database},
    input::parse_mail_input,
    reply_ack,
};
use super::{CoreError, EnvelopeOwner, MailRcptCoreServices};
use crate::{
    header_decode::HeaderDecodeFactory,
    message_stream::SpoolService,
    mime_body::{BodyFactory, BodyLimits, BodyProfile},
    smtp_auth::{RecipientRejection, SmtpAuthGrant},
    smtp_input::BufferEncoding,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    time::{Instant, timeout},
};

const WAIT: Duration = Duration::from_secs(10);
const RCPT_OK: &[u8] = b"250 2.1.5 Recipient OK\r\n";

async fn acknowledge_recipient(
    actor: &mut ConnectionIoActor<DuplexStream>,
    peer: &mut DuplexStream,
) {
    let mut received = vec![0_u8; RCPT_OK.len()];
    let (ack, read) = timeout(WAIT, async {
        tokio::join!(
            reply_ack(actor, RCPT_OK, Limits::default(), Instant::now() + WAIT),
            peer.read_exact(&mut received)
        )
    })
    .await
    .expect("bounded same-actor RCPT exchange timeout");
    read.expect("actual duplex recipient bytes");
    assert_eq!(received, RCPT_OK);
    assert!(actor.acknowledges(ack.expect("actual recipient write/flush")));
}

#[tokio::test]
#[ignore = "requires fresh real isolated PostgreSQL, actual AUTH and actual Linux codec"]
async fn mail_rcpt_owner_postgres_component_contract() {
    let auth = prepare_database().await;
    let factory = Arc::new(
        HeaderDecodeFactory::new()
            .await
            .expect("actual pinned Linux codec factory"),
    );
    let body = BodyFactory::new(
        Arc::clone(&factory),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .expect("actual body factory");
    let directory = tempfile::tempdir().unwrap();
    let spool = SpoolService::new(directory.path().to_path_buf(), 4).unwrap();
    let mut config = core_config();
    config.max_recipients = 2;
    config.input.mail.rfc1869_strict = false;
    let services = Arc::new(MailRcptCoreServices::new(body, spool, config).unwrap());
    let backend = CoreBackend {
        auth: auth.clone(),
        services: services.clone(),
    };
    let (transport, mut peer) = tokio::io::duplex(1);
    let mut actor = ConnectionIoActor::new(transport);
    let mut credentials = vec![0];
    credentials.extend_from_slice(USER.as_bytes());
    credentials.push(0);
    credentials.extend_from_slice(PASSWORD);
    let arguments = format!("PLAIN {}", STANDARD.encode(credentials));
    let mut auth_bytes = Vec::new();
    let (selected, ()) = timeout(WAIT, async {
        tokio::join!(
            authenticate(
                &mut actor,
                &arguments,
                &backend,
                Limits::default(),
                Instant::now() + WAIT
            ),
            async {
                loop {
                    assert!(auth_bytes.len() < 512);
                    let byte = peer.read_u8().await.unwrap();
                    auth_bytes.push(byte);
                    if byte == b'\n' {
                        break;
                    }
                }
            }
        )
    })
    .await
    .expect("actual bounded AUTH235 exchange");
    assert!(auth_bytes.starts_with(b"235 "));
    let selection = selected.unwrap().expect("actual AUTH235 selection");
    let grant = selection.grant.clone();
    let mut state = State::<SmtpAuthGrant>::default();
    state.bind_transport(&actor);
    state
        .install_selection(&backend, Some(selection), &mut actor)
        .unwrap();
    let binding_seed = state.core_binding.as_ref().unwrap().clone();

    let parsed = parse_mail_input(
        "FROM:<a@example.invalid> SIZE=0009 X-PROBE=first X-PROBE=second",
        true,
        config.input.mail,
    )
    .expect("one real MAIL parse");
    let parameter_allocation = parsed.parameters().as_ptr() as usize;
    let parameter_strings: Vec<usize> = parsed
        .parameters()
        .iter()
        .map(|p| p.as_ptr() as usize)
        .collect();
    let original_allocation = parsed.envelope().original().as_ptr() as usize;
    let original = parsed.envelope().original().to_owned();
    let parameters = parsed.parameters().to_vec();
    assert_eq!(parsed.parameter("X-PROBE"), Some(Some("second")));
    let mut owner = EnvelopeOwner::new(binding_seed.clone(), parsed, BufferEncoding::Utf8)
        .await
        .expect("actual same-parsed owner/body/spool construction");
    let retained = owner.input.parsed_mail();
    assert_eq!(
        retained.parameters().as_ptr() as usize,
        parameter_allocation
    );
    assert_eq!(
        retained
            .parameters()
            .iter()
            .map(|p| p.as_ptr() as usize)
            .collect::<Vec<_>>(),
        parameter_strings
    );
    assert_eq!(
        retained.envelope().original().as_ptr() as usize,
        original_allocation
    );
    assert_eq!(retained.envelope().original(), original);
    assert_eq!(retained.parameters(), parameters);
    assert_eq!(retained.profile(), config.input.mail);
    assert!(retained.esmtp());
    assert!(Arc::ptr_eq(&owner.binding.grant, &grant));
    assert!(Arc::ptr_eq(&owner.binding.services, &services));

    let first = owner
        .resolve("TO:<a@example.invalid> X-OWNER=first", true)
        .await
        .expect("actual first local-recipient resolution");
    assert!(
        owner.recipients.is_empty(),
        "provisional resolution accepted before reply ACK"
    );
    assert_eq!(owner.recipient_bytes, 0);
    assert!(Arc::ptr_eq(
        owner.pending.as_ref().unwrap(),
        &first.operation
    ));
    assert_eq!(first.parsed.parameters, ["X-OWNER=first"]);
    assert_eq!(
        first.plan.original_recipient(),
        first.parsed.envelope.original()
    );
    assert_eq!(
        first
            .plan
            .targets()
            .iter()
            .map(|t| t.address())
            .collect::<Vec<_>>(),
        [USER]
    );
    acknowledge_recipient(&mut actor, &mut peer).await;
    owner
        .commit(first)
        .expect("first actual candidate commit only after actor ACK");
    assert_eq!(owner.recipients.len(), 1);
    assert!(owner.pending.is_none());
    let first_bytes = owner.recipient_bytes;
    assert!(first_bytes > 0);
    assert!(matches!(
        owner
            .resolve("TO:<missing@example.invalid> X-OWNER=denied", true)
            .await,
        Err(CoreError::Rejected(RecipientRejection::UnknownUser))
    ));
    assert_eq!(owner.recipients.len(), 1);
    assert_eq!(owner.recipient_bytes, first_bytes);
    assert!(owner.pending.is_none());
    assert_eq!(owner.recipients[0].parsed.parameters, ["X-OWNER=first"]);

    let second = owner
        .resolve("TO:<a@example.invalid> X-OWNER=second X-OWNER=last", true)
        .await
        .expect("actual duplicate address with distinct original parameters");
    assert_eq!(
        owner.recipients.len(),
        1,
        "second provisional candidate committed without reply ACK"
    );
    assert_eq!(second.parsed.parameters, ["X-OWNER=second", "X-OWNER=last"]);
    acknowledge_recipient(&mut actor, &mut peer).await;
    owner
        .commit(second)
        .expect("second candidate after real actor ACK");
    assert_eq!(owner.recipients.len(), 2);
    assert!(owner.pending.is_none());
    for candidate in &owner.recipients {
        assert_eq!(candidate.parsed.envelope.user(), "a");
        assert_eq!(candidate.parsed.envelope.host(), "example.invalid");
        assert_eq!(
            candidate.plan.original_recipient(),
            candidate.parsed.envelope.original()
        );
        assert_eq!(
            candidate
                .plan
                .targets()
                .iter()
                .map(|t| t.address())
                .collect::<Vec<_>>(),
            [USER]
        );
    }
    assert_eq!(owner.recipients[0].parsed.parameters, ["X-OWNER=first"]);
    assert_eq!(
        owner.recipients[1].parsed.parameters,
        ["X-OWNER=second", "X-OWNER=last"]
    );
    let accepted_bytes = owner.recipient_bytes;
    assert!(accepted_bytes > first_bytes);
    assert!(matches!(
        owner
            .resolve("TO:<a@example.invalid> X-OWNER=third", true)
            .await,
        Err(CoreError::LimitExceeded)
    ));
    assert_eq!(owner.recipients.len(), 2);
    assert_eq!(owner.recipient_bytes, accepted_bytes);
    assert!(owner.pending.is_none());

    // Two actual owners with legitimate outstanding resolver candidates. Only
    // the private owner/operation incarnation differs; no fake candidate exists.
    let old_mail = parse_mail_input("FROM:<old@example.invalid>", true, config.input.mail).unwrap();
    let mut old_owner = EnvelopeOwner::new(binding_seed.clone(), old_mail, BufferEncoding::Utf8)
        .await
        .unwrap();
    let stale = old_owner
        .resolve("TO:<a@example.invalid> X-OWNER=stale", true)
        .await
        .unwrap();
    drop(old_owner);
    let replacement_mail = parse_mail_input(
        "FROM:<replacement@example.invalid>",
        true,
        config.input.mail,
    )
    .unwrap();
    let mut replacement =
        EnvelopeOwner::new(binding_seed.clone(), replacement_mail, BufferEncoding::Utf8)
            .await
            .unwrap();
    let current = replacement
        .resolve("TO:<a@example.invalid> X-OWNER=current", true)
        .await
        .unwrap();
    assert!(!Arc::ptr_eq(
        replacement.epoch.as_ref().unwrap(),
        &stale.epoch
    ));
    assert!(Arc::ptr_eq(
        replacement.pending.as_ref().unwrap(),
        &current.operation
    ));
    assert_eq!(replacement.commit(stale), Err(CoreError::InvalidState));
    assert!(replacement.recipients.is_empty());
    assert!(Arc::ptr_eq(
        replacement.pending.as_ref().unwrap(),
        &current.operation
    ));
    acknowledge_recipient(&mut actor, &mut peer).await;
    replacement
        .commit(current)
        .expect("foreign candidate did not consume fresh candidate");
    drop(replacement);

    // Move the SAME populated actual owner (A/A, real plans and retained MAIL)
    // into the real state/operation guard; there is no seeded fake grant/owner.
    let owner_epoch = Arc::clone(owner.epoch.as_ref().unwrap());
    state.envelope = Some(owner);
    assert_eq!(state.envelope.as_ref().unwrap().recipients.len(), 2);
    assert!(Arc::ptr_eq(
        state.envelope.as_ref().unwrap().epoch.as_ref().unwrap(),
        &owner_epoch
    ));
    let state_epoch = Arc::clone(&state.epoch);
    let mut operation = EnvelopeCommand::new(&mut actor, &mut state);
    assert_eq!(operation.envelope.as_ref().unwrap().recipients.len(), 2);
    let mut response =
        Box::pin(operation.respond(RCPT_OK, Limits::default(), Instant::now() + WAIT));
    tokio::select! {
        biased;
        _ = response.as_mut() => panic!("one-byte duplex accepted an entire reply without peer drain"),
        first = peer.read_u8() => assert_eq!(first.unwrap(),RCPT_OK[0]),
    }
    drop(response);
    drop(operation);
    assert!(!Arc::ptr_eq(&state_epoch, &state.epoch));
    assert!(state.envelope.is_none());
    assert!(
        state
            .grant
            .as_ref()
            .is_some_and(|retained| Arc::ptr_eq(retained, &grant)),
        "transaction cancellation replaced connection AUTH grant"
    );
    assert!(actor.into_inner().is_err());
    assert!(
        !binding_seed.origin.is_live(),
        "closed actual AUTH actor retained a live relay origin"
    );
    let mut tail = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert!(
        tail.len() <= 1,
        "cancelled real duplex emitted an unbounded reply tail"
    );
    drop(peer);
    drop(state);
    drop(binding_seed);
    drop(backend);
    assert_eq!(
        services.spool.active_files(),
        0,
        "MAIL/RCPT-only component should not invent a DATA spool file"
    );
    let mut services = Arc::try_unwrap(services)
        .unwrap_or_else(|_| panic!("cancelled actual owner retained core services"));
    services
        .shutdown()
        .await
        .expect("actual spool service shutdown");
    assert_eq!(services.spool.active_files(), 0);
    drop(services);
    factory.close().await.expect("actual codec factory close");
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}
