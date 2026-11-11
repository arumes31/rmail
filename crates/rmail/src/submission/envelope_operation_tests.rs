//! Actual socket/state guard boundaries without fabricating admission grants.
use super::{ConnectionIoActor, EnvelopeCommand, Limits, State};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    time::{Instant, timeout},
};

const REPLY: &[u8] = b"250 2.0.0 bounded guard probe\r\n";

#[tokio::test]
async fn cancelled_envelope_reply_closes_actual_duplex_and_rotates_state_epoch() {
    let (transport, mut peer) = tokio::io::duplex(1);
    let mut actor = ConnectionIoActor::new(transport);
    let mut state = State::<()>::default();
    let epoch = state.epoch.clone();
    let mut operation = EnvelopeCommand::new(&mut actor, &mut state);
    let mut response = Box::pin(operation.respond(
        REPLY,
        Limits::default(),
        Instant::now() + Duration::from_secs(5),
    ));
    tokio::select! {
        biased;
        _ = response.as_mut() => panic!("bounded actual duplex unexpectedly accepted full reply"),
        byte = peer.read_u8() => assert_eq!(byte.unwrap(), REPLY[0]),
    }
    drop(response);
    drop(operation);
    assert!(!Arc::ptr_eq(&epoch, &state.epoch));
    assert!(state.envelope.is_none());
    assert!(actor.into_inner().is_err());
    // At most the one already buffered byte may precede actual transport EOF.
    let mut tail = Vec::new();
    timeout(Duration::from_secs(1), peer.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert!(tail.len() <= 1);
}

#[tokio::test]
async fn stale_envelope_operation_cannot_write_or_restore_state() {
    let (transport, mut peer) = tokio::io::duplex(128);
    let mut actor = ConnectionIoActor::new(transport);
    let mut state = State::<()>::default();
    let mut operation = EnvelopeCommand::new(&mut actor, &mut state);
    // Deliberate private invariant fault, not a claimed concurrent wire event.
    operation.state.reset_envelope();
    assert!(
        operation
            .respond(
                REPLY,
                Limits::default(),
                Instant::now() + Duration::from_secs(5)
            )
            .await
            .is_err()
    );
    drop(operation);
    assert!(actor.into_inner().is_err());
    let mut bytes = Vec::new();
    timeout(Duration::from_secs(1), peer.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(bytes.is_empty());
}

#[tokio::test]
async fn successful_envelope_reply_preserves_current_epoch_and_actual_transport() {
    let (transport, mut peer) = tokio::io::duplex(128);
    let mut actor = ConnectionIoActor::new(transport);
    let mut state = State::<()>::default();
    let epoch = state.epoch.clone();
    let mut operation = EnvelopeCommand::new(&mut actor, &mut state);
    operation
        .respond(
            REPLY,
            Limits::default(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
    drop(operation);
    assert!(Arc::ptr_eq(&epoch, &state.epoch));
    assert!(actor.into_inner().is_ok());
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, REPLY);
}
