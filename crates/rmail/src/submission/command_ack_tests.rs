//! Actual command reply/ConnectionIoActor ownership at write/flush failure.
//! The transport is declared; the reply and actor paths are production code.

use super::{Limits, reply, reply_ack};
use crate::smtp_data::ConnectionIoActor;
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::Instant,
};

const RESPONSE: &[u8] = b"250 2.0.0 command response\r\n";

#[derive(Clone, Copy)]
enum WriteMode {
    Accept,
    Zero,
    FailAfterPrefix,
}

#[derive(Clone, Copy)]
enum FlushMode {
    Ready,
    Pending,
    Fail,
    SynchronousLateReady(Instant),
}

#[derive(Default)]
struct Trace {
    accepted: Mutex<Vec<u8>>,
    flush_polls: AtomicUsize,
    flush_entered: Notify,
    late_ready: AtomicBool,
}

struct Transport {
    trace: Arc<Trace>,
    mode: WriteMode,
    flush_mode: FlushMode,
}

fn transport(mode: WriteMode, hold_flush: bool) -> (ConnectionIoActor<Transport>, Arc<Trace>) {
    transport_with_flush(
        mode,
        if hold_flush {
            FlushMode::Pending
        } else {
            FlushMode::Ready
        },
    )
}

fn transport_with_flush(
    mode: WriteMode,
    flush_mode: FlushMode,
) -> (ConnectionIoActor<Transport>, Arc<Trace>) {
    let trace = Arc::new(Trace::default());
    (
        ConnectionIoActor::new(Transport {
            trace: trace.clone(),
            mode,
            flush_mode,
        }),
        trace,
    )
}

impl AsyncRead for Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut accepted = this.trace.accepted.lock().unwrap();
        match this.mode {
            WriteMode::Accept => {
                accepted.extend_from_slice(bytes);
                Poll::Ready(Ok(bytes.len()))
            }
            WriteMode::Zero => Poll::Ready(Ok(0)),
            WriteMode::FailAfterPrefix if accepted.is_empty() => {
                let count = bytes.len().min(7);
                accepted.extend_from_slice(&bytes[..count]);
                Poll::Ready(Ok(count))
            }
            WriteMode::FailAfterPrefix => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "declared command transport write failure",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.trace.flush_polls.fetch_add(1, Ordering::SeqCst);
        match this.flush_mode {
            FlushMode::Pending => {
                // notify_one retains a permit if the observation future has not
                // been polled yet. No timer or assumed scheduler delay is needed.
                this.trace.flush_entered.notify_one();
                Poll::Pending
            }
            FlushMode::Ready => Poll::Ready(Ok(())),
            FlushMode::Fail => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "declared command transport flush failure",
            ))),
            FlushMode::SynchronousLateReady(cutoff) => {
                // Deliberately non-yielding transport: timeout_at may observe
                // Ready before polling its timer. Measure the real deadline
                // crossing, rather than assuming how the executor is scheduled.
                let remaining =
                    (cutoff + Duration::from_millis(1)).saturating_duration_since(Instant::now());
                assert!(remaining <= Duration::from_millis(20));
                std::thread::sleep(remaining);
                assert!(
                    Instant::now() >= cutoff,
                    "declared synchronous flush did not cross deadline"
                );
                this.trace.late_ready.store(true, Ordering::SeqCst);
                Poll::Ready(Ok(()))
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

#[tokio::test]
async fn cancelled_command_reply_at_pending_flush_closes_actual_actor() {
    let (mut actor, trace) = transport(WriteMode::Accept, true);
    let mut operation = Box::pin(reply(&mut actor, RESPONSE, Limits::default(), deadline()));
    tokio::select! {
        biased;
        _ = operation.as_mut() => panic!("command reply completed while actual flush remained pending"),
        _ = trace.flush_entered.notified() => {}
    }
    assert_eq!(&*trace.accepted.lock().unwrap(), RESPONSE);
    assert!(trace.flush_polls.load(Ordering::SeqCst) > 0);
    drop(operation);
    assert!(
        actor.into_inner().is_err(),
        "cancelled command reply returned the actual transport without a flush acknowledgment"
    );
}

#[tokio::test]
async fn command_reply_write_zero_closes_actual_actor() {
    let (mut actor, trace) = transport(WriteMode::Zero, false);
    assert!(
        reply(&mut actor, RESPONSE, Limits::default(), deadline())
            .await
            .is_err()
    );
    assert!(trace.accepted.lock().unwrap().is_empty());
    assert_eq!(trace.flush_polls.load(Ordering::SeqCst), 0);
    assert!(
        actor.into_inner().is_err(),
        "WriteZero command failure left the actual transport reusable"
    );
}

#[tokio::test]
async fn command_reply_io_error_after_prefix_closes_actual_actor() {
    let (mut actor, trace) = transport(WriteMode::FailAfterPrefix, false);
    assert!(
        reply(&mut actor, RESPONSE, Limits::default(), deadline())
            .await
            .is_err()
    );
    assert_eq!(&*trace.accepted.lock().unwrap(), &RESPONSE[..7]);
    assert_eq!(trace.flush_polls.load(Ordering::SeqCst), 0);
    assert!(
        actor.into_inner().is_err(),
        "partial command response write failure left the actual transport reusable"
    );
}

#[tokio::test]
async fn successful_command_reply_flush_retains_actual_transport() {
    let (mut actor, trace) = transport(WriteMode::Accept, false);
    assert!(
        reply(&mut actor, RESPONSE, Limits::default(), deadline())
            .await
            .is_ok(),
        "actual command write and flush failed"
    );
    assert_eq!(&*trace.accepted.lock().unwrap(), RESPONSE);
    assert_eq!(trace.flush_polls.load(Ordering::SeqCst), 1);
    assert!(
        actor.into_inner().is_ok(),
        "successful local write/flush unexpectedly lost the actual transport"
    );
}

#[tokio::test]
async fn command_reply_flush_error_closes_actual_actor() {
    let (mut actor, trace) = transport_with_flush(WriteMode::Accept, FlushMode::Fail);
    assert!(
        reply(&mut actor, RESPONSE, Limits::default(), deadline())
            .await
            .is_err()
    );
    assert_eq!(&*trace.accepted.lock().unwrap(), RESPONSE);
    assert_eq!(trace.flush_polls.load(Ordering::SeqCst), 1);
    assert!(
        actor.into_inner().is_err(),
        "flush failure left the actual command transport reusable"
    );
}

#[tokio::test]
async fn command_reply_real_deadline_at_pending_flush_closes_actual_actor() {
    let (mut actor, trace) = transport(WriteMode::Accept, true);
    let cutoff = Instant::now() + Duration::from_millis(20);
    let mut operation = Box::pin(reply(&mut actor, RESPONSE, Limits::default(), cutoff));
    tokio::select! {
        biased;
        _ = operation.as_mut() => panic!("command reply completed before the declared pending flush boundary"),
        _ = trace.flush_entered.notified() => {}
    }
    assert_eq!(&*trace.accepted.lock().unwrap(), RESPONSE);
    // Await the production timeout itself; no guessed sleep determines failure.
    assert!(operation.await.is_err());
    assert!(Instant::now() >= cutoff);
    assert!(trace.flush_polls.load(Ordering::SeqCst) > 0);
    assert!(
        actor.into_inner().is_err(),
        "expired pending flush returned the actual transport"
    );
}

#[tokio::test]
async fn command_reply_already_expired_deadline_closes_without_any_write() {
    let (mut actor, trace) = transport(WriteMode::Accept, false);
    let cutoff = Instant::now() - Duration::from_millis(1);
    assert!(
        reply(&mut actor, RESPONSE, Limits::default(), cutoff)
            .await
            .is_err()
    );
    assert!(
        trace.accepted.lock().unwrap().is_empty(),
        "already expired reply performed a write"
    );
    assert_eq!(trace.flush_polls.load(Ordering::SeqCst), 0);
    assert!(
        actor.into_inner().is_err(),
        "already expired reply returned the actual transport"
    );
}

#[tokio::test]
async fn command_reply_synchronously_ready_flush_after_deadline_is_rejected() {
    let cutoff = Instant::now() + Duration::from_millis(10);
    let (mut actor, trace) =
        transport_with_flush(WriteMode::Accept, FlushMode::SynchronousLateReady(cutoff));
    assert!(
        reply(&mut actor, RESPONSE, Limits::default(), cutoff)
            .await
            .is_err()
    );
    assert_eq!(&*trace.accepted.lock().unwrap(), RESPONSE);
    assert_eq!(trace.flush_polls.load(Ordering::SeqCst), 1);
    assert!(
        trace.late_ready.load(Ordering::SeqCst),
        "test never reached a measured late Ready flush"
    );
    assert!(Instant::now() >= cutoff);
    assert!(
        actor.into_inner().is_err(),
        "synchronously late flush minted a reusable command transport"
    );
}

#[tokio::test]
async fn command_ack_rejects_foreign_actor_without_consuming_its_fresh_ack() {
    let (mut issuer, _) = transport(WriteMode::Accept, false);
    let (mut other, _) = transport(WriteMode::Accept, false);
    let foreign = reply_ack(&mut issuer, RESPONSE, Limits::default(), deadline())
        .await
        .unwrap();
    let own = reply_ack(&mut other, RESPONSE, Limits::default(), deadline())
        .await
        .unwrap();
    assert!(
        !other.acknowledges(foreign),
        "foreign actor accepted another actor's write acknowledgment"
    );
    assert!(
        other.acknowledges(own),
        "foreign acknowledgment erased the actor's own current acknowledgment"
    );
}

#[tokio::test]
async fn command_ack_new_success_invalidates_old_ack_but_preserves_current_ack() {
    let (mut actor, _) = transport(WriteMode::Accept, false);
    let old = reply_ack(&mut actor, RESPONSE, Limits::default(), deadline())
        .await
        .unwrap();
    let current = reply_ack(&mut actor, RESPONSE, Limits::default(), deadline())
        .await
        .unwrap();
    assert!(
        !actor.acknowledges(old),
        "a later command write left an earlier acknowledgment valid"
    );
    assert!(
        actor.acknowledges(current),
        "stale acknowledgment consumed the current operation's acknowledgment"
    );
    assert!(actor.into_inner().is_ok());
}

#[tokio::test]
async fn command_ack_close_invalidates_successful_write_ack() {
    let (mut actor, _) = transport(WriteMode::Accept, false);
    let ack = reply_ack(&mut actor, RESPONSE, Limits::default(), deadline())
        .await
        .unwrap();
    actor.close();
    assert!(
        !actor.acknowledges(ack),
        "closed actor accepted an old write acknowledgment"
    );
    assert!(actor.into_inner().is_err());
}
