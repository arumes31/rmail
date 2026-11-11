//! Actual flushed Node RPC cancellation and service-owned replacement/reaping.
use super::*;
use std::future::{Future, poll_fn};
use std::task::Poll;

const WAIT: Duration = Duration::from_secs(40);

#[tokio::test]
async fn cancelled_flushed_calendar_rpc_reaps_old_and_recovers_same_service() {
    let old = AttachmentPrimitiveFactory::new().await.unwrap();
    let old_pid = old.test_pid();
    let gate = old.test_hold_next_flushed_request().unwrap();
    let service = CalendarService::new(old.clone());
    let mut cancelled = Box::pin(service.current("UTC"));
    tokio::time::timeout(WAIT, async {
        tokio::select! {
            _ = gate.entered.notified() => {},
            _ = cancelled.as_mut() => panic!("held actual flushed calendar RPC completed"),
        }
    })
    .await
    .expect("actual calendar request was never flushed");
    drop(cancelled);
    // This is the real poisoning condition from the primitive's cancellation
    // contract, not a fabricated reply/date or a manually toggled service flag.
    assert!(
        old.calendar(0, "UTC", Duration::from_secs(1))
            .await
            .is_err()
    );
    let observed = tokio::time::timeout(WAIT, service.current("UTC"))
        .await
        .unwrap()
        .unwrap_or_else(|_| panic!("same configured calendar service did not recover"));
    assert!(
        old.test_is_reaped(),
        "replacement ran before actual old supervisor reaping"
    );
    assert!((1..=12).contains(&observed.month) && (1..=31).contains(&observed.day));
    let replacement = service
        .worker
        .lock()
        .await
        .primitive
        .as_ref()
        .unwrap()
        .clone();
    assert_ne!(replacement.test_pid(), old_pid);
    // No operator reconfiguration, Source allow flag or fake timestamp is
    // supplied. A second actual call reuses the newly verified worker.
    let next = tokio::time::timeout(WAIT, service.current("UTC"))
        .await
        .unwrap()
        .unwrap_or_else(|_| panic!("recovered calendar service was not reusable"));
    assert!((1..=12).contains(&next.month) && (1..=31).contains(&next.day));
    assert_eq!(
        service
            .worker
            .lock()
            .await
            .primitive
            .as_ref()
            .unwrap()
            .test_pid(),
        replacement.test_pid()
    );
    service.shutdown().await.unwrap();
    assert!(replacement.test_is_reaped());
}

#[tokio::test]
async fn cancelled_replacement_startup_retains_its_owned_join_handle() {
    let primitive = AttachmentPrimitiveFactory::new().await.unwrap();
    let service = CalendarService::new(primitive.clone());
    // A real protocol-invalid calendar request is a failed observation. The
    // service must retire it before rebuilding; no successful fields are forged.
    assert!(service.current("Invalid/Calendar_Zone").await.is_err());
    primitive.close().await.unwrap();
    let mut starting = Box::pin(service.current("UTC"));
    poll_fn(|cx| {
        assert!(starting.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(starting);
    {
        let worker = service.worker.lock().await;
        assert!(worker.primitive.is_none());
        assert!(
            worker.starting.is_some(),
            "cancelled request lost the actual startup handle"
        );
    }
    let actual = tokio::time::timeout(WAIT, service.current("UTC"))
        .await
        .unwrap()
        .unwrap_or_else(|_| panic!("retained actual startup did not complete"));
    assert!((1..=12).contains(&actual.month));
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancelling_serialized_waiter_does_not_poison_active_calendar_worker() {
    let primitive = AttachmentPrimitiveFactory::new().await.unwrap();
    let pid = primitive.test_pid();
    let gate = primitive.test_hold_next_flushed_request().unwrap();
    let service = CalendarService::new(primitive.clone());
    let mut active = Box::pin(service.current("UTC"));
    tokio::time::timeout(WAIT, async {
        tokio::select! {
            _ = gate.entered.notified() => {},
            _ = active.as_mut() => panic!("held active calendar request completed"),
        }
    })
    .await
    .expect("actual active request was never flushed");
    let mut waiting = Box::pin(service.current("UTC"));
    poll_fn(|cx| {
        assert!(
            waiting.as_mut().poll(cx).is_pending(),
            "concurrent calendar callers must serialize"
        );
        Poll::Ready(())
    })
    .await;
    drop(waiting);
    gate.release.notify_one();
    tokio::time::timeout(WAIT, active).await.unwrap().unwrap();
    assert!(!primitive.test_is_reaped());
    tokio::time::timeout(WAIT, service.current("UTC"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        service
            .worker
            .lock()
            .await
            .primitive
            .as_ref()
            .unwrap()
            .test_pid(),
        pid
    );
    service.shutdown().await.unwrap();
    assert!(primitive.test_is_reaped());
    assert!(
        service.current("UTC").await.is_err(),
        "explicit shutdown must not restart a worker"
    );
}
