//! Controlled late Ready(Err) regression, not an operating-system I/O witness.
//! Actual RAM replay supplies bytes to an explicitly injected faulty sink.
use mailtron::message_stream::{
    MessageStream, MessageStreamProfile, ReplayOptions, SpoolService, StreamError, StreamLimits,
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::AsyncWrite;

enum FaultAt {
    Write,
    Flush,
}

struct InjectedLateError {
    fault_at: FaultAt,
    fault_observed: bool,
    accepted_bytes: usize,
}

impl InjectedLateError {
    fn new(fault_at: FaultAt) -> Self {
        Self {
            fault_at,
            fault_observed: false,
            accepted_bytes: 0,
        }
    }

    fn fail_after_controlled_spin(&mut self) -> Poll<io::Result<()>> {
        let end = Instant::now() + Duration::from_millis(20);
        while Instant::now() < end {
            std::hint::spin_loop();
        }
        self.fault_observed = true;
        Poll::Ready(Err(io::Error::other("injected late Ready error")))
    }
}

impl AsyncWrite for InjectedLateError {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.fault_at, FaultAt::Write) {
            return self.fail_after_controlled_spin().map_ok(|()| bytes.len());
        }
        self.accepted_bytes += bytes.len();
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.fault_at, FaultAt::Flush) {
            return self.fail_after_controlled_spin();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn check_late_error(fault_at: FaultAt) {
    let directory = tempfile::tempdir().unwrap();
    let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
    let mut stream = MessageStream::new(
        &service,
        "injected-late-ready",
        MessageStreamProfile { spool_after: None },
        StreamLimits {
            operation_timeout: Duration::from_millis(5),
            ..StreamLimits::default()
        },
    )
    .unwrap();
    stream.add_line(b"actual RAM replay\r\n").await.unwrap();
    stream.finish().await.unwrap();
    assert!(!stream.spooling());
    assert!(stream.is_finished());
    let mut writer = InjectedLateError::new(fault_at);
    let result = stream
        .replay_to(&[], ReplayOptions::default(), &mut writer)
        .await;
    let finished_after_error = stream.is_finished();
    let retry = stream
        .replay_to(&[], ReplayOptions::default(), &mut Vec::new())
        .await;
    let cleanup = stream.close().await;
    let shutdown = service.shutdown().await;

    assert!(
        writer.fault_observed,
        "the injected poll must actually execute"
    );
    assert!(
        matches!(result, Err(StreamError::Timeout)),
        "the elapsed operation deadline takes precedence over a late Ready(Err)"
    );
    assert!(
        !finished_after_error,
        "failed replay invalidates the stream"
    );
    assert!(matches!(retry, Err(StreamError::Closed)));
    assert!(cleanup.is_ok() && shutdown.is_ok());
    assert_eq!(service.active_files(), 0);
    match writer.fault_at {
        FaultAt::Write => assert_eq!(writer.accepted_bytes, 0),
        FaultAt::Flush => assert_eq!(writer.accepted_bytes, b"actual RAM replay\r\n".len()),
    }
}

#[tokio::test]
async fn injected_late_ready_write_error_returns_timeout_and_poisons_replay() {
    check_late_error(FaultAt::Write).await;
}

#[tokio::test]
async fn injected_late_ready_flush_error_returns_timeout_and_poisons_replay() {
    check_late_error(FaultAt::Flush).await;
}
