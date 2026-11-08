//! Transport witnesses use real read/write/flush calls, never ready booleans.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const WAIT: Duration = Duration::from_secs(10);

async fn raw_completion(
    actor: &mut ConnectionIoActor<DuplexStream>,
    peer: &mut DuplexStream,
) -> FinalRefusalCompletion {
    peer.write_all(b".\r\n").await.unwrap();
    let mut guard = actor
        .begin_declared_data(
            DataFramingProfile { line_length: 64 },
            DataFramingLimits::default(),
            DataSocketTimeouts {
                idle: WAIT,
                total: WAIT,
            },
            DataResponseLimits::default(),
        )
        .unwrap();
    assert!(guard.next_frame().await.unwrap().is_dot());
    let completion = guard
        .write_final_refusal(RefusalReply::SoftFailure)
        .await
        .unwrap();
    let mut reply = [0; b"450 Message denied temporarily\r\n".len()];
    peer.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"450 Message denied temporarily\r\n");
    completion
}

#[tokio::test]
async fn final_refusal_completion_belongs_to_actual_restored_actor() {
    let (mut peer, socket) = tokio::io::duplex(4096);
    let mut actor = ConnectionIoActor::new(socket);
    let identity = actor.transport_identity();
    let completion = tokio::time::timeout(WAIT, raw_completion(&mut actor, &mut peer))
        .await
        .unwrap();
    assert!(identity.is_live() && actor.command_transport_available());
    let summary = actor.complete_final_refusal(completion).unwrap();
    assert_eq!(summary.refused_commands, 0);
    peer.write_all(b"NOOP\r\n").await.unwrap();
    let mut command = [0; 6];
    actor.read_exact(&mut command).await.unwrap();
    assert_eq!(&command, b"NOOP\r\n");
}

#[tokio::test]
async fn final_refusal_completion_rejects_foreign_and_later_io_operations() {
    for operation in ["foreign", "write", "read"] {
        let (mut peer, socket) = tokio::io::duplex(4096);
        let mut actor = ConnectionIoActor::new(socket);
        let completion = tokio::time::timeout(WAIT, raw_completion(&mut actor, &mut peer))
            .await
            .unwrap();
        match operation {
            "foreign" => {
                let (_other_peer, other_socket) = tokio::io::duplex(4096);
                let mut other = ConnectionIoActor::new(other_socket);
                assert!(other.complete_final_refusal(completion).is_err());
            }
            "write" => {
                let ack = actor
                    .write_command(b"250 later\r\n", Instant::now() + WAIT)
                    .await
                    .unwrap();
                assert!(actor.acknowledges(ack));
                assert!(actor.complete_final_refusal(completion).is_err());
            }
            "read" => {
                peer.write_all(b"N").await.unwrap();
                assert_eq!(actor.read_u8().await.unwrap(), b'N');
                assert!(actor.complete_final_refusal(completion).is_err());
            }
            _ => unreachable!(),
        }
    }
}

#[cfg(target_os = "linux")]
mod actual_owner {
    use super::*;
    use crate::{
        data_headers::{DataCollectionProfile, DataCollectorLimits, DataPhase, LineDisposition},
        header_decode::{HeaderDecodeFactory, HeaderDecodeLimits},
        smtp_input::BufferEncoding,
        submission::SenderInputSettings,
    };
    use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
    use std::{
        future::{Future, poll_fn},
        sync::{Mutex, atomic::AtomicUsize},
        task::Waker,
    };

    #[derive(Clone, Copy)]
    enum WriteBehavior {
        Normal,
        Zero,
        PartialError,
        PartialPending,
    }

    struct Probe {
        reads: AtomicUsize,
        written: Mutex<Vec<u8>>,
        flush: AtomicUsize,
        waiter: Mutex<Option<Waker>>,
    }
    impl Probe {
        fn release(&self) {
            self.flush.store(1, Ordering::Release);
            if let Some(waiter) = self.waiter.lock().unwrap().take() {
                waiter.wake();
            }
        }
    }
    struct ControlledIo {
        probe: Arc<Probe>,
        input: &'static [u8],
        offset: usize,
        behavior: WriteBehavior,
        partial: bool,
    }
    impl ControlledIo {
        fn new(behavior: WriteBehavior, flush: usize) -> (Self, Arc<Probe>) {
            let probe = Arc::new(Probe {
                reads: AtomicUsize::new(0),
                written: Mutex::new(Vec::new()),
                flush: AtomicUsize::new(flush),
                waiter: Mutex::new(None),
            });
            (
                Self {
                    probe: Arc::clone(&probe),
                    input: b".\r\n",
                    offset: 0,
                    behavior,
                    partial: false,
                },
                probe,
            )
        }
    }
    impl AsyncRead for ControlledIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.probe.reads.fetch_add(1, Ordering::AcqRel);
            if this.offset == this.input.len() {
                return Poll::Pending;
            }
            let count = output.remaining().min(this.input.len() - this.offset);
            output.put_slice(&this.input[this.offset..this.offset + count]);
            this.offset += count;
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for ControlledIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let count = match this.behavior {
                WriteBehavior::Normal => bytes.len(),
                WriteBehavior::Zero => return Poll::Ready(Ok(0)),
                WriteBehavior::PartialError if this.partial => {
                    return Poll::Ready(Err(io::Error::other("controlled write failure")));
                }
                WriteBehavior::PartialPending if this.partial => return Poll::Pending,
                _ => bytes.len().min(2),
            };
            this.partial = true;
            this.probe
                .written
                .lock()
                .unwrap()
                .extend_from_slice(&bytes[..count]);
            Poll::Ready(Ok(count))
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.probe.flush.load(Ordering::Acquire) {
                0 => {
                    *self.probe.waiter.lock().unwrap() = Some(cx.waker().clone());
                    Poll::Pending
                }
                1 => Poll::Ready(Ok(())),
                _ => Poll::Ready(Err(io::Error::other("controlled flush failure"))),
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn owner(factory: &HeaderDecodeFactory) -> SenderMessageInput {
        let mut input = SenderMessageInput::from_mail_command(
            factory,
            "FROM:<a@example.invalid>",
            true,
            SenderInputSettings {
                mail: SmtpInputProfile {
                    rfc1869_strict: true,
                    address_profile: SmtpAddressProfile::Strict,
                    max_message_bytes: 0,
                    max_command_bytes: 65_536,
                },
                data: DataCollectionProfile {
                    transaction_encoding: BufferEncoding::Utf8,
                    source_max_header_lines: Some(1000),
                    max_message_bytes: None,
                    max_mime_parts: 1000,
                },
                collection: DataCollectorLimits::default(),
                decoding: HeaderDecodeLimits::default(),
            },
        )
        .await
        .unwrap();
        input
            .seed_received_string("Received: actual-entry-test\r\n", 0)
            .await
            .unwrap();
        assert!(input.headers().data_bytes() > 0);
        input
    }

    #[tokio::test]
    async fn pending_354_cancel_never_reads_body_or_resets_seed_counter() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        for behavior in [WriteBehavior::Normal, WriteBehavior::PartialPending] {
            let mut input = owner(&factory).await;
            let seed_bytes = input.headers().data_bytes();
            let (io, probe) = ControlledIo::new(behavior, 0);
            let mut actor = ConnectionIoActor::new(io);
            let identity = actor.transport_identity();
            let prepared = actor
                .prepare_data_entry(
                    &mut input,
                    DataFramingProfile { line_length: 64 },
                    DataFramingLimits::default(),
                    DataSocketTimeouts {
                        idle: WAIT,
                        total: WAIT,
                    },
                    DataResponseLimits::default(),
                    Instant::now() + WAIT,
                )
                .unwrap();
            let mut pending = Box::pin(prepared.write_354_and_start());
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert!(!probe.written.lock().unwrap().is_empty());
            assert_eq!(probe.reads.load(Ordering::Acquire), 0);
            drop(pending);
            assert!(!identity.is_live());
            assert!(!actor.command_transport_available());
            assert_eq!(
                input.headers().data_bytes(),
                seed_bytes,
                "reset preceded actual354 ACK"
            );
            assert_eq!(input.headers().phase(), DataPhase::Incomplete);
            input.close().await.unwrap();
        }
        factory.close().await.unwrap();
    }

    #[tokio::test]
    async fn real_354_flush_starts_same_owner_and_data_clocks_only_after_ack() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = owner(&factory).await;
        let (io, probe) = ControlledIo::new(WriteBehavior::Normal, 0);
        let mut actor = ConnectionIoActor::new(io);
        let identity = actor.transport_identity();
        let prepared = actor
            .prepare_data_entry(
                &mut input,
                DataFramingProfile { line_length: 64 },
                DataFramingLimits::default(),
                DataSocketTimeouts {
                    idle: Duration::from_millis(100),
                    total: Duration::from_millis(200),
                },
                DataResponseLimits::default(),
                Instant::now() + WAIT,
            )
            .unwrap();
        let mut pending = Box::pin(prepared.write_354_and_start());
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(probe.reads.load(Ordering::Acquire), 0);
        probe.release();
        let mut session = tokio::time::timeout(WAIT, pending).await.unwrap().unwrap();
        assert_eq!(session.input().headers().phase(), DataPhase::Receiving);
        assert_eq!(session.input().headers().data_bytes(), 0);
        assert_eq!(
            &*probe.written.lock().unwrap(),
            b"354 go ahead, make my day\r\n"
        );
        assert_eq!(
            session.next_line(0).await.unwrap().disposition(),
            LineDisposition::EndSeen
        );
        assert_eq!(session.input().headers().data_bytes(), 3);
        let completion = session
            .write_final_refusal(RefusalReply::SoftFailure)
            .await
            .unwrap();
        assert!(identity.is_live() && actor.command_transport_available());
        assert_eq!(
            actor
                .complete_final_refusal(completion)
                .unwrap()
                .refused_commands,
            0
        );
        assert_eq!(input.headers().phase(), DataPhase::Incomplete);
        input.close().await.unwrap();
        factory.close().await.unwrap();
    }

    #[tokio::test]
    async fn actual_354_zero_partial_error_and_flush_error_close_actor_and_owner() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        for (behavior, flush) in [
            (WriteBehavior::Zero, 1),
            (WriteBehavior::PartialError, 1),
            (WriteBehavior::Normal, 2),
        ] {
            let mut input = owner(&factory).await;
            let seed_bytes = input.headers().data_bytes();
            let (io, probe) = ControlledIo::new(behavior, flush);
            let mut actor = ConnectionIoActor::new(io);
            let identity = actor.transport_identity();
            let prepared = actor
                .prepare_data_entry(
                    &mut input,
                    DataFramingProfile { line_length: 64 },
                    DataFramingLimits::default(),
                    DataSocketTimeouts {
                        idle: WAIT,
                        total: WAIT,
                    },
                    DataResponseLimits::default(),
                    Instant::now() + WAIT,
                )
                .unwrap();
            assert!(prepared.write_354_and_start().await.is_err());
            assert_eq!(probe.reads.load(Ordering::Acquire), 0);
            assert!(!identity.is_live() && !actor.command_transport_available());
            assert_eq!(input.headers().data_bytes(), seed_bytes);
            assert_eq!(input.headers().phase(), DataPhase::Incomplete);
            input.close().await.unwrap();
        }
        factory.close().await.unwrap();
    }

    #[tokio::test]
    async fn pending_354_does_not_extend_absolute_connection_deadline() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = owner(&factory).await;
        let seed_bytes = input.headers().data_bytes();
        let (io, probe) = ControlledIo::new(WriteBehavior::Normal, 0);
        let mut actor = ConnectionIoActor::new(io);
        let identity = actor.transport_identity();
        let prepared = actor
            .prepare_data_entry(
                &mut input,
                DataFramingProfile { line_length: 64 },
                DataFramingLimits::default(),
                DataSocketTimeouts {
                    idle: WAIT,
                    total: WAIT,
                },
                DataResponseLimits::default(),
                Instant::now() + Duration::from_millis(30),
            )
            .unwrap();
        assert!(
            tokio::time::timeout(WAIT, prepared.write_354_and_start())
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(probe.reads.load(Ordering::Acquire), 0);
        assert!(!identity.is_live());
        assert_eq!(input.headers().data_bytes(), seed_bytes);
        input.close().await.unwrap();
        factory.close().await.unwrap();
    }
}
