//! Concrete TCP/owner binding. No accepted MAIL, measured MIME or queue grant.
use mailtron::smtp_data::{DataSessionError, DataSocketSession};

#[test]
fn socket_session_and_errors_are_public_without_fabricating_a_message() {
    fn typed(_: Option<DataSocketSession<'_, tokio::net::TcpStream>>) {}
    let _ = typed;
    let _: Option<DataSessionError> = None;
    let _ = DataSessionError::MimeLimit;
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::{
        data_headers::{DataCollectionProfile, DataCollectorLimits, DataPhase, LineDisposition},
        header_address::HeaderLimits,
        header_decode::{HeaderDecodeFactory, HeaderDecodeLimits},
        smtp_data::{DataFramingLimits, DataFramingProfile, DataSocketTimeouts},
        smtp_input::BufferEncoding,
        submission::{SenderCandidateError, SenderInputSettings, SenderMessageInput},
    };
    use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
    use std::{
        future::Future,
        io,
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf},
        net::{TcpListener, TcpStream},
        sync::oneshot,
        time::timeout,
    };

    struct ObservedSocket {
        socket: TcpStream,
        bytes: usize,
        target: usize,
        observed: Option<oneshot::Sender<()>>,
    }
    impl AsyncRead for ObservedSocket {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let before = output.filled().len();
            let result = Pin::new(&mut this.socket).poll_read(cx, output);
            if matches!(result, Poll::Ready(Ok(()))) {
                this.bytes += output.filled().len() - before;
                if this.bytes >= this.target
                    && let Some(observed) = this.observed.take()
                {
                    let _ = observed.send(());
                }
            }
            result
        }
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        (peer, socket)
    }
    fn timeouts() -> DataSocketTimeouts {
        DataSocketTimeouts {
            idle: Duration::from_secs(30),
            total: Duration::from_secs(60),
        }
    }
    async fn message(
        factory: &HeaderDecodeFactory,
        maximum: u64,
        line: usize,
    ) -> SenderMessageInput {
        SenderMessageInput::from_mail_command(
            factory,
            "FROM:<a@example.invalid>",
            true,
            SenderInputSettings {
                mail: SmtpInputProfile {
                    rfc1869_strict: true,
                    address_profile: SmtpAddressProfile::Strict,
                    max_message_bytes: maximum,
                    max_command_bytes: 65536,
                },
                data: DataCollectionProfile {
                    transaction_encoding: BufferEncoding::Utf8,
                    source_max_header_lines: Some(1000),
                    max_message_bytes: std::num::NonZeroU64::new(maximum),
                    max_mime_parts: 1000,
                },
                collection: DataCollectorLimits {
                    max_line_bytes: line,
                    ..DataCollectorLimits::default()
                },
                decoding: HeaderDecodeLimits::default(),
            },
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn actual_tcp_frames_feed_same_owner_once_and_keep_headers_through_reply_boundary() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = message(&factory, 0, 64).await;
        let (mut peer, socket) = pair().await;
        let wire =
            b"From: a@example.invalid\r\n..X-Test: dot\r\n\r\n..body\r\n.\r\nRSET\r\npartial";
        let (observed, received) = oneshot::channel();
        let socket = ObservedSocket {
            socket,
            bytes: 0,
            target: wire.len(),
            observed: Some(observed),
        };
        let mut session = DataSocketSession::start(
            &mut input,
            socket,
            DataFramingProfile { line_length: 64 },
            DataFramingLimits::default(),
            timeouts(),
        )
        .unwrap();
        peer.write_all(wire).await.unwrap();
        let mut frames = Vec::new();
        let mut dispositions = Vec::new();
        loop {
            // Zero is an explicit test MIME input, not a measured MIME count.
            let line = session.next_line(0).await.unwrap();
            let end = line.disposition() == LineDisposition::EndSeen;
            frames.push(line.bytes().to_vec());
            dispositions.push(line.disposition());
            if end {
                break;
            }
        }
        let owner_comparison = session
            .input()
            .sender_candidate(HeaderLimits::default())
            .unwrap()
            .header_comparison()
            .map(str::to_owned);
        let header_proof = session.input().headers().header_completion().is_some();
        let bytes = session.input().headers().data_bytes();
        session.finish_reference_headers().await.unwrap();
        // Match the source's received-data event before its response boundary;
        // client write completion alone does not establish that ordering.
        timeout(Duration::from_secs(5), received)
            .await
            .unwrap()
            .unwrap();
        let boundary = session.reply_boundary().await.unwrap();
        let summary = boundary.summary();
        let final_phase = input.headers().phase();
        drop(boundary.into_reader());
        input.close().await.unwrap();
        factory.close().await.unwrap();
        assert_eq!(
            frames,
            [
                b"From: a@example.invalid\r\n".to_vec(),
                b"..X-Test: dot\r\n".to_vec(),
                b"\r\n".to_vec(),
                b"..body\r\n".to_vec(),
                b".\r\n".to_vec()
            ]
        );
        assert_eq!(
            dispositions,
            [
                LineDisposition::CapturedHeader,
                LineDisposition::CapturedHeader,
                LineDisposition::Separator,
                LineDisposition::Body,
                LineDisposition::EndSeen
            ]
        );
        assert_eq!(
            bytes,
            frames.iter().map(|line| line.len() as u64).sum::<u64>()
        );
        assert_eq!(owner_comparison.as_deref(), Some("a@example.invalid"));
        assert!(header_proof);
        assert_eq!(summary.buffered_bytes, b"RSET\r\npartial".len());
        assert_eq!(summary.refused_commands, 1);
        assert_eq!(final_phase, DataPhase::RawFinished);
    }

    #[tokio::test]
    async fn empty_dot_and_size_drain_preserve_real_collector_states() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut observations = Vec::new();
        for (maximum, wire) in [(0, b".\r\n".as_slice()), (5, b"123456\r\n.\r\n".as_slice())] {
            let mut input = message(&factory, maximum, 64).await;
            let (mut peer, socket) = pair().await;
            let mut session = DataSocketSession::start(
                &mut input,
                socket,
                DataFramingProfile { line_length: 64 },
                DataFramingLimits::default(),
                timeouts(),
            )
            .unwrap();
            peer.write_all(wire).await.unwrap();
            let mut dispositions = Vec::new();
            loop {
                let line = session.next_line(0).await.unwrap();
                let d = line.disposition();
                dispositions.push(d);
                if d == LineDisposition::EndSeen {
                    break;
                }
            }
            let no_proof = session.input().headers().header_completion().is_none();
            let bytes = session.input().headers().data_bytes();
            if maximum == 0 {
                session.finish_reference_headers().await.unwrap();
            }
            let boundary = session.reply_boundary().await.unwrap();
            drop(boundary.into_reader());
            let phase = input.headers().phase();
            input.close().await.unwrap();
            observations.push((maximum, dispositions, no_proof, bytes, phase));
        }
        factory.close().await.unwrap();
        assert_eq!(
            observations[0],
            (
                0,
                vec![LineDisposition::EndSeen],
                true,
                3,
                DataPhase::RawFinished
            )
        );
        assert_eq!(
            observations[1],
            (
                5,
                vec![LineDisposition::SizeDropped, LineDisposition::EndSeen],
                true,
                11,
                DataPhase::EndSeen
            )
        );
    }

    #[tokio::test]
    async fn cancelling_an_actual_pending_frame_invalidates_owner_and_closes_socket() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = message(&factory, 0, 64).await;
        let (mut peer, socket) = pair().await;
        let mut session = DataSocketSession::start(
            &mut input,
            socket,
            DataFramingProfile { line_length: 64 },
            DataFramingLimits::default(),
            timeouts(),
        )
        .unwrap();
        peer.write_all(b"From: a@example.invalid\r\n\r\n")
            .await
            .unwrap();
        session.next_line(0).await.unwrap();
        session.next_line(0).await.unwrap();
        let was_complete = session.input().headers().header_completion().is_some();
        let mut pending = Box::pin(session.next_line(0));
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(pending);
        let rejected = matches!(
            session.input().sender_candidate(HeaderLimits::default()),
            Err(SenderCandidateError::HeaderUnavailable)
        );
        let phase = session.input().headers().phase();
        drop(session);
        let mut byte = [0];
        let eof = timeout(Duration::from_secs(5), peer.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        input.close().await.unwrap();
        factory.close().await.unwrap();
        assert!(was_complete);
        assert!(rejected);
        assert_eq!(phase, DataPhase::Incomplete);
        assert_eq!(eof, 0);
    }

    #[tokio::test]
    async fn invalid_profile_binding_leaves_before354_and_bare_lf_aborts_the_real_owner() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = message(&factory, 0, 32).await;
        let (_peer, socket) = pair().await;
        let mismatch = matches!(
            DataSocketSession::start(
                &mut input,
                socket,
                DataFramingProfile { line_length: 64 },
                DataFramingLimits::default(),
                timeouts()
            ),
            Err(DataSessionError::LineProfileMismatch)
        );
        let before = input.headers().phase();
        let (mut peer, socket) = pair().await;
        let mut session = DataSocketSession::start(
            &mut input,
            socket,
            DataFramingProfile { line_length: 32 },
            DataFramingLimits::default(),
            timeouts(),
        )
        .unwrap();
        peer.write_all(b"From: a@example.invalid\r\n\r\n.\n")
            .await
            .unwrap();
        session.next_line(0).await.unwrap();
        session.next_line(0).await.unwrap();
        let error = session.next_line(0).await.err();
        let rejected = matches!(
            session.input().sender_candidate(HeaderLimits::default()),
            Err(SenderCandidateError::HeaderUnavailable)
        );
        drop(session);
        input.close().await.unwrap();
        factory.close().await.unwrap();
        assert!(mismatch);
        assert_eq!(before, DataPhase::Before354);
        assert_eq!(
            error,
            Some(DataSessionError::Socket(
                mailtron::smtp_data::DataSocketError::BareLf
            ))
        );
        assert!(rejected);
    }

    #[tokio::test]
    async fn actual_collector_mime_rejection_has_a_distinct_transport_outcome() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = message(&factory, 0, 64).await;
        let (mut peer, socket) = pair().await;
        let mut session = DataSocketSession::start(
            &mut input,
            socket,
            DataFramingProfile { line_length: 64 },
            DataFramingLimits::default(),
            timeouts(),
        )
        .unwrap();
        peer.write_all(b"From: a@example.invalid\r\n")
            .await
            .unwrap();
        // This explicit observed count reaches the configured source maximum.
        let error = session.next_line(1000).await.err();
        let rejected = matches!(
            session.input().sender_candidate(HeaderLimits::default()),
            Err(SenderCandidateError::HeaderUnavailable)
        );
        drop(session);
        input.close().await.unwrap();
        factory.close().await.unwrap();
        assert_eq!(error, Some(DataSessionError::MimeLimit));
        assert!(rejected);
    }
}
