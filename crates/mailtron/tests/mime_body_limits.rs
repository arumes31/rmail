//! Owner lifetime budget and nonterminal attachment pause on actual TCP.
use mailtron::{mime_body::BodyError, submission::StreamInputError};

#[test]
fn attachment_pause_is_a_typed_body_condition() {
    assert!(matches!(
        StreamInputError::Body(BodyError::Paused),
        StreamInputError::Body(BodyError::Paused)
    ));
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::{
        data_headers::{DataCollectionProfile, DataCollectorLimits, DataPhase},
        header_address::HeaderLimits,
        header_decode::{HeaderDecodeFactory, HeaderDecodeLimits},
        message_stream::{MessageStreamProfile, SpoolService, StreamLimits},
        mime_body::{
            BodyEvent, BodyFactory, BodyFilter, BodyFilterInput, BodyLimits, BodyProfile,
            FilterDecision, FilterOutput,
        },
        smtp_data::{
            ConnectionIoActor, DataFramingLimits, DataFramingProfile, DataResponseError,
            DataResponseLimits, DataSocketTimeouts, RefusalReply,
        },
        smtp_input::BufferEncoding,
        submission::{SenderInputSettings, SenderMessageInput, SenderStreamSettings},
    };
    use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
    use std::{sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    const WAIT: Duration = Duration::from_secs(10);
    fn settings() -> SenderInputSettings {
        SenderInputSettings {
            mail: SmtpInputProfile {
                rfc1869_strict: true,
                address_profile: SmtpAddressProfile::Strict,
                max_message_bytes: 0,
                max_command_bytes: 65536,
            },
            data: DataCollectionProfile {
                transaction_encoding: BufferEncoding::Utf8,
                source_max_header_lines: Some(1000),
                max_message_bytes: None,
                max_mime_parts: 1000,
            },
            collection: DataCollectorLimits::default(),
            decoding: HeaderDecodeLimits::default(),
        }
    }
    async fn owner(body: &BodyFactory, service: &SpoolService, id: &str) -> SenderMessageInput {
        SenderMessageInput::from_mail_command_with_body(
            body,
            "FROM:<a@example.invalid>",
            true,
            settings(),
            SenderStreamSettings {
                service,
                uuid: id,
                profile: MessageStreamProfile {
                    spool_after: Some(0),
                },
                limits: StreamLimits::default(),
            },
        )
        .await
        .unwrap()
    }
    struct NoopFilter;
    impl BodyFilter for NoopFilter {
        fn apply(
            &self,
            _input: BodyFilterInput<'_>,
            _output: &mut FilterOutput,
        ) -> Result<FilterDecision, BodyError> {
            Ok(FilterDecision::Keep)
        }
    }

    #[tokio::test]
    async fn lazy_body_creation_cannot_reset_the_already_spent_configuration_work_budget() {
        let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
        let body = BodyFactory::new(
            Arc::clone(&headers),
            BodyProfile {
                buffer_bytes: 65536,
                max_mime_depth: 100,
                attachment_max_buffered: 67108864,
            },
            BodyLimits {
                work_units: 112,
                ..BodyLimits::default()
            },
        )
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
        let mut input = owner(&body, &service, "configuration-work").await;
        // The owner has already admitted/stored this trusted callback. Creating
        // the tree must carry that spent work forward, not obtain a second112.
        input.add_body_filter(Arc::new(NoopFilter)).unwrap();
        assert!(input.body_enabled());
        assert!(matches!(
            input.ensure_body(),
            Err(StreamInputError::Body(BodyError::Resource))
        ));
        assert_eq!(input.headers().phase(), DataPhase::Incomplete);
        assert!(input.headers().header_completion().is_none());
        assert!(input.sender_candidate(HeaderLimits::default()).is_err());
        input.close_stream().await.unwrap();
        input.close().await.unwrap();
        service.shutdown().await.unwrap();
        drop(body);
        headers.close().await.unwrap();
        assert_eq!(service.active_files(), 0);
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[tokio::test]
    async fn paused_actual_attachment_does_not_consume_dot_or_abort_same_tcp_owner() {
        let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
        let body = BodyFactory::new(
            Arc::clone(&headers),
            BodyProfile {
                buffer_bytes: 1,
                max_mime_depth: 100,
                attachment_max_buffered: 67108864,
            },
            BodyLimits::default(),
        )
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
        let mut input = owner(&body, &service, "actual-pause").await;
        input.enable_attachment_events().unwrap();
        input.set_attachments_start_paused(true).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, socket) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut peer = peer.unwrap();
        let mut actor = ConnectionIoActor::new(socket.unwrap().0);
        let guard = actor
            .begin_declared_data(
                DataFramingProfile { line_length: 128 },
                DataFramingLimits::default(),
                DataSocketTimeouts {
                    idle: WAIT,
                    total: Duration::from_secs(60),
                },
                DataResponseLimits::default(),
            )
            .unwrap();
        let mut session = guard.bind_input(&mut input).unwrap();
        peer.write_all(b"Content-Type: application/octet-stream\r\n\r\nA\r\n.\r\n")
            .await
            .unwrap();
        for expected in [
            b"Content-Type: application/octet-stream\r\n".as_slice(),
            b"\r\n",
            b"A\r\n",
        ] {
            assert_eq!(session.next_stream_line().await.unwrap().bytes(), expected);
        }
        let part = session.input().body_metadata().unwrap().root();
        assert!(session.input().body_metadata().unwrap().is_paused());
        let initial_events = session.drain_body_events();
        assert!(
            matches!(initial_events.as_slice(), [BodyEvent::AttachmentStart { part: actual, .. }] if *actual == part)
        );
        let bytes_before = session.input().headers().data_bytes();
        let revision_before = session.input().headers().header_revision();
        let stream_before = session.input().stream_metadata().unwrap().bytes_read();
        for _ in 0..2 {
            assert!(matches!(
                session.next_stream_line().await,
                Err(DataResponseError::Stream(StreamInputError::Body(
                    BodyError::Paused
                )))
            ));
            assert_eq!(session.input().headers().phase(), DataPhase::Receiving);
            assert_eq!(session.input().headers().data_bytes(), bytes_before);
            assert_eq!(session.input().headers().header_revision(), revision_before);
            assert_eq!(
                session.input().stream_metadata().unwrap().bytes_read(),
                stream_before
            );
            assert!(session.input().headers().header_completion().is_some());
        }
        session.resume_attachment(part).unwrap();
        assert!(!session.input().body_metadata().unwrap().is_paused());
        let events = session.drain_body_events();
        let mut chunks = Vec::new();
        for event in events {
            match event {
                BodyEvent::AttachmentData {
                    part: actual,
                    data: bytes,
                } => {
                    assert_eq!(actual, part);
                    chunks.push(bytes);
                }
                _ => panic!("resume before Dot delivers data, not an invented end"),
            }
        }
        // Source emits the existing zero-length attachment buffer before the
        // oversized two-byte decode. Pausing queues both events in FIFO order.
        assert_eq!(chunks, [Vec::new(), b"A\n".to_vec()]);
        assert_eq!(session.next_stream_line().await.unwrap().bytes(), b".\r\n");
        assert_eq!(session.input().headers().data_bytes(), bytes_before + 3);
        session.finish_stream().await.unwrap();
        assert!(
            matches!(session.drain_body_events().as_slice(), [BodyEvent::AttachmentEnd { part: actual }] if *actual == part)
        );
        session.write_refusal(RefusalReply::Denied).await.unwrap();
        let mut reply = [0; 20];
        timeout(WAIT, peer.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"550 Message denied\r\n");
        assert_eq!(input.headers().phase(), DataPhase::Incomplete);
        assert_eq!(service.active_files(), 0);
        peer.write_all(b"NOOP\r\n").await.unwrap();
        let mut noop = [0; 6];
        timeout(WAIT, actor.read_exact(&mut noop))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&noop, b"NOOP\r\n");
        assert!(actor.into_inner().is_ok());
        input.close().await.unwrap();
        service.shutdown().await.unwrap();
        drop(body);
        headers.close().await.unwrap();
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );
    }
}
