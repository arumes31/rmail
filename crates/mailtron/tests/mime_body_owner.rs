//! Real Body/MIME through declared TCP/TLS DATA, no accepted MAIL/queue proof.
use mailtron::{mime_body::BodyFactory, submission::SenderMessageInput};

#[test]
fn physical_body_owner_constructor_is_distinct_from_the_reference_channel() {
    let _: Option<BodyFactory> = None;
    let _ = SenderMessageInput::from_mail_command_with_body;
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::{
        data_headers::{DataCollectionProfile, DataCollectorLimits, DataPhase},
        header_address::HeaderLimits,
        header_decode::{HeaderDecodeFactory, HeaderDecodeLimits},
        message_stream::{MessageStreamProfile, ReplayOptions, SpoolService, StreamLimits},
        mime_body::{BodyEvent, BodyLimits, BodyProfile, BodyState},
        smtp_data::{
            ConnectionIoActor, DataFramingLimits, DataFramingProfile, DataResponseLimits,
            DataSocketTimeouts, RefusalReply,
        },
        smtp_input::BufferEncoding,
        submission::{SenderInputSettings, SenderStreamSettings},
    };
    use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::{
        future::Future,
        io,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
        net::{TcpListener, TcpStream},
        sync::oneshot,
        time::timeout,
    };

    const WAIT: Duration = Duration::from_secs(10);
    fn source() -> Value {
        let bytes = include_bytes!("fixtures/haraka144-message-body.json");
        let hash: String = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hash,
            "36ca0b8bc43dd2e888b9b5c30d249a1225d8cfd88756cd3c80e8c6673d5b2e2f"
        );
        serde_json::from_slice(bytes).unwrap()
    }
    fn array(value: &Value) -> &[Value] {
        value.as_array().unwrap()
    }
    fn index(value: &Value) -> usize {
        usize::try_from(value.as_u64().unwrap()).unwrap()
    }
    fn units(root: &Value, reference: &Value) -> Vec<u16> {
        array(&root["texts"][index(&reference["text_ref"])]["utf16"])
            .iter()
            .map(|value| u16::try_from(value.as_u64().unwrap()).unwrap())
            .collect()
    }
    fn text(root: &Value, reference: &Value) -> String {
        String::from_utf16(&units(root, reference)).unwrap()
    }
    fn bytes(root: &Value, reference: &Value) -> Vec<u8> {
        let hex = root["bytes"][index(&reference["byte_ref"])]["hex"]
            .as_str()
            .unwrap();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }
    fn multipart(root: &Value) -> &Value {
        array(&root["cases"])
            .iter()
            .find(|case| text(root, &case["id"]) == "parse-on-multipart")
            .unwrap()
    }
    fn settings(max_mime_parts: u64) -> SenderInputSettings {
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
                max_mime_parts,
            },
            collection: DataCollectorLimits::default(),
            decoding: HeaderDecodeLimits::default(),
        }
    }
    fn body_factory(headers: &Arc<HeaderDecodeFactory>) -> BodyFactory {
        BodyFactory::new(
            Arc::clone(headers),
            BodyProfile {
                buffer_bytes: 65536,
                max_mime_depth: 100,
                attachment_max_buffered: 67108864,
            },
            BodyLimits::default(),
        )
        .unwrap()
    }
    async fn owner(
        body: &BodyFactory,
        service: &SpoolService,
        id: &str,
        cap: u64,
    ) -> SenderMessageInput {
        let mut input = SenderMessageInput::from_mail_command_with_body(
            body,
            "FROM:<sender@example.test>",
            true,
            settings(cap),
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
        .unwrap();
        input.enable_attachment_events().unwrap();
        input
    }
    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (peer.unwrap(), server.unwrap().0)
    }
    fn timeouts() -> DataSocketTimeouts {
        DataSocketTimeouts {
            idle: WAIT,
            total: Duration::from_secs(60),
        }
    }
    async fn signal(receiver: oneshot::Receiver<()>) {
        timeout(WAIT, receiver)
            .await
            .expect("real stream observation must progress")
            .unwrap();
    }
    async fn exact<S: AsyncRead + Unpin>(stream: &mut S, expected: &[u8]) {
        let mut actual = vec![0; expected.len()];
        timeout(WAIT, stream.read_exact(&mut actual))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(actual, expected);
    }
    /// Actual transport observations; the optional flush gate only delays real
    /// delegation, never changes bytes/results or produces synthetic responses.
    struct Observed<S> {
        stream: S,
        target: usize,
        read: usize,
        observed: Option<oneshot::Sender<()>>,
        flushing: Option<oneshot::Sender<()>>,
        release: Option<oneshot::Receiver<()>>,
        canceled: bool,
    }
    impl<S> Observed<S> {
        fn new(stream: S, target: usize) -> (Self, oneshot::Receiver<()>) {
            let (observed, receiver) = oneshot::channel();
            (
                Self {
                    stream,
                    target,
                    read: 0,
                    observed: Some(observed),
                    flushing: None,
                    release: None,
                    canceled: false,
                },
                receiver,
            )
        }
    }
    impl<S: AsyncRead + Unpin> AsyncRead for Observed<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let before = buf.filled().len();
            let actual = Pin::new(&mut this.stream).poll_read(cx, buf);
            if matches!(actual, Poll::Ready(Ok(()))) {
                this.read += buf.filled().len() - before;
                if this.read >= this.target
                    && let Some(observed) = this.observed.take()
                {
                    let _ = observed.send(());
                }
            }
            actual
        }
    }
    impl<S: AsyncWrite + Unpin> AsyncWrite for Observed<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().stream).poll_write(cx, bytes)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if let Some(flushing) = this.flushing.take() {
                let _ = flushing.send(());
            }
            if this.canceled {
                return Poll::Pending;
            }
            if let Some(release) = &mut this.release {
                match Pin::new(release).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(_)) => {
                        this.canceled = true;
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(())) => this.release = None,
                }
            }
            Pin::new(&mut this.stream).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
        }
    }
    fn check_attachment(root: &Value, events: &[BodyEvent]) {
        let expected = array(&multipart(root)["events"]);
        assert_eq!(events.len(), 3);
        assert_eq!(expected.len(), 3);
        let part = match &events[0] {
            BodyEvent::AttachmentStart {
                part,
                content_type,
                filename,
                state,
            } => {
                assert_eq!(*state, BodyState::Start);
                assert_eq!(content_type, &units(root, &expected[0]["ct"]));
                assert_eq!(filename, &units(root, &expected[0]["filename"]));
                *part
            }
            _ => panic!("first actual attachment event must be Start"),
        };
        match &events[1] {
            BodyEvent::AttachmentData { part: actual, data } => {
                assert_eq!(*actual, part);
                assert_eq!(data, &[0, 1, 2, 255]);
                assert_eq!(data, &bytes(root, &expected[1]["data"]));
            }
            _ => panic!("actual decoded attachment bytes must be delivered"),
        }
        assert!(matches!(&events[2], BodyEvent::AttachmentEnd { part: actual } if *actual == part));
    }
    async fn complete_wire<C, S>(
        body: &BodyFactory,
        service: &SpoolService,
        root: &Value,
        mut peer: C,
        server: S,
    ) where
        C: AsyncRead + AsyncWrite + Unpin,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let frames: Vec<_> = array(&multipart(root)["input"]["lines"])
            .iter()
            .map(|r| bytes(root, r))
            .collect();
        let wire = [frames.concat(), b".\r\n".to_vec()].concat();
        let old = b"RSET\r\npartial";
        let (server, read) = Observed::new(server, wire.len() + old.len());
        let mut input = owner(body, service, "physical-multipart", 1000).await;
        let mut actor = ConnectionIoActor::new(server);
        let guard = actor
            .begin_declared_data(
                DataFramingProfile { line_length: 128 },
                DataFramingLimits::default(),
                timeouts(),
                DataResponseLimits::default(),
            )
            .unwrap();
        let mut session = guard.bind_input(&mut input).unwrap();
        peer.write_all(&[wire, old.to_vec()].concat())
            .await
            .unwrap();
        signal(read).await;
        let mut events = Vec::new();
        for (i, expected) in frames.iter().enumerate() {
            let line = session.next_stream_line().await.unwrap();
            assert_eq!(
                line.bytes(),
                expected,
                "physical frame remains original at step{i}"
            );
            assert_eq!(
                session
                    .input()
                    .body_metadata()
                    .map_or(0, |tree| tree.mime_count()),
                multipart(root)["steps"][i]["after"]["mime_count"]
                    .as_u64()
                    .unwrap()
            );
            events.extend(session.drain_body_events());
        }
        assert_eq!(session.next_stream_line().await.unwrap().bytes(), b".\r\n");
        session.finish_stream().await.unwrap();
        events.extend(session.drain_body_events());
        assert_eq!(session.input().headers().phase(), DataPhase::RawFinished);
        assert!(session.input().headers().header_completion().is_some());
        assert!(
            session
                .input()
                .sender_candidate(HeaderLimits::default())
                .is_ok()
        );
        assert_eq!(session.input().body_metadata().unwrap().mime_count(), 2);
        check_attachment(root, &events);
        assert_eq!(service.active_files(), 1);
        let mut replay = Vec::new();
        session
            .replay_stream_to(ReplayOptions::default(), &mut replay)
            .await
            .unwrap();
        assert_eq!(replay, bytes(root, &multipart(root)["replays"][0]["data"]));
        let summary = session
            .write_refusal(RefusalReply::TemporaryFailure)
            .await
            .unwrap();
        assert_eq!(summary.buffered_bytes, old.len());
        assert_eq!(summary.refused_commands, 1);
        assert_eq!(input.headers().phase(), DataPhase::Incomplete);
        assert!(input.headers().header_completion().is_none());
        assert_eq!(service.active_files(), 0);
        exact(&mut peer, b"451 Internal Server Error\r\n503 Bad sequence of commands - pipelined after end of DATA\r\n").await;
        peer.write_all(b"NOOP\r\n").await.unwrap();
        exact(&mut actor, b"NOOP\r\n").await;
        assert!(actor.into_inner().is_ok());
        input.close().await.unwrap();
    }

    #[tokio::test]
    async fn actual_tcp_and_tls_mime_two_attachment_spool_and_reply_share_one_owner() {
        let root = source();
        let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
        let body = body_factory(&headers);
        let directory = tempfile::tempdir().unwrap();
        let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
        let (peer, server) = pair().await;
        complete_wire(&body, &service, &root, peer, server).await;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let (peer, server) = pair().await;
        let (peer, server) = timeout(WAIT, async {
            tokio::join!(
                connector.connect(
                    rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    peer
                ),
                acceptor.accept(server)
            )
        })
        .await
        .unwrap();
        complete_wire(&body, &service, &root, peer.unwrap(), server.unwrap()).await;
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

    #[tokio::test]
    async fn physical_mime_gate_uses_previous_actual_count_but_dot_bypasses_it() {
        let root = source();
        let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
        let body = body_factory(&headers);
        let directory = tempfile::tempdir().unwrap();
        let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
        let prefix: Vec<_> = array(&multipart(&root)["input"]["lines"])[..10]
            .iter()
            .map(|v| bytes(&root, v))
            .collect();
        for dot in [true, false] {
            let (mut peer, server) = pair().await;
            let mut input = owner(
                &body,
                &service,
                if dot {
                    "dot-at-mime-cap"
                } else {
                    "nondot-at-mime-cap"
                },
                2,
            )
            .await;
            let mut actor = ConnectionIoActor::new(server);
            let guard = actor
                .begin_declared_data(
                    DataFramingProfile { line_length: 128 },
                    DataFramingLimits::default(),
                    timeouts(),
                    DataResponseLimits::default(),
                )
                .unwrap();
            let mut session = guard.bind_input(&mut input).unwrap();
            peer.write_all(&prefix.concat()).await.unwrap();
            for original in &prefix {
                assert_eq!(session.next_stream_line().await.unwrap().bytes(), original);
            }
            assert_eq!(session.input().body_metadata().unwrap().mime_count(), 2);
            if dot {
                peer.write_all(b".\r\n").await.unwrap();
                assert_eq!(session.next_stream_line().await.unwrap().bytes(), b".\r\n");
                session.finish_stream().await.unwrap();
                // Dot does not force-close the newly opened child header part.
                let tree = session.input().body_metadata().unwrap();
                let children = tree.part(tree.root()).unwrap().children;
                assert_eq!(
                    tree.part(*children.last().unwrap()).unwrap().state,
                    BodyState::Headers
                );
                session.write_refusal(RefusalReply::Denied).await.unwrap();
                exact(&mut peer, b"550 Message denied\r\n").await;
            } else {
                peer.write_all(b"Content-Type: application/octet-stream\r\n")
                    .await
                    .unwrap();
                assert!(session.next_stream_line().await.is_err());
                drop(session);
                let mut byte = [0];
                assert!(timeout(WAIT, actor.read(&mut byte)).await.unwrap().is_err());
            }
            assert_eq!(input.headers().phase(), DataPhase::Incomplete);
            assert!(input.headers().header_completion().is_none());
            input.close_stream().await.unwrap();
            input.close().await.unwrap();
            assert_eq!(service.active_files(), 0);
        }
        service.shutdown().await.unwrap();
        drop(body);
        headers.close().await.unwrap();
    }

    #[tokio::test]
    async fn canceled_real_response_flush_invalidates_body_header_and_actual_spool() {
        let root = source();
        let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
        let body = body_factory(&headers);
        let directory = tempfile::tempdir().unwrap();
        let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
        let frames: Vec<_> = array(&multipart(&root)["input"]["lines"])
            .iter()
            .map(|r| bytes(&root, r))
            .collect();
        let (mut peer, server) = pair().await;
        let (mut server, _) = Observed::new(server, usize::MAX);
        let (flushing, entered) = oneshot::channel();
        let (release, released) = oneshot::channel();
        server.flushing = Some(flushing);
        server.release = Some(released);
        let mut input = owner(&body, &service, "body-cancel", 1000).await;
        let mut actor = ConnectionIoActor::new(server);
        let guard = actor
            .begin_declared_data(
                DataFramingProfile { line_length: 128 },
                DataFramingLimits::default(),
                timeouts(),
                DataResponseLimits::default(),
            )
            .unwrap();
        let mut session = guard.bind_input(&mut input).unwrap();
        peer.write_all(&[frames.concat(), b".\r\n".to_vec()].concat())
            .await
            .unwrap();
        for frame in &frames {
            assert_eq!(session.next_stream_line().await.unwrap().bytes(), frame);
        }
        session.next_stream_line().await.unwrap();
        session.finish_stream().await.unwrap();
        assert_eq!(session.input().body_metadata().unwrap().mime_count(), 2);
        check_attachment(&root, &session.drain_body_events());
        {
            let mut response = Box::pin(session.write_refusal(RefusalReply::Denied));
            tokio::select! { _ = signal(entered) => {}, _ = &mut response => panic!("actual flush is held pending") }
        }
        assert_eq!(input.headers().phase(), DataPhase::Incomplete);
        assert!(input.headers().header_completion().is_none());
        assert!(input.sender_candidate(HeaderLimits::default()).is_err());
        let mut byte = [0];
        assert!(timeout(WAIT, actor.read(&mut byte)).await.unwrap().is_err());
        assert!(timeout(WAIT, actor.write(b"x")).await.unwrap().is_err());
        assert!(actor.into_inner().is_err());
        input.close_stream().await.unwrap();
        assert_eq!(service.active_files(), 0);
        drop(release);
        input.close().await.unwrap();
        service.shutdown().await.unwrap();
        drop(body);
        headers.close().await.unwrap();
    }
}
