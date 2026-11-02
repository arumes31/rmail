//! Same-owner headers plus an actual spool; no MIME/SMTP acceptance proof.
use mailtron::submission::{SenderMessageInput, SenderStreamSettings, StreamInputError};

#[test]
fn attached_stream_api_is_explicit_without_constructing_a_native_worker() {
    let _: Option<SenderStreamSettings<'_>> = None;
    let _: Option<StreamInputError> = None;
    let _ = SenderMessageInput::from_mail_command_with_stream;
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::{
        data_headers::{DataCollectionProfile, DataCollectorLimits, DataPhase, LineDisposition},
        header_address::HeaderLimits,
        header_decode::{HeaderDecodeFactory, HeaderDecodeLimits, HeaderPlacement},
        message_stream::{
            LineEndings, MessageStreamProfile, ReplayOptions, SpoolService, StreamLimits,
        },
        smtp_data::{
            ConnectionIoActor, DataFramingLimits, DataFramingProfile, DataResponseLimits,
            DataSocketTimeouts, RefusalReply,
        },
        smtp_input::BufferEncoding,
        submission::{SenderCandidateError, SenderHeaderState, SenderInputSettings},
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

    const WAIT: Duration = Duration::from_secs(5);
    fn settings(max_headers: u64) -> SenderInputSettings {
        SenderInputSettings {
            mail: SmtpInputProfile {
                rfc1869_strict: true,
                address_profile: SmtpAddressProfile::Strict,
                max_message_bytes: 0,
                max_command_bytes: 65536,
            },
            data: DataCollectionProfile {
                transaction_encoding: BufferEncoding::Utf8,
                source_max_header_lines: Some(max_headers),
                max_message_bytes: None,
                max_mime_parts: 1000,
            },
            collection: DataCollectorLimits::default(),
            decoding: HeaderDecodeLimits::default(),
        }
    }
    async fn owner(
        factory: &HeaderDecodeFactory,
        service: &SpoolService,
        uuid: &str,
        max_headers: u64,
    ) -> SenderMessageInput {
        SenderMessageInput::from_mail_command_with_stream(
            factory,
            "FROM:<a@example.invalid>",
            true,
            settings(max_headers),
            SenderStreamSettings {
                service,
                uuid,
                profile: MessageStreamProfile {
                    spool_after: Some(0),
                },
                limits: StreamLimits::default(),
            },
        )
        .await
        .unwrap()
    }
    fn invalidated(input: &SenderMessageInput) {
        assert_eq!(input.headers().phase(), DataPhase::Incomplete);
        assert!(input.headers().header_completion().is_none());
        assert!(matches!(
            input.sender_candidate(HeaderLimits::default()),
            Err(SenderCandidateError::HeaderUnavailable)
        ));
    }
    fn array(value: &Value) -> &[Value] {
        value.as_array().unwrap()
    }
    fn index(value: &Value) -> usize {
        usize::try_from(value.as_u64().unwrap()).unwrap()
    }
    fn source_text<'a>(root: &'a Value, reference: &Value) -> &'a str {
        root["texts"][index(&reference["text_ref"])]["utf8"]
            .as_str()
            .unwrap()
    }
    fn source_bytes(root: &Value, reference: &Value) -> Vec<u8> {
        let item = &root["bytes"][index(&reference["byte_ref"])];
        let hex = item["hex"].as_str().unwrap();
        let result: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(result.len(), index(&item["length"]));
        result
    }
    fn source_replay_options(root: &Value, value: &Value) -> ReplayOptions {
        ReplayOptions {
            line_endings: if value.get("line_endings").is_some() {
                assert_eq!(source_text(root, &value["line_endings"]), "\n");
                LineEndings::Lf
            } else {
                LineEndings::CrLf
            },
            dot_stuffed: value["dot_stuffed"].as_bool(),
            dot_stuffing: value["dot_stuffing"].as_bool(),
            ending_dot: value["ending_dot"].as_bool().unwrap_or(false),
            clamd_style: value["clamd_style"].as_bool().unwrap_or(false),
            skip_headers: value["skip_headers"].as_bool().unwrap_or(false),
        }
    }

    #[tokio::test]
    async fn all_four_predeclared_body_parser_off_profiles_bind_current_raw_headers_and_spool() {
        const SOURCE: &[u8] = include_bytes!("fixtures/haraka144-message-body.json");
        assert_eq!(
            Sha256::digest(SOURCE)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            "36ca0b8bc43dd2e888b9b5c30d249a1225d8cfd88756cd3c80e8c6673d5b2e2f"
        );
        let root: Value = serde_json::from_slice(SOURCE).unwrap();
        // The selection depends only on predeclared input configuration. None
        // of the 20 Body-enabled source cases is claimed as implemented here.
        let selected: Vec<_> = array(&root["cases"])
            .iter()
            .filter(|c| c["input"].get("mode").is_none() && c["input"].get("maxDepth").is_none())
            .collect();
        let names: Vec<_> = selected
            .iter()
            .map(|c| source_text(&root, &c["id"]))
            .collect();
        assert_eq!(
            names,
            [
                "parse-off-plain",
                "parse-off-multipart",
                "empty-message",
                "header-limit"
            ]
        );
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
        for case in selected {
            let name = source_text(&root, &case["id"]);
            let mut input = owner(
                &factory,
                &service,
                name,
                case["input"]["maxHeaders"].as_u64().unwrap_or(1000),
            )
            .await;
            input.reset_counter_after_354().unwrap();
            for reference in array(&case["input"]["lines"]) {
                input
                    .observe_stream_line(&source_bytes(&root, reference))
                    .await
                    .unwrap();
            }
            assert_eq!(
                input.observe_stream_line(b".\r\n").await.unwrap(),
                LineDisposition::EndSeen
            );
            input.finish_stream().await.unwrap();
            assert_eq!(input.headers().phase(), DataPhase::RawFinished);
            let metadata = input.stream_metadata().unwrap();
            assert!(metadata.is_finished());
            assert_eq!(
                metadata.bytes_read(),
                case["end"]["atEnd"]["stream_bytes"].as_u64().unwrap(),
                "{name}"
            );
            let raw_headers: Vec<_> = array(&case["end"]["atEnd"]["header_list"])
                .iter()
                .map(|r| source_text(&root, r))
                .collect();
            assert_eq!(
                input.headers().raw_headers().header_list(),
                raw_headers,
                "{name}"
            );
            for replay in array(&case["replays"]) {
                let mut output = Vec::new();
                let summary = input
                    .replay_stream_to(
                        source_replay_options(&root, &replay["options"]),
                        &mut output,
                    )
                    .await
                    .unwrap();
                assert_eq!(summary.bytes_written, output.len() as u64);
                assert_eq!(output, source_bytes(&root, &replay["data"]), "{name}");
            }
            if name == "parse-off-plain" {
                input
                    .add_header("X-After-Finish", "later", HeaderPlacement::Append)
                    .await
                    .unwrap();
                let mut current = Vec::new();
                input
                    .replay_stream_to(ReplayOptions::default(), &mut current)
                    .await
                    .unwrap();
                assert_eq!(current, b"From: sender@example.test\r\nSubject: test\r\nX-After-Finish: later\r\n\r\n.dot\r\n.single\r\nbody\r\n");
            }
            input.close_stream().await.unwrap();
            invalidated(&input);
            input.close().await.unwrap();
            assert_eq!(service.active_files(), 0);
        }
        // Each legacy entry is independently tested in the phase in which the
        // unbound collector would permit it. No alternate wire path may bypass
        // the one attached stream owner.
        for entry in ["seed", "observe", "finish"] {
            let mut input = owner(&factory, &service, entry, 1000).await;
            match entry {
                "seed" => assert!(
                    input
                        .seed_received_string("Received: bypass\r\n", 0)
                        .await
                        .is_err()
                ),
                "observe" => {
                    input.reset_counter_after_354().unwrap();
                    assert!(
                        input
                            .observe_framed_line(b"From: bypass@example.invalid\r\n", 0)
                            .await
                            .is_err()
                    );
                }
                "finish" => {
                    input.reset_counter_after_354().unwrap();
                    input.observe_stream_line(b".\r\n").await.unwrap();
                    assert!(input.finish_reference_headers().await.is_err());
                }
                _ => unreachable!(),
            }
            input.close_stream().await.unwrap();
            input.close().await.unwrap();
        }
        service.shutdown().await.unwrap();
        factory.close().await.unwrap();
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (client.unwrap(), server.unwrap().0)
    }
    /// Observes unchanged real reads; an optional write gate only delays actual
    /// delegation and never provides fabricated bytes, errors or readiness.
    struct Observed<S> {
        stream: S,
        read: usize,
        target: usize,
        observed: Option<oneshot::Sender<()>>,
        writing: Option<oneshot::Sender<()>>,
        release: Option<oneshot::Receiver<()>>,
        canceled: bool,
    }
    impl<S> Observed<S> {
        fn new(stream: S, target: usize) -> (Self, oneshot::Receiver<()>) {
            let (observed, receiver) = oneshot::channel();
            (
                Self {
                    stream,
                    read: 0,
                    target,
                    observed: Some(observed),
                    writing: None,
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
            let this = self.get_mut();
            if let Some(writing) = this.writing.take() {
                let _ = writing.send(());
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
            Pin::new(&mut this.stream).poll_write(cx, bytes)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().stream).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
        }
    }
    async fn signal(receiver: oneshot::Receiver<()>) {
        timeout(WAIT, receiver)
            .await
            .expect("actual stream operation must progress")
            .unwrap();
    }
    async fn exact<S: AsyncRead + Unpin>(reader: &mut S, expected: &[u8]) {
        let mut bytes = vec![0; expected.len()];
        timeout(WAIT, reader.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bytes, expected);
    }
    async fn wire_round_trip<C, S>(
        factory: &HeaderDecodeFactory,
        service: &SpoolService,
        mut peer: C,
        server: S,
    ) where
        C: AsyncRead + AsyncWrite + Unpin,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut input = owner(factory, service, "actual-wire", 1).await;
        let seed = "Received: synthetic.invalid\r\n";
        assert_eq!(
            input.seed_stream_received(seed).await.unwrap(),
            LineDisposition::CapturedHeader
        );
        let wire = b"From: dropped@example.invalid\r\n\r\n..body\r\n.\r\n";
        let old = b"RSET\r\npartial";
        let (server, read) = Observed::new(server, wire.len() + old.len());
        let mut actor = ConnectionIoActor::new(server);
        let guard = actor
            .begin_declared_data(
                DataFramingProfile { line_length: 64 },
                DataFramingLimits::default(),
                DataSocketTimeouts {
                    idle: WAIT,
                    total: Duration::from_secs(30),
                },
                DataResponseLimits::default(),
            )
            .unwrap();
        let mut session = guard.bind_input(&mut input).unwrap();
        assert_eq!(
            session.input().headers().data_bytes(),
            0,
            "354 reset does not erase the seeded stream"
        );
        peer.write_all(&[wire.as_slice(), old.as_slice()].concat())
            .await
            .unwrap();
        signal(read).await;
        for expected in [
            LineDisposition::HeaderDropped,
            LineDisposition::Separator,
            LineDisposition::Body,
            LineDisposition::EndSeen,
        ] {
            assert_eq!(
                session.next_stream_line().await.unwrap().disposition(),
                expected
            );
        }
        session.finish_stream().await.unwrap();
        assert!(session.input().headers().header_completion().is_some());
        assert!(matches!(
            session
                .input()
                .sender_candidate(HeaderLimits::default())
                .unwrap()
                .header_state(),
            SenderHeaderState::Missing
        ));
        assert_eq!(
            session.input().stream_metadata().unwrap().bytes_read(),
            (seed.len() + wire.len() - 3) as u64,
            "dropped header remains in original stored wire"
        );
        let mut output = Vec::new();
        session
            .replay_stream_to(ReplayOptions::default(), &mut output)
            .await
            .unwrap();
        assert_eq!(output, b"Received: synthetic.invalid\r\n\r\n.body\r\n");
        let summary = session
            .write_refusal(RefusalReply::TemporaryFailure)
            .await
            .unwrap();
        assert_eq!(summary.buffered_bytes, old.len());
        assert_eq!(summary.refused_commands, 1);
        invalidated(&input);
        assert_eq!(
            service.active_files(),
            0,
            "negative reply joins the old stream cleanup"
        );
        exact(&mut peer, b"451 Internal Server Error\r\n503 Bad sequence of commands - pipelined after end of DATA\r\n").await;
        peer.write_all(b"NOOP\r\n").await.unwrap();
        exact(&mut actor, b"NOOP\r\n").await;
        assert!(actor.into_inner().is_ok());
        input.close().await.unwrap();
    }

    #[tokio::test]
    async fn seeded_header_drop_original_wire_and_negative_reply_keep_tcp_and_tls_owner_bound() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
        let (peer, server) = pair().await;
        wire_round_trip(&factory, &service, peer, server).await;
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
        wire_round_trip(&factory, &service, peer.unwrap(), server.unwrap()).await;
        service.shutdown().await.unwrap();
        factory.close().await.unwrap();
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[tokio::test]
    async fn separate_recovery_rule_and_canceled_actual_replay_invalidate_same_owner_and_join_spool()
     {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
        let mut input = owner(&factory, &service, "recovery-cancel", 1000).await;
        input.reset_counter_after_354().unwrap();
        for line in [
            b"From: a@example.invalid\r\n".as_slice(),
            b"body-line\r\n",
            b"..dot\r\n",
            b".\r\n",
        ] {
            input.observe_stream_line(line).await.unwrap();
        }
        input.finish_stream().await.unwrap();
        assert!(input.headers().recovery_applied());
        assert!(input.headers().header_completion().is_some());
        let revision = input.headers().header_revision();
        let mut recovered = Vec::new();
        input
            .replay_stream_to(ReplayOptions::default(), &mut recovered)
            .await
            .unwrap();
        // Independent end_data source-rule assertion, not a Body-enabled golden
        // case relabelled as a Body-disabled implementation comparison.
        assert_eq!(
            recovered,
            b"From: a@example.invalid\r\n\r\nbody-line\r\n.dot\r\n"
        );
        assert_eq!(service.active_files(), 1);
        let (_peer, writer) = pair().await;
        let (mut writer, _) = Observed::new(writer, usize::MAX);
        let (writing, entered) = oneshot::channel();
        let (release, released) = oneshot::channel();
        writer.writing = Some(writing);
        writer.release = Some(released);
        {
            let mut pending =
                Box::pin(input.replay_stream_to(ReplayOptions::default(), &mut writer));
            tokio::select! { _ = signal(entered) => {}, _ = &mut pending => panic!("real writer must remain pending until released") }
        }
        invalidated(&input);
        assert_eq!(input.headers().header_revision(), revision);
        assert!(
            input
                .replay_stream_to(ReplayOptions::default(), &mut Vec::new())
                .await
                .is_err()
        );
        input.close_stream().await.unwrap();
        assert_eq!(service.active_files(), 0);
        drop(release);
        input.close().await.unwrap();
        service.shutdown().await.unwrap();
        factory.close().await.unwrap();
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );
    }
}
