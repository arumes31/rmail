//! Actual message-owner binding through a negative transport response.
use mailtron::smtp_data::{ConnectionIoActor, DataResponseSession};

#[test]
fn bound_response_session_has_readonly_owner_access() {
    fn typed(session: &DataResponseSession<'_, tokio::net::TcpStream>) {
        let _: &mailtron::submission::SenderMessageInput = session.input();
    }
    let _ = typed;
    let _: Option<ConnectionIoActor<tokio::net::TcpStream>> = None;
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::{
        data_headers::{
            DataCollectionProfile, DataCollectorLimits, DataError, DataPhase, LineDisposition,
        },
        header_address::HeaderLimits,
        header_decode::{HeaderDecodeFactory, HeaderDecodeLimits},
        smtp_data::{
            DataFramingLimits, DataFramingProfile, DataResponseError, DataResponseLimits,
            DataSocketTimeouts, RefusalReply,
        },
        smtp_input::BufferEncoding,
        submission::{
            SenderCandidateError, SenderHeaderState, SenderInputSettings, SenderMessageInput,
        },
    };
    use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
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
            idle: Duration::from_secs(30),
            total: Duration::from_secs(60),
        }
    }
    async fn owner(factory: &HeaderDecodeFactory) -> SenderMessageInput {
        SenderMessageInput::from_mail_command(
            factory,
            "FROM:<a@example.invalid>",
            true,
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
            },
        )
        .await
        .unwrap()
    }
    #[tokio::test]
    async fn binding_rejects_delivered_or_cancelled_raw_prefix_before_resetting_owner() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut results = Vec::new();
        for cancel in [false, true] {
            let mut input = owner(&factory).await;
            let (mut peer, server) = pair().await;
            let mut actor = ConnectionIoActor::new(server);
            let mut guard = actor
                .begin_declared_data(
                    DataFramingProfile { line_length: 64 },
                    DataFramingLimits::default(),
                    timeouts(),
                    DataResponseLimits::default(),
                )
                .unwrap();
            if cancel {
                let mut pending = Box::pin(guard.next_frame());
                std::future::poll_fn(|cx| {
                    assert!(pending.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                drop(pending);
            } else {
                peer.write_all(
                    b"From: dropped@example.invalid\r\nFrom: a@example.invalid\r\n\r\n.\r\n",
                )
                .await
                .unwrap();
                assert_eq!(
                    guard.next_frame().await.unwrap().bytes(),
                    b"From: dropped@example.invalid\r\n"
                );
            }
            let bound = guard.bind_input(&mut input);
            let error = bound.as_ref().err().copied();
            drop(bound);
            let phase = input.headers().phase();
            input.close().await.unwrap();
            results.push((cancel, error, phase));
        }
        factory.close().await.unwrap();
        for (cancel, error, phase) in results {
            assert_eq!(
                error,
                Some(DataResponseError::InvalidState),
                "cancel={cancel}: raw prefix must never become an owner-bound suffix"
            );
            assert_eq!(
                phase,
                DataPhase::Before354,
                "cancel={cancel}: rejected binding must not reset the owner"
            );
        }
    }

    /// Read observation and flush gating never replace bytes or fabricate I/O.
    struct ObservedStream<S> {
        stream: S,
        read: usize,
        target: usize,
        observed: Option<oneshot::Sender<()>>,
        flush_entered: Option<oneshot::Sender<()>>,
        flush_release: Option<oneshot::Receiver<()>>,
        release_canceled: bool,
    }
    impl<S> ObservedStream<S> {
        fn new(stream: S, target: usize) -> (Self, oneshot::Receiver<()>) {
            let (observed, receiver) = oneshot::channel();
            (
                Self {
                    stream,
                    read: 0,
                    target,
                    observed: Some(observed),
                    flush_entered: None,
                    flush_release: None,
                    release_canceled: false,
                },
                receiver,
            )
        }
    }
    impl<S: AsyncRead + Unpin> AsyncRead for ObservedStream<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let before = output.filled().len();
            let actual = Pin::new(&mut this.stream).poll_read(cx, output);
            if matches!(actual, Poll::Ready(Ok(()))) {
                this.read += output.filled().len() - before;
                if this.read >= this.target
                    && let Some(observed) = this.observed.take()
                {
                    let _ = observed.send(());
                }
            }
            actual
        }
    }
    impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedStream<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().stream).poll_write(cx, bytes)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if let Some(entered) = this.flush_entered.take() {
                let _ = entered.send(());
            }
            if this.release_canceled {
                return Poll::Pending;
            }
            if let Some(release) = &mut this.flush_release {
                match Pin::new(release).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(_)) => {
                        this.release_canceled = true;
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(())) => this.flush_release = None,
                }
            }
            Pin::new(&mut this.stream).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
        }
    }
    async fn signal(receiver: oneshot::Receiver<()>) {
        timeout(Duration::from_secs(5), receiver)
            .await
            .expect("actual stream observation must progress")
            .unwrap();
    }
    async fn exact<S: AsyncRead + Unpin>(reader: &mut S, expected: &[u8]) {
        let mut bytes = vec![0; expected.len()];
        timeout(Duration::from_secs(5), reader.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bytes, expected);
    }
    fn invalidated(input: &SenderMessageInput) {
        assert_eq!(input.headers().phase(), DataPhase::Incomplete);
        assert_eq!(input.headers().failure(), Some(DataError::Aborted));
        assert!(input.headers().header_completion().is_none());
        assert!(matches!(
            input.sender_candidate(HeaderLimits::default()),
            Err(SenderCandidateError::HeaderUnavailable)
        ));
    }

    async fn owner_round_trip<C, S>(factory: &HeaderDecodeFactory, mut peer: C, server: S)
    where
        C: AsyncRead + AsyncWrite + Unpin,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut input = owner(factory).await;
        let wire = b"From: a@example.invalid\r\n\r\n.\r\n";
        let old = b"RSET\r\nMAIL FROM:<stale@example.invalid>\r\npartial";
        let (observed, read) = ObservedStream::new(server, wire.len() + old.len());
        let mut actor = ConnectionIoActor::new(observed);
        let guard = actor
            .begin_declared_data(
                DataFramingProfile { line_length: 64 },
                DataFramingLimits::default(),
                timeouts(),
                DataResponseLimits::default(),
            )
            .unwrap();
        let mut session = guard.bind_input(&mut input).unwrap();
        peer.write_all(&[wire.as_slice(), old.as_slice()].concat())
            .await
            .unwrap();
        // Establish actual process/read-before-response order, not merely send.
        signal(read).await;
        assert_eq!(
            session.next_line(0).await.unwrap().disposition(),
            LineDisposition::CapturedHeader
        );
        assert_eq!(
            session.next_line(0).await.unwrap().disposition(),
            LineDisposition::Separator
        );
        assert_eq!(session.input().headers().phase(), DataPhase::Receiving);
        assert!(session.input().headers().header_completion().is_some());
        {
            let candidate = session
                .input()
                .sender_candidate(HeaderLimits::default())
                .unwrap();
            assert!(matches!(
                candidate.header_state(),
                SenderHeaderState::Mailbox
            ));
            assert_eq!(candidate.envelope_comparison(), Some("a@example.invalid"));
            assert_eq!(candidate.header_comparison(), Some("a@example.invalid"));
            assert_eq!(candidate.header_revision(), 1);
        }
        assert_eq!(
            session.next_line(0).await.unwrap().disposition(),
            LineDisposition::EndSeen
        );
        session.finish_reference_headers().await.unwrap();
        assert_eq!(session.input().headers().phase(), DataPhase::RawFinished);
        let summary = session
            .write_refusal(RefusalReply::TemporaryFailure)
            .await
            .unwrap();
        assert_eq!(summary.buffered_bytes, old.len());
        assert_eq!(summary.refused_commands, 2);
        invalidated(&input);
        assert_eq!(input.headers().header_revision(), 1);
        exact(&mut peer, b"451 Internal Server Error\r\n503 Bad sequence of commands - pipelined after end of DATA\r\n503 Bad sequence of commands - pipelined after end of DATA\r\n").await;
        peer.write_all(b"NOOP\r\n").await.unwrap();
        exact(&mut actor, b"NOOP\r\n").await;
        input.close().await.unwrap();

        // The old owner is aborted; a fresh owner may use this same connection.
        let mut next_input = owner(factory).await;
        let guard = actor
            .begin_declared_data(
                DataFramingProfile { line_length: 64 },
                DataFramingLimits::default(),
                timeouts(),
                DataResponseLimits::default(),
            )
            .unwrap();
        let mut next = guard.bind_input(&mut next_input).unwrap();
        peer.write_all(b".\r\n").await.unwrap();
        assert_eq!(
            next.next_line(0).await.unwrap().disposition(),
            LineDisposition::EndSeen
        );
        assert!(next.input().headers().header_completion().is_none());
        assert_eq!(
            next.write_refusal(RefusalReply::Denied)
                .await
                .unwrap()
                .refused_commands,
            0
        );
        exact(&mut peer, b"550 Message denied\r\n").await;
        invalidated(&next_input);
        next_input.close().await.unwrap();
        assert!(actor.into_inner().is_ok());
    }

    #[tokio::test]
    async fn actual_owner_tcp_and_tls_negative_reply_abort_only_the_transaction() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let (peer, server) = pair().await;
        owner_round_trip(&factory, peer, server).await;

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
        let (peer, server) = timeout(Duration::from_secs(5), async {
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
        owner_round_trip(&factory, peer.unwrap(), server.unwrap()).await;
        factory.close().await.unwrap();
    }

    #[tokio::test]
    async fn canceled_pending_real_flush_invalidates_same_owner_and_both_actor_directions() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = owner(&factory).await;
        let (mut peer, server) = pair().await;
        let (mut observed, _) = ObservedStream::new(server, usize::MAX);
        let (entered, flushing) = oneshot::channel();
        let (release, released) = oneshot::channel();
        observed.flush_entered = Some(entered);
        observed.flush_release = Some(released);
        let mut actor = ConnectionIoActor::new(observed);
        let guard = actor
            .begin_declared_data(
                DataFramingProfile { line_length: 64 },
                DataFramingLimits::default(),
                timeouts(),
                DataResponseLimits::default(),
            )
            .unwrap();
        let mut session = guard.bind_input(&mut input).unwrap();
        peer.write_all(b"From: a@example.invalid\r\n\r\n.\r\n")
            .await
            .unwrap();
        session.next_line(0).await.unwrap();
        session.next_line(0).await.unwrap();
        assert!(session.input().headers().header_completion().is_some());
        session.next_line(0).await.unwrap();
        {
            let mut response = Box::pin(session.write_refusal(RefusalReply::Denied));
            tokio::select! {
                _ = signal(flushing) => {},
                _ = &mut response => panic!("actual flush must stay pending until explicitly released"),
            }
            // Dropping the owned future also drops its bound session.
        }
        invalidated(&input);
        assert_eq!(input.headers().header_revision(), 1);
        let mut byte = [0];
        assert!(
            timeout(Duration::from_secs(5), actor.read(&mut byte))
                .await
                .unwrap()
                .is_err()
        );
        assert!(
            timeout(Duration::from_secs(5), actor.write(b"x"))
                .await
                .unwrap()
                .is_err()
        );
        assert!(actor.into_inner().is_err());
        drop(release);
        input.close().await.unwrap();
        factory.close().await.unwrap();
    }
}
