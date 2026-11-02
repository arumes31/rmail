//! A declared transport DATA boundary grants no MAIL/RCPT/SMTP acceptance.
use mailtron::smtp_data::{
    ConnectionIoActor, DataFramingError, DataFramingLimits, DataFramingProfile, DataIoGuard,
    DataResponseError, DataResponseLimits, DataResponseSession, DataSocketError,
    DataSocketTimeouts, RefusalReply,
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
const TEMPORARY: &[u8] = b"451 Internal Server Error\r\n";
const DENIED: &[u8] = b"550 Message denied\r\n";
const PIPELINED: &[u8] = b"503 Bad sequence of commands - pipelined after end of DATA\r\n";

/// Deliberate write-fault injection over a real TCP reader. This tests error
/// propagation/ownership, not an operating-system error or output-parity claim.
struct FailedWrite(TcpStream);
impl AsyncRead for FailedWrite {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, output)
    }
}
impl AsyncWrite for FailedWrite {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "deliberate test fault",
        )))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn injected_write_error_closes_both_owned_directions() {
    let (mut client, stream) = tcp_pair().await;
    let mut actor = ConnectionIoActor::new(FailedWrite(stream));
    let mut guard = actor
        .begin_declared_data(
            profile(),
            DataFramingLimits::default(),
            timeouts(),
            DataResponseLimits::default(),
        )
        .unwrap();
    client.write_all(b".\r\n").await.unwrap();
    assert!(guard.next_frame().await.unwrap().is_dot());
    assert_eq!(
        guard.write_refusal(RefusalReply::Denied).await.err(),
        Some(DataResponseError::Io)
    );
    closed(&mut actor).await;
    let mut byte = [0];
    assert_eq!(
        timeout(WAIT, client.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn invalid_data_timeouts_do_not_consume_the_command_transport() {
    for invalid in [
        DataSocketTimeouts {
            idle: Duration::ZERO,
            total: WAIT,
        },
        DataSocketTimeouts {
            idle: WAIT,
            total: Duration::ZERO,
        },
        DataSocketTimeouts {
            idle: Duration::MAX,
            total: WAIT,
        },
    ] {
        let (mut client, stream) = tcp_pair().await;
        let mut actor = ConnectionIoActor::new(stream);
        let error = actor
            .begin_declared_data(
                profile(),
                DataFramingLimits::default(),
                invalid,
                DataResponseLimits::default(),
            )
            .err();
        assert_eq!(
            error,
            Some(DataResponseError::Socket(DataSocketError::Framing(
                DataFramingError::InvalidLimits
            )))
        );
        client.write_all(b"NOOP\r\n").await.unwrap();
        let mut bytes = [0; 6];
        assert!(
            timeout(WAIT, actor.read_exact(&mut bytes))
                .await
                .unwrap()
                .is_ok(),
            "invalid configuration consumed the existing transport"
        );
        assert_eq!(&bytes, b"NOOP\r\n");
    }
}

fn profile() -> DataFramingProfile {
    DataFramingProfile { line_length: 64 }
}
fn timeouts() -> DataSocketTimeouts {
    DataSocketTimeouts {
        idle: WAIT,
        total: Duration::from_secs(30),
    }
}
async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, server) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (client.unwrap(), server.unwrap().0)
}
async fn signal(receiver: oneshot::Receiver<()>) {
    timeout(WAIT, receiver)
        .await
        .expect("actual stream operation must progress")
        .unwrap();
}

struct OperationGate {
    entered: Option<oneshot::Sender<()>>,
    release: oneshot::Receiver<()>,
    canceled: bool,
}
impl OperationGate {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(entered) = self.entered.take() {
            let _ = entered.send(());
        }
        if self.canceled {
            return Poll::Pending;
        }
        match Pin::new(&mut self.release).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(()),
            // Dropping the test controller never authorizes an actual write.
            // The actor must cancel/drop this blocked operation on its own.
            Poll::Ready(Err(_)) => {
                self.canceled = true;
                Poll::Pending
            }
        }
    }
}
fn gate() -> (OperationGate, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered, observed) = oneshot::channel();
    let (release, released) = oneshot::channel();
    (
        OperationGate {
            entered: Some(entered),
            release: released,
            canceled: false,
        },
        observed,
        release,
    )
}

/// Observes real successful reads; write/flush gates only delay delegation.
/// No returned bytes, readiness results, errors or output are fabricated.
struct ObservedIo<S> {
    stream: S,
    read: usize,
    watches: Vec<(usize, oneshot::Sender<()>)>,
    write_gate: Option<OperationGate>,
    flush_gate: Option<OperationGate>,
}
impl<S> ObservedIo<S> {
    fn new(stream: S, targets: &[usize]) -> (Self, Vec<oneshot::Receiver<()>>) {
        let mut watches = Vec::new();
        let receivers = targets
            .iter()
            .map(|&target| {
                let (sender, receiver) = oneshot::channel();
                watches.push((target, sender));
                receiver
            })
            .collect();
        (
            Self {
                stream,
                read: 0,
                watches,
                write_gate: None,
                flush_gate: None,
            },
            receivers,
        )
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for ObservedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        let result = Pin::new(&mut this.stream).poll_read(cx, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.read += buffer.filled().len() - before;
            let mut i = 0;
            while i < this.watches.len() {
                if this.read >= this.watches[i].0 {
                    let (_, sender) = this.watches.remove(i);
                    let _ = sender.send(());
                } else {
                    i += 1;
                }
            }
        }
        result
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(gate) = &mut this.write_gate {
            if gate.poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.write_gate = None;
        }
        Pin::new(&mut this.stream).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(gate) = &mut this.flush_gate {
            if gate.poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.flush_gate = None;
        }
        Pin::new(&mut this.stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

async fn read_exact<S: AsyncRead + Unpin>(reader: &mut S, expected: &[u8]) {
    let mut bytes = vec![0; expected.len()];
    timeout(WAIT, reader.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes, expected);
}

async fn closed<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    actor: &mut ConnectionIoActor<S>,
) {
    let mut byte = [0];
    assert!(
        timeout(WAIT, actor.read(&mut byte)).await.unwrap().is_err(),
        "failed actor must not expose a reader"
    );
    assert!(
        timeout(WAIT, actor.write(b"x")).await.unwrap().is_err(),
        "failed actor must not expose a writer"
    );
}

fn owned_signature(actor: ConnectionIoActor<TcpStream>) {
    let _: Result<TcpStream, DataResponseError> = actor.into_inner();
}
fn bound_signature(session: &DataResponseSession<'_, TcpStream>) {
    let _: &mailtron::submission::SenderMessageInput = session.input();
}
fn guard_signature(_: &DataIoGuard<'_, TcpStream>) {}

#[test]
fn response_api_has_explicit_bounded_transport_types() {
    let _ = owned_signature;
    let _ = bound_signature;
    let _ = guard_signature;
    let defaults = DataResponseLimits::default();
    assert_eq!(defaults.deferred_bytes, 65536);
    assert_eq!(defaults.reply_bytes, 1048576);
    assert_eq!(defaults.write_timeout, Duration::from_secs(30));
    let _: RefusalReply = RefusalReply::TemporaryFailure;
    let _: RefusalReply = RefusalReply::Denied;
    assert!(matches!(
        DataResponseError::InvalidState,
        DataResponseError::InvalidState
    ));
}

async fn response_round_trip<C, S>(mut client: C, server: S)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let old = b"RSET\r\nMAIL FROM:<discard@example.invalid>\r\npartial";
    let (observed, mut watches) = ObservedIo::new(server, &[3 + old.len()]);
    let mut actor = ConnectionIoActor::new(observed);
    let mut guard = actor
        .begin_declared_data(
            profile(),
            DataFramingLimits::default(),
            timeouts(),
            DataResponseLimits::default(),
        )
        .unwrap();
    client
        .write_all(&[b".\r\n".as_slice(), old].concat())
        .await
        .unwrap();
    signal(watches.remove(0)).await;
    assert!(guard.next_frame().await.unwrap().is_dot());
    let summary = guard
        .write_refusal(RefusalReply::TemporaryFailure)
        .await
        .unwrap();
    assert_eq!(summary.buffered_bytes, old.len());
    assert_eq!(summary.refused_commands, 2);
    read_exact(&mut client, &[TEMPORARY, PIPELINED, PIPELINED].concat()).await;
    client.write_all(b"NOOP\r\n").await.unwrap();
    read_exact(&mut actor, b"NOOP\r\n").await;
    actor.write_all(b"250 command phase\r\n").await.unwrap();
    actor.flush().await.unwrap();
    read_exact(&mut client, b"250 command phase\r\n").await;
    // A second declared transaction uses the same actor and actual connection.
    let mut guard = actor
        .begin_declared_data(
            profile(),
            DataFramingLimits::default(),
            timeouts(),
            DataResponseLimits::default(),
        )
        .unwrap();
    client.write_all(b".\r\n").await.unwrap();
    assert!(guard.next_frame().await.unwrap().is_dot());
    assert_eq!(
        guard
            .write_refusal(RefusalReply::Denied)
            .await
            .unwrap()
            .refused_commands,
        0
    );
    read_exact(&mut client, DENIED).await;
    assert!(actor.into_inner().is_ok());
}

#[tokio::test]
async fn tcp_primary_then_each_503_discards_old_partial_and_reuses_same_connection() {
    let (client, server) = tcp_pair().await;
    response_round_trip(client, server).await;
}

#[tokio::test]
async fn tls_primary_then_each_503_and_second_transaction_use_same_tls_stream() {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.cert.der().clone()], key.into())
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let (client, server) = tcp_pair().await;
    let (client, server) = timeout(WAIT, async {
        tokio::join!(
            connector.connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                client
            ),
            acceptor.accept(server)
        )
    })
    .await
    .unwrap();
    response_round_trip(client.unwrap(), server.unwrap()).await;
}

#[tokio::test]
async fn cutoff_defers_new_bytes_and_handoff_waits_for_real_write_and_flush_ack() {
    let (mut client, server) = tcp_pair().await;
    let old = b"RSET\r\npartial";
    let fresh = b"NOOP\r\n";
    let (mut observed, mut reads) =
        ObservedIo::new(server, &[3 + old.len(), 3 + old.len() + fresh.len()]);
    let pre_read = reads.remove(0);
    let deferred_read = reads.remove(0);
    let (write_gate, writing, release_write) = gate();
    let (flush_gate, flushing, release_flush) = gate();
    observed.write_gate = Some(write_gate);
    observed.flush_gate = Some(flush_gate);
    let task = tokio::spawn(async move {
        let mut actor = ConnectionIoActor::new(observed);
        let mut guard = actor
            .begin_declared_data(
                profile(),
                DataFramingLimits::default(),
                timeouts(),
                DataResponseLimits::default(),
            )
            .unwrap();
        assert!(guard.next_frame().await.unwrap().is_dot());
        signal(pre_read).await;
        let summary = guard
            .write_refusal(RefusalReply::TemporaryFailure)
            .await
            .unwrap();
        (actor, summary)
    });
    client
        .write_all(&[b".\r\n".as_slice(), old].concat())
        .await
        .unwrap();
    // First real poll_write is after the actor established its response cutoff.
    signal(writing).await;
    client.write_all(fresh).await.unwrap();
    signal(deferred_read).await;
    assert!(!task.is_finished());
    release_write.send(()).unwrap();
    signal(flushing).await;
    assert!(
        !task.is_finished(),
        "write_all alone must not release the reader"
    );
    release_flush.send(()).unwrap();
    let (mut actor, summary) = timeout(WAIT, task).await.unwrap().unwrap();
    assert_eq!(summary.buffered_bytes, old.len());
    assert_eq!(summary.refused_commands, 1);
    read_exact(&mut client, &[TEMPORARY, PIPELINED].concat()).await;
    read_exact(&mut actor, fresh).await;
    assert!(actor.into_inner().is_ok());
}

#[tokio::test]
async fn exact_pre_cutoff_8192_is_refused_but_8193_fails_without_reply_or_handoff() {
    for count in [8192, 8193] {
        let (mut client, server) = tcp_pair().await;
        let (observed, mut reads) = ObservedIo::new(server, &[3 + count]);
        let mut actor = ConnectionIoActor::new(observed);
        let mut guard = actor
            .begin_declared_data(
                profile(),
                DataFramingLimits::default(),
                timeouts(),
                DataResponseLimits::default(),
            )
            .unwrap();
        client
            .write_all(&[b".\r\n".as_slice(), &vec![b'x'; count]].concat())
            .await
            .unwrap();
        signal(reads.remove(0)).await;
        let frame = guard.next_frame().await;
        if count == 8192 {
            assert!(frame.unwrap().is_dot());
            let summary = guard.write_refusal(RefusalReply::Denied).await.unwrap();
            assert_eq!(summary.buffered_bytes, 8192);
            assert_eq!(summary.refused_commands, 0);
            read_exact(&mut client, DENIED).await;
            assert!(actor.into_inner().is_ok());
        } else {
            // Depending on chunking, flood can be observed before Dot delivery
            // or at the response boundary; the same terminal cause must remain.
            let error = match frame {
                Ok(frame) => {
                    assert!(frame.is_dot());
                    guard
                        .write_refusal(RefusalReply::Denied)
                        .await
                        .err()
                        .unwrap()
                }
                Err(error) => {
                    drop(guard);
                    error
                }
            };
            assert!(matches!(
                error,
                DataResponseError::Socket(DataSocketError::Framing(
                    DataFramingError::PostDataFlood
                ))
            ));
            closed(&mut actor).await;
            assert!(actor.into_inner().is_err());
        }
    }
}

#[tokio::test]
async fn reply_byte_budget_failure_never_exposes_command_reader_or_writer() {
    let (mut client, server) = tcp_pair().await;
    let (observed, mut reads) = ObservedIo::new(server, &[3 + 6]);
    let mut actor = ConnectionIoActor::new(observed);
    let mut guard = actor
        .begin_declared_data(
            profile(),
            DataFramingLimits::default(),
            timeouts(),
            DataResponseLimits {
                reply_bytes: TEMPORARY.len(),
                ..DataResponseLimits::default()
            },
        )
        .unwrap();
    client.write_all(b".\r\nNOOP\r\n").await.unwrap();
    signal(reads.remove(0)).await;
    assert!(guard.next_frame().await.unwrap().is_dot());
    assert!(matches!(
        guard.write_refusal(RefusalReply::TemporaryFailure).await,
        Err(DataResponseError::ReplyLimit)
    ));
    closed(&mut actor).await;
    assert!(actor.into_inner().is_err());
}

#[tokio::test]
async fn deferred_overflow_during_pending_real_write_fails_closed() {
    let (mut client, server) = tcp_pair().await;
    let (mut observed, mut reads) = ObservedIo::new(server, &[3 + 5]);
    let (write_gate, writing, release_write) = gate();
    observed.write_gate = Some(write_gate);
    let task = tokio::spawn(async move {
        let mut actor = ConnectionIoActor::new(observed);
        let mut guard = actor
            .begin_declared_data(
                profile(),
                DataFramingLimits::default(),
                timeouts(),
                DataResponseLimits {
                    deferred_bytes: 4,
                    ..DataResponseLimits::default()
                },
            )
            .unwrap();
        assert!(guard.next_frame().await.unwrap().is_dot());
        let result = guard.write_refusal(RefusalReply::Denied).await;
        (actor, result)
    });
    client.write_all(b".\r\n").await.unwrap();
    signal(writing).await;
    client.write_all(b"12345").await.unwrap();
    signal(reads.remove(0)).await;
    // Keep the real writer blocked: a read-side resource error must independently
    // terminate the transaction, not wait for a write gate to open.
    let (mut actor, result) = timeout(WAIT, task).await.unwrap().unwrap();
    assert!(matches!(result, Err(DataResponseError::DeferredLimit)));
    drop(release_write);
    closed(&mut actor).await;
    assert!(actor.into_inner().is_err());
}

#[tokio::test]
async fn canceled_response_and_dropped_guard_poison_both_actor_directions() {
    let (mut client, server) = tcp_pair().await;
    let (mut observed, _) = ObservedIo::new(server, &[]);
    let (write_gate, writing, release_write) = gate();
    observed.write_gate = Some(write_gate);
    let mut actor = ConnectionIoActor::new(observed);
    let mut guard = actor
        .begin_declared_data(
            profile(),
            DataFramingLimits::default(),
            timeouts(),
            DataResponseLimits::default(),
        )
        .unwrap();
    client.write_all(b".\r\n").await.unwrap();
    guard.next_frame().await.unwrap();
    {
        let mut response = Box::pin(guard.write_refusal(RefusalReply::Denied));
        tokio::select! { _ = signal(writing) => {}, _ = &mut response => panic!("gate must hold the actual writer pending") }
    }
    drop(release_write);
    closed(&mut actor).await;
    assert!(actor.into_inner().is_err());

    let (_client, server) = tcp_pair().await;
    let mut actor = ConnectionIoActor::new(server);
    drop(
        actor
            .begin_declared_data(
                profile(),
                DataFramingLimits::default(),
                timeouts(),
                DataResponseLimits::default(),
            )
            .unwrap(),
    );
    closed(&mut actor).await;
    assert!(actor.into_inner().is_err());
}

#[tokio::test]
async fn response_write_deadline_and_eof_do_not_restore_command_state() {
    let (mut client, server) = tcp_pair().await;
    let (mut observed, _) = ObservedIo::new(server, &[]);
    let (write_gate, _writing, release_write) = gate();
    observed.write_gate = Some(write_gate);
    let mut actor = ConnectionIoActor::new(observed);
    let mut guard = actor
        .begin_declared_data(
            profile(),
            DataFramingLimits::default(),
            timeouts(),
            DataResponseLimits {
                write_timeout: Duration::from_nanos(1),
                ..DataResponseLimits::default()
            },
        )
        .unwrap();
    client.write_all(b".\r\n").await.unwrap();
    guard.next_frame().await.unwrap();
    assert!(matches!(
        guard.write_refusal(RefusalReply::Denied).await,
        Err(DataResponseError::Timeout)
    ));
    drop(release_write);
    closed(&mut actor).await;
    assert!(actor.into_inner().is_err());

    let (mut client, server) = tcp_pair().await;
    let mut actor = ConnectionIoActor::new(server);
    let mut guard = actor
        .begin_declared_data(
            profile(),
            DataFramingLimits::default(),
            timeouts(),
            DataResponseLimits::default(),
        )
        .unwrap();
    client.shutdown().await.unwrap();
    assert!(matches!(
        guard.next_frame().await,
        Err(DataResponseError::Socket(DataSocketError::Closed)) | Err(DataResponseError::Closed)
    ));
    drop(guard);
    closed(&mut actor).await;
    assert!(actor.into_inner().is_err());
}

#[tokio::test]
async fn response_limits_reject_zero_and_unrepresentable_deadlines() {
    for limits in [
        DataResponseLimits {
            deferred_bytes: 0,
            ..DataResponseLimits::default()
        },
        DataResponseLimits {
            reply_bytes: 0,
            ..DataResponseLimits::default()
        },
        DataResponseLimits {
            write_timeout: Duration::ZERO,
            ..DataResponseLimits::default()
        },
        DataResponseLimits {
            write_timeout: Duration::MAX,
            ..DataResponseLimits::default()
        },
    ] {
        let (_client, server) = tcp_pair().await;
        let mut actor = ConnectionIoActor::new(server);
        assert!(matches!(
            actor.begin_declared_data(profile(), DataFramingLimits::default(), timeouts(), limits),
            Err(DataResponseError::InvalidLimits)
        ));
    }
}

/// Delegates real I/O unchanged, then spends bounded synchronous CPU time after
/// the first successful real flush. Tokio's timeout cannot interrupt that poll.
struct FlushOverrun<S> {
    stream: S,
    delayed: bool,
}
impl<S: AsyncRead + Unpin> AsyncRead for FlushOverrun<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buffer)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for FlushOverrun<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let actual = Pin::new(&mut this.stream).poll_flush(cx);
        if !this.delayed && matches!(actual, Poll::Ready(Ok(()))) {
            this.delayed = true;
            let started = Instant::now();
            while started.elapsed() < Duration::from_millis(20) {
                std::hint::spin_loop();
            }
        }
        actual
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn synchronous_real_flush_overrun_expires_before_command_handoff() {
    let (mut client, server) = tcp_pair().await;
    let stream = FlushOverrun {
        stream: server,
        delayed: false,
    };
    let mut actor = ConnectionIoActor::new(stream);
    let mut guard = actor
        .begin_declared_data(
            profile(),
            DataFramingLimits::default(),
            timeouts(),
            DataResponseLimits {
                write_timeout: Duration::from_millis(5),
                ..DataResponseLimits::default()
            },
        )
        .unwrap();
    client.write_all(b".\r\n").await.unwrap();
    assert!(guard.next_frame().await.unwrap().is_dot());
    // The 20ms delay starts inside the actual flush poll, after the response
    // deadline has been computed. Ready(Ok) cannot authorize a late handoff.
    let result = guard.write_refusal(RefusalReply::Denied).await;
    assert_eq!(result.err(), Some(DataResponseError::Timeout));
    closed(&mut actor).await;
    assert!(actor.into_inner().is_err());
}
