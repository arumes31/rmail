//! Bounded SMTP submission transport with optional explicit input profiles.
//! The explicit Core binds a real selected AUTH relay origin to its actor.
//! No queue, final sender authorization or durable message acceptance exists.
//! RFC 3207 state reset and RFC 4954/4616 authentication framing are explicit.

#[cfg(test)]
mod authenticated_origin_tests;
#[cfg(test)]
mod command_ack_tests;
mod core;
mod data;
#[cfg(all(test, target_os = "linux"))]
mod data_entry_tests;
#[cfg(all(test, target_os = "linux"))]
mod domain_expiry_tests;
#[cfg(test)]
mod envelope_core_tests;
#[cfg(test)]
mod envelope_operation_tests;
mod input;
mod message;
mod origin;
#[cfg(all(test, target_os = "linux"))]
mod origin_component_tests;
mod received;
#[cfg(all(test, target_os = "linux"))]
#[path = "smtp_auth/submission_limits_pg_tests.rs"]
mod submission_limits_pg_tests;
#[cfg(all(test, target_os = "linux"))]
mod submission_limits_tests;
pub use crate::attachment::{
    AttachmentDiagnosticDisposition as MailRcptAttachmentDiagnosticDisposition,
    AttachmentDiagnosticRecord as MailRcptAttachmentDiagnosticRecord,
    AttachmentDiagnosticSnapshot as MailRcptAttachmentDiagnosticSnapshot,
    AttachmentDiagnosticText as MailRcptAttachmentDiagnosticText,
};
pub use crate::attachment::{
    AttachmentHardCaps as MailRcptAttachmentHardCaps, AttachmentPolicy as MailRcptAttachmentPolicy,
};
pub use crate::attachment_archive::{
    ArchiveComponent as MailRcptArchiveComponent, ArchiveHardCaps as MailRcptArchiveHardCaps,
    BsdtarLaunch as MailRcptBsdtarLaunch,
};
pub use core::{MailRcptCoreConfig, MailRcptCoreConfigError, MailRcptCoreServices};
pub use data::{
    MailRcptAttachmentDiagnosticsError, MailRcptDataConfig, MailRcptDataConfigurationError,
    MailRcptReceivedConfig,
};
pub(crate) use message::{AttachmentEventBatch, MessageInputIdentity};
pub use message::{
    HeaderSenderCandidate, SenderCandidateError, SenderHeaderState, SenderInputError,
    SenderInputSettings, SenderMessageInput, SenderStreamSettings, StreamInputError,
};
pub(crate) use origin::{AuthenticatedSubmissionOrigin, SubmissionStamp};

use crate::smtp_auth::{SmtpAuthError, SmtpAuthGrant, SmtpAuthenticator};
use crate::smtp_data::{ConnectionIdentity, ConnectionIoActor};
use crate::smtp_input::{BufferEncoding, InputKind, InputLimits, project_command};
use base64::{Engine, engine::general_purpose::STANDARD};
use rmail_config::SmtpInputProfile;
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub enum SubmissionMode {
    StartTls,
    ImplicitTls,
}

#[derive(Clone, Copy)]
struct Limits {
    line: usize,
    command_line: usize,
    commands: usize,
    auth_attempts: usize,
    idle: Duration,
    total: Duration,
    handshake: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            line: 12_288,
            command_line: 512,
            commands: 200,
            auth_attempts: 5,
            idle: Duration::from_secs(60),
            total: Duration::from_secs(300),
            handshake: Duration::from_secs(10),
        }
    }
}

#[derive(Clone, Copy)]
struct SessionSettings {
    limits: Limits,
    input_profile: Option<SmtpInputProfile>,
}

type AuthFuture<'a, G> =
    Pin<Box<dyn Future<Output = Result<Option<G>, SmtpAuthError>> + Send + 'a>>;
type RecheckFuture<'a> = Pin<Box<dyn Future<Output = Result<bool, SmtpAuthError>> + Send + 'a>>;
/// Constructed only after the actual AUTH235 write/flush has succeeded.
struct AuthenticatedSelection<G> {
    grant: Arc<G>,
    transport: ConnectionIdentity,
    completion: crate::smtp_data::CommandWriteAck,
}
/// Created only when the current actual actor consumes the exact235 operation.
struct ValidatedSelection<G> {
    grant: Arc<G>,
    transport: ConnectionIdentity,
}
trait Backend: Clone + Send + Sync + 'static {
    type Grant: Send + Sync + 'static;
    fn verify<'a>(&'a self, login: &'a str, password: &'a [u8]) -> AuthFuture<'a, Self::Grant>;
    fn revalidate<'a>(&'a self, grant: &'a Self::Grant) -> RecheckFuture<'a>;
    fn bind_selected(
        &self,
        _selection: &ValidatedSelection<Self::Grant>,
    ) -> Option<core::CoreBinding> {
        None
    }
}
impl Backend for SmtpAuthenticator {
    type Grant = SmtpAuthGrant;
    fn verify<'a>(&'a self, login: &'a str, password: &'a [u8]) -> AuthFuture<'a, Self::Grant> {
        Box::pin(self.authenticate_grant(login, password))
    }
    fn revalidate<'a>(&'a self, grant: &'a Self::Grant) -> RecheckFuture<'a> {
        Box::pin(SmtpAuthenticator::revalidate(self, grant))
    }
}

#[derive(Clone)]
struct CoreBackend {
    auth: SmtpAuthenticator,
    services: Arc<MailRcptCoreServices>,
}
impl Backend for CoreBackend {
    type Grant = SmtpAuthGrant;
    fn verify<'a>(&'a self, login: &'a str, password: &'a [u8]) -> AuthFuture<'a, Self::Grant> {
        Box::pin(self.auth.authenticate_grant(login, password))
    }
    fn revalidate<'a>(&'a self, grant: &'a Self::Grant) -> RecheckFuture<'a> {
        Box::pin(self.auth.revalidate(grant))
    }
    fn bind_selected(
        &self,
        selection: &ValidatedSelection<Self::Grant>,
    ) -> Option<core::CoreBinding> {
        Some(core::CoreBinding {
            auth: self.auth.clone(),
            grant: selection.grant.clone(),
            services: self.services.clone(),
            origin: Arc::new(AuthenticatedSubmissionOrigin::new(selection)),
        })
    }
}

fn session_permits() -> Arc<Semaphore> {
    static SESSIONS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SESSIONS
        .get_or_init(|| Arc::new(Semaphore::new(128)))
        .clone()
}

/// Explicit intermediate MAIL/RCPT core using this same transport dispatcher.
/// Optional private DATA resources connect actual MIME/attachment refusal.
/// Full hooks and queue publication remain unavailable; there is no final250.
/// Normal serve/Main listeners retain their existing refusal route.
pub async fn serve_mail_rcpt_core(
    listener: TcpListener,
    mode: SubmissionMode,
    tls: watch::Receiver<Arc<rustls::ServerConfig>>,
    auth: SmtpAuthenticator,
    services: Arc<MailRcptCoreServices>,
    stop: watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let input_profile = Some(services.config.input.mail);
    serve_inner(
        listener,
        mode,
        tls,
        CoreBackend { auth, services },
        stop,
        SessionSettings {
            limits: Limits::default(),
            input_profile,
        },
        session_permits(),
    )
    .await
}

/// Run one optional listener. All public listeners in the process share the
/// 128-session limit. Clone one authenticator so hashing permits remain shared.
/// An already-running TLS session retains its config; new handshakes use the
/// latest watch value. No command, identity, password or hash is logged.
pub async fn serve(
    listener: TcpListener,
    mode: SubmissionMode,
    tls: watch::Receiver<Arc<rustls::ServerConfig>>,
    auth: SmtpAuthenticator,
    stop: watch::Receiver<bool>,
) -> Result<(), &'static str> {
    serve_with_input_profile(listener, mode, tls, auth, stop, None).await
}

/// Enable a known parser profile without granting relay, sender or queue rights.
/// The profile's strictness is resolved by the operator, never inferred from an
/// AUTH proof. Missing settings retain the original authentication-only route.
pub async fn serve_with_input_profile(
    listener: TcpListener,
    mode: SubmissionMode,
    tls: watch::Receiver<Arc<rustls::ServerConfig>>,
    auth: SmtpAuthenticator,
    stop: watch::Receiver<bool>,
    input_profile: Option<SmtpInputProfile>,
) -> Result<(), &'static str> {
    serve_inner(
        listener,
        mode,
        tls,
        auth,
        stop,
        SessionSettings {
            limits: Limits::default(),
            input_profile,
        },
        session_permits(),
    )
    .await
}

async fn serve_inner<B: Backend>(
    listener: TcpListener,
    mode: SubmissionMode,
    tls: watch::Receiver<Arc<rustls::ServerConfig>>,
    auth: B,
    mut stop: watch::Receiver<bool>,
    settings: SessionSettings,
    permits: Arc<Semaphore>,
) -> Result<(), &'static str> {
    let SessionSettings {
        limits,
        input_profile,
    } = settings;
    // Public Rust callers can construct config values without the ENV parser.
    // Validate before spawning sessions or accepting any peer.
    if input_profile.is_some_and(|p| {
        p.max_message_bytes > 9_007_199_254_740_991 || !(2..=65_536).contains(&p.max_command_bytes)
    }) {
        return Err("invalid submission input configuration");
    }
    let limits = if let Some(profile) = input_profile {
        Limits {
            line: limits.line.max(profile.max_command_bytes),
            command_line: profile.max_command_bytes,
            ..limits
        }
    } else {
        limits
    };
    let mut sessions = JoinSet::new();
    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { break; }
            }
            joined = sessions.join_next(), if !sessions.is_empty() => {
                // A panicked session is contained; the listener keeps serving.
                // Panic text may carry session data, so only the event is logged.
                if matches!(joined, Some(Err(_))) {
                    eprintln!("submission session failed");
                }
            }
            accepted = listener.accept() => {
                // accept() also reports per-connection network errors and
                // EMFILE; one bad client must not stop the listener.
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    // Best effort only: no task or waiting write for rejected
                    // peers. Implicit TLS must never receive a plaintext banner.
                    if matches!(mode, SubmissionMode::StartTls) {
                        let _ = stream.try_write(b"421 4.3.2 Too many connections\r\n");
                    }
                    continue;
                };
                let tls = tls.clone();
                let auth = auth.clone();
                sessions.spawn(async move {
                    let _permit = permit;
                    let deadline = Instant::now() + limits.total;
                    let _ = timeout_at(deadline, session(stream, mode, tls, auth, limits, deadline, input_profile)).await;
                });
            }
        }
    }
    // Abort drops socket/auth futures; backend hash workers keep their own CPU
    // permits until completion. Join every owned transport task, bounded to 2s.
    sessions.abort_all();
    if timeout(Duration::from_secs(2), async {
        while sessions.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        return Err("submission shutdown timed out");
    }
    Ok(())
}

struct State<G> {
    // AUTH/STARTTLS require a current EHLO in this transport. This is separate
    // from the copied core's ESMTP bit, which remains true across HELO.
    ehlo: bool,
    greeting: Option<(GreetingVerb, String)>,
    core_esmtp: bool,
    encoding: BufferEncoding,
    grant: Option<Arc<G>>,
    core_binding: Option<core::CoreBinding>,
    transport: Option<ConnectionIdentity>,
    connection: Option<received::SessionMetadata>,
    transaction_count: u64,
    envelope: Option<core::EnvelopeOwner>,
    epoch: Arc<()>,
    commands: usize,
    attempts: usize,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum GreetingVerb {
    Helo,
    Ehlo,
}
impl<G> Default for State<G> {
    fn default() -> Self {
        Self::initial(None)
    }
}
impl<G> State<G> {
    fn initial(connection: Option<received::SessionMetadata>) -> Self {
        Self {
            ehlo: false,
            greeting: None,
            core_esmtp: false,
            encoding: BufferEncoding::Utf8,
            grant: None,
            core_binding: None,
            transport: None,
            connection,
            transaction_count: 0,
            envelope: None,
            epoch: Arc::new(()),
            commands: 0,
            attempts: 0,
        }
    }
}
impl<G> State<G> {
    fn reset_envelope(&mut self) {
        self.envelope = None;
        self.epoch = Arc::new(());
    }
    fn clear_authority(&mut self) {
        if let Some(binding) = self.core_binding.take() {
            binding.origin.revoke();
        }
        self.grant = None;
        self.reset_envelope();
    }
    fn reset_transport(&mut self) {
        self.clear_authority();
        self.transport = None;
    }
    fn bind_transport<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &mut self,
        actor: &ConnectionIoActor<S>,
    ) {
        self.reset_transport();
        self.transport = Some(actor.transport_identity());
    }
    fn install_selection<
        B: Backend<Grant = G>,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    >(
        &mut self,
        backend: &B,
        selection: Option<AuthenticatedSelection<G>>,
        actor: &mut ConnectionIoActor<S>,
    ) -> Result<(), ()> {
        let actual = actor.transport_identity();
        if !actor.command_transport_available()
            || !self
                .transport
                .as_ref()
                .is_some_and(|bound| bound.same_as(&actual))
            || selection
                .as_ref()
                .is_some_and(|selected| !selected.transport.same_as(&actual))
        {
            return Err(());
        }
        let Some(selection) = selection else {
            // A failed AUTH never erases an independently completed selection.
            return Ok(());
        };
        if !actor.acknowledges(selection.completion) {
            return Err(());
        }
        let validated = ValidatedSelection {
            grant: selection.grant,
            transport: selection.transport,
        };
        self.clear_authority();
        self.core_binding = backend.bind_selected(&validated);
        self.grant = Some(validated.grant);
        Ok(())
    }
}
impl<G> Drop for State<G> {
    fn drop(&mut self) {
        if let Some(binding) = &self.core_binding {
            binding.origin.revoke();
        }
    }
}
enum LoopEnd {
    Closed,
    StartTls,
}

async fn session<B: Backend>(
    stream: TcpStream,
    mode: SubmissionMode,
    tls: watch::Receiver<Arc<rustls::ServerConfig>>,
    auth: B,
    limits: Limits,
    deadline: Instant,
    input_profile: Option<SmtpInputProfile>,
) -> Result<(), ()> {
    let metadata = received::SessionMetadata::accepted(&stream).map_err(|_| ())?;
    let mut stream = crate::smtp_data::ConnectionIoActor::new(stream);
    let mut state = State::initial(Some(metadata));
    state.bind_transport(&stream);
    if matches!(mode, SubmissionMode::StartTls) {
        reply(
            &mut stream,
            b"220 rmail submission ready\r\n",
            limits,
            deadline,
        )
        .await?;
        if matches!(
            commands(
                &mut stream,
                false,
                &mut state,
                &auth,
                limits,
                deadline,
                input_profile
            )
            .await?,
            LoopEnd::Closed
        ) {
            return Ok(());
        }
    }
    // The plaintext reader never reads past CRLF. Any illegally pipelined
    // plaintext now becomes invalid TLS input, never post-TLS SMTP commands.
    let config = tls.borrow().clone();
    let handshake_deadline = deadline.min(Instant::now() + limits.handshake);
    let stream = stream.into_inner().map_err(|_| ())?;
    let stream = timeout_at(handshake_deadline, TlsAcceptor::from(config).accept(stream))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    state
        .connection
        .as_mut()
        .ok_or(())?
        .note_tls(stream.get_ref().1)
        .map_err(|_| ())?;
    let mut stream = crate::smtp_data::ConnectionIoActor::new(stream);
    state.bind_transport(&stream);
    state.ehlo = false;
    state.greeting = None;
    state.core_esmtp = false;
    state.encoding = BufferEncoding::Utf8;
    if matches!(mode, SubmissionMode::ImplicitTls) {
        reply(
            &mut stream,
            b"220 rmail submission ready\r\n",
            limits,
            deadline,
        )
        .await?;
    }
    let _ = commands(
        &mut stream,
        true,
        &mut state,
        &auth,
        limits,
        deadline,
        input_profile,
    )
    .await?;
    Ok(())
}

async fn reply<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: &mut ConnectionIoActor<S>,
    bytes: &[u8],
    limits: Limits,
    deadline: Instant,
) -> Result<(), ()> {
    let ack = reply_ack(stream, bytes, limits, deadline).await?;
    stream.acknowledges(ack).then_some(()).ok_or(())
}

async fn reply_ack<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: &mut ConnectionIoActor<S>,
    bytes: &[u8],
    limits: Limits,
    deadline: Instant,
) -> Result<crate::smtp_data::CommandWriteAck, ()> {
    stream
        .write_command(bytes, deadline.min(Instant::now() + limits.idle))
        .await
        .map_err(|_| ())
}

/// Exclusive state/socket borrow spanning policy work and its actual reply.
/// A dropped operation cannot return a half-updated owner or reusable socket.
struct EnvelopeCommand<'a, S: AsyncRead + AsyncWrite + Unpin + Send + 'static, G> {
    stream: &'a mut ConnectionIoActor<S>,
    state: &'a mut State<G>,
    envelope: Option<core::EnvelopeOwner>,
    epoch: Arc<()>,
    acknowledged: bool,
    completed: bool,
}
impl<'a, S: AsyncRead + AsyncWrite + Unpin + Send + 'static, G> EnvelopeCommand<'a, S, G> {
    fn new(stream: &'a mut ConnectionIoActor<S>, state: &'a mut State<G>) -> Self {
        let envelope = state.envelope.take();
        let epoch = state.epoch.clone();
        Self {
            stream,
            state,
            envelope,
            epoch,
            acknowledged: false,
            completed: false,
        }
    }
    fn reset(&mut self) {
        self.envelope = None;
        self.state.reset_envelope();
        self.epoch = self.state.epoch.clone();
    }
    async fn acknowledge(
        &mut self,
        bytes: &[u8],
        limits: Limits,
        deadline: Instant,
    ) -> Result<(), ()> {
        if !Arc::ptr_eq(&self.epoch, &self.state.epoch) {
            return Err(());
        }
        self.acknowledged = false;
        let ack = reply_ack(self.stream, bytes, limits, deadline).await?;
        if !Arc::ptr_eq(&self.epoch, &self.state.epoch) || !self.stream.acknowledges(ack) {
            return Err(());
        }
        self.acknowledged = true;
        Ok(())
    }
    fn finish(&mut self) -> Result<(), ()> {
        if !self.acknowledged || !Arc::ptr_eq(&self.epoch, &self.state.epoch) {
            return Err(());
        }
        self.state.envelope = self.envelope.take();
        self.completed = true;
        Ok(())
    }
    async fn respond(&mut self, bytes: &[u8], limits: Limits, deadline: Instant) -> Result<(), ()> {
        self.acknowledge(bytes, limits, deadline).await?;
        self.finish()
    }
    fn finish_refusal(
        &mut self,
        completion: crate::smtp_data::FinalRefusalCompletion,
    ) -> Result<(), ()> {
        if !Arc::ptr_eq(&self.epoch, &self.state.epoch) {
            return Err(());
        }
        self.stream
            .complete_final_refusal(completion)
            .map_err(|_| ())?;
        // This consumes the actual FINAL operation, never an earlier354 flag
        // or summary. No await separates it from invalidating this transaction.
        self.envelope = None;
        self.state.reset_envelope();
        self.epoch = self.state.epoch.clone();
        self.completed = true;
        Ok(())
    }
}

async fn core_command<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, G>(
    stream: &mut ConnectionIoActor<S>,
    state: &mut State<G>,
    binding: core::CoreBinding,
    verb: &str,
    args: &str,
    limits: Limits,
    deadline: Instant,
) -> Result<(), ()> {
    let mut operation = EnvelopeCommand::new(stream, state);
    if !operation.state.transport.as_ref().is_some_and(|bound| {
        binding.origin.matches(&binding.grant, bound)
            && bound.same_as(&operation.stream.transport_identity())
    }) {
        operation.reset();
        operation.state.clear_authority();
        // clear_authority rotated the transaction; do not let an old operation
        // send a reply or restore any old state across that incarnation.
        return Err(());
    }
    if verb.eq_ignore_ascii_case("MAIL") && operation.state.greeting.is_none() {
        return operation
            .respond(
                b"503 5.5.1 Use EHLO or HELO before MAIL\r\n",
                limits,
                deadline,
            )
            .await;
    }
    if !verb.eq_ignore_ascii_case("MAIL") && operation.envelope.is_none() {
        return operation
            .respond(
                b"503 5.5.1 Use MAIL before RCPT or DATA\r\n",
                limits,
                deadline,
            )
            .await;
    }
    match timeout_at(
        deadline.min(Instant::now() + limits.idle),
        binding.auth.revalidate(&binding.grant),
    )
    .await
    {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            operation.reset();
            operation.state.clear_authority();
            operation.epoch = operation.state.epoch.clone();
            return operation
                .respond(b"530 5.7.0 Authentication required\r\n", limits, deadline)
                .await;
        }
        Ok(Err(_)) | Err(_) => {
            return operation
                .respond(
                    b"454 4.7.0 Authentication temporarily unavailable\r\n",
                    limits,
                    deadline,
                )
                .await;
        }
    }
    if verb.eq_ignore_ascii_case("MAIL") {
        let parsed = match input::parse_mail_input(
            args,
            operation.state.core_esmtp,
            binding.effective_mail_profile(),
        ) {
            Ok(parsed) => parsed,
            Err(error) => {
                return operation
                    .respond(mail_error_reply(error), limits, deadline)
                    .await;
            }
        };
        // All syntax/ESMTP/SIZE gates precede reset. Once valid, the old owner
        // is destroyed even if construction or later policy fails.
        operation.reset();
        operation.state.transaction_count =
            operation.state.transaction_count.checked_add(1).ok_or(())?;
        let transaction_id = operation
            .state
            .connection
            .as_ref()
            .map(|metadata| metadata.transaction_id(operation.state.transaction_count))
            .transpose()
            .map_err(|_| ())?;
        let encoding = if operation
            .state
            .greeting
            .as_ref()
            .is_some_and(|g| g.0 == GreetingVerb::Helo)
        {
            BufferEncoding::Latin1
        } else {
            operation.state.encoding
        };
        let owner = match timeout_at(
            deadline.min(Instant::now() + limits.idle),
            core::EnvelopeOwner::new_for_session(binding, parsed, encoding, transaction_id),
        )
        .await
        {
            Ok(Ok(owner)) => owner,
            Ok(Err(error)) => {
                return operation
                    .respond(core_error_reply(error), limits, deadline)
                    .await;
            }
            Err(_) => {
                return operation
                    .respond(
                        b"451 4.3.2 MAIL initialization timeout\r\n",
                        limits,
                        deadline,
                    )
                    .await;
            }
        };
        operation.envelope = Some(owner);
        operation
            .acknowledge(b"250 2.1.0 Sender OK\r\n", limits, deadline)
            .await?;
        operation.state.encoding = encoding;
        operation.finish()
    } else if verb.eq_ignore_ascii_case("RCPT") {
        let owner = operation.envelope.as_mut().ok_or(())?;
        let candidate = match timeout_at(
            deadline.min(Instant::now() + limits.idle),
            owner.resolve(args, operation.state.core_esmtp),
        )
        .await
        {
            Ok(Ok(candidate)) => candidate,
            Ok(Err(error)) => {
                return operation
                    .respond(core_error_reply(error), limits, deadline)
                    .await;
            }
            // A cancelled resolver is terminal for this owner. Do not resume
            // policy against an unknown partially completed operation.
            Err(_) => {
                operation.reset();
                return operation
                    .respond(b"451 4.3.2 Recipient lookup timeout\r\n", limits, deadline)
                    .await;
            }
        };
        operation
            .acknowledge(b"250 2.1.5 Recipient OK\r\n", limits, deadline)
            .await?;
        operation
            .envelope
            .as_mut()
            .ok_or(())?
            .commit(candidate)
            .map_err(|_| ())?;
        operation.finish()
    } else {
        if !args.is_empty() {
            return operation
                .respond(b"501 5.5.2 DATA takes no arguments\r\n", limits, deadline)
                .await;
        }
        if !operation
            .envelope
            .as_ref()
            .is_some_and(core::EnvelopeOwner::has_recipients)
        {
            return operation
                .respond(b"503 5.5.1 Use RCPT before DATA\r\n", limits, deadline)
                .await;
        }
        if binding.services.data.is_some() {
            return data::run(&mut operation, binding, limits, deadline).await;
        }
        use crate::smtp_auth::{
            SubmissionLimitDecision as Decision, SubmissionLimitError as Error,
        };
        let result = timeout_at(
            deadline.min(Instant::now() + limits.idle),
            operation
                .envelope
                .as_ref()
                .ok_or(())?
                .inspect_submission_limits(),
        )
        .await;
        match result {
            Ok(Ok(Decision::Allowed)) => {
                operation
                    .respond(
                        b"451 4.3.2 Message queue is not ready\r\n",
                        limits,
                        deadline,
                    )
                    .await
            }
            Ok(Ok(denied @ (Decision::DeniedBox | Decision::DeniedDomain))) => {
                operation.reset();
                let response = match denied {
                    Decision::DeniedBox => b"554 Please contact your system administrator. This email account sent too many emails.\r\n".as_slice(),
                    _ => b"554 Please contact your system administrator. This domain sent too many emails.\r\n".as_slice(),
                };
                operation.respond(response, limits, deadline).await?;
                operation.stream.close();
                operation.state.clear_authority();
                Ok(())
            }
            Ok(Err(Error::InvalidOrigin)) => {
                operation.reset();
                operation.state.clear_authority();
                operation.epoch = operation.state.epoch.clone();
                operation
                    .respond(b"530 5.7.0 Authentication required\r\n", limits, deadline)
                    .await
            }
            Ok(Err(Error::CommitOutcomeUnknown)) | Err(_) => {
                // An outer cancellation may interrupt COMMIT too. Close the
                // actual actor after its temporary reply; never replay effects
                // or restore this envelope across the unknown outcome.
                operation.reset();
                operation
                    .respond(
                        b"451 4.3.2 Sending limits outcome unavailable\r\n",
                        limits,
                        deadline,
                    )
                    .await?;
                operation.stream.close();
                operation.state.clear_authority();
                Ok(())
            }
            Ok(Err(_)) => {
                operation
                    .respond(
                        b"451 4.3.2 Sending limits service unavailable\r\n",
                        limits,
                        deadline,
                    )
                    .await
            }
        }
    }
}

fn mail_error_reply(error: input::MailInputError) -> &'static [u8] {
    match error {
        input::MailInputError::Preparse | input::MailInputError::Address => {
            b"501 5.5.2 Invalid MAIL syntax\r\n"
        }
        input::MailInputError::Esmtp => b"555 5.5.4 Parameters require ESMTP\r\n",
        input::MailInputError::Size => b"550 5.3.4 Message too big\r\n",
        input::MailInputError::Resource => b"451 4.3.2 MAIL input limit exceeded\r\n",
    }
}

fn core_error_reply(error: core::CoreError) -> &'static [u8] {
    match error {
        core::CoreError::Syntax => b"501 5.5.2 Invalid RCPT syntax\r\n",
        core::CoreError::Esmtp => b"555 5.5.4 Parameters require ESMTP\r\n",
        core::CoreError::Rejected(_) => b"550 5.1.1 Recipient unavailable\r\n",
        core::CoreError::LimitExceeded => b"451 4.3.2 Recipient input limit exceeded\r\n",
        core::CoreError::NotLocal => b"451 4.3.2 Recipient route policy is not ready\r\n",
        core::CoreError::InvalidState
        | core::CoreError::Input(_)
        | core::CoreError::Recipient(_) => b"451 4.3.2 Envelope service unavailable\r\n",
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, G> Drop for EnvelopeCommand<'_, S, G> {
    fn drop(&mut self) {
        if !self.completed {
            self.stream.close();
            self.state.reset_envelope();
        }
    }
}

enum ReadError {
    Closed,
    Invalid,
    TooLong,
    Timeout,
}
async fn read_line<S: AsyncRead + Unpin>(
    stream: &mut S,
    limits: Limits,
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>, ReadError> {
    let end = deadline.min(Instant::now() + limits.idle);
    // Fixed capacity means even growing/zeroizing does not leave freed buffers
    // containing earlier chunks of a credential. The bound includes CRLF.
    let mut line = Zeroizing::new(Vec::with_capacity(limits.line));
    loop {
        if line.len() == limits.line {
            return Err(ReadError::TooLong);
        }
        let mut byte = [0u8; 1];
        let n = timeout_at(end, stream.read(&mut byte))
            .await
            .map_err(|_| ReadError::Timeout)?
            .map_err(|_| ReadError::Closed)?;
        if n == 0 {
            return Err(ReadError::Closed);
        }
        line.push(byte[0]);
        if byte[0] == b'\n' {
            if line.len() < 2 || line[line.len() - 2] != b'\r' {
                return Err(ReadError::Invalid);
            }
            let payload_len = line.len() - 2;
            line.truncate(payload_len);
            return Ok(line);
        }
        if line.len() >= 2 && line[line.len() - 2] == b'\r' {
            return Err(ReadError::Invalid);
        }
    }
}

async fn next_line<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: &mut ConnectionIoActor<S>,
    limits: Limits,
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>, ()> {
    match read_line(stream, limits, deadline).await {
        Ok(line) => Ok(line),
        Err(ReadError::TooLong) => {
            let _ = reply(stream, b"500 5.5.2 Line too long\r\n", limits, deadline).await;
            Err(())
        }
        Err(ReadError::Invalid) => {
            let _ = reply(
                stream,
                b"500 5.5.2 Invalid line framing\r\n",
                limits,
                deadline,
            )
            .await;
            Err(())
        }
        Err(ReadError::Closed | ReadError::Timeout) => Err(()),
    }
}

async fn commands<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, B: Backend>(
    stream: &mut ConnectionIoActor<S>,
    encrypted: bool,
    state: &mut State<B::Grant>,
    auth: &B,
    limits: Limits,
    deadline: Instant,
    input_profile: Option<SmtpInputProfile>,
) -> Result<LoopEnd, ()> {
    loop {
        if state.commands >= limits.commands {
            reply(
                stream,
                b"421 4.5.3 Command limit exceeded\r\n",
                limits,
                deadline,
            )
            .await?;
            return Ok(LoopEnd::Closed);
        }
        let line = next_line(stream, limits, deadline).await?;
        state.commands += 1;
        let projected;
        let (verb, args) = if input_profile.is_some() {
            let helo_active = state
                .greeting
                .as_ref()
                .is_some_and(|g| g.0 == GreetingVerb::Helo);
            projected =
                match project_command(&line, state.encoding, helo_active, InputLimits::default()) {
                    Ok(command) => command,
                    Err(_) => {
                        reply(
                            stream,
                            b"451 4.3.2 Command input limit exceeded\r\n",
                            limits,
                            deadline,
                        )
                        .await?;
                        continue;
                    }
                };
            match projected.kind() {
                InputKind::TlsOnPlainSocket => {
                    reply(
                        stream,
                        b"501 5.5.2 TLS data is not an SMTP command\r\n",
                        limits,
                        deadline,
                    )
                    .await?;
                    return Ok(LoopEnd::Closed);
                }
                InputKind::HeloNonAscii => {
                    reply(
                        stream,
                        b"501 5.5.2 Non-ASCII command after HELO\r\n",
                        limits,
                        deadline,
                    )
                    .await?;
                    continue;
                }
                InputKind::UnrecognizedLine => {
                    reply(
                        stream,
                        b"502 5.5.1 Command not implemented\r\n",
                        limits,
                        deadline,
                    )
                    .await?;
                    continue;
                }
                InputKind::Command => {}
            }
            // Only the fixed handlers below are dispatchable; no dynamic method
            // lookup or capability follows from this source expression result.
            (
                projected
                    .method()
                    .and_then(|name| name.strip_prefix("cmd_"))
                    .unwrap_or(""),
                projected.remaining().unwrap_or(""),
            )
        } else {
            let Ok(text) = std::str::from_utf8(&line) else {
                reply(stream, b"500 5.5.2 Invalid command\r\n", limits, deadline).await?;
                continue;
            };
            if text.chars().any(|c| c.is_control()) {
                reply(stream, b"500 5.5.2 Invalid command\r\n", limits, deadline).await?;
                continue;
            }
            text.split_once(' ').unwrap_or((text, ""))
        };
        if !verb.eq_ignore_ascii_case("AUTH") && line.len() + 2 > limits.command_line {
            reply(stream, b"500 5.5.2 Command too long\r\n", limits, deadline).await?;
            continue;
        }
        if verb.eq_ignore_ascii_case("EHLO") || verb.eq_ignore_ascii_case("HELO") {
            let host = if input_profile.is_some() {
                args.split(' ').next().unwrap_or("")
            } else {
                args
            };
            let invalid_host = host.is_empty()
                || if input_profile.is_some() {
                    host.bytes().any(|b| b.is_ascii_control())
                } else {
                    host.contains(' ')
                };
            if invalid_host {
                reply(
                    stream,
                    b"501 5.5.2 Expected greeting domain\r\n",
                    limits,
                    deadline,
                )
                .await?;
            } else if verb.eq_ignore_ascii_case("HELO") {
                state.reset_envelope();
                state.ehlo = false;
                state.greeting = Some((GreetingVerb::Helo, host.to_owned()));
                reply(stream, b"250 rmail\r\n", limits, deadline).await?;
            } else {
                state.reset_envelope();
                state.ehlo = true;
                state.greeting = Some((GreetingVerb::Ehlo, host.to_owned()));
                state.core_esmtp = true;
                let capabilities = if encrypted {
                    b"250-rmail\r\n250-AUTH PLAIN LOGIN\r\n250 ENHANCEDSTATUSCODES\r\n".as_slice()
                } else {
                    b"250-rmail\r\n250-STARTTLS\r\n250 ENHANCEDSTATUSCODES\r\n".as_slice()
                };
                reply(stream, capabilities, limits, deadline).await?;
            }
        } else if verb.eq_ignore_ascii_case("STARTTLS") {
            if !args.is_empty() {
                reply(
                    stream,
                    b"501 5.5.2 STARTTLS takes no arguments\r\n",
                    limits,
                    deadline,
                )
                .await?;
            } else if encrypted || !state.ehlo {
                reply(
                    stream,
                    b"503 5.5.1 Invalid command sequence\r\n",
                    limits,
                    deadline,
                )
                .await?;
            } else {
                reply(
                    stream,
                    b"220 2.0.0 Ready to start TLS\r\n",
                    limits,
                    deadline,
                )
                .await?;
                return Ok(LoopEnd::StartTls);
            }
        } else if verb.eq_ignore_ascii_case("AUTH") {
            if !encrypted {
                reply(stream, b"530 5.7.0 TLS required\r\n", limits, deadline).await?;
            } else if !state.ehlo || state.grant.is_some() {
                reply(
                    stream,
                    b"503 5.5.1 Invalid command sequence\r\n",
                    limits,
                    deadline,
                )
                .await?;
            } else if state.attempts >= limits.auth_attempts {
                reply(
                    stream,
                    b"421 4.7.0 Authentication attempt limit\r\n",
                    limits,
                    deadline,
                )
                .await?;
                return Ok(LoopEnd::Closed);
            } else {
                state.attempts += 1;
                let selection = authenticate(stream, args, auth, limits, deadline).await?;
                state.install_selection(auth, selection, stream)?;
            }
        } else if verb.eq_ignore_ascii_case("MAIL")
            || verb.eq_ignore_ascii_case("RCPT")
            || verb.eq_ignore_ascii_case("DATA")
        {
            let binding = state.core_binding.clone();
            if let Some(binding) = binding {
                core_command(stream, state, binding, verb, args, limits, deadline).await?;
                continue;
            }
            if input_profile.is_some() && verb.eq_ignore_ascii_case("RCPT") {
                // Every MAIL candidate still ends in refusal and is discarded.
                // No rejected MAIL is installed as an accepted transaction.
                reply(
                    stream,
                    b"503 5.5.1 Use MAIL before RCPT\r\n",
                    limits,
                    deadline,
                )
                .await?;
                continue;
            }
            if input_profile.is_some()
                && verb.eq_ignore_ascii_case("MAIL")
                && state.greeting.is_none()
            {
                reply(
                    stream,
                    b"503 5.5.1 Use EHLO or HELO before MAIL\r\n",
                    limits,
                    deadline,
                )
                .await?;
                continue;
            }
            // A definite revocation clears the selected credential grant. A
            // transient recheck failure retains it for a later fresh check,
            // while refusing this command. Queue/sender authorization remains
            // separate, so even a current grant never accepts message data.
            let refusal = if let Some(grant) = state.grant.as_ref() {
                match timeout_at(
                    deadline.min(Instant::now() + limits.idle),
                    auth.revalidate(grant),
                )
                .await
                {
                    Ok(Ok(true)) => None,
                    Ok(Ok(false)) => {
                        state.clear_authority();
                        Some(b"530 5.7.0 Authentication required\r\n".as_slice())
                    }
                    Ok(Err(_)) | Err(_) => {
                        Some(b"454 4.7.0 Authentication temporarily unavailable\r\n".as_slice())
                    }
                }
            } else if input_profile.is_some() {
                Some(b"530 5.7.0 Authentication required\r\n".as_slice())
            } else {
                None
            };
            if let Some(response) = refusal {
                reply(stream, response, limits, deadline).await?;
                continue;
            }
            let response = if let Some(profile) =
                input_profile.filter(|_| verb.eq_ignore_ascii_case("MAIL"))
            {
                match input::validate_mail(args, state.core_esmtp, profile) {
                    Ok(()) => {
                        // All core pre-init stages succeeded. Preserve the HELO
                        // connection-encoding side effect even though the mail
                        // candidate is immediately refused and never accepted.
                        if state
                            .greeting
                            .as_ref()
                            .is_some_and(|g| g.0 == GreetingVerb::Helo)
                        {
                            state.encoding = BufferEncoding::Latin1;
                        }
                        b"451 4.3.2 Message queue is not ready\r\n".as_slice()
                    }
                    Err(input::MailInputError::Preparse | input::MailInputError::Address) => {
                        b"501 5.5.2 Invalid MAIL syntax\r\n".as_slice()
                    }
                    Err(input::MailInputError::Esmtp) => {
                        b"555 5.5.4 Parameters require ESMTP\r\n".as_slice()
                    }
                    Err(input::MailInputError::Size) => b"550 5.3.4 Message too big\r\n".as_slice(),
                    Err(input::MailInputError::Resource) => {
                        b"451 4.3.2 MAIL input limit exceeded\r\n".as_slice()
                    }
                }
            } else {
                b"451 4.3.2 Message queue is not ready\r\n".as_slice()
            };
            reply(stream, response, limits, deadline).await?;
        } else if verb.eq_ignore_ascii_case("NOOP") {
            reply(stream, b"250 2.0.0 OK\r\n", limits, deadline).await?;
        } else if verb.eq_ignore_ascii_case("RSET") || verb.eq_ignore_ascii_case("QUIT") {
            if !args.is_empty() {
                reply(
                    stream,
                    b"501 5.5.2 Unexpected argument\r\n",
                    limits,
                    deadline,
                )
                .await?;
            } else if verb.eq_ignore_ascii_case("QUIT") {
                reply(stream, b"221 2.0.0 Bye\r\n", limits, deadline).await?;
                return Ok(LoopEnd::Closed);
            } else {
                // RSET clears mail transaction state, never authenticated state.
                reply(stream, b"250 2.0.0 OK\r\n", limits, deadline).await?;
                state.reset_envelope();
            }
        } else {
            reply(
                stream,
                b"502 5.5.1 Command not implemented\r\n",
                limits,
                deadline,
            )
            .await?;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SaslError {
    Cancelled,
    Encoding,
    Credentials,
}

fn decode_sasl(encoded: &[u8]) -> Result<Zeroizing<Vec<u8>>, SaslError> {
    if encoded == b"*" {
        return Err(SaslError::Cancelled);
    }
    if encoded.len() > 12_288 {
        return Err(SaslError::Encoding);
    }
    let mut result = Zeroizing::new(Vec::with_capacity(12_288));
    if encoded == b"=" {
        return Ok(result);
    }
    STANDARD
        .decode_vec(encoded, &mut result)
        .map_err(|_| SaslError::Encoding)?;
    Ok(result)
}

struct Credentials<'a> {
    login: &'a str,
    password: &'a [u8],
}
fn valid_utf8(bytes: &[u8]) -> Result<&str, SaslError> {
    let value = std::str::from_utf8(bytes).map_err(|_| SaslError::Credentials)?;
    if value.is_empty() || value.chars().any(|c| c.is_control()) {
        return Err(SaslError::Credentials);
    }
    Ok(value)
}
fn credentials<'a>(login: &'a [u8], password: &'a [u8]) -> Result<Credentials<'a>, SaslError> {
    let login = valid_utf8(login)?;
    valid_utf8(password)?;
    if login.len() > 320 || password.len() > 1024 {
        return Err(SaslError::Credentials);
    }
    Ok(Credentials { login, password })
}
fn plain_credentials(payload: &[u8]) -> Result<Credentials<'_>, SaslError> {
    let mut fields = payload.split(|byte| *byte == 0);
    let authzid = fields.next().ok_or(SaslError::Credentials)?;
    let login = fields.next().ok_or(SaslError::Credentials)?;
    let password = fields.next().ok_or(SaslError::Credentials)?;
    if fields.next().is_some() || (!authzid.is_empty() && authzid != login) {
        return Err(SaslError::Credentials);
    }
    credentials(login, password)
}

async fn sasl_failure<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, G>(
    stream: &mut ConnectionIoActor<S>,
    error: SaslError,
    limits: Limits,
    deadline: Instant,
) -> Result<Option<G>, ()> {
    let response = match error {
        SaslError::Cancelled => b"501 5.7.0 Authentication cancelled\r\n".as_slice(),
        SaslError::Encoding => b"501 5.5.2 Invalid authentication encoding\r\n".as_slice(),
        SaslError::Credentials => b"535 5.7.8 Authentication failed\r\n".as_slice(),
    };
    reply(stream, response, limits, deadline).await?;
    Ok(None)
}

async fn authenticate<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, B: Backend>(
    stream: &mut ConnectionIoActor<S>,
    args: &str,
    auth: &B,
    limits: Limits,
    deadline: Instant,
) -> Result<Option<AuthenticatedSelection<B::Grant>>, ()> {
    let (mechanism, initial) = args
        .split_once(' ')
        .map_or((args, None), |(m, data)| (m, Some(data)));
    if initial.is_some_and(|v| v.is_empty() || v.contains(' ')) || mechanism.is_empty() {
        reply(
            stream,
            b"501 5.5.2 Invalid AUTH arguments\r\n",
            limits,
            deadline,
        )
        .await?;
        return Ok(None);
    }
    if !mechanism.eq_ignore_ascii_case("PLAIN") && !mechanism.eq_ignore_ascii_case("LOGIN") {
        reply(
            stream,
            b"504 5.5.4 Unsupported authentication mechanism\r\n",
            limits,
            deadline,
        )
        .await?;
        return Ok(None);
    }
    let encoded = if let Some(initial) = initial {
        Zeroizing::new(initial.as_bytes().to_vec())
    } else {
        let challenge = if mechanism.eq_ignore_ascii_case("PLAIN") {
            b"334 \r\n".as_slice()
        } else {
            b"334 VXNlcm5hbWU6\r\n".as_slice()
        };
        reply(stream, challenge, limits, deadline).await?;
        next_line(stream, limits, deadline).await?
    };
    let first = match decode_sasl(&encoded) {
        Ok(first) => first,
        Err(error) => return sasl_failure(stream, error, limits, deadline).await,
    };
    let second;
    let parsed = if mechanism.eq_ignore_ascii_case("PLAIN") {
        plain_credentials(&first)
    } else {
        if valid_utf8(&first).is_err() || first.len() > 320 {
            return sasl_failure(stream, SaslError::Credentials, limits, deadline).await;
        }
        reply(stream, b"334 UGFzc3dvcmQ6\r\n", limits, deadline).await?;
        let encoded = next_line(stream, limits, deadline).await?;
        second = match decode_sasl(&encoded) {
            Ok(second) => second,
            Err(error) => return sasl_failure(stream, error, limits, deadline).await,
        };
        credentials(&first, &second)
    };
    let credentials = match parsed {
        Ok(credentials) => credentials,
        Err(error) => return sasl_failure(stream, error, limits, deadline).await,
    };
    let result = timeout_at(
        deadline.min(Instant::now() + limits.idle),
        auth.verify(credentials.login, credentials.password),
    )
    .await;
    // The backend issues a grant only after its fresh post-hash check. The
    // transport stores that opaque proof, never a password or snapshot hash.
    let (response, grant) = match result {
        Ok(Ok(Some(grant))) => (
            b"235 2.7.0 Authentication successful\r\n".as_slice(),
            Some(grant),
        ),
        Ok(Ok(None)) | Ok(Err(SmtpAuthError::InvalidInput)) => {
            (b"535 5.7.8 Authentication failed\r\n".as_slice(), None)
        }
        Ok(Err(_)) | Err(_) => (
            b"454 4.7.0 Authentication temporarily unavailable\r\n".as_slice(),
            None,
        ),
    };
    if let Some(grant) = grant {
        let completion = reply_ack(stream, response, limits, deadline).await?;
        Ok(Some(AuthenticatedSelection {
            grant: Arc::new(grant),
            transport: stream.transport_identity(),
            completion,
        }))
    } else {
        reply(stream, response, limits, deadline).await?;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        ClientConfig, RootCertStore,
        pki_types::{PrivatePkcs8KeyDer, ServerName},
    };
    use std::{
        net::SocketAddr,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::AsyncWriteExt;
    use tokio_rustls::{TlsConnector, client::TlsStream};

    struct FakeGrant;
    #[derive(Clone, Default)]
    struct FakeAuth {
        calls: Arc<AtomicUsize>,
        rechecks: Arc<AtomicUsize>,
        validity: Arc<AtomicUsize>,
    }
    impl Backend for FakeAuth {
        type Grant = FakeGrant;
        fn verify<'a>(&'a self, login: &'a str, password: &'a [u8]) -> AuthFuture<'a, FakeGrant> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if login == "backend" {
                    return Err(SmtpAuthError::Unavailable);
                }
                if login == "invalid" {
                    return Err(SmtpAuthError::InvalidInput);
                }
                if password != b"pass" || matches!(login, "disabled" | "unknown") {
                    return Ok(None);
                }
                Ok(Some(FakeGrant))
            })
        }
        fn revalidate<'a>(&'a self, _: &'a FakeGrant) -> RecheckFuture<'a> {
            Box::pin(async move {
                self.rechecks.fetch_add(1, Ordering::SeqCst);
                match self.validity.load(Ordering::SeqCst) {
                    0 => Ok(true),
                    1 => Ok(false),
                    _ => Err(SmtpAuthError::Unavailable),
                }
            })
        }
    }
    fn certificate() -> (
        Arc<rustls::ServerConfig>,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.clone()],
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
        )
        .unwrap();
        (Arc::new(config), cert)
    }
    fn connector(certs: &[rustls::pki_types::CertificateDer<'static>]) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        for cert in certs {
            roots.add(cert.clone()).unwrap();
        }
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        TlsConnector::from(Arc::new(config))
    }
    struct Lab {
        address: SocketAddr,
        stop: watch::Sender<bool>,
        tls: watch::Sender<Arc<rustls::ServerConfig>>,
        cert: rustls::pki_types::CertificateDer<'static>,
        client: TlsConnector,
        calls: Arc<AtomicUsize>,
        rechecks: Arc<AtomicUsize>,
        validity: Arc<AtomicUsize>,
        task: Option<tokio::task::JoinHandle<Result<(), &'static str>>>,
        permits: Arc<Semaphore>,
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            if let Some(task) = &self.task {
                task.abort();
            }
        }
    }
    impl Lab {
        async fn start(mode: SubmissionMode, limits: Limits, permits: Arc<Semaphore>) -> Self {
            Self::start_profile(mode, limits, permits, None).await
        }
        async fn start_profile(
            mode: SubmissionMode,
            limits: Limits,
            permits: Arc<Semaphore>,
            input_profile: Option<rmail_config::SmtpInputProfile>,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (config, cert) = certificate();
            let client = connector(std::slice::from_ref(&cert));
            let (tls, watched) = watch::channel(config);
            let (stop, receiver) = watch::channel(false);
            let auth = FakeAuth::default();
            let calls = auth.calls.clone();
            let rechecks = auth.rechecks.clone();
            let validity = auth.validity.clone();
            let task = tokio::spawn(serve_inner(
                listener,
                mode,
                watched,
                auth,
                receiver,
                SessionSettings {
                    limits,
                    input_profile,
                },
                permits.clone(),
            ));
            Self {
                address,
                stop,
                tls,
                cert,
                client,
                calls,
                rechecks,
                validity,
                task: Some(task),
                permits,
            }
        }
        async fn normal(mode: SubmissionMode) -> Self {
            Self::start(mode, Limits::default(), Arc::new(Semaphore::new(128))).await
        }
        async fn secure(&self) -> TlsStream<TcpStream> {
            let socket = TcpStream::connect(self.address).await.unwrap();
            timeout(
                Duration::from_secs(2),
                self.client
                    .connect(ServerName::try_from("localhost").unwrap(), socket),
            )
            .await
            .unwrap()
            .unwrap()
        }
        async fn finish(mut self) {
            self.stop.send(true).unwrap();
            timeout(Duration::from_secs(3), self.task.take().unwrap())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }
    async fn response<S: AsyncRead + Unpin>(stream: &mut S) -> String {
        timeout(Duration::from_secs(2), async {
            let mut all = Vec::new();
            loop {
                let mut line = Vec::new();
                loop {
                    let mut byte = [0; 1];
                    assert_eq!(
                        stream.read(&mut byte).await.unwrap(),
                        1,
                        "missing SMTP response"
                    );
                    line.push(byte[0]);
                    assert!(line.len() <= 1024);
                    if byte[0] == b'\n' {
                        break;
                    }
                }
                let more = line.get(3) == Some(&b'-');
                all.extend_from_slice(&line);
                assert!(all.len() <= 4096);
                if !more {
                    return String::from_utf8(all).unwrap();
                }
            }
        })
        .await
        .unwrap()
    }
    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, command: &[u8]) -> String {
        timeout(Duration::from_secs(2), stream.write_all(command))
            .await
            .unwrap()
            .unwrap();
        response(stream).await
    }
    fn plain(login: &str, password: &str) -> Vec<u8> {
        format!(
            "AUTH PLAIN {}\r\n",
            STANDARD.encode(format!("\0{login}\0{password}"))
        )
        .into_bytes()
    }
    async fn closed<S: AsyncRead + Unpin>(stream: &mut S) {
        let mut byte = [0; 1];
        let result = timeout(Duration::from_secs(2), stream.read(&mut byte))
            .await
            .unwrap();
        assert!(
            matches!(result, Ok(0) | Err(_)),
            "connection remained usable"
        );
    }

    #[test]
    fn plain_requires_three_utf8_fields_and_exact_authorization_identity() {
        for input in [b"\0user\0password".as_slice(), b"user\0user\0password"] {
            let credentials = plain_credentials(input).unwrap();
            assert_eq!(credentials.login, "user");
            assert_eq!(credentials.password, b"password");
        }
        for input in [
            b"other\0user\0password".as_slice(),
            b"user\0password",
            b"\0\0password",
            b"\0user\0",
            b"\0user\0pass\0word",
            b"\0user\0pass\nword",
            b"\0user\0\xff",
            b"\0us\x7fer\0password",
        ] {
            assert!(plain_credentials(input).is_err());
        }
        let credentials = plain_credentials(b"\0 user \0 password ").unwrap();
        assert_eq!(credentials.login, " user ");
        assert_eq!(credentials.password, b" password ");
    }

    #[test]
    fn sasl_decoding_is_strict_and_cancellation_is_separate() {
        assert_eq!(decode_sasl(b"*").err(), Some(SaslError::Cancelled));
        assert_eq!(decode_sasl(b"not base64").err(), Some(SaslError::Encoding));
        assert_eq!(decode_sasl(b"dXNlcg").err(), Some(SaslError::Encoding));
        assert!(decode_sasl(b"=").unwrap().is_empty());
        assert_eq!(&*decode_sasl(b"dXNlcg==").unwrap(), b"user");
    }

    #[tokio::test]
    async fn starttls_resets_greeting_requires_tls_and_never_accepts_mail() {
        let lab = Lab::normal(SubmissionMode::StartTls).await;
        let mut socket = TcpStream::connect(lab.address).await.unwrap();
        assert!(response(&mut socket).await.starts_with("220 "));
        assert!(
            exchange(&mut socket, &plain("user", "pass"))
                .await
                .starts_with("530 ")
        );
        let capabilities = exchange(&mut socket, b"EHLO localhost\r\n").await;
        assert!(capabilities.contains("STARTTLS") && !capabilities.contains("AUTH"));
        assert!(
            exchange(&mut socket, b"HELO localhost\r\n")
                .await
                .starts_with("250 ")
        );
        assert!(
            exchange(&mut socket, b"STARTTLS\r\n")
                .await
                .starts_with("503 ")
        );
        exchange(&mut socket, b"EHLO localhost\r\n").await;
        assert!(
            exchange(&mut socket, b"STARTTLS\r\n")
                .await
                .starts_with("220 ")
        );
        let mut secure = timeout(
            Duration::from_secs(2),
            lab.client
                .connect(ServerName::try_from("localhost").unwrap(), socket),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            exchange(&mut secure, &plain("user", "pass"))
                .await
                .starts_with("503 ")
        );
        let capabilities = exchange(&mut secure, b"EHLO localhost\r\n").await;
        assert!(capabilities.contains("AUTH PLAIN LOGIN") && !capabilities.contains("STARTTLS"));
        assert!(
            exchange(&mut secure, b"STARTTLS\r\n")
                .await
                .starts_with("503 ")
        );
        assert!(
            exchange(&mut secure, &plain("user", "pass"))
                .await
                .starts_with("235 ")
        );
        assert!(exchange(&mut secure, b"RSET\r\n").await.starts_with("250 "));
        exchange(&mut secure, b"EHLO localhost\r\n").await;
        assert!(
            exchange(&mut secure, &plain("user", "pass"))
                .await
                .starts_with("503 ")
        );
        for command in [
            b"MAIL FROM:<a@b>\r\n".as_slice(),
            b"RCPT TO:<c@d>\r\n",
            b"DATA\r\n",
        ] {
            assert!(exchange(&mut secure, command).await.starts_with("451 "));
        }
        assert!(exchange(&mut secure, b"NOOP\r\n").await.starts_with("250 "));
        assert!(exchange(&mut secure, b"QUIT\r\n").await.starts_with("221 "));
        assert_eq!(lab.calls.load(Ordering::SeqCst), 1);
        closed(&mut secure).await;
        lab.finish().await;
    }

    #[tokio::test]
    async fn selected_grant_survives_greetings_and_is_cleared_after_revocation() {
        let lab = Lab::normal(SubmissionMode::ImplicitTls).await;
        let mut stream = lab.secure().await;
        response(&mut stream).await;
        exchange(&mut stream, b"EHLO localhost\r\n").await;
        assert!(
            exchange(&mut stream, &plain("user", "pass"))
                .await
                .starts_with("235 ")
        );
        assert!(exchange(&mut stream, b"RSET\r\n").await.starts_with("250 "));
        exchange(&mut stream, b"EHLO localhost\r\n").await;
        assert!(
            exchange(&mut stream, &plain("user", "pass"))
                .await
                .starts_with("503 ")
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 1);
        assert_eq!(lab.rechecks.load(Ordering::SeqCst), 0);

        lab.validity.store(1, Ordering::SeqCst);
        assert!(
            exchange(&mut stream, b"MAIL FROM:<a@b>\r\n")
                .await
                .starts_with("530 ")
        );
        assert_eq!(lab.rechecks.load(Ordering::SeqCst), 1);
        // A revoked grant is discarded, so later commands cannot reuse it.
        assert!(
            exchange(&mut stream, b"MAIL FROM:<a@b>\r\n")
                .await
                .starts_with("451 ")
        );
        assert_eq!(lab.rechecks.load(Ordering::SeqCst), 1);
        assert!(exchange(&mut stream, b"NOOP\r\n").await.starts_with("250 "));
        lab.validity.store(0, Ordering::SeqCst);
        assert!(
            exchange(&mut stream, &plain("user", "pass"))
                .await
                .starts_with("235 ")
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 2);
        assert!(exchange(&mut stream, b"DATA\r\n").await.starts_with("451 "));
        assert_eq!(lab.rechecks.load(Ordering::SeqCst), 2);
        lab.finish().await;
    }

    #[tokio::test]
    async fn temporary_recheck_failure_retains_grant_but_refuses_the_command() {
        let lab = Lab::normal(SubmissionMode::ImplicitTls).await;
        let mut stream = lab.secure().await;
        response(&mut stream).await;
        exchange(&mut stream, b"EHLO localhost\r\n").await;
        assert!(
            exchange(&mut stream, &plain("user", "pass"))
                .await
                .starts_with("235 ")
        );

        lab.validity.store(2, Ordering::SeqCst);
        assert!(
            exchange(&mut stream, b"MAIL FROM:<a@b>\r\n")
                .await
                .starts_with("454 ")
        );
        assert!(exchange(&mut stream, b"NOOP\r\n").await.starts_with("250 "));
        // A transient failure retains the proof, but does not authorize sending.
        assert!(
            exchange(&mut stream, &plain("user", "pass"))
                .await
                .starts_with("503 ")
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 1);
        lab.validity.store(0, Ordering::SeqCst);
        assert!(
            exchange(&mut stream, b"RCPT TO:<c@d>\r\n")
                .await
                .starts_with("451 ")
        );
        assert_eq!(lab.rechecks.load(Ordering::SeqCst), 2);
        lab.validity.store(1, Ordering::SeqCst);
        assert!(exchange(&mut stream, b"DATA\r\n").await.starts_with("530 "));
        assert_eq!(lab.rechecks.load(Ordering::SeqCst), 3);
        assert!(exchange(&mut stream, b"NOOP\r\n").await.starts_with("250 "));
        assert_eq!(lab.calls.load(Ordering::SeqCst), 1);
        lab.finish().await;
    }

    #[tokio::test]
    async fn implicit_tls_supports_login_and_plain_challenge() {
        let lab = Lab::normal(SubmissionMode::ImplicitTls).await;
        for login_initial in [false, true] {
            let mut stream = lab.secure().await;
            assert!(response(&mut stream).await.starts_with("220 "));
            exchange(&mut stream, b"EHLO localhost\r\n").await;
            if login_initial {
                assert!(
                    exchange(&mut stream, b"AUTH LOGIN dXNlcg==\r\n")
                        .await
                        .starts_with("334 UGFzc3dvcmQ6")
                );
            } else {
                assert!(
                    exchange(&mut stream, b"AUTH LOGIN\r\n")
                        .await
                        .starts_with("334 VXNlcm5hbWU6")
                );
                assert!(
                    exchange(&mut stream, b"dXNlcg==\r\n")
                        .await
                        .starts_with("334 UGFzc3dvcmQ6")
                );
            }
            assert!(
                exchange(&mut stream, b"cGFzcw==\r\n")
                    .await
                    .starts_with("235 ")
            );
        }
        let mut stream = lab.secure().await;
        response(&mut stream).await;
        exchange(&mut stream, b"EHLO localhost\r\n").await;
        assert_eq!(exchange(&mut stream, b"AUTH PLAIN\r\n").await, "334 \r\n");
        assert!(
            exchange(&mut stream, b"AHVzZXIAcGFzcw==\r\n")
                .await
                .starts_with("235 ")
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 3);
        lab.finish().await;
    }

    #[tokio::test]
    async fn sasl_rejection_status_and_conservative_disabled_policy() {
        let lab = Lab::start(
            SubmissionMode::ImplicitTls,
            Limits {
                auth_attempts: 20,
                ..Limits::default()
            },
            Arc::new(Semaphore::new(2)),
        )
        .await;
        let mut stream = lab.secure().await;
        response(&mut stream).await;
        exchange(&mut stream, b"EHLO localhost\r\n").await;
        for (command, status) in [
            (b"AUTH PLAIN *\r\n".to_vec(), "501 "),
            (b"AUTH PLAIN not_base64\r\n".to_vec(), "501 "),
            (b"AUTH PLAIN =\r\n".to_vec(), "535 "),
            (
                format!("AUTH PLAIN {}\r\n", STANDARD.encode(b"other\0user\0pass")).into_bytes(),
                "535 ",
            ),
            (plain("disabled", "pass"), "535 "),
            (plain("unknown", "pass"), "535 "),
            (plain("user", "wrong"), "535 "),
            (plain("backend", "pass"), "454 "),
            (plain("invalid", "pass"), "535 "),
            (b"AUTH OTHER\r\n".to_vec(), "504 "),
        ] {
            assert!(exchange(&mut stream, &command).await.starts_with(status));
        }
        assert_eq!(lab.calls.load(Ordering::SeqCst), 5);
        assert!(
            exchange(&mut stream, b"AUTH LOGIN\r\n")
                .await
                .starts_with("334 ")
        );
        assert!(exchange(&mut stream, b"*\r\n").await.starts_with("501 "));
        assert!(exchange(&mut stream, b"NOOP\r\n").await.starts_with("250 "));
        lab.finish().await;
    }

    #[tokio::test]
    async fn attempts_commands_and_line_limits_are_enforced() {
        let lab = Lab::start(
            SubmissionMode::ImplicitTls,
            Limits {
                auth_attempts: 2,
                ..Limits::default()
            },
            Arc::new(Semaphore::new(2)),
        )
        .await;
        let mut stream = lab.secure().await;
        response(&mut stream).await;
        exchange(&mut stream, b"EHLO localhost\r\n").await;
        for _ in 0..2 {
            assert!(
                exchange(&mut stream, &plain("user", "wrong"))
                    .await
                    .starts_with("535 ")
            );
        }
        assert!(
            exchange(&mut stream, &plain("user", "pass"))
                .await
                .starts_with("421 ")
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 2);
        closed(&mut stream).await;
        lab.finish().await;

        let lab = Lab::start(
            SubmissionMode::StartTls,
            Limits {
                commands: 2,
                ..Limits::default()
            },
            Arc::new(Semaphore::new(2)),
        )
        .await;
        let mut stream = TcpStream::connect(lab.address).await.unwrap();
        response(&mut stream).await;
        assert!(
            exchange(
                &mut stream,
                &[b"NOOP ".as_slice(), &vec![b'x'; 506], b"\r\n"].concat()
            )
            .await
            .starts_with("500 ")
        );
        assert!(exchange(&mut stream, b"NOOP\r\n").await.starts_with("250 "));
        assert!(response(&mut stream).await.starts_with("421 "));
        lab.finish().await;

        let lab = Lab::normal(SubmissionMode::StartTls).await;
        let mut stream = TcpStream::connect(lab.address).await.unwrap();
        response(&mut stream).await;
        assert!(
            exchange(&mut stream, &vec![b'x'; 12_288])
                .await
                .starts_with("500 ")
        );
        closed(&mut stream).await;
        lab.finish().await;
    }

    #[tokio::test]
    async fn reader_never_prefetches_and_uses_one_idle_deadline() {
        let (mut writer, mut reader) = tokio::io::duplex(32);
        writer.write_all(b"NOOP\r\nNEXT").await.unwrap();
        let result = read_line(
            &mut reader,
            Limits::default(),
            Instant::now() + Duration::from_secs(1),
        )
        .await;
        assert_eq!(&**result.ok().unwrap(), b"NOOP");
        let mut next = [0; 4];
        reader.read_exact(&mut next).await.unwrap();
        assert_eq!(&next, b"NEXT");
        let limits = Limits {
            idle: Duration::from_millis(100),
            ..Limits::default()
        };
        let writing = tokio::spawn(async move {
            for _ in 0..8 {
                if writer.write_all(b"X").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        });
        assert!(matches!(
            read_line(&mut reader, limits, Instant::now() + Duration::from_secs(2)).await,
            Err(ReadError::Timeout)
        ));
        writing.abort();
        let _ = writing.await;
    }

    #[tokio::test]
    async fn pipelined_plaintext_cannot_cross_the_starttls_boundary() {
        let lab = Lab::normal(SubmissionMode::StartTls).await;
        let mut stream = TcpStream::connect(lab.address).await.unwrap();
        response(&mut stream).await;
        exchange(&mut stream, b"EHLO localhost\r\n").await;
        stream
            .write_all(b"STARTTLS\r\nEHLO injected\r\nAUTH PLAIN AHVzZXIAcGFzcw==\r\n")
            .await
            .unwrap();
        assert!(response(&mut stream).await.starts_with("220 "));
        // TLS may emit a binary alert before closing. It must never emit an
        // SMTP auth response or call the authentication backend.
        let mut rest = Vec::new();
        let _ = timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
            .await
            .unwrap();
        assert!(!rest.windows(4).any(|w| w == b"235 " || w == b"250 "));
        assert_eq!(lab.calls.load(Ordering::SeqCst), 0);
        lab.finish().await;
    }

    #[tokio::test]
    async fn listeners_share_capacity_and_shutdown_drains_sessions() {
        let permits = Arc::new(Semaphore::new(1));
        let first = Lab::start(SubmissionMode::StartTls, Limits::default(), permits.clone()).await;
        let second = Lab::start(SubmissionMode::StartTls, Limits::default(), permits.clone()).await;
        let mut held = TcpStream::connect(first.address).await.unwrap();
        response(&mut held).await;
        let mut excess = TcpStream::connect(second.address).await.unwrap();
        // The synchronous refusal may be omitted if the socket is not writable;
        // closure and shared ownership are the resource contract.
        let mut refusal = Vec::new();
        let _ = timeout(Duration::from_secs(2), excess.read_to_end(&mut refusal))
            .await
            .unwrap();
        assert!(refusal.is_empty() || refusal.starts_with(b"421 "));
        assert_eq!(permits.available_permits(), 0);
        first.finish().await;
        closed(&mut held).await;
        assert_eq!(permits.available_permits(), 1);
        let mut now_available = TcpStream::connect(second.address).await.unwrap();
        assert!(response(&mut now_available).await.starts_with("220 "));
        second.finish().await;
        closed(&mut now_available).await;
        assert_eq!(permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn tls_watch_updates_new_handshakes_and_keeps_existing_sessions() {
        let lab = Lab::normal(SubmissionMode::ImplicitTls).await;
        let mut old = lab.secure().await;
        response(&mut old).await;
        assert_eq!(old.get_ref().1.peer_certificates().unwrap()[0], lab.cert);
        let (config, cert) = certificate();
        let client = connector(&[lab.cert.clone(), cert.clone()]);
        lab.tls.send(config).unwrap();
        let socket = TcpStream::connect(lab.address).await.unwrap();
        let mut new = timeout(
            Duration::from_secs(2),
            client.connect(ServerName::try_from("localhost").unwrap(), socket),
        )
        .await
        .unwrap()
        .unwrap();
        response(&mut new).await;
        assert_eq!(new.get_ref().1.peer_certificates().unwrap()[0], cert);
        assert!(exchange(&mut old, b"NOOP\r\n").await.starts_with("250 "));
        lab.finish().await;
    }

    #[tokio::test]
    async fn silent_tls_and_plain_sessions_expire_and_release_capacity() {
        let limits = Limits {
            handshake: Duration::from_millis(100),
            idle: Duration::from_millis(100),
            total: Duration::from_millis(500),
            ..Limits::default()
        };
        for mode in [SubmissionMode::StartTls, SubmissionMode::ImplicitTls] {
            let lab = Lab::start(mode, limits, Arc::new(Semaphore::new(1))).await;
            let mut stream = TcpStream::connect(lab.address).await.unwrap();
            if matches!(mode, SubmissionMode::StartTls) {
                response(&mut stream).await;
            }
            closed(&mut stream).await;
            timeout(Duration::from_secs(1), async {
                while lab.permits.available_permits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            lab.finish().await;
        }
    }

    #[tokio::test]
    async fn total_session_deadline_is_independent_of_idle_deadline() {
        let lab = Lab::start(
            SubmissionMode::StartTls,
            Limits {
                total: Duration::from_millis(100),
                idle: Duration::from_secs(5),
                ..Limits::default()
            },
            Arc::new(Semaphore::new(1)),
        )
        .await;
        let mut stream = TcpStream::connect(lab.address).await.unwrap();
        response(&mut stream).await;
        assert!(exchange(&mut stream, b"NOOP\r\n").await.starts_with("250 "));
        let mut byte = [0; 1];
        let result = timeout(Duration::from_secs(1), stream.read(&mut byte))
            .await
            .expect("session exceeded total deadline despite a longer idle timeout");
        assert!(matches!(result, Ok(0) | Err(_)));
        lab.finish().await;
    }

    fn input_profile() -> rmail_config::SmtpInputProfile {
        rmail_config::SmtpInputProfile {
            rfc1869_strict: true,
            address_profile: rmail_config::SmtpAddressProfile::Strict,
            max_message_bytes: 100,
            max_command_bytes: 512,
        }
    }

    async fn input_lab(profile: rmail_config::SmtpInputProfile) -> Lab {
        Lab::start_profile(
            SubmissionMode::ImplicitTls,
            Limits::default(),
            Arc::new(Semaphore::new(128)),
            Some(profile),
        )
        .await
    }

    async fn authenticated_input(lab: &Lab) -> TlsStream<TcpStream> {
        let mut stream = lab.secure().await;
        assert!(response(&mut stream).await.starts_with("220 "));
        let greeting = exchange(&mut stream, b"EHLO localhost\r\n").await;
        assert!(greeting.contains("AUTH PLAIN LOGIN"));
        assert!(!greeting.contains("PIPELINING"));
        assert!(
            exchange(&mut stream, &plain("user", "pass"))
                .await
                .starts_with("235 ")
        );
        stream
    }

    #[tokio::test]
    async fn input_profile_routes_mail_in_order_without_accepting_a_transaction() {
        let lab = input_lab(input_profile()).await;
        let mut stream = authenticated_input(&lab).await;
        // A selected credential does not relax the explicitly configured parser.
        for command in [
            b"MAIL FROM:a@b SIZE=101\r\n".as_slice(),
            b"MAIL FROM:<a@@b> SIZE=101\r\n",
        ] {
            assert!(exchange(&mut stream, command).await.starts_with("501 "));
        }
        assert!(
            exchange(&mut stream, b"MAIL FROM:<a@b> SIZE=101\r\n")
                .await
                .starts_with("550 ")
        );
        // JavaScript SIZE conversion and the last parameter value remain observable.
        for command in [
            b"MAIL FROM:<a@b> SIZE=garbage\r\n".as_slice(),
            b"MAIL FROM:<a@b> SIZE=101 size=1\r\n",
            b"mAiL   FROM:<a@b> SIZE=1\r\n",
        ] {
            assert!(exchange(&mut stream, command).await.starts_with("451 "));
            assert!(
                exchange(&mut stream, b"RCPT TO:<c@d>\r\n")
                    .await
                    .starts_with("503 ")
            );
        }
        assert!(exchange(&mut stream, b"DATA\r\n").await.starts_with("451 "));
        assert!(exchange(&mut stream, b"NOOP\r\n").await.starts_with("250 "));
        assert_eq!(lab.calls.load(Ordering::SeqCst), 1);
        lab.finish().await;
    }

    #[tokio::test]
    async fn absent_input_profile_retains_the_existing_refusal_route() {
        let lab = Lab::normal(SubmissionMode::ImplicitTls).await;
        let mut stream = authenticated_input(&lab).await;
        assert!(
            exchange(&mut stream, b"EHLO localhost ignored\r\n")
                .await
                .starts_with("501 ")
        );
        for command in [
            b"MAIL FROM:a@@b SIZE=999999\r\n".as_slice(),
            b"RCPT TO:<c@d>\r\n",
            b"DATA\r\n",
        ] {
            assert!(exchange(&mut stream, command).await.starts_with("451 "));
        }
        lab.finish().await;
    }

    #[tokio::test]
    async fn input_profile_initialization_alone_makes_connection_latin1_sticky() {
        let lab = input_lab(input_profile()).await;
        let mut stream = authenticated_input(&lab).await;
        let unicode_mail = format!("MAIL FROM:<{}@b>\r\n", "é".repeat(32));
        // UTF8: exactly 64 local-part bytes; Latin1: the same wire becomes 128.
        assert!(
            exchange(&mut stream, unicode_mail.as_bytes())
                .await
                .starts_with("451 ")
        );
        assert!(
            exchange(&mut stream, b"HELO localhost ignored\r\n")
                .await
                .starts_with("250 ")
        );
        assert!(
            exchange(&mut stream, b"MAIL FROM:<a@b> SIZE=101\r\n")
                .await
                .starts_with("550 ")
        );
        assert!(
            exchange(&mut stream, b"EHLO localhost ignored\r\n")
                .await
                .starts_with("250-")
        );
        // The rejected SIZE command did not reach initialization.
        assert!(
            exchange(&mut stream, unicode_mail.as_bytes())
                .await
                .starts_with("451 ")
        );
        assert!(
            exchange(&mut stream, b"HELO localhost\r\n")
                .await
                .starts_with("250 ")
        );
        assert!(
            exchange(&mut stream, b"MAIL FROM:<a@b>\r\n")
                .await
                .starts_with("451 ")
        );
        // This is the source HELO non-ASCII branch, before normal MAIL dispatch.
        assert!(
            exchange(&mut stream, unicode_mail.as_bytes())
                .await
                .starts_with("501 ")
        );
        assert!(
            exchange(&mut stream, b"EHLO localhost\r\n")
                .await
                .starts_with("250-")
        );
        assert!(
            exchange(&mut stream, unicode_mail.as_bytes())
                .await
                .starts_with("501 ")
        );
        assert!(exchange(&mut stream, b"RSET\r\n").await.starts_with("250 "));
        assert!(
            exchange(&mut stream, unicode_mail.as_bytes())
                .await
                .starts_with("501 ")
        );
        // Encoding belongs to the connection, not the shared listener.
        let mut fresh = authenticated_input(&lab).await;
        assert!(
            exchange(&mut fresh, unicode_mail.as_bytes())
                .await
                .starts_with("451 ")
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 2);
        lab.finish().await;
    }

    #[tokio::test]
    async fn input_profile_selects_strict_or_postel_address_rules_explicitly() {
        let long_local = format!("MAIL FROM:<{}@b>\r\n", "a".repeat(65));
        for (address_profile, expected) in [
            (rmail_config::SmtpAddressProfile::Strict, "501 "),
            (rmail_config::SmtpAddressProfile::Postel, "451 "),
        ] {
            let lab = input_lab(rmail_config::SmtpInputProfile {
                address_profile,
                ..input_profile()
            })
            .await;
            let mut stream = authenticated_input(&lab).await;
            assert!(
                exchange(&mut stream, long_local.as_bytes())
                    .await
                    .starts_with(expected)
            );
            lab.finish().await;
        }
    }

    #[tokio::test]
    async fn input_profile_uses_resolved_rfc1869_strictness_despite_selected_grant() {
        for (rfc1869_strict, expected) in [(true, "501 "), (false, "451 ")] {
            let lab = input_lab(rmail_config::SmtpInputProfile {
                rfc1869_strict,
                ..input_profile()
            })
            .await;
            let mut stream = authenticated_input(&lab).await;
            assert!(
                exchange(&mut stream, b"MAIL FROM:a@b\r\n")
                    .await
                    .starts_with(expected)
            );
            assert_eq!(lab.calls.load(Ordering::SeqCst), 1);
            lab.finish().await;
        }
    }

    #[tokio::test]
    async fn input_profile_rechecks_grants_before_mail_syntax_and_keeps_auth_separate() {
        let lab = input_lab(input_profile()).await;
        let mut stream = authenticated_input(&lab).await;
        lab.validity.store(2, Ordering::SeqCst);
        assert!(
            exchange(&mut stream, b"MAIL malformed\r\n")
                .await
                .starts_with("454 ")
        );
        lab.validity.store(0, Ordering::SeqCst);
        assert!(
            exchange(&mut stream, b"MAIL malformed\r\n")
                .await
                .starts_with("501 ")
        );
        lab.validity.store(1, Ordering::SeqCst);
        assert!(
            exchange(&mut stream, b"MAIL malformed\r\n")
                .await
                .starts_with("530 ")
        );
        assert_eq!(lab.rechecks.load(Ordering::SeqCst), 3);
        lab.validity.store(0, Ordering::SeqCst);
        assert!(
            exchange(&mut stream, b"MAIL FROM:<a@b>\r\n")
                .await
                .starts_with("530 ")
        );
        assert_eq!(lab.rechecks.load(Ordering::SeqCst), 3);
        assert!(
            exchange(&mut stream, b"HELO localhost\r\n")
                .await
                .starts_with("250 ")
        );
        assert!(
            exchange(&mut stream, &plain("user", "pass"))
                .await
                .starts_with("503 ")
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 1);
        exchange(&mut stream, b"EHLO localhost\r\n").await;
        assert!(
            exchange(&mut stream, b"AUTH   PLAIN\r\n")
                .await
                .starts_with("334 ")
        );
        let answer = format!("{}\r\n", STANDARD.encode(b"\0user\0pass"));
        let result = exchange(&mut stream, answer.as_bytes()).await;
        assert!(result.starts_with("235 "));
        assert!(
            !result.contains("user") && !result.contains("pass") && !result.contains(answer.trim())
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 2);
        assert!(
            exchange(&mut stream, b"MAIL FROM:<a@b>\r\n")
                .await
                .starts_with("451 ")
        );
        assert_eq!(lab.rechecks.load(Ordering::SeqCst), 4);
        lab.finish().await;
    }

    #[tokio::test]
    async fn input_profile_command_limit_includes_crlf_and_can_exceed_old_default() {
        for max_command_bytes in [64, 1024] {
            let lab = input_lab(rmail_config::SmtpInputProfile {
                max_command_bytes,
                ..input_profile()
            })
            .await;
            let mut stream = authenticated_input(&lab).await;
            let exact = format!("NOOP {}\r\n", "x".repeat(max_command_bytes - 7));
            assert_eq!(exact.len(), max_command_bytes);
            assert!(
                exchange(&mut stream, exact.as_bytes())
                    .await
                    .starts_with("250 ")
            );
            let over = format!("NOOP {}\r\n", "x".repeat(max_command_bytes - 6));
            assert!(
                exchange(&mut stream, over.as_bytes())
                    .await
                    .starts_with("500 ")
            );
            assert!(exchange(&mut stream, b"NOOP\r\n").await.starts_with("250 "));
            lab.finish().await;
        }
    }

    #[tokio::test]
    async fn input_profile_starttls_keeps_transport_reset_and_sasl_boundaries() {
        let lab = Lab::start_profile(
            SubmissionMode::StartTls,
            Limits::default(),
            Arc::new(Semaphore::new(128)),
            Some(input_profile()),
        )
        .await;
        let mut socket = TcpStream::connect(lab.address).await.unwrap();
        response(&mut socket).await;
        assert!(
            exchange(&mut socket, &plain("user", "pass"))
                .await
                .starts_with("530 ")
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 0);
        exchange(&mut socket, b"EHLO localhost\r\n").await;
        assert!(
            exchange(&mut socket, b"STARTTLS\r\n")
                .await
                .starts_with("220 ")
        );
        let mut stream = timeout(
            Duration::from_secs(2),
            lab.client
                .connect(ServerName::try_from("localhost").unwrap(), socket),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            exchange(&mut stream, &plain("user", "pass"))
                .await
                .starts_with("503 ")
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 0);
        let capabilities = exchange(&mut stream, b"EHLO localhost\r\n").await;
        assert!(!capabilities.contains("STARTTLS") && !capabilities.contains("PIPELINING"));
        assert!(
            exchange(&mut stream, b"AUTH LOGIN\r\n")
                .await
                .starts_with("334 ")
        );
        assert!(
            exchange(&mut stream, b"dXNlcg==\r\n")
                .await
                .starts_with("334 ")
        );
        assert!(
            exchange(&mut stream, b"cGFzcw==\r\n")
                .await
                .starts_with("235 ")
        );
        assert_eq!(lab.calls.load(Ordering::SeqCst), 1);
        assert!(
            exchange(&mut stream, b"MAIL FROM:<a@b>\r\n")
                .await
                .starts_with("451 ")
        );
        assert!(
            exchange(&mut stream, b"RCPT TO:<c@d>\r\n")
                .await
                .starts_with("503 ")
        );
        assert!(exchange(&mut stream, b"DATA\r\n").await.starts_with("451 "));
        lab.finish().await;
    }
}
