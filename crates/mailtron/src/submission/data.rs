//! Private resources for the existing Core's bounded DATA/attachment path.
//! Presence is configuration, never full-hook readiness or queue authority.
use super::{
    EnvelopeCommand, Limits,
    core::{CoreBinding, DataOwnerParts},
    received::{ReceivedObservation, ReceivedSettings, format_received},
};
use crate::{
    attachment::{
        AttachmentError, AttachmentHardCaps, AttachmentOutcome, AttachmentPolicy,
        AttachmentService, OwnerAttachments,
    },
    attachment_archive::{ArchiveError, ArchiveHardCaps, BsdtarLaunch, VerifiedBsdtar},
    attachment_primitives::{AttachmentPrimitiveFactory, CalendarFields, PrimitiveError},
    data_headers::LineDisposition,
    smtp_auth::{SubmissionLimitDecision, SubmissionLimitError},
    smtp_data::{
        ConnectionIoActor, DataFramer, DataFramingLimits, DataFramingProfile, DataResponseLimits,
        DataResponseSession, DataSocketTimeouts, FinalRefusalCompletion, PreparedPolicyRefusal,
        RefusalReply,
    },
};
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Mutex, Semaphore},
    task::JoinHandle,
    time::{Instant, timeout_at},
};

struct CalendarService {
    worker: Mutex<CalendarWorker>,
    slot: Semaphore,
}
struct CalendarWorker {
    primitive: Option<AttachmentPrimitiveFactory>,
    // Set BEFORE each RPC await. Cancel/error retains the actual old handle
    // until a later caller has completed its known close/reap.
    dirty: bool,
    // Startup is owned independently of the requesting connection. Awaiting
    // in place retains this handle if that connection cancels during restart.
    starting: Option<JoinHandle<Result<AttachmentPrimitiveFactory, PrimitiveError>>>,
    stopped: bool,
}
impl CalendarService {
    fn new(primitive: AttachmentPrimitiveFactory) -> Self {
        Self {
            worker: Mutex::new(CalendarWorker {
                primitive: Some(primitive),
                dirty: false,
                starting: None,
                stopped: false,
            }),
            slot: Semaphore::new(1),
        }
    }

    async fn current(&self, timezone: &str) -> Result<CalendarFields, PrimitiveError> {
        // The outer Received/connection deadline bounds serialized waiting.
        // Cancelling here has not touched an RPC or dirtied the active worker.
        let _slot = self
            .slot
            .acquire()
            .await
            .map_err(|_| PrimitiveError::Unavailable)?;
        let mut worker = self.worker.lock().await;
        if worker.stopped {
            return Err(PrimitiveError::Unavailable);
        }
        if worker.dirty {
            if let Some(primitive) = worker.primitive.as_ref() {
                // Do not take/drop the handle before this await. Interrupted
                // cleanup leaves the same old instance available for retry.
                primitive.close().await?;
            }
            worker.primitive = None;
            worker.dirty = false;
        }
        if worker.primitive.is_none() {
            if worker.starting.is_none() {
                worker.starting = Some(tokio::spawn(AttachmentPrimitiveFactory::new()));
            }
            let started = worker
                .starting
                .as_mut()
                .ok_or(PrimitiveError::Unavailable)?
                .await;
            // Only remove a terminal handle AFTER awaiting it. In particular,
            // propagate a Join/error only after clearing this completed task.
            worker.starting.take();
            worker.primitive = Some(started.map_err(|_| PrimitiveError::Unavailable)??);
        }
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| PrimitiveError::Limit)?;
        let milliseconds = i64::try_from(epoch.as_millis()).map_err(|_| PrimitiveError::Limit)?;
        worker.dirty = true;
        let result = worker
            .primitive
            .as_ref()
            .ok_or(PrimitiveError::Unavailable)?
            .calendar(milliseconds, timezone, Duration::from_secs(3))
            .await;
        if result.is_ok() {
            worker.dirty = false;
        }
        result
    }

    async fn shutdown(&self) -> Result<(), PrimitiveError> {
        let _slot = self
            .slot
            .acquire()
            .await
            .map_err(|_| PrimitiveError::Unavailable)?;
        let mut worker = self.worker.lock().await;
        worker.stopped = true;
        if let Some(starting) = worker.starting.as_mut() {
            let started = starting.await;
            worker.starting.take();
            worker.primitive = Some(started.map_err(|_| PrimitiveError::Unavailable)??);
        }
        if worker.primitive.is_some() {
            worker.dirty = true;
            // Reborrow after updating state, keeping the handle through close.
            worker
                .primitive
                .as_ref()
                .ok_or(PrimitiveError::Unavailable)?
                .close()
                .await?;
        }
        worker.primitive = None;
        worker.dirty = false;
        Ok(())
    }
}

pub(super) struct SubmissionDataServices {
    pub(super) attachment: AttachmentService,
    pub(super) received: ReceivedSettings,
    pub(super) framing: DataFramingProfile,
    pub(super) frame_limits: DataFramingLimits,
    pub(super) timeouts: DataSocketTimeouts,
    pub(super) response: DataResponseLimits,
    calendar: Option<CalendarService>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct DataConfigurationError;

/// Operator input for Received formatting. The peer, greeting, cipher, current
/// calendar and transaction identity still come from the actual connection.
pub struct MailRcptReceivedConfig {
    pub host: String,
    pub info: String,
    pub timezone: String,
    pub enabled: bool,
    pub max_header_bytes: usize,
}
/// Concrete configuration for the existing Core's negative DATA path. File
/// hashes and actual bsdtar version are verified during configuration. This
/// creates no AUTH origin, Ready proof, success reply or publication receipt.
pub struct MailRcptDataConfig {
    pub attachment_policy: AttachmentPolicy,
    pub attachment_caps: AttachmentHardCaps,
    pub archive_launch: BsdtarLaunch,
    pub archive_temp_root: PathBuf,
    pub archive_caps: ArchiveHardCaps,
    pub received: MailRcptReceivedConfig,
    pub framing: DataFramingProfile,
    pub frame_limits: DataFramingLimits,
    pub timeouts: DataSocketTimeouts,
    pub response: DataResponseLimits,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailRcptDataConfigurationError {
    AlreadyConfigured,
    InvalidConfiguration,
    ArchiveUnavailable,
    CalendarUnavailable,
    CleanupUnknown,
}
impl std::fmt::Display for MailRcptDataConfigurationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AlreadyConfigured => "Core DATA resources are already configured",
            Self::InvalidConfiguration => "invalid Core DATA configuration",
            Self::ArchiveUnavailable => "Core DATA archive provider unavailable",
            Self::CalendarUnavailable => "Core DATA calendar provider unavailable",
            Self::CleanupUnknown => "Core DATA resource cleanup outcome unknown",
        })
    }
}
impl std::error::Error for MailRcptDataConfigurationError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailRcptAttachmentDiagnosticsError;
impl std::fmt::Display for MailRcptAttachmentDiagnosticsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Core attachment diagnostics unavailable")
    }
}
impl std::error::Error for MailRcptAttachmentDiagnosticsError {}

impl SubmissionDataServices {
    pub(super) async fn shutdown(&self) -> Result<(), crate::message_stream::StreamError> {
        // After all listener owners are joined, close BOTH actual providers,
        // even when one reports uncertain cleanup. Never report that as success.
        let calendar = if let Some(calendar) = &self.calendar {
            calendar
                .shutdown()
                .await
                .map_err(|_| crate::message_stream::StreamError::Io)
        } else {
            Ok(())
        };
        let attachment = self
            .attachment
            .close()
            .await
            .map_err(|_| crate::message_stream::StreamError::Io);
        calendar.and(attachment)
    }
}

fn validate_resources(
    framing: DataFramingProfile,
    frame_limits: DataFramingLimits,
    timeouts: DataSocketTimeouts,
    response: DataResponseLimits,
) -> Result<(), DataConfigurationError> {
    DataFramer::new(framing, frame_limits).map_err(|_| DataConfigurationError)?;
    response.validate().map_err(|_| DataConfigurationError)?;
    if timeouts.idle.is_zero()
        || timeouts.total.is_zero()
        || Instant::now().checked_add(timeouts.idle).is_none()
        || Instant::now().checked_add(timeouts.total).is_none()
    {
        return Err(DataConfigurationError);
    }
    Ok(())
}

pub(super) async fn configure(
    services: &mut super::MailRcptCoreServices,
    config: MailRcptDataConfig,
) -> Result<(), MailRcptDataConfigurationError> {
    if services.data.is_some() {
        return Err(MailRcptDataConfigurationError::AlreadyConfigured);
    }
    let invalid = |_| MailRcptDataConfigurationError::InvalidConfiguration;
    // Pure validation precedes file hashing/version subprocesses. Reuse the
    // actual providers' validators rather than a second, divergent parser.
    AttachmentService::validate_configuration(&config.attachment_policy, config.attachment_caps)
        .map_err(invalid)?;
    config
        .archive_caps
        .validate()
        .map_err(|_| MailRcptDataConfigurationError::InvalidConfiguration)?;
    validate_resources(
        config.framing,
        config.frame_limits,
        config.timeouts,
        config.response,
    )
    .map_err(|_| MailRcptDataConfigurationError::InvalidConfiguration)?;
    let received = ReceivedSettings::new(
        &config.received.host,
        &config.received.info,
        &config.received.timezone,
        config.received.enabled,
        config.received.max_header_bytes,
    )
    .map_err(|_| MailRcptDataConfigurationError::InvalidConfiguration)?;
    let archives = VerifiedBsdtar::new(
        config.archive_launch,
        config.archive_temp_root,
        config.archive_caps,
    )
    .await
    .map_err(|error| match error {
        ArchiveError::CleanupUnknown => MailRcptDataConfigurationError::CleanupUnknown,
        _ => MailRcptDataConfigurationError::ArchiveUnavailable,
    })?;
    let calendar = if received.enabled {
        match AttachmentPrimitiveFactory::new().await {
            Ok(primitive) => Some(CalendarService::new(primitive)),
            Err(_) => {
                archives
                    .close()
                    .await
                    .map_err(|_| MailRcptDataConfigurationError::CleanupUnknown)?;
                return Err(MailRcptDataConfigurationError::CalendarUnavailable);
            }
        }
    } else {
        None
    };
    // All actual asynchronous provider startup is complete. No further await
    // on the success path: install atomically under &mut services. Cancellation
    // during startup retains the providers' supervised resources until reaping;
    // a returned late error explicitly closes each initialized provider.
    let data = AttachmentService::new(
        config.attachment_policy,
        archives.clone(),
        config.attachment_caps,
    )
    .map_err(|_| MailRcptDataConfigurationError::InvalidConfiguration)
    .and_then(|attachment| {
        validate_resources(
            config.framing,
            config.frame_limits,
            config.timeouts,
            config.response,
        )
        .map_err(|_| MailRcptDataConfigurationError::InvalidConfiguration)?;
        Ok(attachment)
    });
    match data {
        Ok(attachment) => {
            // The repeated pure check above occurs before moving ownership of
            // the cleanup handles into the final nonfallible installation.
            services.data = Some(SubmissionDataServices {
                attachment,
                received,
                framing: config.framing,
                frame_limits: config.frame_limits,
                timeouts: config.timeouts,
                response: config.response,
                calendar,
            });
            Ok(())
        }
        Err(error) => {
            let calendar_cleanup = if let Some(calendar) = calendar {
                calendar
                    .shutdown()
                    .await
                    .map_err(|_| MailRcptDataConfigurationError::CleanupUnknown)
            } else {
                Ok(())
            };
            let archive_cleanup = archives
                .close()
                .await
                .map_err(|_| MailRcptDataConfigurationError::CleanupUnknown);
            calendar_cleanup.and(archive_cleanup)?;
            Err(error)
        }
    }
}

#[derive(Clone, Copy)]
enum PreparationFailure {
    InvalidOrigin,
    Unavailable,
}
enum EntryFailure {
    Before354(PreparationFailure),
    After354,
}

/// One real, deliberately negative Core vertical. Unconnected BBC/prior hook,
/// nonlocal SRS and final sender/queue stages remain open; no provider success
/// is invented for them, and even Attachment Allowed ends in451, never250.
pub(super) async fn run<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, G>(
    operation: &mut EnvelopeCommand<'_, S, G>,
    binding: CoreBinding,
    limits: Limits,
    deadline: Instant,
) -> Result<(), ()> {
    let services = binding.services.data.as_ref().ok_or(())?;
    // Source cmd_data seeds Received before executing the data hook chain.
    // The separate service-owned calendar avoids starting another verified
    // Node on every DATA or moving Attachment.begin before the limits hook.
    match timeout_at(
        deadline.min(Instant::now() + limits.idle),
        seed_received(operation, services),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(failure)) => return preparation_failure(operation, failure, limits, deadline).await,
        Err(_) => {
            return preparation_failure(
                operation,
                PreparationFailure::Unavailable,
                limits,
                deadline,
            )
            .await;
        }
    }
    let decision = timeout_at(
        deadline.min(Instant::now() + limits.idle),
        operation
            .envelope
            .as_ref()
            .ok_or(())?
            .inspect_submission_limits(),
    )
    .await;
    match decision {
        Ok(Ok(SubmissionLimitDecision::Allowed)) => {}
        Ok(Ok(
            denied @ (SubmissionLimitDecision::DeniedBox | SubmissionLimitDecision::DeniedDomain),
        )) => {
            let reply = match denied {
                SubmissionLimitDecision::DeniedBox => b"554 Please contact your system administrator. This email account sent too many emails.\r\n".as_slice(),
                _ => b"554 Please contact your system administrator. This domain sent too many emails.\r\n".as_slice(),
            };
            return close_after_reply(operation, reply, limits, deadline).await;
        }
        Ok(Err(SubmissionLimitError::InvalidOrigin)) => {
            return preparation_failure(
                operation,
                PreparationFailure::InvalidOrigin,
                limits,
                deadline,
            )
            .await;
        }
        Ok(Err(SubmissionLimitError::CommitOutcomeUnknown)) | Err(_) => {
            return close_after_reply(
                operation,
                b"451 4.3.2 Sending limits outcome unavailable\r\n",
                limits,
                deadline,
            )
            .await;
        }
        Ok(Err(_)) => {
            return preparation_failure(
                operation,
                PreparationFailure::Unavailable,
                limits,
                deadline,
            )
            .await;
        }
    }
    let parts = operation
        .envelope
        .as_mut()
        .ok_or(())?
        .data_parts()
        .map_err(|_| ())?;
    let completion = receive_and_refuse(operation.stream, parts, services, deadline).await;
    match completion {
        Ok(completion) => operation.finish_refusal(completion),
        Err(EntryFailure::Before354(failure)) => {
            preparation_failure(operation, failure, limits, deadline).await
        }
        // Partial354, unknown/body failure or cancelled work never restores
        // this owner/socket. EnvelopeCommand Drop invalidates both on error.
        Err(EntryFailure::After354) => Err(()),
    }
}

async fn preparation_failure<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, G>(
    operation: &mut EnvelopeCommand<'_, S, G>,
    failure: PreparationFailure,
    limits: Limits,
    deadline: Instant,
) -> Result<(), ()> {
    match failure {
        PreparationFailure::InvalidOrigin => {
            operation.reset();
            operation.state.clear_authority();
            operation.epoch = operation.state.epoch.clone();
            operation
                .respond(b"530 5.7.0 Authentication required\r\n", limits, deadline)
                .await
        }
        PreparationFailure::Unavailable => {
            close_after_reply(
                operation,
                b"451 4.3.2 DATA policy unavailable\r\n",
                limits,
                deadline,
            )
            .await
        }
    }
}
async fn close_after_reply<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, G>(
    operation: &mut EnvelopeCommand<'_, S, G>,
    reply: &'static [u8],
    limits: Limits,
    deadline: Instant,
) -> Result<(), ()> {
    operation.reset();
    operation.respond(reply, limits, deadline).await?;
    operation.stream.close();
    operation.state.clear_authority();
    Ok(())
}

async fn seed_received<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, G>(
    operation: &mut EnvelopeCommand<'_, S, G>,
    services: &SubmissionDataServices,
) -> Result<(), PreparationFailure> {
    if !services.received.enabled {
        return Ok(());
    }
    let calendar = services
        .calendar
        .as_ref()
        .ok_or(PreparationFailure::Unavailable)?;
    // Single-flight calls serialize timezone state. If another connection
    // cancelled an RPC, current reaps that actual worker before replacing it.
    // The enclosing deadline also bounds any serialized wait or restart.
    let calendar = calendar
        .current(&services.received.timezone)
        .await
        .map_err(|_| PreparationFailure::Unavailable)?;
    let connection = operation
        .state
        .connection
        .as_ref()
        .ok_or(PreparationFailure::Unavailable)?;
    let greeting = &operation
        .state
        .greeting
        .as_ref()
        .ok_or(PreparationFailure::Unavailable)?
        .1;
    let parts = operation
        .envelope
        .as_mut()
        .ok_or(PreparationFailure::Unavailable)?
        .data_parts()
        .map_err(|_| PreparationFailure::Unavailable)?;
    if !parts.recipients.origin().is_live() {
        return Err(PreparationFailure::InvalidOrigin);
    }
    let line = format_received(
        &services.received,
        ReceivedObservation {
            greeting,
            esmtp: operation.state.core_esmtp,
            authenticated: parts.recipients.origin().is_live(),
            peer_ip: connection.peer.ip(),
            cipher: connection.cipher,
            transaction_id: parts.transaction_id,
            mail: parts.input.envelope(),
            calendar,
        },
    )
    .map_err(|_| PreparationFailure::Unavailable)?;
    parts
        .input
        .seed_stream_received(&line)
        .await
        .map_err(|_| PreparationFailure::Unavailable)?;
    Ok(())
}

async fn receive_and_refuse<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    actor: &mut ConnectionIoActor<S>,
    parts: DataOwnerParts<'_>,
    services: &SubmissionDataServices,
    deadline: Instant,
) -> Result<FinalRefusalCompletion, EntryFailure> {
    // This is actual Attachment hook setup after M13, before ensure_body can
    // instantiate a MIME tree. No synthetic AttachmentStart event is injected.
    let mut attachments = services
        .attachment
        .begin(parts.recipients.origin(), parts.input)
        .await
        .map_err(|error| {
            EntryFailure::Before354(match error {
                AttachmentError::InvalidOrigin => PreparationFailure::InvalidOrigin,
                _ => PreparationFailure::Unavailable,
            })
        })?;
    let result = async {
        parts
            .input
            .enable_attachment_events()
            .map_err(|_| EntryFailure::Before354(PreparationFailure::Unavailable))?;
        parts
            .input
            .set_attachments_start_paused(true)
            .map_err(|_| EntryFailure::Before354(PreparationFailure::Unavailable))?;
        // Compiling actual Node patterns may wait after M13's credential
        // snapshot. Revalidate the real selected credential and committed plans
        // again before354; a live transport stamp alone does not prove expiry.
        if !parts
            .recipients
            .origin_is_current()
            .await
            .map_err(|_| EntryFailure::Before354(PreparationFailure::Unavailable))?
        {
            return Err(EntryFailure::Before354(PreparationFailure::InvalidOrigin));
        }
        if !parts
            .recipients
            .are_current()
            .await
            .map_err(|_| EntryFailure::Before354(PreparationFailure::Unavailable))?
        {
            return Err(EntryFailure::Before354(PreparationFailure::Unavailable));
        }
        let prepared = actor
            .prepare_data_entry(
                parts.input,
                services.framing,
                services.frame_limits,
                services.timeouts,
                services.response,
                deadline,
            )
            .map_err(|_| EntryFailure::Before354(PreparationFailure::Unavailable))?;
        let mut session = prepared
            .write_354_and_start()
            .await
            .map_err(|_| EntryFailure::After354)?;
        loop {
            let line = session
                .next_stream_line()
                .await
                .map_err(|_| EntryFailure::After354)?;
            drain_events(&mut session, &mut attachments).await?;
            if line.disposition() == LineDisposition::EndSeen {
                break;
            }
        }
        session
            .finish_stream()
            .await
            .map_err(|_| EntryFailure::After354)?;
        drain_events(&mut session, &mut attachments).await?;
        // Actual data_post recipient/routing observations precede the Source
        // SRS condition and attachment policy completion. These are fresh
        // observations only, never a publication fence or receipt.
        let current = parts
            .recipients
            .are_current()
            .await
            .map_err(|_| EntryFailure::After354)?;
        let reply = if !current {
            fixed_policy(
                RefusalReply::TemporaryFailure,
                "Recipient policy changed",
                services.response.reply_bytes,
            )?
        } else {
            let local = parts
                .recipients
                .sender_domain_is_local(session.input().envelope().host())
                .await
                .map_err(|_| EntryFailure::After354)?;
            if session.input().envelope().is_null() || local {
                // Source SRS explicitly skips bounce/local return paths. A
                // genuine DB observation establishes this branch; no public
                // authenticated/skip boolean substitutes for remote_source.
                let finished = session
                    .finished_input()
                    .map_err(|_| EntryFailure::After354)?;
                match attachments
                    .finish(&finished)
                    .await
                    .map_err(|_| EntryFailure::After354)?
                {
                    AttachmentOutcome::Denied(message) => PreparedPolicyRefusal::new(
                        RefusalReply::Denied,
                        &message,
                        services.response.reply_bytes,
                    )
                    .map_err(|_| EntryFailure::After354)?,
                    AttachmentOutcome::SoftFailure(message) => PreparedPolicyRefusal::new(
                        RefusalReply::SoftFailure,
                        &message,
                        services.response.reply_bytes,
                    )
                    .map_err(|_| EntryFailure::After354)?,
                    AttachmentOutcome::Allowed(notes) => {
                        // Retain actual Source attachment/policy observations
                        // locally before this still-unavailable queue stage.
                        // Recording a passed stage is never message acceptance.
                        services
                            .attachment
                            .record_allowed(notes)
                            .map_err(|_| EntryFailure::After354)?;
                        fixed_policy(
                            RefusalReply::TemporaryFailure,
                            "Message queue is not ready",
                            services.response.reply_bytes,
                        )?
                    }
                }
            } else {
                // Nonlocal SRS, full prior hooks and queue are still missing.
                // Missing work is refused, never presented as a clean verdict.
                fixed_policy(
                    RefusalReply::TemporaryFailure,
                    "SRS policy is not ready",
                    services.response.reply_bytes,
                )?
            }
        };
        // Known cleanup BEFORE actual final write. There is no later await
        // between a returned completion and the command owner's consumption.
        attachments
            .close()
            .await
            .map_err(|_| EntryFailure::After354)?;
        session
            .write_policy_refusal(reply)
            .await
            .map_err(|_| EntryFailure::After354)
    }
    .await;
    if result.is_err() {
        // Keep every cleanup handle owned across this bounded asynchronous
        // cleanup. Failure stays terminal; it never becomes a policy pass.
        attachments
            .close()
            .await
            .map_err(|_| EntryFailure::After354)?;
    }
    result
}

async fn drain_events<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    session: &mut DataResponseSession<'_, S>,
    attachments: &mut OwnerAttachments,
) -> Result<(), EntryFailure> {
    loop {
        let batch = session.drain_attachment_events();
        if batch.is_empty() {
            return Ok(());
        }
        let starts = attachments
            .observe(batch)
            .await
            .map_err(|_| EntryFailure::After354)?;
        for part in starts {
            session
                .resume_attachment(part)
                .map_err(|_| EntryFailure::After354)?;
        }
        // Resuming a real paused attachment can synchronously emit Data/End;
        // observe those stamped events before reading another physical frame.
    }
}
fn fixed_policy(
    reply: RefusalReply,
    message: &str,
    limit: usize,
) -> Result<PreparedPolicyRefusal, EntryFailure> {
    PreparedPolicyRefusal::new(reply, &message.encode_utf16().collect::<Vec<_>>(), limit)
        .map_err(|_| EntryFailure::After354)
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "calendar_tests.rs"]
mod calendar_tests;
