//! Concrete, deliberately limited MAIL/RCPT core admission for the existing listener.
//! The private DATA resources connect a real negative attachment path. Full
//! hooks, queue publication and durable acceptance remain unavailable.
#[cfg(all(test, target_os = "linux"))]
mod owner_tests;
use super::{
    SenderInputError, SenderInputSettings, SenderMessageInput, SenderStreamSettings,
    input::ParsedMailCommand, message::PreparedSenderStream,
};
use crate::{
    data_headers::DataHeaderCollector,
    envelope_address::{EnvelopeAddress, EnvelopeProfile, parse_envelope},
    message_stream::{
        MessageStream, MessageStreamProfile, SpoolService, StreamError, StreamLimits,
    },
    mime_body::BodyFactory,
    smtp_auth::{
        RecipientError, RecipientLimits, RecipientPlan, RecipientRejection, RecipientResolution,
        SmtpAuthGrant, SmtpAuthenticator,
    },
    smtp_input::BufferEncoding,
    smtp_path_command::{PathCommand, PreparseError, PreparseLimits, parse_path_command},
};
use mailtron_config::SmtpAddressProfile;
use std::{
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

#[derive(Clone, Copy, Debug)]
pub struct MailRcptCoreConfig {
    pub input: SenderInputSettings,
    pub stream_profile: MessageStreamProfile,
    pub stream_limits: StreamLimits,
    pub recipient_limits: RecipientLimits,
    pub max_recipients: usize,
    /// Aggregate logical retained recipient records, not allocator/process RSS.
    pub max_recipient_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailRcptCoreConfigError {
    InvalidConfiguration,
    Stream(StreamError),
}
impl std::fmt::Display for MailRcptCoreConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MAIL/RCPT core configuration: {self:?}")
    }
}
impl std::error::Error for MailRcptCoreConfigError {}

/// Owns real resources. Construct once, share across listeners, drain listener
/// sessions, recover the Arc owner and explicitly await shutdown. The caller
/// separately owns/closes the HeaderDecodeFactory shared by BodyFactory.
pub struct MailRcptCoreServices {
    body: BodyFactory,
    spool: SpoolService,
    pub(super) config: MailRcptCoreConfig,
    pub(super) data: Option<super::data::SubmissionDataServices>,
}
impl MailRcptCoreServices {
    pub fn new(
        body: BodyFactory,
        spool: SpoolService,
        config: MailRcptCoreConfig,
    ) -> Result<Self, MailRcptCoreConfigError> {
        let input = config.input;
        let limits = config.recipient_limits;
        if input.mail.max_message_bytes > 9_007_199_254_740_991
            || !(2..=65_536).contains(&input.mail.max_command_bytes)
            || input.data.max_message_bytes != NonZeroU64::new(input.mail.max_message_bytes)
            || !(1..=4096).contains(&config.max_recipients)
            || config.max_recipient_bytes == 0
            || config.max_recipient_bytes > 32 * 1024 * 1024
            || !(1..=128).contains(&limits.max_depth)
            || !(1..=16_384).contains(&limits.max_nodes)
            || !(1..=65_536).contains(&limits.max_queries)
            || !(1..=4096).contains(&limits.max_targets)
            || !(1..=65_536).contains(&limits.max_text_bytes)
            || !(1..=256 * 1024 * 1024).contains(&limits.max_allocation_bytes)
            || !(1..=1024 * 1024 * 1024).contains(&limits.work_units)
        {
            return Err(MailRcptCoreConfigError::InvalidConfiguration);
        }
        input
            .decoding
            .validate()
            .map_err(|_| MailRcptCoreConfigError::InvalidConfiguration)?;
        // Reuse actual pure resource validators, without fabricating a decoded
        // completion, authenticated transaction or an accepted MAIL candidate.
        DataHeaderCollector::new(input.data, input.collection)
            .map_err(|_| MailRcptCoreConfigError::InvalidConfiguration)?;
        let probe = MessageStream::new(
            &spool,
            "core-config",
            config.stream_profile,
            config.stream_limits,
        )
        .map_err(MailRcptCoreConfigError::Stream)?;
        drop(probe);
        Ok(Self {
            body,
            spool,
            config,
            data: None,
        })
    }

    /// Configure actual providers on this existing Core before sharing it with
    /// a listener. Configuration does not complete the full hooks or permit a
    /// final message250. Reconfiguration is rejected without replacing state.
    pub async fn configure_data(
        &mut self,
        config: super::data::MailRcptDataConfig,
    ) -> Result<(), super::data::MailRcptDataConfigurationError> {
        super::data::configure(self, config).await
    }

    /// Bounded local attachment/policy observations for status/admin readers.
    /// Missing DATA configuration is None; this snapshot conveys no AUTH,
    /// clean-mail, final-write or queue receipt authority.
    pub fn attachment_diagnostics(
        &self,
    ) -> Result<
        Option<super::MailRcptAttachmentDiagnosticSnapshot>,
        super::MailRcptAttachmentDiagnosticsError,
    > {
        self.data
            .as_ref()
            .map(|data| {
                data.attachment
                    .diagnostics()
                    .map_err(|_| super::MailRcptAttachmentDiagnosticsError)
            })
            .transpose()
    }

    pub async fn shutdown(&mut self) -> Result<(), StreamError> {
        let attachment = if let Some(data) = &self.data {
            data.shutdown().await
        } else {
            Ok(())
        };
        let spool = self.spool.shutdown().await;
        attachment.and(spool)
    }
}

/// Only the private concrete Backend adapter supplies this binding, retaining
/// the exact Arc of the credential selected by actual AUTH on that connection.
#[derive(Clone)]
pub(super) struct CoreBinding {
    pub(super) auth: SmtpAuthenticator,
    pub(super) grant: Arc<SmtpAuthGrant>,
    pub(super) services: Arc<MailRcptCoreServices>,
    pub(super) origin: Arc<super::AuthenticatedSubmissionOrigin>,
}
impl CoreBinding {
    pub(super) fn effective_mail_profile(&self) -> mailtron_config::SmtpInputProfile {
        // Source cmd_mail uses configured_strict && !actual relaying. This
        // constructor is available only for the actual selected AUTH origin.
        let mut profile = self.services.config.input.mail;
        profile.rfc1869_strict = false;
        profile
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CoreError {
    InvalidState,
    Syntax,
    Esmtp,
    LimitExceeded,
    Input(SenderInputError),
    Recipient(RecipientError),
    Rejected(RecipientRejection),
    /// Missing final plugin/pipeline decision; dispatcher must temporarily refuse.
    NotLocal,
}
impl From<SenderInputError> for CoreError {
    fn from(error: SenderInputError) -> Self {
        Self::Input(error)
    }
}

struct ParsedRcpt {
    envelope: EnvelopeAddress,
    parameters: Vec<String>,
    profile: EnvelopeProfile,
}
impl ParsedRcpt {
    fn parse(args: &str, esmtp: bool, config: MailRcptCoreConfig) -> Result<Self, CoreError> {
        if args.len() > config.max_recipient_bytes {
            return Err(CoreError::LimitExceeded);
        }
        // Same installed parser and effective bound profile as MAIL. Source's
        // AUTH relay origin resolved RFC1869 strictness upstream; the separate
        // Address mode is unchanged.
        let parts = parse_path_command(
            PathCommand::Rcpt,
            args,
            config.input.mail.rfc1869_strict,
            PreparseLimits {
                max_input_bytes: 262_144,
                max_tail_tokens: 65_536,
                work_units: 8_000_000,
            },
        )
        .map_err(|error| match error {
            PreparseError::InvalidLimits | PreparseError::LimitExceeded => CoreError::LimitExceeded,
            _ => CoreError::Syntax,
        })?;
        let profile = match config.input.mail.address_profile {
            SmtpAddressProfile::Strict => EnvelopeProfile::Strict,
            SmtpAddressProfile::Postel => EnvelopeProfile::Postel,
        };
        let envelope = parse_envelope(parts.address(), profile).map_err(|_| CoreError::Syntax)?;
        if !esmtp && !parts.parameters().is_empty() {
            return Err(CoreError::Esmtp);
        }
        Ok(Self {
            envelope,
            parameters: parts.into_parameters(),
            profile,
        })
    }
}

/// Private actual resolver evidence stamped to one owner and one pending call.
/// No constructor/Clone/Debug/Serialize or caller acceptance boolean exists.
pub(super) struct Candidate {
    epoch: Arc<()>,
    operation: Arc<()>,
    parsed: ParsedRcpt,
    plan: RecipientPlan,
    base_recipient_bytes: usize,
    committed_recipient_bytes: usize,
}
impl Candidate {
    fn retained_bytes(&self) -> Result<usize, CoreError> {
        let address = &self.parsed.envelope;
        let mut bytes = std::mem::size_of::<Self>();
        let mut charge = |count: usize| -> Result<(), CoreError> {
            bytes = bytes.checked_add(count).ok_or(CoreError::LimitExceeded)?;
            Ok(())
        };
        for text in [
            address.original(),
            address.user(),
            address.host(),
            address.original_host().unwrap_or(""),
            self.plan.original_recipient(),
            self.plan.source_key(),
        ] {
            charge(text.len())?;
        }
        charge(
            self.parsed
                .parameters
                .capacity()
                .checked_mul(std::mem::size_of::<String>())
                .ok_or(CoreError::LimitExceeded)?,
        )?;
        for parameter in &self.parsed.parameters {
            charge(parameter.capacity())?;
        }
        charge(
            self.plan
                .targets()
                .len()
                .checked_mul(std::mem::size_of::<crate::smtp_auth::RecipientTarget>())
                .ok_or(CoreError::LimitExceeded)?,
        )?;
        for target in self.plan.targets() {
            charge(target.address().len())?;
            charge(target.force_route_host().map_or(0, str::len))?;
        }
        Ok(bytes)
    }
}

pub(super) struct EnvelopeOwner {
    binding: CoreBinding,
    input: SenderMessageInput,
    transaction_id: String,
    epoch: Option<Arc<()>>,
    pending: Option<Arc<()>>,
    // Container membership is the private committed status. Preserve the
    // actual ordered plans, original parameters and duplicate RCPT identities.
    recipients: Vec<Candidate>,
    recipient_bytes: usize,
}

/// Immutable, origin-bound recipient evidence split from the SAME input's
/// exclusive borrow. Fresh observations here never authorize queue publication.
pub(super) struct DataRecipients<'a> {
    binding: &'a CoreBinding,
    recipients: &'a [Candidate],
}
impl DataRecipients<'_> {
    pub(super) fn origin(&self) -> &super::AuthenticatedSubmissionOrigin {
        &self.binding.origin
    }
    pub(super) async fn origin_is_current(&self) -> Result<bool, crate::smtp_auth::SmtpAuthError> {
        if !self.binding.origin.is_live() {
            return Ok(false);
        }
        let current = self.binding.auth.revalidate(&self.binding.grant).await?;
        Ok(current && self.binding.origin.is_live())
    }
    pub(super) async fn are_current(&self) -> Result<bool, RecipientError> {
        if !self.binding.origin.is_live() {
            return Ok(false);
        }
        for recipient in self.recipients {
            if !self
                .binding
                .auth
                .submission_recipient_plan_is_current(&self.binding.origin, &recipient.plan)
                .await?
            {
                return Ok(false);
            }
        }
        Ok(self.binding.origin.is_live())
    }
    pub(super) async fn sender_domain_is_local(
        &self,
        name: &str,
    ) -> Result<bool, crate::smtp_auth::SmtpAuthError> {
        self.binding
            .auth
            .submission_sender_domain_is_local(&self.binding.origin, name)
            .await
    }
}
pub(super) struct DataOwnerParts<'a> {
    pub(super) input: &'a mut SenderMessageInput,
    pub(super) recipients: DataRecipients<'a>,
    pub(super) transaction_id: &'a str,
}
impl EnvelopeOwner {
    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) async fn new(
        binding: CoreBinding,
        mail: ParsedMailCommand,
        encoding: BufferEncoding,
    ) -> Result<Self, CoreError> {
        Self::new_for_session(binding, mail, encoding, None).await
    }

    pub(super) async fn new_for_session(
        binding: CoreBinding,
        mail: ParsedMailCommand,
        encoding: BufferEncoding,
        transaction_id: Option<String>,
    ) -> Result<Self, CoreError> {
        if !binding.origin.is_live() {
            return Err(CoreError::InvalidState);
        }
        static NEXT_STREAM: AtomicU64 = AtomicU64::new(1);
        // Use the stable compare/exchange primitive to retain our Rust 1.94
        // minimum while avoiding the fetch_update rename in newer toolchains.
        let sequence = loop {
            let current = NEXT_STREAM.load(Ordering::Relaxed);
            let next = current.checked_add(1).ok_or(CoreError::LimitExceeded)?;
            if NEXT_STREAM
                .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break current;
            }
        };
        let uuid = match transaction_id {
            Some(id)
                if !id.is_empty()
                    && id.len() <= 80
                    && id.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.')
                    }) =>
            {
                id
            }
            Some(_) => return Err(CoreError::InvalidState),
            None => format!("core-{sequence}"), // Component-only diagnostic; never an authority.
        };
        let config = binding.services.config;
        let stream = PreparedSenderStream::new(SenderStreamSettings {
            service: &binding.services.spool,
            uuid: &uuid,
            profile: config.stream_profile,
            limits: config.stream_limits,
        })?;
        let mut settings = config.input;
        settings.mail = binding.effective_mail_profile();
        settings.data.transaction_encoding = encoding;
        let input = SenderMessageInput::from_parsed_mail_with_body(
            &binding.services.body,
            mail,
            settings,
            stream,
        )
        .await?;
        Ok(Self {
            binding,
            input,
            transaction_id: uuid,
            epoch: Some(Arc::new(())),
            pending: None,
            recipients: Vec::new(),
            recipient_bytes: 0,
        })
    }

    pub(super) fn has_recipients(&self) -> bool {
        self.epoch.is_some() && !self.recipients.is_empty()
    }

    pub(super) fn data_parts(&mut self) -> Result<DataOwnerParts<'_>, CoreError> {
        if self.epoch.is_none() || self.pending.is_some() || self.recipients.is_empty() {
            return Err(CoreError::InvalidState);
        }
        Ok(DataOwnerParts {
            input: &mut self.input,
            recipients: DataRecipients {
                binding: &self.binding,
                recipients: &self.recipients,
            },
            transaction_id: &self.transaction_id,
        })
    }

    pub(super) async fn inspect_submission_limits(
        &self,
    ) -> Result<crate::smtp_auth::SubmissionLimitDecision, crate::smtp_auth::SubmissionLimitError>
    {
        if self.epoch.is_none() || self.pending.is_some() || self.recipients.is_empty() {
            return Err(crate::smtp_auth::SubmissionLimitError::InvalidState);
        }
        self.binding
            .auth
            .inspect_submission_limits(&self.binding.origin, self.recipients.len())
            .await
    }

    pub(super) async fn resolve(
        &mut self,
        args: &str,
        esmtp: bool,
    ) -> Result<Candidate, CoreError> {
        if self.epoch.is_none() || self.pending.is_some() {
            return Err(CoreError::InvalidState);
        }
        let mut config = self.binding.services.config;
        config.input.mail = self.input.parsed_mail().profile();
        let parsed = ParsedRcpt::parse(args, esmtp, config)?;
        if self.recipients.len() >= config.max_recipients {
            return Err(CoreError::LimitExceeded);
        }
        // No allocation is left for the dispatcher after the actual250 ACK.
        self.recipients
            .try_reserve_exact(1)
            .map_err(|_| CoreError::LimitExceeded)?;
        let operation = Arc::new(());
        self.pending = Some(Arc::clone(&operation));
        let mut pending = PendingResolve {
            owner: self,
            done: false,
        };
        let result = pending.owner.resolve_inner(parsed, operation).await;
        if result.is_err() {
            pending.owner.pending = None;
        }
        pending.done = true;
        result
    }

    async fn resolve_inner(
        &self,
        parsed: ParsedRcpt,
        operation: Arc<()>,
    ) -> Result<Candidate, CoreError> {
        let outcome = self
            .binding
            .auth
            .inspect_submission_recipient(
                &self.binding.origin,
                &parsed.envelope,
                parsed.profile,
                self.binding.services.config.recipient_limits,
            )
            .await
            .map_err(CoreError::Recipient)?;
        let plan = match outcome {
            RecipientResolution::NotLocal => return Err(CoreError::NotLocal),
            RecipientResolution::Rejected(reason) => return Err(CoreError::Rejected(reason)),
            RecipientResolution::Resolved(plan) => plan,
        };
        if !self
            .binding
            .auth
            .submission_recipient_plan_is_current(&self.binding.origin, &plan)
            .await
            .map_err(CoreError::Recipient)?
        {
            return Err(CoreError::Recipient(RecipientError::Unavailable));
        }
        let mut candidate = Candidate {
            epoch: Arc::clone(self.epoch.as_ref().ok_or(CoreError::InvalidState)?),
            operation,
            parsed,
            plan,
            base_recipient_bytes: self.recipient_bytes,
            committed_recipient_bytes: 0,
        };
        candidate.committed_recipient_bytes = self
            .recipient_bytes
            .checked_add(candidate.retained_bytes()?)
            .filter(|n| *n <= self.binding.services.config.max_recipient_bytes)
            .ok_or(CoreError::LimitExceeded)?;
        Ok(candidate)
    }

    /// The existing dispatcher calls this synchronously ONLY after its opaque
    /// actual reply ACK/epoch check, before restoring command actor ownership.
    pub(super) fn commit(&mut self, candidate: Candidate) -> Result<(), CoreError> {
        if !self
            .epoch
            .as_ref()
            .is_some_and(|epoch| Arc::ptr_eq(epoch, &candidate.epoch))
            || !self
                .pending
                .as_ref()
                .is_some_and(|operation| Arc::ptr_eq(operation, &candidate.operation))
            || self.recipients.len() >= self.binding.services.config.max_recipients
            || self.recipients.len() == self.recipients.capacity()
            || self.recipient_bytes != candidate.base_recipient_bytes
        {
            return Err(CoreError::InvalidState);
        }
        self.pending = None;
        // The immutable candidate carries the exact total already admitted by
        // resolve. Only stale/miswired private-owner invariants can fail here;
        // no policy, arithmetic, allocation or ordinary limit check follows ACK.
        self.recipient_bytes = candidate.committed_recipient_bytes;
        self.recipients.push(candidate);
        Ok(())
    }

    pub(super) fn abort(&mut self) {
        self.epoch = None;
        self.pending = None;
        self.input.abort();
        self.recipients.clear();
        self.recipient_bytes = 0;
    }
}
impl Drop for EnvelopeOwner {
    fn drop(&mut self) {
        self.abort();
    }
}

struct PendingResolve<'a> {
    owner: &'a mut EnvelopeOwner,
    done: bool,
}
impl Drop for PendingResolve<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.owner.abort();
        }
    }
}
