//! One owner binds a parsed MAIL candidate to its own raw header observation.
//! No accepted MAIL, authentication, DATA completion or queue grant is issued.
mod body;
use super::input::{MailInputError, ParsedMailCommand, parse_mail_input};
use crate::{
    data_headers::{
        DataCollectionProfile, DataCollectorLimits, DataHeaderCompletion, DataPhase,
        DecodedDataError, DecodedDataHeaderCollector, LineDisposition,
    },
    envelope_address::EnvelopeAddress,
    header_address::{
        HeaderError, HeaderErrorKind, HeaderItem, HeaderLimits, HeaderOptions, parse_header,
    },
    header_decode::{
        HeaderDecodeFactory, HeaderDecodeLimits, HeaderMutationOutcome, HeaderPlacement,
    },
    message_stream::{
        MessageStream, MessageStreamProfile, ReplayOptions, ReplaySummary, SpoolService,
        StreamError, StreamLimits,
    },
    sender_normalization::{NormalizationError, javascript_lowercase, punycode_to_ascii},
    smtp_input::BufferEncoding,
};
use mailtron_config::SmtpInputProfile;
use std::num::NonZeroU64;
use std::sync::{Arc, Weak};

#[derive(Debug, Clone, Copy)]
pub struct SenderInputSettings {
    pub mail: SmtpInputProfile,
    pub data: DataCollectionProfile,
    pub collection: DataCollectorLimits,
    pub decoding: HeaderDecodeLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderInputError {
    Preparse,
    Address,
    Esmtp,
    Size,
    Resource,
    InvalidProfile,
    Headers(DecodedDataError),
    Stream(StreamError),
    Body(crate::mime_body::BodyError),
}

/// Explicit raw-stream profile: Source parse_body=false. Body processing is a
/// separate required capability, never inferred from a zero MIME observation.
pub struct SenderStreamSettings<'a> {
    pub service: &'a SpoolService,
    pub uuid: &'a str,
    pub profile: MessageStreamProfile,
    pub limits: StreamLimits,
}

/// One prepared spool, preserving the command constructors' resource order.
/// This carries no parsed MAIL, authentication or acceptance authority.
pub(in crate::submission) struct PreparedSenderStream {
    stream: MessageStream,
    max_line_bytes: usize,
}

impl PreparedSenderStream {
    pub(in crate::submission) fn new(
        settings: SenderStreamSettings<'_>,
    ) -> Result<Self, SenderInputError> {
        let stream = MessageStream::new(
            settings.service,
            settings.uuid,
            settings.profile,
            settings.limits,
        )
        .map_err(SenderInputError::Stream)?;
        Ok(Self {
            stream,
            max_line_bytes: settings.limits.max_line_bytes,
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamInputError {
    Headers(DecodedDataError),
    Stream(StreamError),
    Body(crate::mime_body::BodyError),
    InvalidState,
}
impl From<DecodedDataError> for StreamInputError {
    fn from(e: DecodedDataError) -> Self {
        Self::Headers(e)
    }
}
impl From<StreamError> for StreamInputError {
    fn from(e: StreamError) -> Self {
        Self::Stream(e)
    }
}
impl From<crate::mime_body::BodyError> for StreamInputError {
    fn from(e: crate::mime_body::BodyError) -> Self {
        Self::Body(e)
    }
}
impl std::fmt::Display for StreamInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "message stream input: {self:?}")
    }
}
impl std::error::Error for StreamInputError {}

impl std::fmt::Display for SenderInputError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "sender input: {self:?}")
    }
}
impl std::error::Error for SenderInputError {}

impl From<MailInputError> for SenderInputError {
    fn from(error: MailInputError) -> Self {
        match error {
            MailInputError::Preparse => Self::Preparse,
            MailInputError::Address => Self::Address,
            MailInputError::Esmtp => Self::Esmtp,
            MailInputError::Size => Self::Size,
            MailInputError::Resource => Self::Resource,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderCandidateError {
    HeaderUnavailable,
    UnparsedCapture,
    Normalization(NormalizationError),
    Resource,
}

impl std::fmt::Display for SenderCandidateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "sender candidate: {self:?}")
    }
}
impl std::error::Error for SenderCandidateError {}
impl From<NormalizationError> for SenderCandidateError {
    fn from(error: NormalizationError) -> Self {
        Self::Normalization(error)
    }
}

/// Source header observations, before any sender policy outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderHeaderState {
    Missing,
    Mailbox,
    ParseFailure(HeaderError),
    FirstGroup,
}

/// Private fields prevent substituting an independently supplied envelope or
/// collector. All header changes pass through this same owner.
pub struct SenderMessageInput {
    identity: Arc<()>,
    mail: ParsedMailCommand,
    headers: DecodedDataHeaderCollector,
    framed_line_limit: usize,
    stream: Option<MessageStream>,
    stream_encoding: BufferEncoding,
    body: Option<body::BodyInput>,
    discard_data: bool,
}

/// Stable across moves and header changes; a weak observation cannot keep an
/// old message alive or bind another message from the same authenticated actor.
#[derive(Clone)]
pub(crate) struct MessageInputIdentity {
    value: Weak<()>,
}
/// An actual drained batch; callers cannot replace its events or input stamp.
pub(crate) struct AttachmentEventBatch {
    identity: MessageInputIdentity,
    events: Vec<crate::mime_body::BodyEvent>,
}
impl AttachmentEventBatch {
    pub(crate) fn identity(&self) -> &MessageInputIdentity {
        &self.identity
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
    pub(crate) fn into_events(self) -> std::vec::IntoIter<crate::mime_body::BodyEvent> {
        self.events.into_iter()
    }
}
impl MessageInputIdentity {
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.value.ptr_eq(&other.value) && self.value.upgrade().is_some()
    }
    pub(crate) fn matches(&self, input: &SenderMessageInput) -> bool {
        self.value
            .upgrade()
            .is_some_and(|value| Arc::ptr_eq(&value, &input.identity))
    }
}

/// Keeps the message borrow and, when available, that collector's exact header
/// proof alive during later awaits. Comparison strings are not account keys.
pub struct HeaderSenderCandidate<'a> {
    owner: &'a SenderMessageInput,
    proof: Option<DataHeaderCompletion<'a>>,
    state: SenderHeaderState,
    envelope_comparison: Option<String>,
    header_comparison: Option<String>,
}

impl HeaderSenderCandidate<'_> {
    pub fn header_state(&self) -> SenderHeaderState {
        self.state
    }
    pub fn envelope_comparison(&self) -> Option<&str> {
        self.envelope_comparison.as_deref()
    }
    pub fn header_comparison(&self) -> Option<&str> {
        self.header_comparison.as_deref()
    }
    pub fn header_revision(&self) -> u64 {
        self.owner.headers.header_revision()
    }
    pub fn capture_generation(&self) -> u64 {
        self.owner.headers.capture_generation()
    }
    pub fn profile_epoch(&self) -> Option<&str> {
        self.proof.as_ref().map(DataHeaderCompletion::profile_epoch)
    }
    pub fn is_null_reverse_path(&self) -> bool {
        self.owner.envelope().is_null()
    }
}

impl SenderMessageInput {
    pub async fn from_mail_command(
        factory: &HeaderDecodeFactory,
        args: &str,
        esmtp: bool,
        settings: SenderInputSettings,
    ) -> Result<Self, SenderInputError> {
        Self::validate_settings(&settings)?;
        // The one parser retains the command's raw parameters and profile.
        // No new socket framer or wire limit is introduced here.
        let mail = parse_mail_input(args, esmtp, settings.mail)?;
        Self::from_parsed_mail(factory, mail, settings).await
    }

    fn validate_settings(settings: &SenderInputSettings) -> Result<(), SenderInputError> {
        if settings.mail.max_message_bytes > 9_007_199_254_740_991
            || !(2..=65_536).contains(&settings.mail.max_command_bytes)
            || settings.data.max_message_bytes != NonZeroU64::new(settings.mail.max_message_bytes)
        {
            return Err(SenderInputError::InvalidProfile);
        }
        Ok(())
    }

    pub(in crate::submission) async fn from_parsed_mail(
        factory: &HeaderDecodeFactory,
        mail: ParsedMailCommand,
        settings: SenderInputSettings,
    ) -> Result<Self, SenderInputError> {
        Self::validate_settings(&settings)?;
        if mail.profile() != settings.mail {
            return Err(SenderInputError::InvalidProfile);
        }
        let headers = DecodedDataHeaderCollector::new(
            factory,
            settings.data,
            settings.collection,
            settings.decoding,
        )
        .await
        .map_err(SenderInputError::Headers)?;
        Ok(Self {
            identity: Arc::new(()),
            mail,
            headers,
            framed_line_limit: settings.collection.max_line_bytes,
            stream: None,
            stream_encoding: settings.data.transaction_encoding,
            body: None,
            discard_data: false,
        })
    }

    pub async fn from_mail_command_with_stream(
        factory: &HeaderDecodeFactory,
        args: &str,
        esmtp: bool,
        settings: SenderInputSettings,
        stream: SenderStreamSettings<'_>,
    ) -> Result<Self, SenderInputError> {
        let stream = PreparedSenderStream::new(stream)?;
        Self::validate_settings(&settings)?;
        let mail = parse_mail_input(args, esmtp, settings.mail)?;
        Self::from_parsed_mail_with_stream(factory, mail, settings, stream).await
    }

    pub(in crate::submission) async fn from_parsed_mail_with_stream(
        factory: &HeaderDecodeFactory,
        mail: ParsedMailCommand,
        settings: SenderInputSettings,
        stream: PreparedSenderStream,
    ) -> Result<Self, SenderInputError> {
        let mut input = Self::from_parsed_mail(factory, mail, settings).await?;
        input.framed_line_limit = input.framed_line_limit.min(stream.max_line_bytes);
        input.stream = Some(stream.stream);
        Ok(input)
    }

    pub(in crate::submission) fn parsed_mail(&self) -> &ParsedMailCommand {
        &self.mail
    }
    pub(crate) fn identity(&self) -> MessageInputIdentity {
        MessageInputIdentity {
            value: Arc::downgrade(&self.identity),
        }
    }
    pub fn stream_metadata(&self) -> Option<&MessageStream> {
        self.stream.as_ref()
    }

    pub async fn seed_stream_received(
        &mut self,
        text: &str,
    ) -> Result<LineDisposition, StreamInputError> {
        if self.stream.is_none() {
            return Err(StreamInputError::InvalidState);
        }
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        let before = pending.input.headers.header_position();
        let mime = pending
            .input
            .body_metadata()
            .map_or(0, crate::mime_body::BodyTree::mime_count);
        let disposition = pending
            .input
            .headers
            .seed_received_string(text, mime)
            .await?;
        if forwards(disposition) {
            let bytes = match pending.input.stream_encoding {
                BufferEncoding::Utf8 => std::borrow::Cow::Borrowed(text.as_bytes()),
                BufferEncoding::Latin1 => {
                    let length = text.encode_utf16().count();
                    if length > pending.input.framed_line_limit {
                        return Err(StreamError::Resource.into());
                    }
                    std::borrow::Cow::Owned(
                        text.encode_utf16().map(|c| c as u8).collect::<Vec<_>>(),
                    )
                }
            };
            if bytes.len() > pending.input.framed_line_limit {
                return Err(StreamError::Resource.into());
            }
            let mut bytes = bytes.into_owned();
            pending
                .input
                .forward_body_line(&mut bytes, before, disposition)
                .await?;
        }
        pending.done = true;
        Ok(disposition)
    }
    pub async fn observe_stream_line(
        &mut self,
        line: &[u8],
    ) -> Result<LineDisposition, StreamInputError> {
        if self.stream.is_none() {
            return Err(StreamInputError::InvalidState);
        }
        self.check_body_pause()?;
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        let before = pending.input.headers.header_position();
        let mime = pending
            .input
            .body_metadata()
            .map_or(0, crate::mime_body::BodyTree::mime_count);
        let disposition = pending
            .input
            .headers
            .observe_framed_line(line, mime)
            .await?;
        if forwards(disposition) {
            if line.len() > pending.input.framed_line_limit {
                return Err(StreamError::Resource.into());
            }
            let mut original = line.to_vec();
            pending
                .input
                .forward_body_line(&mut original, before, disposition)
                .await?;
        }
        pending.done = true;
        Ok(disposition)
    }
    pub async fn finish_stream(&mut self) -> Result<(), StreamInputError> {
        if self.stream.is_none() {
            return Err(StreamInputError::InvalidState);
        }
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        pending.input.finish_body_stream(false).await?;
        pending.done = true;
        Ok(())
    }
    pub async fn replay_stream_to<W: tokio::io::AsyncWrite + Unpin>(
        &mut self,
        options: ReplayOptions,
        destination: &mut W,
    ) -> Result<ReplaySummary, StreamInputError> {
        if !matches!(
            self.headers.phase(),
            DataPhase::RawFinished | DataPhase::ReferenceFinished
        ) || self.stream.is_none()
            || self.discard_data
        {
            return Err(StreamInputError::InvalidState);
        }
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        let input = &mut *pending.input;
        let headers = input.headers.raw_headers().header_list();
        let result = input
            .stream
            .as_mut()
            .ok_or(StreamInputError::InvalidState)?
            .replay_to(headers, options, destination)
            .await?;
        pending.done = true;
        Ok(result)
    }
    pub async fn close_stream(&mut self) -> Result<(), StreamInputError> {
        self.abort();
        let body = if let Some(body) = self.body.as_mut().and_then(|b| b.tree.as_mut()) {
            body.close().await.map_err(StreamInputError::Body)
        } else {
            Ok(())
        };
        if let Some(stream) = self.stream.as_mut() {
            stream.close().await?;
        }
        body
    }

    pub fn envelope(&self) -> &EnvelopeAddress {
        self.parsed_mail().envelope()
    }
    pub(crate) fn framed_line_limit(&self) -> usize {
        self.framed_line_limit
    }
    pub fn headers(&self) -> &DecodedDataHeaderCollector {
        &self.headers
    }

    pub fn sender_candidate(
        &self,
        limits: HeaderLimits,
    ) -> Result<HeaderSenderCandidate<'_>, SenderCandidateError> {
        if matches!(
            self.headers.phase(),
            DataPhase::Incomplete
                | DataPhase::Decoding
                | DataPhase::ReferenceReceiving
                | DataPhase::ReferenceFinished
        ) {
            return Err(SenderCandidateError::HeaderUnavailable);
        }
        let proof = self.headers.header_completion();
        let raw_from = self.headers.raw_headers().from_joined();
        if proof.is_none() {
            if self.headers.capture_generation() != 0 || !self.headers.header_lines().is_empty() {
                return Err(SenderCandidateError::UnparsedCapture);
            }
            // Only empty NeverParsed can be observed without a completion.
            // Successful zero-capture mutators supply their actual proof.
            if self.headers.header_revision() != 0 || !raw_from.is_empty() {
                return Err(SenderCandidateError::HeaderUnavailable);
            }
        }
        if raw_from.is_empty() {
            return Ok(HeaderSenderCandidate {
                owner: self,
                proof,
                state: SenderHeaderState::Missing,
                envelope_comparison: None,
                header_comparison: None,
            });
        }

        // Parse the WHOLE generic list, then select the first top-level item.
        // A trailing source parse failure must not become a first-item success.
        let parsed = parse_header(raw_from, HeaderOptions::default(), limits);
        if parsed
            .as_ref()
            .is_err_and(|error| error.kind() == HeaderErrorKind::LimitExceeded)
        {
            return Err(SenderCandidateError::Resource);
        }
        let envelope_comparison = Some(comparison(self.envelope().user(), self.envelope().host())?);
        let (state, header_comparison) = match parsed {
            Err(error) => (SenderHeaderState::ParseFailure(error), None),
            Ok(items) => match items.first() {
                Some(HeaderItem::Mailbox(mailbox)) => (
                    SenderHeaderState::Mailbox,
                    Some(comparison(mailbox.user(), mailbox.host())?),
                ),
                Some(HeaderItem::Group(_)) => (SenderHeaderState::FirstGroup, None),
                // parse_header's successful nonempty-list contract precludes
                // this branch. Never manufacture a policy-ready observation.
                None => return Err(SenderCandidateError::Resource),
            },
        };
        Ok(HeaderSenderCandidate {
            owner: self,
            proof,
            state,
            envelope_comparison,
            header_comparison,
        })
    }

    pub async fn seed_received_string(
        &mut self,
        text: &str,
        mime_count: u64,
    ) -> Result<LineDisposition, DecodedDataError> {
        if self.stream.is_some() {
            return Err(crate::data_headers::DataError::InvalidState.into());
        }
        self.headers.seed_received_string(text, mime_count).await
    }
    pub fn reset_counter_after_354(&mut self) -> Result<(), DecodedDataError> {
        self.headers.reset_counter_after_354()
    }
    pub async fn observe_framed_line(
        &mut self,
        line: &[u8],
        mime_count: u64,
    ) -> Result<LineDisposition, DecodedDataError> {
        if self.stream.is_some() {
            return Err(crate::data_headers::DataError::InvalidState.into());
        }
        self.headers.observe_framed_line(line, mime_count).await
    }
    pub async fn finish_reference_headers(&mut self) -> Result<(), DecodedDataError> {
        if self.stream.is_some() {
            return Err(crate::data_headers::DataError::InvalidState.into());
        }
        self.headers.finish_reference_headers().await
    }
    pub async fn add_header(
        &mut self,
        key: &str,
        value: &str,
        placement: HeaderPlacement,
    ) -> Result<HeaderMutationOutcome, DecodedDataError> {
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        let result = pending
            .input
            .headers
            .add_header(key, value, placement)
            .await?;
        pending.done = true;
        Ok(result)
    }
    pub async fn add_header_units(
        &mut self,
        key: &str,
        value: &[u16],
        placement: HeaderPlacement,
    ) -> Result<HeaderMutationOutcome, DecodedDataError> {
        let mut pending = PendingMessage {
            input: self,
            done: false,
        };
        let result = pending
            .input
            .headers
            .add_header_units(key, value, placement)
            .await?;
        pending.done = true;
        Ok(result)
    }
    pub fn remove_header(&mut self, key: &str) -> Result<HeaderMutationOutcome, DecodedDataError> {
        let result = self.headers.remove_header(key);
        if result.is_err() {
            self.abort();
        }
        result
    }
    pub fn abort(&mut self) {
        self.headers.abort();
        if let Some(body) = self.body.as_mut().and_then(|b| b.tree.as_mut()) {
            body.abort();
        }
        if let Some(stream) = self.stream.as_mut() {
            stream.abort();
        }
    }
    pub async fn close(&mut self) -> Result<(), DecodedDataError> {
        let stream = self.close_stream().await;
        let headers = self.headers.close().await;
        stream
            .map_err(|_| DecodedDataError::Collection(crate::data_headers::DataError::Aborted))?;
        headers
    }
}

struct PendingMessage<'a> {
    input: &'a mut SenderMessageInput,
    done: bool,
}
impl Drop for PendingMessage<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.input.abort();
        }
    }
}
impl Drop for SenderMessageInput {
    fn drop(&mut self) {
        self.abort();
    }
}
fn forwards(disposition: LineDisposition) -> bool {
    matches!(
        disposition,
        LineDisposition::CapturedHeader
            | LineDisposition::HeaderDropped
            | LineDisposition::Separator
            | LineDisposition::Body
    )
}
fn recovery_wire(line: &str, cap: usize) -> Result<Vec<u8>, StreamError> {
    let text = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .or_else(|| line.strip_suffix('\r'))
        .unwrap_or(line);
    let mut maximum = 0usize;
    let mut start = true;
    let mut previous = None;
    for byte in text.bytes().chain(std::iter::once(b'\n')) {
        maximum = maximum
            .checked_add(
                1 + usize::from(start && byte == b'.')
                    + usize::from(byte == b'\n' && previous != Some(b'\r')),
            )
            .filter(|n| *n <= cap)
            .ok_or(StreamError::Resource)?;
        previous = Some(byte);
        start = byte == b'\n';
    }
    let mut out = Vec::with_capacity(maximum);
    let mut start = true;
    for byte in text.bytes().chain(std::iter::once(b'\n')) {
        if start && byte == b'.' {
            out.push(b'.');
        }
        if byte == b'\n' && out.last() != Some(&b'\r') {
            out.push(b'\r');
        }
        out.push(byte);
        start = byte == b'\n';
    }
    Ok(out)
}

fn comparison(user: &str, host: &str) -> Result<String, NormalizationError> {
    let host = punycode_to_ascii(host)?;
    // This is the existing whole-string lowercase profile's input ceiling.
    // Check the composed length BEFORE allocating it, including null path '@'.
    let length = user
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(host.len()))
        .filter(|&n| n <= 4_096)
        .ok_or(NormalizationError::LimitExceeded)?;
    let mut joined = String::with_capacity(length);
    joined.push_str(user);
    joined.push('@');
    joined.push_str(&host);
    javascript_lowercase(&joined)
}

#[cfg(all(test, target_os = "linux"))]
mod parsed_mail_tests {
    use super::*;
    use crate::mime_body::{BodyFactory, BodyLimits, BodyProfile};
    use mailtron_config::SmtpAddressProfile;
    use std::sync::Arc;

    fn settings() -> SenderInputSettings {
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
        }
    }

    fn stream<'a>(service: &'a SpoolService, uuid: &'a str) -> SenderStreamSettings<'a> {
        SenderStreamSettings {
            service,
            uuid,
            profile: MessageStreamProfile::default(),
            limits: StreamLimits {
                max_line_bytes: 1024,
                ..Default::default()
            },
        }
    }

    #[tokio::test]
    async fn parsed_body_owner_moves_envelope_and_parameters_without_reparse() {
        let factory = Arc::new(HeaderDecodeFactory::new().await.unwrap());
        let body = BodyFactory::new(
            factory.clone(),
            BodyProfile::default(),
            BodyLimits::default(),
        )
        .unwrap();
        let mut service = SpoolService::new(std::env::temp_dir(), 1).unwrap();
        let configured = settings();
        let mut args = String::from(
            "FROM:<sender@example.invalid> SIZE=999 size=100 X-Test=one x-test SMTPUTF8",
        );
        let mail = parse_mail_input(&args, true, configured.mail).unwrap();
        let envelope_allocations = (
            mail.envelope().original().as_ptr() as usize,
            mail.envelope().user().as_ptr() as usize,
            mail.envelope().host().as_ptr() as usize,
        );
        let parameter_allocation = mail.parameters().as_ptr() as usize;
        let token_allocations: Vec<_> = mail
            .parameters()
            .iter()
            .map(|value| value.as_ptr() as usize)
            .collect();
        args.clear();
        drop(args);
        let prepared = PreparedSenderStream::new(stream(&service, "parsed-mail-body")).unwrap();
        let mut input =
            SenderMessageInput::from_parsed_mail_with_body(&body, mail, configured, prepared)
                .await
                .unwrap();
        let retained = input.parsed_mail();
        assert_eq!(retained.envelope().user(), "sender");
        assert_eq!(retained.envelope().host(), "example.invalid");
        assert_eq!(
            (
                retained.envelope().original().as_ptr() as usize,
                retained.envelope().user().as_ptr() as usize,
                retained.envelope().host().as_ptr() as usize,
            ),
            envelope_allocations
        );
        assert_eq!(
            retained.parameters().as_ptr() as usize,
            parameter_allocation
        );
        assert_eq!(
            retained
                .parameters()
                .iter()
                .map(|value| value.as_ptr() as usize)
                .collect::<Vec<_>>(),
            token_allocations
        );
        assert_eq!(retained.parameter("size"), Some(Some("100")));
        assert_eq!(retained.parameter("X-TEST"), Some(None));
        assert_eq!(retained.parameter("SMTPUTF8"), Some(None));
        assert_eq!(retained.profile(), configured.mail);
        assert!(retained.esmtp());
        assert_eq!(input.headers().phase(), DataPhase::Before354);
        assert!(!input.body_enabled());
        assert_eq!(input.framed_line_limit, 1024);
        assert_eq!(input.stream_metadata().unwrap().uuid(), "parsed-mail-body");
        input.close().await.unwrap();

        let mut postel = configured;
        postel.mail.address_profile = SmtpAddressProfile::Postel;
        let args = format!("FROM:<{}@example.invalid> BODY=8BITMIME", "x".repeat(65));
        let mail = parse_mail_input(&args, true, postel.mail).unwrap();
        assert_eq!(mail.envelope().user().len(), 65);
        let prepared = PreparedSenderStream::new(stream(&service, "parsed-mail-postel")).unwrap();
        let mut input =
            SenderMessageInput::from_parsed_mail_with_body(&body, mail, postel, prepared)
                .await
                .unwrap();
        assert_eq!(input.envelope().user().len(), 65);
        assert_eq!(input.parsed_mail().profile(), postel.mail);
        assert_eq!(
            input.parsed_mail().parameter("BODY"),
            Some(Some("8BITMIME"))
        );
        input.close().await.unwrap();
        service.shutdown().await.unwrap();
        factory.close().await.unwrap();
    }

    #[tokio::test]
    async fn parsed_profile_mismatch_precedes_invalid_decoder_setup() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        factory.close().await.unwrap();
        let mut configured = settings();
        // A session constructor is lazy: closing the worker does not prevent
        // constructing its in-memory header state before any decode request.
        let mail =
            parse_mail_input("FROM:<sender@example.invalid>", true, configured.mail).unwrap();
        let mut lazy = SenderMessageInput::from_parsed_mail(&factory, mail, configured)
            .await
            .expect("session construction does not lease the closed codec");
        assert_eq!(lazy.headers().phase(), DataPhase::Before354);
        lazy.close().await.unwrap();

        // This exact error witnesses reaching actual decoder-session setup.
        // Every mismatched MAIL profile below must take precedence instead.
        configured.decoding.max_codec_calls = 0;
        let mail =
            parse_mail_input("FROM:<sender@example.invalid>", true, configured.mail).unwrap();
        assert!(matches!(
            SenderMessageInput::from_parsed_mail(&factory, mail, configured).await,
            Err(SenderInputError::Headers(DecodedDataError::Decoder(
                crate::header_decode::HeaderDecodeError::InvalidLimits
            )))
        ));
        let mut profiles = [configured; 4];
        profiles[0].mail.rfc1869_strict = false;
        profiles[1].mail.address_profile = SmtpAddressProfile::Postel;
        profiles[2].mail.max_message_bytes = 100;
        profiles[2].data.max_message_bytes = NonZeroU64::new(100);
        profiles[3].mail.max_command_bytes = 512;
        for changed in profiles {
            let mail =
                parse_mail_input("FROM:<sender@example.invalid>", true, configured.mail).unwrap();
            assert!(matches!(
                SenderMessageInput::from_parsed_mail(&factory, mail, changed).await,
                Err(SenderInputError::InvalidProfile)
            ));
        }
    }

    #[tokio::test]
    async fn public_command_wrappers_preserve_spool_settings_and_parser_error_order() {
        let factory = Arc::new(HeaderDecodeFactory::new().await.unwrap());
        let body = BodyFactory::new(
            factory.clone(),
            BodyProfile::default(),
            BodyLimits::default(),
        )
        .unwrap();
        factory.close().await.unwrap();
        let mut service = SpoolService::new(std::env::temp_dir(), 1).unwrap();
        let configured = settings();
        let mut invalid = configured;
        invalid.mail.max_command_bytes = 1;
        assert!(matches!(
            SenderMessageInput::from_mail_command(&factory, "WRONG", true, invalid).await,
            Err(SenderInputError::InvalidProfile)
        ));
        assert!(matches!(
            SenderMessageInput::from_mail_command(&factory, "WRONG", true, configured).await,
            Err(SenderInputError::Preparse)
        ));
        assert!(matches!(
            SenderMessageInput::from_mail_command_with_stream(
                &factory,
                "WRONG",
                true,
                invalid,
                stream(&service, "")
            )
            .await,
            Err(SenderInputError::Stream(StreamError::InvalidLimits))
        ));
        assert!(matches!(
            SenderMessageInput::from_mail_command_with_body(
                &body,
                "WRONG",
                true,
                invalid,
                stream(&service, "")
            )
            .await,
            Err(SenderInputError::Stream(StreamError::InvalidLimits))
        ));
        assert!(matches!(
            SenderMessageInput::from_mail_command_with_body(
                &body,
                "WRONG",
                true,
                invalid,
                stream(&service, "prepared-invalid-settings")
            )
            .await,
            Err(SenderInputError::InvalidProfile)
        ));
        assert!(matches!(
            SenderMessageInput::from_mail_command_with_body(
                &body,
                "WRONG",
                true,
                configured,
                stream(&service, "prepared-invalid-parser")
            )
            .await,
            Err(SenderInputError::Preparse)
        ));
        assert_eq!(service.active_files(), 0);
        service.shutdown().await.unwrap();
    }
}
