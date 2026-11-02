//! One owner binds a parsed MAIL candidate to its own raw header observation.
//! No accepted MAIL, authentication, DATA completion or queue grant is issued.
mod body;
use super::input::{MailInputError, parse_mail_input};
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
    envelope: EnvelopeAddress,
    headers: DecodedDataHeaderCollector,
    framed_line_limit: usize,
    stream: Option<MessageStream>,
    stream_encoding: BufferEncoding,
    body: Option<body::BodyInput>,
    discard_data: bool,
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
        self.owner.envelope.is_null()
    }
}

impl SenderMessageInput {
    pub async fn from_mail_command(
        factory: &HeaderDecodeFactory,
        args: &str,
        esmtp: bool,
        settings: SenderInputSettings,
    ) -> Result<Self, SenderInputError> {
        if settings.mail.max_message_bytes > 9_007_199_254_740_991
            || !(2..=65_536).contains(&settings.mail.max_command_bytes)
            || settings.data.max_message_bytes != NonZeroU64::new(settings.mail.max_message_bytes)
        {
            return Err(SenderInputError::InvalidProfile);
        }
        // args are already command arguments. The existing parser retains its
        // decoding-expansion budget; this constructor adds no socket framer.
        let envelope = parse_mail_input(args, esmtp, settings.mail)?;
        let headers = DecodedDataHeaderCollector::new(
            factory,
            settings.data,
            settings.collection,
            settings.decoding,
        )
        .await
        .map_err(SenderInputError::Headers)?;
        Ok(Self {
            envelope,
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
        let spool = MessageStream::new(stream.service, stream.uuid, stream.profile, stream.limits)
            .map_err(SenderInputError::Stream)?;
        let mut input = Self::from_mail_command(factory, args, esmtp, settings).await?;
        input.framed_line_limit = input.framed_line_limit.min(stream.limits.max_line_bytes);
        input.stream = Some(spool);
        Ok(input)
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
        &self.envelope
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
        let envelope_comparison = Some(comparison(self.envelope.user(), self.envelope.host())?);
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
