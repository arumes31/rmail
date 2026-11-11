//! Bounded port of haraka-email-message 1.4.4 Body/AttachmentStream.
//! MIME state, transfer framing and filters are Rust-owned. No queue authority.
mod engine;
#[cfg(all(test, target_os = "linux"))]
mod observed_content_type_tests;
#[cfg(all(test, target_os = "linux"))]
mod tests;
mod text;
mod transfer;

use crate::{
    data_headers::DecodedDataHeaderCollector,
    header_decode::{
        BodyCodecLimits, BodyCodecs, HeaderDecodeError, HeaderDecodeFactory, HeaderDecodeLimits,
        HeaderDecodeSession,
    },
};
use std::{collections::VecDeque, sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyError {
    InvalidProfile,
    InvalidState,
    Resource,
    Paused,
    Headers(HeaderDecodeError),
    Codec(HeaderDecodeError),
}
impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME body: {self:?}")
    }
}
impl std::error::Error for BodyError {}

#[derive(Clone, Copy, Debug)]
pub struct BodyProfile {
    pub buffer_bytes: usize,
    pub max_mime_depth: u32,
    pub attachment_max_buffered: usize,
}
impl Default for BodyProfile {
    fn default() -> Self {
        Self {
            buffer_bytes: 65_536,
            max_mime_depth: 100,
            attachment_max_buffered: 64 * 1024 * 1024,
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct BodyLimits {
    pub max_input_bytes: u64,
    pub max_buffer_bytes: usize,
    pub max_text_units: usize,
    pub max_parts: usize,
    pub max_events: u64,
    pub work_units: u64,
    pub max_codec_calls: u32,
    pub operation_timeout: Duration,
    pub header_limits: HeaderDecodeLimits,
}
impl Default for BodyLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024 * 1024,
            max_buffer_bytes: 256 * 1024 * 1024,
            max_text_units: 64 * 1024 * 1024,
            max_parts: 1001,
            max_events: 1_048_576,
            work_units: 16 * 1024 * 1024 * 1024,
            max_codec_calls: 1_048_576,
            operation_timeout: Duration::from_secs(30),
            header_limits: HeaderDecodeLimits::default(),
        }
    }
}
#[derive(Clone)]
pub struct BodyFactory {
    headers: Arc<HeaderDecodeFactory>,
    profile: BodyProfile,
    limits: BodyLimits,
}
impl BodyFactory {
    pub fn new(
        headers: Arc<HeaderDecodeFactory>,
        profile: BodyProfile,
        limits: BodyLimits,
    ) -> Result<Self, BodyError> {
        if profile.buffer_bytes == 0
            || profile.buffer_bytes > limits.max_buffer_bytes
            || profile.attachment_max_buffered == 0
            || limits.max_input_bytes == 0
            || limits.max_input_bytes > 64 * 1024 * 1024
            || limits.max_buffer_bytes == 0
            || limits.max_buffer_bytes > isize::MAX as usize
            || limits.max_text_units == 0
            || limits.max_text_units > 64 * 1024 * 1024
            || limits.max_parts == 0
            || limits.max_events == 0
            || limits.work_units == 0
            || limits.max_codec_calls == 0
            || limits.max_codec_calls > 1_048_576
            || limits.operation_timeout.is_zero()
            || tokio::time::Instant::now()
                .checked_add(limits.operation_timeout)
                .is_none()
            || limits.header_limits.validate().is_err()
        {
            return Err(BodyError::InvalidProfile);
        }
        Ok(Self {
            headers,
            profile,
            limits,
        })
    }
    pub(crate) fn headers(&self) -> &HeaderDecodeFactory {
        &self.headers
    }
    pub(crate) fn limits(&self) -> BodyLimits {
        self.limits
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct BodyOptions {
    pub max_mime_depth: Option<u32>,
    pub attachment_events: bool,
    pub start_attachments_paused: bool,
}
pub type PartId = usize;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyState {
    Start,
    Headers,
    Body,
    MultipartPreamble,
    Child,
    Attachment,
    End,
}
pub struct BodyPartView<'a> {
    pub state: BodyState,
    pub body_text: &'a [u16],
    pub body_encoding: Option<&'a [u16]>,
    pub content_type: Option<&'a [u16]>,
    pub children: &'a [PartId],
}

/// Borrowed raw Header.get("content-type") input, without the MIME parser's
/// default, eager header decoding, case conversion or a copied joined string.
/// Presence alone does not prove header completion or any policy decision.
pub(crate) struct ObservedContentType<'a> {
    values: &'a [String],
}
impl<'a> ObservedContentType<'a> {
    pub(crate) fn values(&self) -> &'a [String] {
        self.values
    }

    /// Source Header.get joins the stored raw values with one additional LF;
    /// each value retains its own folding and trailing newline unchanged.
    pub(crate) fn source_utf16(&self) -> impl Iterator<Item = u16> + 'a {
        self.values().iter().enumerate().flat_map(|(index, value)| {
            (index != 0)
                .then_some(10)
                .into_iter()
                .chain(value.encode_utf16())
        })
    }
}
pub enum BodyEvent {
    AttachmentStart {
        part: PartId,
        content_type: Vec<u16>,
        filename: Vec<u16>,
        state: BodyState,
    },
    AttachmentData {
        part: PartId,
        data: Vec<u8>,
    },
    AttachmentEnd {
        part: PartId,
    },
    AttachmentError {
        part: PartId,
    },
}
pub struct BodyFilterInput<'a> {
    pub content_type: &'a [u16],
    pub charset: &'a [u16],
    pub body: &'a [u8],
    pub disposition: &'a [u16],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterDecision {
    Keep,
    Replace,
}
pub trait BodyFilter: Send + Sync {
    fn apply(
        &self,
        input: BodyFilterInput<'_>,
        output: &mut FilterOutput,
    ) -> Result<FilterDecision, BodyError>;
}
/// A callback's private admission ledger; ignoring an overflow cannot heal it.
pub struct FilterOutput {
    bytes: Vec<u8>,
    cap: usize,
    work: u64,
    charged: u64,
    poisoned: bool,
}
impl FilterOutput {
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), BodyError> {
        let result = (|| {
            let len = self
                .bytes
                .len()
                .checked_add(bytes.len())
                .filter(|&n| n <= self.cap)
                .ok_or(BodyError::Resource)?;
            let cost = (bytes.len() as u64)
                .checked_add(16)
                .ok_or(BodyError::Resource)?;
            self.work = self.work.checked_sub(cost).ok_or(BodyError::Resource)?;
            self.charged = self.charged.checked_add(cost).ok_or(BodyError::Resource)?;
            self.bytes
                .try_reserve_exact(len - self.bytes.len())
                .map_err(|_| BodyError::Resource)?;
            self.bytes.extend_from_slice(bytes);
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        if self.poisoned {
            Err(BodyError::Resource)
        } else {
            result
        }
    }
}

#[derive(Clone)]
enum Filter {
    Plugin(Arc<dyn BodyFilter>),
    Banner(Arc<Banner>),
}
struct Banner {
    text: Vec<u16>,
    html: Vec<u16>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Decoder {
    Bit8,
    Qp,
    Base64,
}
struct Attachment {
    paused: bool,
    queue: VecDeque<Vec<u8>>,
    buffered: usize,
    deferred_end: bool,
    binary: bool,
    aborted: bool,
}
struct Part {
    state: BodyState,
    depth: u32,
    headers: Option<HeaderDecodeSession>,
    header_lines: Vec<String>,
    children: Vec<PartId>,
    body_text: Vec<u16>,
    encoding: Option<Vec<u16>>,
    ct: Option<Vec<u16>>,
    boundary: Option<Vec<u16>>,
    decoder: Decoder,
    encoded: Vec<u8>,
    accumulator: Vec<u16>,
    attach_buffer: Vec<u8>,
    attachment: Option<Attachment>,
    filters: Vec<Filter>,
}
impl Part {
    fn new(state: BodyState, depth: u32, filters: Vec<Filter>) -> Self {
        Self {
            state,
            depth,
            headers: None,
            header_lines: Vec::new(),
            children: Vec::new(),
            body_text: Vec::new(),
            encoding: None,
            ct: None,
            boundary: None,
            decoder: Decoder::Bit8,
            encoded: Vec::new(),
            accumulator: Vec::new(),
            attach_buffer: Vec::new(),
            attachment: None,
            filters,
        }
    }
}
struct Budget {
    input: u64,
    work: u64,
    events: u64,
    calls: u32,
    deadline: Option<tokio::time::Instant>,
    temporary: usize,
}
impl Budget {
    fn charge(&mut self, units: u64) -> Result<(), BodyError> {
        if self
            .deadline
            .is_some_and(|end| tokio::time::Instant::now() >= end)
        {
            return Err(BodyError::Codec(HeaderDecodeError::CodecTimeout));
        }
        self.work = self.work.checked_sub(units).ok_or(BodyError::Resource)?;
        Ok(())
    }
}
pub struct BodyTree {
    factory: BodyFactory,
    options: BodyOptions,
    parts: Vec<Part>,
    events: Vec<BodyEvent>,
    mime_count: u64,
    codecs: BodyCodecs,
    budget: Budget,
    poisoned: bool,
    owner_config_bytes: usize,
}
impl BodyTree {
    pub(crate) fn attachment_event_barrier(&self) -> (bool, u64, bool) {
        (
            self.options.attachment_events,
            self.budget.events,
            !self.events.is_empty(),
        )
    }
    pub fn new(factory: &BodyFactory, options: BodyOptions) -> Result<Self, BodyError> {
        Self::new_with_owner_config(factory, options, 0, 0)
    }
    pub(crate) fn new_with_owner_config(
        factory: &BodyFactory,
        options: BodyOptions,
        work: u64,
        resident_bytes: usize,
    ) -> Result<Self, BodyError> {
        if std::mem::size_of::<Part>()
            .checked_add(resident_bytes)
            .is_none_or(|n| n > factory.limits.max_buffer_bytes)
        {
            return Err(BodyError::Resource);
        }
        let remaining = factory
            .limits
            .work_units
            .checked_sub(work)
            .ok_or(BodyError::Resource)?;
        let codec_limits = BodyCodecLimits {
            work_units: factory.limits.work_units,
            max_operations: factory.limits.max_codec_calls,
            ..BodyCodecLimits::default()
        };
        let codecs = factory
            .headers
            .body_codecs(codec_limits)
            .map_err(BodyError::Codec)?;
        Ok(Self {
            factory: factory.clone(),
            options,
            parts: vec![Part::new(BodyState::Start, 0, Vec::new())],
            events: Vec::new(),
            mime_count: 0,
            codecs,
            budget: Budget {
                input: 0,
                work: remaining,
                events: 0,
                calls: 0,
                deadline: None,
                temporary: 0,
            },
            poisoned: false,
            owner_config_bytes: resident_bytes,
        })
    }
    pub(crate) fn admit_owner_config(
        &mut self,
        work: u64,
        resident_bytes: usize,
    ) -> Result<(), BodyError> {
        self.synchronous(|tree| tree.admit_config(work, resident_bytes))
    }
    pub fn root(&self) -> PartId {
        0
    }
    pub fn part(&self, id: PartId) -> Option<BodyPartView<'_>> {
        self.parts.get(id).map(|p| BodyPartView {
            state: p.state,
            body_text: &p.body_text,
            body_encoding: p.encoding.as_deref(),
            content_type: p.ct.as_deref(),
            children: &p.children,
        })
    }
    pub fn mime_count(&self) -> u64 {
        self.mime_count
    }
    pub fn drain_events(&mut self) -> Vec<BodyEvent> {
        std::mem::take(&mut self.events)
    }
    pub async fn parse_more(
        &mut self,
        line: &[u8],
        root: &DecodedDataHeaderCollector,
    ) -> Result<Vec<u8>, BodyError> {
        self.begin(line.len())?;
        let mut pending = Pending {
            tree: self,
            done: false,
        };
        let result = pending.tree.more(line, root).await;
        pending.tree.check_time()?;
        let bytes = result?;
        pending.done = true;
        Ok(bytes)
    }
    pub async fn parse_end(
        &mut self,
        line: &[u8],
        root: &DecodedDataHeaderCollector,
    ) -> Result<Vec<u8>, BodyError> {
        self.begin_end(line.len())?;
        let mut pending = Pending {
            tree: self,
            done: false,
        };
        let result = pending.tree.end_part(0, line, root).await;
        pending.tree.check_time()?;
        let bytes = result?;
        pending.done = true;
        Ok(bytes)
    }
    pub fn force_end(&mut self) -> Result<(), BodyError> {
        self.synchronous(|tree| tree.end_attachment(0, true))
    }
    pub fn add_filter(&mut self, filter: Arc<dyn BodyFilter>) -> Result<(), BodyError> {
        self.synchronous(|tree| {
            tree.reserve(std::mem::size_of::<Filter>())?;
            tree.parts[0]
                .filters
                .try_reserve_exact(1)
                .map_err(|_| BodyError::Resource)?;
            tree.parts[0].filters.push(Filter::Plugin(filter));
            Ok(())
        })
    }
    pub fn set_banner(&mut self, text: &[u16], html: &[u16]) -> Result<(), BodyError> {
        self.synchronous(|tree| {
            let size = text
                .len()
                .checked_add(html.len())
                .and_then(|n| n.checked_mul(2))
                .and_then(|n| n.checked_add(std::mem::size_of::<Filter>()))
                .ok_or(BodyError::Resource)?;
            tree.reserve(size)?;
            tree.parts[0]
                .filters
                .try_reserve_exact(1)
                .map_err(|_| BodyError::Resource)?;
            tree.parts[0].filters.push(Filter::Banner(Arc::new(Banner {
                text: copy_units(text)?,
                html: copy_units(html)?,
            })));
            Ok(())
        })
    }
    pub fn pause_attachment(&mut self, part: PartId) -> Result<(), BodyError> {
        self.synchronous(|tree| {
            tree.attachment_mut(part)?.paused = true;
            Ok(())
        })
    }
    pub fn resume_attachment(&mut self, part: PartId) -> Result<(), BodyError> {
        self.synchronous(|tree| tree.resume(part))
    }
    pub fn force_attachment_end(&mut self, part: PartId) -> Result<(), BodyError> {
        self.synchronous(|tree| tree.emit_attachment_end(part, true))
    }
    pub fn set_attachment_binary(&mut self, part: PartId) -> Result<(), BodyError> {
        self.synchronous(|tree| {
            tree.attachment_mut(part)?.binary = true;
            Ok(())
        })
    }
    pub fn is_paused(&self) -> bool {
        self.parts.iter().any(|p| {
            p.attachment
                .as_ref()
                .is_some_and(|a| a.paused && !a.aborted)
        })
    }
    pub(crate) fn abort(&mut self) {
        self.poisoned = true;
        for part in &mut self.parts {
            if let Some(attachment) = &mut part.attachment {
                attachment.aborted = true;
                attachment.queue.clear();
                attachment.buffered = 0;
            }
        }
    }
    pub async fn close(&mut self) -> Result<(), BodyError> {
        self.abort();
        let mut result = Ok(());
        for part in &mut self.parts {
            if let Some(header) = &mut part.headers
                && let Err(error) = header.close().await
            {
                result = Err(BodyError::Headers(error));
            }
            part.encoded.clear();
            part.attach_buffer.clear();
            if let Some(attachment) = &mut part.attachment {
                attachment.aborted = true;
                attachment.queue.clear();
                attachment.buffered = 0;
            }
        }
        self.events.clear();
        result
    }
}
struct Pending<'a> {
    tree: &'a mut BodyTree,
    done: bool,
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.tree.abort();
        }
    }
}
fn copy_units(input: &[u16]) -> Result<Vec<u16>, BodyError> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(input.len())
        .map_err(|_| BodyError::Resource)?;
    output.extend_from_slice(input);
    Ok(output)
}
