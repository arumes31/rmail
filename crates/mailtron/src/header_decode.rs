//! Full cumulative Header.parse decoding with a concrete codec backend.
//! Header structure and completion are Rust-owned. Completion does not grant
//! sender, relay, MIME, message-stream or durable queue acceptance.
mod body_codec;
mod budget;
pub(crate) use body_codec::{BodyCodecLimits, BodyCodecs, CharsetBranch, EncodedCharset};
mod codec;
pub(crate) use codec::VerifiedNodeRuntime;
mod encode;
mod mutations;
pub use mutations::{HeaderMutationOutcome, HeaderPlacement};
mod rfc2047;
mod rfc2231;

use crate::{
    ecma_string,
    header_address::HeaderText,
    raw_headers::{self, RawHeaderLimits, RawHeaders},
    smtp_input::{BufferEncoding, InputLimits, decode_buffer},
};
use budget::DecodeBudget;
use std::{collections::HashMap, time::Duration};

#[derive(Debug, Clone, Copy)]
pub struct HeaderDecodeLimits {
    pub raw_headers: RawHeaderLimits,
    pub max_value_units: usize,
    pub max_decoded_values: usize,
    pub max_decoded_units: usize,
    pub work_units: u64,
    pub max_codec_calls: u32,
    pub codec_timeout: Duration,
    pub parse_timeout: Duration,
}
impl Default for HeaderDecodeLimits {
    fn default() -> Self {
        Self {
            raw_headers: RawHeaderLimits::default(),
            max_value_units: 262_144,
            max_decoded_values: 8192,
            max_decoded_units: 1_048_576,
            work_units: 268_435_456,
            max_codec_calls: 16_384,
            codec_timeout: Duration::from_secs(3),
            parse_timeout: Duration::from_secs(30),
        }
    }
}
impl HeaderDecodeLimits {
    pub(crate) fn validate(self) -> Result<(), HeaderDecodeError> {
        if raw_headers::validate(self.raw_headers).is_err()
            || self.max_value_units == 0
            || self.max_value_units > 1_048_576
            || self.max_decoded_values == 0
            || self.max_decoded_values > 131_072
            || self.max_decoded_units == 0
            || self.max_decoded_units > 16_777_216
            || self.work_units == 0
            || self.work_units > 68_719_476_736
            || self.max_codec_calls == 0
            || self.max_codec_calls > 1_048_576
            || self.codec_timeout.is_zero()
            || self.codec_timeout > Duration::from_secs(30)
            || self.parse_timeout.is_zero()
            || self.parse_timeout > Duration::from_secs(300)
        {
            return Err(HeaderDecodeError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderDecodeError {
    InvalidLimits,
    InvalidState,
    LimitExceeded,
    CodecUnavailable,
    CodecTimeout,
    CodecProtocol,
    UnsupportedProfile,
    DecoderFailure,
}
impl std::fmt::Display for HeaderDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "header decoding: {self:?}")
    }
}
impl std::error::Error for HeaderDecodeError {}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderDecodePhase {
    Ready,
    Decoding,
    Complete,
    Failed,
}

/// A concrete verified primitive backend shared across independent messages.
/// No arbitrary codec implementation or caller-created completion is accepted.
pub struct HeaderDecodeFactory {
    codec: codec::CodecFactory,
}
impl HeaderDecodeFactory {
    pub(crate) fn body_codecs(
        &self,
        limits: BodyCodecLimits,
    ) -> Result<BodyCodecs, HeaderDecodeError> {
        BodyCodecs::new(self.codec.clone(), limits)
    }
    pub async fn new() -> Result<Self, HeaderDecodeError> {
        Ok(Self {
            codec: codec::CodecFactory::new().await?,
        })
    }
    pub async fn session(
        &self,
        limits: HeaderDecodeLimits,
    ) -> Result<HeaderDecodeSession, HeaderDecodeError> {
        let budget = DecodeBudget::new(limits)?;
        Ok(HeaderDecodeSession {
            factory: Some(self.codec.clone()),
            limits,
            budget,
            raw: RawHeaders::new(),
            decoded: Vec::new(),
            index: HashMap::new(),
            order: Vec::new(),
            values: 0,
            units: 0,
            revision: 0,
            raw_commit: None,
            mutation_cursor: 0,
            mutation_work: None,
            phase: HeaderDecodePhase::Ready,
        })
    }
    pub async fn close(&self) -> Result<(), HeaderDecodeError> {
        self.codec.close().await
    }
}

pub struct DecodedHeaderField {
    name: String,
    values: Vec<HeaderText>,
    array_index: Option<u32>,
}
impl DecodedHeaderField {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn values(&self) -> &[HeaderText] {
        &self.values
    }
    fn order_key(&self, index: usize) -> (bool, u32, usize) {
        self.array_index.map_or((true, 0, index), |n| (false, n, 0))
    }
}

pub struct HeaderDecodeSession {
    factory: Option<codec::CodecFactory>,
    limits: HeaderDecodeLimits,
    budget: DecodeBudget,
    raw: RawHeaders,
    decoded: Vec<DecodedHeaderField>,
    index: HashMap<String, usize>,
    order: Vec<usize>,
    values: usize,
    units: usize,
    revision: u64,
    raw_commit: Option<HeaderRawCommit>,
    mutation_cursor: u64,
    mutation_work: Option<HeaderMutationWork>,
    phase: HeaderDecodePhase,
}

/// Private receipt for the DATA owner, including a commit followed by failure
/// or cancellation. It carries no header value or acceptance authority.
#[derive(Clone, Copy)]
pub(crate) struct HeaderRawCommit {
    pub(crate) revision: u64,
    pub(crate) work_units: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct HeaderMutationWork {
    pub(crate) cursor: u64,
    pub(crate) work_units: usize,
}

pub struct HeaderCompletion<'a> {
    session: &'a HeaderDecodeSession,
}
impl HeaderCompletion<'_> {
    pub fn revision(&self) -> u64 {
        self.session.revision
    }
    pub fn profile_epoch(&self) -> &str {
        self.session
            .factory
            .as_ref()
            .expect("complete session owns its profile")
            .epoch()
    }
}

impl HeaderDecodeSession {
    pub(crate) fn body_resource_usage(&self) -> (u64, u32) {
        (
            self.limits.work_units - self.budget.remaining(),
            self.budget.codec_calls(),
        )
    }
    pub async fn new(limits: HeaderDecodeLimits) -> Result<Self, HeaderDecodeError> {
        limits.validate()?;
        HeaderDecodeFactory::new().await?.session(limits).await
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn phase(&self) -> HeaderDecodePhase {
        self.phase
    }
    pub fn raw_headers(&self) -> &RawHeaders {
        &self.raw
    }
    pub fn decoded_fields(&self) -> impl Iterator<Item = &DecodedHeaderField> {
        self.order.iter().map(|&i| &self.decoded[i])
    }
    pub fn completion(&self) -> Option<HeaderCompletion<'_>> {
        (self.phase == HeaderDecodePhase::Complete).then_some(HeaderCompletion { session: self })
    }
    pub async fn close(&mut self) -> Result<(), HeaderDecodeError> {
        self.phase = HeaderDecodePhase::Failed;
        if let Some(factory) = self.factory.take() {
            factory.close_if_last().await?;
        }
        Ok(())
    }
    pub async fn parse_headers(&mut self, lines: &[&str]) -> Result<(), HeaderDecodeError> {
        self.parse_headers_costed(lines, u64::MAX).await
    }

    pub(crate) fn last_raw_commit(&self) -> Option<HeaderRawCommit> {
        self.raw_commit
    }

    pub(crate) async fn parse_headers_costed(
        &mut self,
        lines: &[&str],
        raw_work_cap: u64,
    ) -> Result<(), HeaderDecodeError> {
        if !matches!(
            self.phase,
            HeaderDecodePhase::Ready | HeaderDecodePhase::Complete
        ) {
            return Err(HeaderDecodeError::InvalidState);
        }
        // Set before the first await. Dropping a pending future never restores
        // an earlier completion or permits a later parse to heal that state.
        self.phase = HeaderDecodePhase::Decoding;
        self.raw_commit = None;
        self.budget.start_parse(self.limits.parse_timeout);
        let result = match tokio::time::timeout(
            self.limits.parse_timeout,
            self.parse_inner(lines, raw_work_cap),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(HeaderDecodeError::CodecTimeout),
        };
        self.phase = if result.is_ok() {
            HeaderDecodePhase::Complete
        } else {
            HeaderDecodePhase::Failed
        };
        result
    }
    async fn parse_inner(
        &mut self,
        lines: &[&str],
        raw_work_cap: u64,
    ) -> Result<(), HeaderDecodeError> {
        self.budget.charge(0)?;
        let mut limits = self.limits.raw_headers;
        limits.work_units = limits
            .work_units
            .min(usize::try_from(raw_work_cap).unwrap_or(usize::MAX))
            .min(usize::try_from(self.budget.remaining()).unwrap_or(usize::MAX));
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(HeaderDecodeError::LimitExceeded)?;
        let cost = self
            .raw
            .parse_raw_costed(lines, limits)
            .map_err(|_| HeaderDecodeError::LimitExceeded)?;
        // Raw committed even if a deadline expires during that synchronous
        // operation. Its revision must advance before the next checkpoint.
        self.revision = revision;
        self.raw_commit = Some(HeaderRawCommit {
            revision,
            work_units: cost,
        });
        self.budget.charge(cost as u64)?;
        let factory = self
            .factory
            .as_ref()
            .ok_or(HeaderDecodeError::InvalidState)?
            .clone();
        let mut worker = factory.lease(self.limits.codec_timeout).await?;
        // The content-type context is the cumulative RAW join at this parse,
        // not a decoded value or the eventual final message's context.
        let content_type = self
            .raw
            .fields()
            .find(|f| f.name() == "content-type")
            .map(|f| f.values());
        let mut charset = None;
        for field in self.raw.fields() {
            let key = if let Some(&index) = self.index.get(field.name()) {
                index
            } else {
                self.budget.charge(
                    64 * (self.decoded.len() as u64 + 1) + 8 * field.name().len() as u64 + 32,
                )?;
                let index = self.decoded.len();
                let record = DecodedHeaderField {
                    name: field.name().to_owned(),
                    values: Vec::new(),
                    array_index: ecma_string::array_index(field.name()),
                };
                let key = record.order_key(index);
                let position = self
                    .order
                    .partition_point(|&i| self.decoded[i].order_key(i) < key);
                self.decoded.push(record);
                self.index.insert(field.name().to_owned(), index);
                self.order.insert(position, index);
                index
            };
            for value in field.values() {
                if self.values >= self.limits.max_decoded_values {
                    return Err(HeaderDecodeError::LimitExceeded);
                }
                let output = decode_value(
                    value,
                    content_type,
                    &mut charset,
                    &mut self.budget,
                    &mut worker,
                    self.limits.codec_timeout,
                )
                .await?;
                let new_units = self
                    .units
                    .checked_add(output.len())
                    .filter(|&n| n <= self.limits.max_decoded_units)
                    .ok_or(HeaderDecodeError::LimitExceeded)?;
                let output = HeaderText::from_decoder_units(output, self.limits.max_value_units)
                    .ok_or(HeaderDecodeError::LimitExceeded)?;
                self.decoded[key].values.push(output);
                self.values += 1;
                self.units = new_units;
            }
        }
        self.budget.charge(0)?;
        Ok(())
    }
}

fn append(
    output: &mut Vec<u16>,
    value: &[u16],
    budget: &mut DecodeBudget,
) -> Result<(), HeaderDecodeError> {
    budget.checked_value_len(output.len(), value.len())?;
    budget.charge(value.len() as u64 + 16)?;
    output.extend_from_slice(value);
    Ok(())
}

fn is_utf8(charset: &[u16]) -> bool {
    // Exact unanchored /UTF-?8/i, with ASCII pattern characters only.
    charset
        .windows(4)
        .any(|s| s[0] | 32 == 117 && s[1] | 32 == 116 && s[2] | 32 == 102 && s[3] == 56)
        || charset.windows(5).any(|s| {
            s[0] | 32 == 117 && s[1] | 32 == 116 && s[2] | 32 == 102 && s[3] == 45 && s[4] == 56
        })
}

async fn decode_value(
    raw: &str,
    content_type: Option<&[String]>,
    charset_cache: &mut Option<Option<Vec<u16>>>,
    budget: &mut DecodeBudget,
    worker: &mut codec::CodecLease<'_>,
    timeout: Duration,
) -> Result<Vec<u16>, HeaderDecodeError> {
    budget.charge(32 * raw.len() as u64 + 64)?;
    // Count the actual unfolded intermediate before allocating it. Raw storage
    // already has a separate budget; removed CRLF is not decoded value data.
    let mut count = 0;
    let mut scan = raw.encode_utf16().peekable();
    while let Some(unit) = scan.next() {
        if unit == 13 && scan.peek() == Some(&10) {
            scan.next();
        } else if unit != 10 {
            count = budget.checked_value_len(count, 1)?;
        }
    }
    let mut value = Vec::with_capacity(count);
    let mut input = raw.encode_utf16().peekable();
    while let Some(unit) = input.next() {
        if unit == 13 && input.peek() == Some(&10) {
            input.next();
        } else if unit != 10 {
            value.push(unit);
        }
    }
    let plan = rfc2231::plan(&value, budget)?;
    for parameter in plan.parameters {
        budget.codec(parameter.merged.len())?;
        let mut merged = worker
            .uri(&parameter.merged, timeout)
            .await?
            .unwrap_or(parameter.merged);
        budget.checked_value_len(0, merged.len())?;
        if !plan.charset.is_empty() {
            budget.codec(merged.len())?;
            let bytes = worker.utf8(&merged, timeout).await?;
            budget.codec(bytes.len() + plan.charset.len())?;
            merged = worker.charset(&bytes, &plan.charset, timeout).await?;
        }
        append(&mut value, &[32], budget)?;
        append(&mut value, &parameter.name, budget)?;
        append(&mut value, &[61, 34], budget)?;
        append(&mut value, &merged, budget)?;
        append(&mut value, &[34, 59], budget)?;
    }
    if value.iter().any(|&unit| unit > 127) {
        if charset_cache.is_none() {
            let values = content_type.unwrap_or(&[]);
            let bound = values
                .iter()
                .try_fold(0usize, |n, v| n.checked_add(v.len() + 1))
                .ok_or(HeaderDecodeError::LimitExceeded)?;
            budget.charge(8 * bound as u64 + 32)?;
            let context_units = values
                .iter()
                .enumerate()
                .try_fold(0usize, |n, (i, text)| {
                    n.checked_add(text.encode_utf16().count())?
                        .checked_add(usize::from(i != 0))
                })
                .filter(|&n| n <= rfc2231::MAX_CONTEXT_UNITS)
                .ok_or(HeaderDecodeError::LimitExceeded)?;
            let mut context = Vec::with_capacity(context_units);
            for (i, text) in values.iter().enumerate() {
                if i != 0 {
                    context.push(10);
                }
                context.extend(text.encode_utf16());
            }
            let selected =
                rfc2231::content_charset(&context, budget)?.map(|range| context[range].to_vec());
            *charset_cache = Some(selected);
        }
        if let Some(charset) = charset_cache
            .as_ref()
            .and_then(|c| c.as_deref())
            .filter(|c| !is_utf8(c))
        {
            budget.codec(value.len() + charset.len())?;
            let bytes: Vec<_> = value.iter().map(|&unit| unit as u8).collect();
            value = worker.charset(&bytes, charset, timeout).await?;
            budget.checked_value_len(0, value.len())?;
        }
    }
    budget.charge(value.len() as u64 + 16)?;
    if !value.windows(2).any(|s| s == [61, 63]) {
        return Ok(value);
    }
    let pieces = rfc2047::plan(&value, budget)?;
    let mut output = Vec::new();
    for piece in pieces {
        match piece {
            rfc2047::Piece::Literal(range) => append(&mut output, &value[range], budget)?,
            rfc2047::Piece::Word {
                charset,
                encoding,
                text,
            } => {
                let text = &value[text];
                budget.codec(text.len())?;
                let bytes = match encoding {
                    rfc2047::WordEncoding::B => worker.base64(text, timeout).await?,
                    rfc2047::WordEncoding::Q => {
                        let text: Vec<_> =
                            text.iter().map(|&u| if u == 95 { 32 } else { u }).collect();
                        worker.qp(&text, timeout).await?
                    }
                };
                let charset = &value[charset];
                let decoded = if is_utf8(charset) {
                    budget.charge(32 * bytes.len() as u64 + 32)?;
                    let decoded = decode_buffer(
                        &bytes,
                        BufferEncoding::Utf8,
                        InputLimits {
                            max_input_bytes: 1_048_576,
                            max_output_bytes: 8_388_608,
                            work_units: 64_000_000,
                        },
                    )
                    .map_err(|_| HeaderDecodeError::LimitExceeded)?;
                    budget.checked_value_len(0, decoded.as_str().encode_utf16().count())?;
                    decoded.as_str().encode_utf16().collect::<Vec<_>>()
                } else {
                    budget.codec(bytes.len() + charset.len())?;
                    worker.charset(&bytes, charset, timeout).await?
                };
                for part in decoded.split(|&u| u == 13 || u == 10) {
                    append(&mut output, part, budget)?;
                }
            }
        }
    }
    Ok(output)
}
