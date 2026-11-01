//! Bounded raw DATA/header collection adapted from Haraka 3.3.5 (MIT).
//! See LICENSES/haraka-MIT.txt. This is not a socket framer, full header
//! decoder, MIME/message stream, caller hook sequence or acceptance grant.
use crate::{
    ecma_string,
    raw_headers::{self, RawHeaderLimits, RawHeaders},
    smtp_input::{BufferEncoding, InputLimits, decode_buffer},
};
use std::{borrow::Cow, num::NonZeroU64};

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Known source settings, not guesses for unknown configuration.
#[derive(Debug, Clone, Copy)]
pub struct DataCollectionProfile {
    pub transaction_encoding: BufferEncoding,
    /// None means confirmed JS undefined. Both None and Some(0) collect 1000,
    /// but their source warning comparisons differ.
    pub source_max_header_lines: Option<u64>,
    pub max_message_bytes: Option<NonZeroU64>,
    pub max_mime_parts: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct DataCollectorLimits {
    pub max_line_bytes: usize,
    pub max_observed_lines: u64,
    pub max_input_bytes: u64,
    pub max_capture_lines: usize,
    pub max_capture_bytes: usize,
    pub work_units: u64,
    pub raw_headers: RawHeaderLimits,
}

impl Default for DataCollectorLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: 65_536,
            max_observed_lines: 1_048_576,
            max_input_bytes: 1_073_741_824,
            max_capture_lines: 4_096,
            max_capture_bytes: 262_144,
            work_units: 268_435_456,
            raw_headers: RawHeaderLimits::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataError {
    InvalidProfile,
    InvalidLimits,
    InvalidState,
    InvalidFrame,
    InvalidInput,
    LimitExceeded,
    Aborted,
}

impl std::fmt::Display for DataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DATA header collection: {self:?}")
    }
}
impl std::error::Error for DataError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataPhase {
    Before354,
    Receiving,
    EndSeen,
    RawFinished,
    BareLfRejected,
    MimeLimitRejected,
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineDisposition {
    CapturedHeader,
    HeaderDropped,
    Separator,
    Body,
    SizeDropped,
    EndSeen,
    BareLfRejected,
    MimeLimitRejected,
}

/// Coverage of data_bytes only, never decoder or message completeness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataCounterCoverage {
    Exact,
    /// A seed was rejected before its bounded UTF16 scan; data_bytes is the
    /// last exact prefix, while O(1) input-byte/observation counts are retained.
    PrefixOnly,
}

/// Raw projection only. Contains potentially private header data, with no
/// displaying/serialization traits or decoder/authorization completion token.
pub struct DataHeaderCollector {
    profile: DataCollectionProfile,
    limits: DataCollectorLimits,
    phase: DataPhase,
    failure: Option<DataError>,
    data_bytes: u64,
    data_counter_coverage: DataCounterCoverage,
    observed_lines: u64,
    input_bytes: u64,
    capture_bytes: usize,
    header_lines: Vec<String>,
    body_lines: Vec<String>,
    raw: RawHeaders,
    header_position: usize,
    separator_found: bool,
    recovery_applied: bool,
    header_drops: u64,
    size_drops: u64,
    seed_header_drops: u64,
    seed_size_drops: u64,
    raw_parse_count: u64,
    remaining_work: u64,
    end: Option<EndConditions>,
}

struct EndConditions {
    oversize: bool,
    header_warning: bool,
    received: usize,
}

impl DataHeaderCollector {
    pub fn new(
        profile: DataCollectionProfile,
        limits: DataCollectorLimits,
    ) -> Result<Self, DataError> {
        if profile
            .source_max_header_lines
            .is_some_and(|n| n > MAX_SAFE_INTEGER)
            || profile
                .max_message_bytes
                .is_some_and(|n| n.get() > MAX_SAFE_INTEGER)
            || profile.max_mime_parts > MAX_SAFE_INTEGER
        {
            return Err(DataError::InvalidProfile);
        }
        validate_limits(limits)?;
        Ok(Self {
            profile,
            limits,
            phase: DataPhase::Before354,
            failure: None,
            data_bytes: 0,
            data_counter_coverage: DataCounterCoverage::Exact,
            observed_lines: 0,
            input_bytes: 0,
            capture_bytes: 0,
            header_lines: Vec::new(),
            body_lines: Vec::new(),
            raw: RawHeaders::new(),
            header_position: 0,
            separator_found: false,
            recovery_applied: false,
            header_drops: 0,
            size_drops: 0,
            seed_header_drops: 0,
            seed_size_drops: 0,
            raw_parse_count: 0,
            remaining_work: limits.work_units,
            end: None,
        })
    }

    pub fn phase(&self) -> DataPhase {
        self.phase
    }
    pub fn failure(&self) -> Option<DataError> {
        self.failure
    }
    pub fn data_bytes(&self) -> u64 {
        self.data_bytes
    }
    pub fn data_counter_coverage(&self) -> DataCounterCoverage {
        self.data_counter_coverage
    }
    pub fn observed_lines(&self) -> u64 {
        self.observed_lines
    }
    pub fn input_bytes(&self) -> u64 {
        self.input_bytes
    }
    pub fn header_lines(&self) -> &[String] {
        &self.header_lines
    }
    pub fn raw_headers(&self) -> &RawHeaders {
        &self.raw
    }
    pub fn header_position(&self) -> usize {
        self.header_position
    }
    pub fn separator_found(&self) -> bool {
        self.separator_found
    }
    pub fn recovery_applied(&self) -> bool {
        self.recovery_applied
    }
    pub fn reclassified_body_lines(&self) -> &[String] {
        &self.body_lines
    }
    pub fn header_drops(&self) -> u64 {
        self.header_drops
    }
    pub fn size_drops(&self) -> u64 {
        self.size_drops
    }
    pub fn seed_header_drops(&self) -> u64 {
        self.seed_header_drops
    }
    pub fn seed_size_drops(&self) -> u64 {
        self.seed_size_drops
    }
    pub fn raw_parse_count(&self) -> u64 {
        self.raw_parse_count
    }
    pub fn remaining_work(&self) -> u64 {
        self.remaining_work
    }
    pub fn capture_capacity_reached(&self) -> bool {
        self.header_lines.len() as u64 >= self.capture_limit()
    }
    /// Conditions sampled at Dot, not executed data_done hooks or responses.
    pub fn end_oversize(&self) -> Option<bool> {
        self.end.as_ref().map(|e| e.oversize)
    }
    pub fn end_header_warning_condition(&self) -> Option<bool> {
        self.end.as_ref().map(|e| e.header_warning)
    }
    pub fn end_received_count(&self) -> Option<usize> {
        self.end.as_ref().map(|e| e.received)
    }

    /// Server-generated string channel. Its UTF16 length is counted before
    /// Buffer.from; numeric Connection byte-index gates do not apply to strings.
    pub fn seed_received_string(
        &mut self,
        text: &str,
        mime_count: u64,
    ) -> Result<LineDisposition, DataError> {
        self.require(DataPhase::Before354)?;
        // Rust UTF8 strings do not cache JS UTF16 length. Bound and reserve
        // that traversal before it runs; never substitute byte length for it.
        if text.len() > 1_048_576 {
            return Err(self.reject_unscanned_seed(text.len()));
        }
        let scan_work = text.len() as u64 + 32;
        if scan_work > self.remaining_work {
            return Err(self.reject_unscanned_seed(text.len()));
        }
        self.charge(scan_work)?;
        let units = text.encode_utf16().count();
        self.count_input(units as u64, text.len(), mime_count)?;
        if let Some(drop) = self.source_size_or_mime(mime_count, true) {
            return Ok(drop);
        }
        self.charge(8 * text.len() as u64 + 32)?;
        let encoded: Cow<'_, [u8]> = match self.profile.transaction_encoding {
            BufferEncoding::Utf8 => Cow::Borrowed(text.as_bytes()),
            BufferEncoding::Latin1 => {
                let mut bytes = Vec::with_capacity(units);
                bytes.extend(text.encode_utf16().map(|unit| unit as u8));
                Cow::Owned(bytes)
            }
        };
        self.add_buffer(&encoded, true)
    }

    /// Successful 354 boundary; earlier source-size loss stays visible in
    /// diagnostics, but its old data_bytes value does not latch oversize.
    pub fn reset_counter_after_354(&mut self) -> Result<(), DataError> {
        self.require(DataPhase::Before354)?;
        self.data_bytes = 0;
        self.phase = DataPhase::Receiving;
        Ok(())
    }

    /// Input must be one already-framed physical line, including final LF.
    /// A header-limit drop still requires forwarding the ORIGINAL line to the
    /// separate message stream; this component neither stores nor emits it.
    pub fn observe_framed_line(
        &mut self,
        line: &[u8],
        mime_count: u64,
    ) -> Result<LineDisposition, DataError> {
        self.require(DataPhase::Receiving)?;
        self.count_input(line.len() as u64, line.len(), mime_count)?;
        if line.last() != Some(&b'\n') || line[..line.len() - 1].contains(&b'\n') {
            return Err(self.poison(DataError::InvalidFrame));
        }
        if line == b".\r\n" {
            let field_count = self.raw.fields().len();
            self.charge(8 * field_count as u64 + 32)?;
            self.end = Some(EndConditions {
                oversize: self.oversize(),
                header_warning: self
                    .profile
                    .source_max_header_lines
                    .is_some_and(|limit| self.header_lines.len() as u64 >= limit),
                received: self
                    .raw
                    .fields()
                    .find(|field| field.name() == "received")
                    .map_or(0, |field| field.values().len()),
            });
            self.phase = DataPhase::EndSeen;
            return Ok(LineDisposition::EndSeen);
        }
        if line.len() < 2 || line[line.len() - 2] != b'\r' {
            self.phase = DataPhase::BareLfRejected;
            return Ok(LineDisposition::BareLfRejected);
        }
        if let Some(drop) = self.source_size_or_mime(mime_count, false) {
            return Ok(drop);
        }
        self.add_buffer(line, false)
    }

    /// Raw end_data projection only, after Dot and assumed caller gates.
    /// Does not run decoder/MIME/stream/hooks or certify canonical input.
    pub fn finish_reference_headers(&mut self) -> Result<(), DataError> {
        self.require(DataPhase::EndSeen)?;
        if self.end_oversize() != Some(false) {
            return Err(DataError::InvalidState);
        }
        if !self.separator_found && !self.header_lines.is_empty() {
            self.charge(8 * self.capture_bytes as u64 + 32 * self.header_lines.len() as u64 + 32)?;
            // Source starts at zero and splices(index + 1), retaining the first
            // invalid line when the first test fails. Do not change to zero.
            let mut split = 1;
            for (index, line) in self.header_lines.iter().enumerate() {
                if !header_like(line) {
                    break;
                }
                split = index + 1;
            }
            self.body_lines = self.header_lines.split_off(split);
            // capture_bytes still counts BOTH owned vectors after the move.
            self.project_headers()?;
            self.header_position = self.raw.header_list().len();
            self.separator_found = true;
            self.recovery_applied = true;
        }
        self.phase = DataPhase::RawFinished;
        Ok(())
    }

    pub fn abort(&mut self) {
        if matches!(
            self.phase,
            DataPhase::Before354 | DataPhase::Receiving | DataPhase::EndSeen
        ) {
            self.poison(DataError::Aborted);
        }
    }

    fn require(&self, phase: DataPhase) -> Result<(), DataError> {
        if self.phase == phase {
            Ok(())
        } else {
            Err(DataError::InvalidState)
        }
    }

    fn capture_limit(&self) -> u64 {
        self.profile
            .source_max_header_lines
            .filter(|&n| n != 0)
            .unwrap_or(1_000)
    }

    fn oversize(&self) -> bool {
        self.profile
            .max_message_bytes
            .is_some_and(|limit| self.data_bytes > limit.get())
    }

    fn poison(&mut self, error: DataError) -> DataError {
        self.phase = DataPhase::Incomplete;
        self.failure = Some(error);
        self.remaining_work = 0;
        error
    }

    fn reject_unscanned_seed(&mut self, bytes: usize) -> DataError {
        self.data_counter_coverage = DataCounterCoverage::PrefixOnly;
        if let (Some(total), Some(lines)) = (
            self.input_bytes.checked_add(bytes as u64),
            self.observed_lines.checked_add(1),
        ) {
            self.input_bytes = total;
            self.observed_lines = lines;
        }
        self.poison(DataError::LimitExceeded)
    }

    fn charge(&mut self, cost: u64) -> Result<(), DataError> {
        if cost > self.remaining_work {
            return Err(self.poison(DataError::LimitExceeded));
        }
        self.remaining_work -= cost;
        Ok(())
    }

    fn count_input(
        &mut self,
        source_units: u64,
        input_bytes: usize,
        mime_count: u64,
    ) -> Result<(), DataError> {
        let Some(bytes) = self.data_bytes.checked_add(source_units) else {
            return Err(self.poison(DataError::LimitExceeded));
        };
        let Some(total) = self.input_bytes.checked_add(input_bytes as u64) else {
            return Err(self.poison(DataError::LimitExceeded));
        };
        let Some(lines) = self.observed_lines.checked_add(1) else {
            return Err(self.poison(DataError::LimitExceeded));
        };
        self.data_bytes = bytes;
        self.input_bytes = total;
        self.observed_lines = lines;
        if input_bytes > self.limits.max_line_bytes
            || lines > self.limits.max_observed_lines
            || total > self.limits.max_input_bytes
            || bytes > MAX_SAFE_INTEGER
        {
            return Err(self.poison(DataError::LimitExceeded));
        }
        self.charge(input_bytes as u64 + 32)?;
        if mime_count > MAX_SAFE_INTEGER {
            return Err(self.poison(DataError::InvalidInput));
        }
        Ok(())
    }

    fn source_size_or_mime(&mut self, mime_count: u64, seed: bool) -> Option<LineDisposition> {
        if self.oversize() {
            self.size_drops += 1;
            self.seed_size_drops += u64::from(seed);
            Some(LineDisposition::SizeDropped)
        } else if mime_count >= self.profile.max_mime_parts {
            self.phase = DataPhase::MimeLimitRejected;
            Some(LineDisposition::MimeLimitRejected)
        } else {
            None
        }
    }

    fn add_buffer(&mut self, bytes: &[u8], seed: bool) -> Result<LineDisposition, DataError> {
        if self.header_position != 0 {
            return Ok(LineDisposition::Body);
        }
        if bytes.starts_with(b"\n") || bytes.starts_with(b"\r\n") {
            self.project_headers()?;
            self.header_position = self.raw.header_list().len();
            self.separator_found = true;
            return Ok(LineDisposition::Separator);
        }
        if self.header_lines.len() as u64 >= self.capture_limit() {
            self.header_drops += 1;
            self.seed_header_drops += u64::from(seed);
            return Ok(LineDisposition::HeaderDropped);
        }
        if self.header_lines.len() >= self.limits.max_capture_lines {
            return Err(self.poison(DataError::LimitExceeded));
        }
        let bytes = bytes.strip_prefix(b".").unwrap_or(bytes);
        self.charge(32 * bytes.len() as u64 + 32)?;
        let remaining = self.limits.max_capture_bytes - self.capture_bytes;
        // Final CRLF normalization removes one stored byte; allow that byte
        // during the decoder's initial exact preallocation, never truncating.
        let bound = remaining.saturating_add(1).clamp(1, 8_388_608);
        let decoded = decode_buffer(
            bytes,
            self.profile.transaction_encoding,
            InputLimits {
                max_input_bytes: self.limits.max_line_bytes,
                max_output_bytes: bound,
                work_units: 64_000_000,
            },
        );
        let mut text = match decoded {
            Ok(decoded) => decoded.into_string(),
            Err(_) => return Err(self.poison(DataError::LimitExceeded)),
        };
        if text.ends_with("\r\n") {
            text.pop();
            text.pop();
            text.push('\n');
        }
        if text.len() > remaining {
            return Err(self.poison(DataError::LimitExceeded));
        }
        self.capture_bytes += text.len();
        self.header_lines.push(text);
        Ok(LineDisposition::CapturedHeader)
    }

    fn project_headers(&mut self) -> Result<(), DataError> {
        self.charge(8 * self.header_lines.len() as u64 + 32)?;
        let allowed = self
            .remaining_work
            .min(self.limits.raw_headers.work_units as u64) as usize;
        if allowed == 0 {
            return Err(self.poison(DataError::LimitExceeded));
        }
        let result = {
            let lines: Vec<_> = self.header_lines.iter().map(String::as_str).collect();
            self.raw.parse_raw_costed(
                &lines,
                RawHeaderLimits {
                    work_units: allowed,
                    ..self.limits.raw_headers
                },
            )
        };
        match result {
            Ok(cost) => {
                self.remaining_work -= cost as u64;
                self.raw_parse_count += 1;
                Ok(())
            }
            Err(_) => Err(self.poison(DataError::LimitExceeded)),
        }
    }
}

fn header_like(line: &str) -> bool {
    if line.starts_with([' ', '\t']) {
        return true;
    }
    line.split_once(':')
        .is_some_and(|(name, _)| !name.chars().any(|c| ecma_string::is_whitespace(c as u32)))
}

fn validate_limits(limits: DataCollectorLimits) -> Result<(), DataError> {
    if limits.max_line_bytes == 0
        || limits.max_line_bytes > 1_048_576
        || limits.max_observed_lines == 0
        || limits.max_observed_lines > 16_777_216
        || limits.max_input_bytes == 0
        || limits.max_input_bytes > MAX_SAFE_INTEGER
        || limits.max_capture_lines == 0
        || limits.max_capture_lines > 65_536
        || limits.max_capture_bytes == 0
        || limits.max_capture_bytes > 8_388_608
        || limits.work_units == 0
        || limits.work_units > 68_719_476_736
        || raw_headers::validate(limits.raw_headers).is_err()
    {
        return Err(DataError::InvalidLimits);
    }
    Ok(())
}
