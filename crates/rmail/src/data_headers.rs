//! Bounded raw DATA/header collection adapted from Haraka 3.3.5 (MIT).
//! See LICENSES/haraka-MIT.txt. This is not a socket framer, full header
//! decoder, MIME/message stream, caller hook sequence or acceptance grant.
mod core;
mod decoded;
pub use decoded::{DataHeaderCompletion, DecodedDataError, DecodedDataHeaderCollector};

use crate::{
    raw_headers::{RawHeaderLimits, RawHeaders},
    smtp_input::BufferEncoding,
};
use core::{CollectorCore, ParseKind, Step};
use std::num::NonZeroU64;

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
    DecoderFailure,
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
    /// Declared Transaction.add_data observations, never a physical DATA entry.
    ReferenceReceiving,
    /// Reference end_data completed without inventing a wire Dot or 354.
    ReferenceFinished,
    Receiving,
    EndSeen,
    RawFinished,
    BareLfRejected,
    MimeLimitRejected,
    Incomplete,
    Decoding,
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

/// Raw projection only. Owns the one raw state alongside shared collection state.
/// No displaying/serialization traits or decoder/authorization completion token.
pub struct DataHeaderCollector {
    core: CollectorCore,
    raw: RawHeaders,
}

impl DataHeaderCollector {
    pub fn new(
        profile: DataCollectionProfile,
        limits: DataCollectorLimits,
    ) -> Result<Self, DataError> {
        Ok(Self {
            core: CollectorCore::new(profile, limits)?,
            raw: RawHeaders::new(),
        })
    }

    pub fn phase(&self) -> DataPhase {
        self.core.phase()
    }
    pub fn failure(&self) -> Option<DataError> {
        self.core.failure()
    }
    pub fn data_bytes(&self) -> u64 {
        self.core.data_bytes()
    }
    pub fn data_counter_coverage(&self) -> DataCounterCoverage {
        self.core.data_counter_coverage()
    }
    pub fn observed_lines(&self) -> u64 {
        self.core.observed_lines()
    }
    pub fn input_bytes(&self) -> u64 {
        self.core.input_bytes()
    }
    pub fn header_lines(&self) -> &[String] {
        self.core.header_lines()
    }
    pub fn raw_headers(&self) -> &RawHeaders {
        &self.raw
    }
    pub fn header_position(&self) -> usize {
        self.core.header_position()
    }
    pub fn separator_found(&self) -> bool {
        self.core.separator_found()
    }
    pub fn recovery_applied(&self) -> bool {
        self.core.recovery_applied()
    }
    pub fn reclassified_body_lines(&self) -> &[String] {
        self.core.reclassified_body_lines()
    }
    pub fn header_drops(&self) -> u64 {
        self.core.header_drops()
    }
    pub fn size_drops(&self) -> u64 {
        self.core.size_drops()
    }
    pub fn seed_header_drops(&self) -> u64 {
        self.core.seed_header_drops()
    }
    pub fn seed_size_drops(&self) -> u64 {
        self.core.seed_size_drops()
    }
    pub fn raw_parse_count(&self) -> u64 {
        self.core.raw_parse_count()
    }
    pub fn remaining_work(&self) -> u64 {
        self.core.remaining_work()
    }
    pub fn capture_capacity_reached(&self) -> bool {
        self.core.capture_capacity_reached()
    }
    /// Conditions sampled at Dot, not executed data_done hooks or responses.
    pub fn end_oversize(&self) -> Option<bool> {
        self.core.end_oversize()
    }
    pub fn end_header_warning_condition(&self) -> Option<bool> {
        self.core.end_header_warning_condition()
    }
    pub fn end_received_count(&self) -> Option<usize> {
        self.core.end_received_count()
    }

    /// Server-generated string channel, before the successful 354 boundary.
    pub fn seed_received_string(
        &mut self,
        text: &str,
        mime_count: u64,
    ) -> Result<LineDisposition, DataError> {
        let step = self.core.seed(text, mime_count)?;
        self.apply_step(step)
    }
    pub fn reset_counter_after_354(&mut self) -> Result<(), DataError> {
        self.core.reset_counter_after_354()
    }
    /// One physical wire line including LF; this does not own a message stream.
    pub fn observe_framed_line(
        &mut self,
        line: &[u8],
        mime_count: u64,
    ) -> Result<LineDisposition, DataError> {
        let step = self.core.observe(line, mime_count, &self.raw)?;
        self.apply_step(step)
    }
    /// Raw end_data projection only, after Dot and assumed caller gates.
    /// Does not run decoder/MIME/stream/hooks or certify canonical input.
    pub fn finish_reference_headers(&mut self) -> Result<(), DataError> {
        match self.core.finish()? {
            Some(kind) => self.project_headers(kind),
            None => {
                self.core.finish_no_parse();
                Ok(())
            }
        }
    }
    pub fn abort(&mut self) {
        self.core.abort();
    }
    fn apply_step(&mut self, step: Step) -> Result<LineDisposition, DataError> {
        match step {
            Step::Done(disposition) => Ok(disposition),
            Step::Parse(kind) => {
                self.project_headers(kind)?;
                Ok(LineDisposition::Separator)
            }
        }
    }
    fn project_headers(&mut self, kind: ParseKind) -> Result<(), DataError> {
        let limits = self.core.prepare_parse()?;
        let result = {
            let lines: Vec<_> = self.core.header_lines.iter().map(String::as_str).collect();
            self.raw.parse_raw_costed(&lines, limits)
        };
        match result {
            Ok(cost) => {
                self.core.record_raw_commit(cost)?;
                self.core.complete_parse(kind, self.raw.header_list().len());
                Ok(())
            }
            Err(_) => Err(self.core.poison(DataError::LimitExceeded)),
        }
    }
}
