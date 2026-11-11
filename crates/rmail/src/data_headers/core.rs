//! Shared DATA collection state adapted from Haraka 3.3.5 (MIT).
//! See LICENSES/haraka-MIT.txt. Owns no raw or decoded header projection.
use super::{
    DataCollectionProfile, DataCollectorLimits, DataCounterCoverage, DataError, DataPhase,
    LineDisposition, MAX_SAFE_INTEGER,
};
use crate::{
    ecma_string,
    raw_headers::{self, RawHeaderLimits, RawHeaders},
    smtp_input::{BufferEncoding, InputLimits, decode_buffer},
};
use std::borrow::Cow;

#[derive(Clone, Copy)]
pub(super) enum ParseKind {
    Separator,
    Recovery,
}

#[derive(Clone, Copy)]
pub(super) enum Step {
    Done(LineDisposition),
    Parse(ParseKind),
}

pub(super) struct CollectorCore {
    pub(super) profile: DataCollectionProfile,
    pub(super) limits: DataCollectorLimits,
    pub(super) phase: DataPhase,
    pub(super) failure: Option<DataError>,
    pub(super) data_bytes: u64,
    pub(super) data_counter_coverage: DataCounterCoverage,
    pub(super) observed_lines: u64,
    pub(super) input_bytes: u64,
    pub(super) capture_bytes: usize,
    pub(super) header_lines: Vec<String>,
    pub(super) body_lines: Vec<String>,
    pub(super) header_position: usize,
    pub(super) separator_found: bool,
    pub(super) recovery_applied: bool,
    pub(super) header_drops: u64,
    pub(super) size_drops: u64,
    pub(super) seed_header_drops: u64,
    pub(super) seed_size_drops: u64,
    pub(super) raw_parse_count: u64,
    pub(super) remaining_work: u64,
    pub(super) end: Option<EndConditions>,
    pub(super) capture_generation: u64,
}

pub(super) struct EndConditions {
    pub(super) oversize: bool,
    pub(super) header_warning: bool,
    pub(super) received: usize,
}

impl CollectorCore {
    pub(super) fn new(
        profile: DataCollectionProfile,
        limits: DataCollectorLimits,
    ) -> Result<Self, DataError> {
        validate_profile(profile)?;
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
            capture_generation: 0,
        })
    }

    pub(super) fn phase(&self) -> DataPhase {
        self.phase
    }
    pub(super) fn failure(&self) -> Option<DataError> {
        self.failure
    }
    pub(super) fn data_bytes(&self) -> u64 {
        self.data_bytes
    }
    pub(super) fn data_counter_coverage(&self) -> DataCounterCoverage {
        self.data_counter_coverage
    }
    pub(super) fn observed_lines(&self) -> u64 {
        self.observed_lines
    }
    pub(super) fn input_bytes(&self) -> u64 {
        self.input_bytes
    }
    pub(super) fn header_lines(&self) -> &[String] {
        &self.header_lines
    }
    pub(super) fn header_position(&self) -> usize {
        self.header_position
    }
    pub(super) fn separator_found(&self) -> bool {
        self.separator_found
    }
    pub(super) fn recovery_applied(&self) -> bool {
        self.recovery_applied
    }
    pub(super) fn reclassified_body_lines(&self) -> &[String] {
        &self.body_lines
    }
    pub(super) fn header_drops(&self) -> u64 {
        self.header_drops
    }
    pub(super) fn size_drops(&self) -> u64 {
        self.size_drops
    }
    pub(super) fn seed_header_drops(&self) -> u64 {
        self.seed_header_drops
    }
    pub(super) fn seed_size_drops(&self) -> u64 {
        self.seed_size_drops
    }
    pub(super) fn raw_parse_count(&self) -> u64 {
        self.raw_parse_count
    }
    pub(super) fn remaining_work(&self) -> u64 {
        self.remaining_work
    }
    pub(super) fn capture_capacity_reached(&self) -> bool {
        self.header_lines.len() as u64 >= self.capture_limit()
    }
    /// Conditions sampled at Dot, not executed data_done hooks or responses.
    pub(super) fn end_oversize(&self) -> Option<bool> {
        self.end.as_ref().map(|e| e.oversize)
    }
    pub(super) fn end_header_warning_condition(&self) -> Option<bool> {
        self.end.as_ref().map(|e| e.header_warning)
    }
    pub(super) fn end_received_count(&self) -> Option<usize> {
        self.end.as_ref().map(|e| e.received)
    }

    /// Server-generated string channel. Its UTF16 length is counted before
    /// Buffer.from; numeric Connection byte-index gates do not apply to strings.
    pub(super) fn seed(&mut self, text: &str, mime_count: u64) -> Result<Step, DataError> {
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
            return Ok(Step::Done(drop));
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
    pub(super) fn reset_counter_after_354(&mut self) -> Result<(), DataError> {
        self.require(DataPhase::Before354)?;
        self.data_bytes = 0;
        self.phase = DataPhase::Receiving;
        Ok(())
    }

    /// Input must be one already-framed physical line, including final LF.
    /// A header-limit drop still requires forwarding the ORIGINAL line to the
    /// separate message stream; this component neither stores nor emits it.
    pub(super) fn observe(
        &mut self,
        line: &[u8],
        mime_count: u64,
        raw: &RawHeaders,
    ) -> Result<Step, DataError> {
        self.require(DataPhase::Receiving)?;
        self.count_input(line.len() as u64, line.len(), mime_count)?;
        if line.last() != Some(&b'\n') || line[..line.len() - 1].contains(&b'\n') {
            return Err(self.poison(DataError::InvalidFrame));
        }
        if line == b".\r\n" {
            let field_count = raw.fields().len();
            self.charge(8 * field_count as u64 + 32)?;
            self.end = Some(EndConditions {
                oversize: self.oversize(),
                header_warning: self
                    .profile
                    .source_max_header_lines
                    .is_some_and(|limit| self.header_lines.len() as u64 >= limit),
                received: raw
                    .fields()
                    .find(|field| field.name() == "received")
                    .map_or(0, |field| field.values().len()),
            });
            self.phase = DataPhase::EndSeen;
            return Ok(Step::Done(LineDisposition::EndSeen));
        }
        if line.len() < 2 || line[line.len() - 2] != b'\r' {
            self.phase = DataPhase::BareLfRejected;
            return Ok(Step::Done(LineDisposition::BareLfRejected));
        }
        if let Some(drop) = self.source_size_or_mime(mime_count, false) {
            return Ok(Step::Done(drop));
        }
        self.add_buffer(line, false)
    }

    /// Prepare the exact source end_data recovery before raw/decoder work.
    pub(super) fn finish(&mut self) -> Result<Option<ParseKind>, DataError> {
        self.require(DataPhase::EndSeen)?;
        if self.end_oversize() != Some(false) {
            return Err(DataError::InvalidState);
        }
        self.finish_recovery()
    }

    pub(super) fn observe_reference(&mut self, line: &[u8]) -> Result<Step, DataError> {
        if !matches!(
            self.phase,
            DataPhase::Before354 | DataPhase::ReferenceReceiving
        ) {
            return Err(DataError::InvalidState);
        }
        self.phase = DataPhase::ReferenceReceiving;
        // No Connection byte-count or framing/MIME/size gate is fabricated.
        // Actual resource observations still accumulate under the same limits.
        self.data_counter_coverage = DataCounterCoverage::PrefixOnly;
        self.count_input(0, line.len(), 0)?;
        self.add_buffer(line, false)
    }

    pub(super) fn finish_reference(&mut self) -> Result<Option<ParseKind>, DataError> {
        if self.phase == DataPhase::Before354 {
            self.phase = DataPhase::ReferenceReceiving;
        }
        self.require(DataPhase::ReferenceReceiving)?;
        self.data_counter_coverage = DataCounterCoverage::PrefixOnly;
        self.finish_recovery()
    }

    fn finish_recovery(&mut self) -> Result<Option<ParseKind>, DataError> {
        if !self.separator_found && !self.header_lines.is_empty() {
            self.charge(8 * self.capture_bytes as u64 + 32 * self.header_lines.len() as u64 + 32)?;
            // Preserve the source's first-invalid-at-zero splice(index + 1).
            let mut split = 1;
            for (index, line) in self.header_lines.iter().enumerate() {
                if !header_like(line) {
                    break;
                }
                split = index + 1;
            }
            if split < self.header_lines.len() {
                self.capture_generation += 1;
            }
            self.body_lines = self.header_lines.split_off(split);
            // capture_bytes still counts both owned vectors after the move.
            return Ok(Some(ParseKind::Recovery));
        }
        Ok(None)
    }

    pub(super) fn finish_no_parse(&mut self) {
        self.phase = if self.phase == DataPhase::ReferenceReceiving {
            DataPhase::ReferenceFinished
        } else {
            DataPhase::RawFinished
        };
    }

    pub(super) fn abort(&mut self) {
        if matches!(
            self.phase,
            DataPhase::Before354 | DataPhase::Receiving | DataPhase::EndSeen
        ) {
            self.poison(DataError::Aborted);
        }
    }

    pub(super) fn require(&self, phase: DataPhase) -> Result<(), DataError> {
        if self.phase == phase {
            Ok(())
        } else {
            Err(DataError::InvalidState)
        }
    }

    pub(super) fn capture_limit(&self) -> u64 {
        self.profile
            .source_max_header_lines
            .filter(|&n| n != 0)
            .unwrap_or(1_000)
    }

    pub(super) fn oversize(&self) -> bool {
        self.profile
            .max_message_bytes
            .is_some_and(|limit| self.data_bytes > limit.get())
    }

    pub(super) fn poison(&mut self, error: DataError) -> DataError {
        self.phase = DataPhase::Incomplete;
        self.failure = Some(error);
        self.remaining_work = 0;
        error
    }

    pub(super) fn reject_unscanned_seed(&mut self, bytes: usize) -> DataError {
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

    pub(super) fn charge(&mut self, cost: u64) -> Result<(), DataError> {
        if cost > self.remaining_work {
            return Err(self.poison(DataError::LimitExceeded));
        }
        self.remaining_work -= cost;
        Ok(())
    }

    pub(super) fn count_input(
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

    pub(super) fn source_size_or_mime(
        &mut self,
        mime_count: u64,
        seed: bool,
    ) -> Option<LineDisposition> {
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

    pub(super) fn add_buffer(&mut self, bytes: &[u8], seed: bool) -> Result<Step, DataError> {
        if self.header_position != 0 {
            return Ok(Step::Done(LineDisposition::Body));
        }
        if bytes.starts_with(b"\n") || bytes.starts_with(b"\r\n") {
            return Ok(Step::Parse(ParseKind::Separator));
        }
        if self.header_lines.len() as u64 >= self.capture_limit() {
            self.header_drops += 1;
            self.seed_header_drops += u64::from(seed);
            return Ok(Step::Done(LineDisposition::HeaderDropped));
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
        self.capture_generation += 1;
        Ok(Step::Done(LineDisposition::CapturedHeader))
    }

    /// Reserve pointer-vector work before the raw owner allocates that vector.
    pub(super) fn prepare_parse(&mut self) -> Result<RawHeaderLimits, DataError> {
        self.charge(8 * self.header_lines.len() as u64 + 32)?;
        let allowed = self
            .remaining_work
            .min(self.limits.raw_headers.work_units as u64) as usize;
        if allowed == 0 {
            return Err(self.poison(DataError::LimitExceeded));
        }
        Ok(RawHeaderLimits {
            work_units: allowed,
            ..self.limits.raw_headers
        })
    }

    pub(super) fn record_raw_commit(&mut self, cost: usize) -> Result<(), DataError> {
        self.charge(cost as u64)?;
        self.raw_parse_count += 1;
        Ok(())
    }

    pub(super) fn complete_parse(&mut self, kind: ParseKind, raw_list_len: usize) {
        self.header_position = raw_list_len;
        self.separator_found = true;
        if matches!(kind, ParseKind::Recovery) {
            self.recovery_applied = true;
            self.finish_no_parse();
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

pub(super) fn validate_limits(limits: DataCollectorLimits) -> Result<(), DataError> {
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

pub(super) fn validate_profile(profile: DataCollectionProfile) -> Result<(), DataError> {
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
    Ok(())
}
