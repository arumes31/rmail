//! Concrete asynchronous header decoding at the source DATA parse milestones.
//! This owns no message stream, MIME processor, SMTP reply or queue grant.
use super::{
    DataCollectionProfile, DataCollectorLimits, DataCounterCoverage, DataError, DataPhase,
    LineDisposition,
    core::{CollectorCore, ParseKind, Step},
};
use crate::{
    header_decode::{
        DecodedHeaderField, HeaderCompletion, HeaderDecodeError, HeaderDecodeFactory,
        HeaderDecodeLimits, HeaderDecodeSession, HeaderMutationOutcome, HeaderPlacement,
    },
    raw_headers::{RawHeaderLimits, RawHeaders},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedDataError {
    Collection(DataError),
    Decoder(HeaderDecodeError),
}
impl std::fmt::Display for DecodedDataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DATA header decoding: {self:?}")
    }
}
impl std::error::Error for DecodedDataError {}
impl From<DataError> for DecodedDataError {
    fn from(error: DataError) -> Self {
        Self::Collection(error)
    }
}
impl From<HeaderDecodeError> for DecodedDataError {
    fn from(error: HeaderDecodeError) -> Self {
        Self::Decoder(error)
    }
}

pub struct DecodedDataHeaderCollector {
    core: CollectorCore,
    session: HeaderDecodeSession,
    parsed_generation: Option<u64>,
    completed_decodes: u64,
}

/// Current captured HEADER decoding only. Source body/protocol rejections,
/// truncation metadata and DATA finalization require separate caller gates.
pub struct DataHeaderCompletion<'a> {
    header: HeaderCompletion<'a>,
}
impl DataHeaderCompletion<'_> {
    pub fn revision(&self) -> u64 {
        self.header.revision()
    }
    pub fn profile_epoch(&self) -> &str {
        self.header.profile_epoch()
    }
}

impl DecodedDataHeaderCollector {
    /// Both limit sets must independently validate. Effective raw limits are
    /// their componentwise intersection; neither owner's budget can be raised.
    pub async fn new(
        factory: &HeaderDecodeFactory,
        profile: DataCollectionProfile,
        collection_limits: DataCollectorLimits,
        mut decode_limits: HeaderDecodeLimits,
    ) -> Result<Self, DecodedDataError> {
        let core = CollectorCore::new(profile, collection_limits)?;
        decode_limits.validate()?;
        decode_limits.raw_headers =
            intersect_raw(collection_limits.raw_headers, decode_limits.raw_headers);
        let session = factory.session(decode_limits).await?;
        Ok(Self {
            core,
            session,
            parsed_generation: None,
            completed_decodes: 0,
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
        self.session.raw_headers()
    }
    pub fn decoded_fields(&self) -> impl Iterator<Item = &DecodedHeaderField> {
        self.session.decoded_fields()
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
    pub fn end_oversize(&self) -> Option<bool> {
        self.core.end_oversize()
    }
    pub fn end_header_warning_condition(&self) -> Option<bool> {
        self.core.end_header_warning_condition()
    }
    pub fn end_received_count(&self) -> Option<usize> {
        self.core.end_received_count()
    }
    pub fn header_revision(&self) -> u64 {
        self.session.revision()
    }
    pub fn completed_decode_count(&self) -> u64 {
        self.completed_decodes
    }
    pub fn capture_generation(&self) -> u64 {
        self.core.capture_generation
    }
    pub fn parsed_capture_generation(&self) -> Option<u64> {
        self.parsed_generation
    }

    pub fn header_completion(&self) -> Option<DataHeaderCompletion<'_>> {
        let fresh_capture = self.parsed_generation == Some(self.core.capture_generation)
            || (self.core.capture_generation == 0 && self.core.header_lines.is_empty());
        if matches!(
            self.core.phase,
            DataPhase::Decoding
                | DataPhase::Incomplete
                | DataPhase::ReferenceReceiving
                | DataPhase::ReferenceFinished
        ) || !fresh_capture
        {
            return None;
        }
        Some(DataHeaderCompletion {
            header: self.session.completion()?,
        })
    }

    pub async fn seed_received_string(
        &mut self,
        text: &str,
        mime_count: u64,
    ) -> Result<LineDisposition, DecodedDataError> {
        let step = self.core.seed(text, mime_count)?;
        self.apply_step(step).await
    }

    /// Change the same header owner used by DATA parsing. This does not parse
    /// captured lines, finalize DATA, or grant SMTP acceptance.
    pub async fn add_header(
        &mut self,
        key: &str,
        value: &str,
        placement: HeaderPlacement,
    ) -> Result<HeaderMutationOutcome, DecodedDataError> {
        let mut pending = self.begin_mutation()?;
        let cap = pending.collector.core.remaining_work;
        let result = pending
            .collector
            .session
            .add_header_costed(key, value, placement, cap)
            .await;
        pending.complete(result)
    }

    pub async fn add_header_units(
        &mut self,
        key: &str,
        value: &[u16],
        placement: HeaderPlacement,
    ) -> Result<HeaderMutationOutcome, DecodedDataError> {
        let mut pending = self.begin_mutation()?;
        let cap = pending.collector.core.remaining_work;
        let result = pending
            .collector
            .session
            .add_header_units_costed(key, value, placement, cap)
            .await;
        pending.complete(result)
    }

    pub fn remove_header(&mut self, key: &str) -> Result<HeaderMutationOutcome, DecodedDataError> {
        let mut pending = self.begin_mutation()?;
        let cap = pending.collector.core.remaining_work;
        let result = pending.collector.session.remove_header_costed(key, cap);
        pending.complete(result)
    }

    fn begin_mutation(&mut self) -> Result<PendingMutation<'_>, DecodedDataError> {
        if matches!(self.core.phase, DataPhase::Decoding | DataPhase::Incomplete) {
            return Err(DataError::InvalidState.into());
        }
        let resume_phase = self.core.phase;
        let before_cursor = self.session.mutation_cursor();
        self.core.phase = DataPhase::Decoding;
        Ok(PendingMutation {
            collector: self,
            resume_phase,
            before_cursor,
            accounted: false,
            finished: false,
        })
    }
    pub fn reset_counter_after_354(&mut self) -> Result<(), DecodedDataError> {
        self.core.reset_counter_after_354().map_err(Into::into)
    }
    pub async fn observe_framed_line(
        &mut self,
        line: &[u8],
        mime_count: u64,
    ) -> Result<LineDisposition, DecodedDataError> {
        let step = self
            .core
            .observe(line, mime_count, self.session.raw_headers())?;
        self.apply_step(step).await
    }
    pub(crate) async fn observe_declared_transaction_line(
        &mut self,
        line: &[u8],
    ) -> Result<LineDisposition, DecodedDataError> {
        let step = self.core.observe_reference(line)?;
        self.apply_step(step).await
    }
    pub(crate) async fn finish_declared_transaction_headers(
        &mut self,
    ) -> Result<(), DecodedDataError> {
        match self.core.finish_reference()? {
            Some(kind) => self.parse(kind).await,
            None => {
                self.core.finish_no_parse();
                Ok(())
            }
        }
    }
    pub async fn finish_reference_headers(&mut self) -> Result<(), DecodedDataError> {
        match self.core.finish()? {
            Some(kind) => self.parse(kind).await,
            None => {
                self.core.finish_no_parse();
                Ok(())
            }
        }
    }
    pub fn abort(&mut self) {
        if self.core.phase != DataPhase::Incomplete {
            self.core.poison(DataError::Aborted);
        }
    }
    pub async fn close(&mut self) -> Result<(), DecodedDataError> {
        self.abort();
        self.session.close().await.map_err(Into::into)
    }
    async fn apply_step(&mut self, step: Step) -> Result<LineDisposition, DecodedDataError> {
        match step {
            Step::Done(disposition) => Ok(disposition),
            Step::Parse(kind) => {
                self.parse(kind).await?;
                Ok(LineDisposition::Separator)
            }
        }
    }
    async fn parse(&mut self, kind: ParseKind) -> Result<(), DecodedDataError> {
        let raw_limits = self.core.prepare_parse()?;
        let resume_phase = self.core.phase;
        let before_revision = self.session.revision();
        self.core.phase = DataPhase::Decoding;
        let mut pending = PendingParse {
            collector: self,
            before_revision,
            accounted: false,
            finished: false,
        };
        // Work for this bounded pointer vector was reserved by prepare_parse.
        let lines: Vec<_> = pending
            .collector
            .core
            .header_lines
            .iter()
            .map(String::as_str)
            .collect();
        let decoded = pending
            .collector
            .session
            .parse_headers_costed(&lines, raw_limits.work_units as u64)
            .await;
        drop(lines);
        pending.account_raw_commit()?;
        if let Err(error) = decoded {
            pending.collector.core.poison(DataError::DecoderFailure);
            pending.finished = true;
            return Err(error.into());
        }
        pending.collector.completed_decodes += 1;
        pending.collector.parsed_generation = Some(pending.collector.core.capture_generation);
        let raw_len = pending.collector.session.raw_headers().header_list().len();
        pending.collector.core.phase = resume_phase;
        pending.collector.core.complete_parse(kind, raw_len);
        pending.finished = true;
        Ok(())
    }
}

/// An actual mutation may commit its raw map before awaiting the decoder.
/// Cancellation accounts that prefix once and never runs reset_headers.
struct PendingMutation<'a> {
    collector: &'a mut DecodedDataHeaderCollector,
    resume_phase: DataPhase,
    before_cursor: u64,
    accounted: bool,
    finished: bool,
}
impl PendingMutation<'_> {
    fn account_raw_work(&mut self) -> Result<(), DataError> {
        if self.accounted {
            return Ok(());
        }
        self.accounted = true;
        if let Some(receipt) = self
            .collector
            .session
            .last_mutation_work()
            .filter(|receipt| receipt.cursor > self.before_cursor)
        {
            // Mutations are not parse_headers calls; do not increment that
            // counter or the capture-generation/decode-milestone counters.
            self.collector.core.charge(receipt.work_units as u64)?;
        }
        Ok(())
    }

    fn complete(
        &mut self,
        result: Result<HeaderMutationOutcome, HeaderDecodeError>,
    ) -> Result<HeaderMutationOutcome, DecodedDataError> {
        self.account_raw_work()?;
        match result {
            Ok(outcome) => {
                self.collector.core.phase = self.resume_phase;
                if self.collector.core.separator_found {
                    self.collector.core.header_position =
                        self.collector.session.raw_headers().header_list().len();
                }
                self.finished = true;
                Ok(outcome)
            }
            Err(error) => {
                self.collector.core.poison(DataError::DecoderFailure);
                self.finished = true;
                Err(error.into())
            }
        }
    }
}
impl Drop for PendingMutation<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.account_raw_work();
            if self.collector.core.phase != DataPhase::Incomplete {
                self.collector.core.poison(DataError::Aborted);
            }
        }
    }
}

/// Dropping the actual parse future retains its raw commit and seals the DATA
/// owner. A dropped response read cannot restore any earlier completion.
struct PendingParse<'a> {
    collector: &'a mut DecodedDataHeaderCollector,
    before_revision: u64,
    accounted: bool,
    finished: bool,
}
impl PendingParse<'_> {
    fn account_raw_commit(&mut self) -> Result<(), DataError> {
        if self.accounted {
            return Ok(());
        }
        self.accounted = true;
        if let Some(receipt) = self
            .collector
            .session
            .last_raw_commit()
            .filter(|receipt| receipt.revision > self.before_revision)
        {
            self.collector.core.record_raw_commit(receipt.work_units)?;
        }
        Ok(())
    }
}
impl Drop for PendingParse<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.account_raw_commit();
            if self.collector.core.phase != DataPhase::Incomplete {
                self.collector.core.poison(DataError::Aborted);
            }
        }
    }
}

fn intersect_raw(a: RawHeaderLimits, b: RawHeaderLimits) -> RawHeaderLimits {
    RawHeaderLimits {
        max_input_bytes: a.max_input_bytes.min(b.max_input_bytes),
        max_input_lines: a.max_input_lines.min(b.max_input_lines),
        max_entries: a.max_entries.min(b.max_entries),
        max_values: a.max_values.min(b.max_values),
        max_output_bytes: a.max_output_bytes.min(b.max_output_bytes),
        work_units: a.work_units.min(b.work_units),
    }
}
