//! Actual attachment observations over the same MIME/message owner. An Allowed
//! stage observation never grants DATA, clean-mail, queue or delivery authority.
#[cfg(all(test, target_os = "linux"))]
use crate::attachment_archive::ProcessControl;
use crate::attachment_archive::{
    ArchiveCommands, ArchiveDeadline, ArchiveError, ArchiveFileId, ArchiveRun, ArchiveStop,
    ExtractedArchive, RawArchiveObservation, VerifiedBsdtar,
};
use crate::attachment_primitives::{
    AttachmentPrimitiveFactory, PrimitiveError, RegexResult, StringPrimitive,
};
mod diagnostics;
use crate::mime_body::{BodyEvent, PartId};
use crate::smtp_data::FinishedDataInput;
use crate::submission::{
    AttachmentEventBatch, AuthenticatedSubmissionOrigin, MessageInputIdentity, SenderMessageInput,
    SubmissionStamp,
};
use diagnostics::DiagnosticRing;
pub use diagnostics::{
    AttachmentDiagnosticDisposition, AttachmentDiagnosticRecord, AttachmentDiagnosticSnapshot,
    AttachmentDiagnosticText,
};
use md5::{Digest, Md5};
use std::{
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::time::{Instant, timeout_at};

#[derive(Clone)]
pub struct AttachmentPolicy {
    pub source_key: String,
    pub version: u64,
    pub timeout: Duration,
    pub archive_extensions: Vec<u16>,
    pub max_depth: i64,
    pub max_total_bytes: i64,
    pub max_total_entries: i64,
    pub allow_encrypted_archives: bool,
    pub disallowed_extensions: Vec<u16>,
    pub filename_regex: Vec<Vec<u16>>,
    pub ctype_regex: Vec<Vec<u16>>,
    pub archive_filename_regex: Vec<Vec<u16>>,
}

/// Independent target limits; exceeding them is never Source relay fallback.
#[derive(Clone, Copy)]
pub struct AttachmentHardCaps {
    pub max_parts: usize,
    pub max_events: u64,
    pub max_decoded_bytes: u64,
    pub max_note_units: usize,
    pub max_regex_tests: u64,
    pub max_archive_files: usize,
    pub max_archive_depth: usize,
    pub total_timeout: Duration,
    pub primitive_timeout: Duration,
}
impl Default for AttachmentHardCaps {
    fn default() -> Self {
        Self {
            max_parts: 1001,
            max_events: 1_048_576,
            max_decoded_bytes: 67_108_864,
            max_note_units: 1_048_576,
            max_regex_tests: 65_536,
            max_archive_files: 4096,
            max_archive_depth: 64,
            total_timeout: Duration::from_secs(300),
            primitive_timeout: Duration::from_secs(3),
        }
    }
}
impl AttachmentHardCaps {
    fn validate(self) -> Result<Self, AttachmentError> {
        if !(1..=4096).contains(&self.max_parts)
            || !(1..=1_048_576).contains(&self.max_events)
            || !(1..=268_435_456).contains(&self.max_decoded_bytes)
            || !(1..=16_777_216).contains(&self.max_note_units)
            || !(1..=1_048_576).contains(&self.max_regex_tests)
            || !(1..=65_536).contains(&self.max_archive_files)
            || !(1..=128).contains(&self.max_archive_depth)
            || self.total_timeout.is_zero()
            || self.total_timeout > Duration::from_secs(600)
            || self.primitive_timeout.is_zero()
            || self.primitive_timeout > Duration::from_secs(30)
        {
            return Err(AttachmentError::InvalidPolicy);
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttachmentError {
    InvalidPolicy,
    InvalidState,
    InvalidOrigin,
    Resource,
    Unavailable,
    Timeout,
    Protocol,
    Body,
    CleanupUnknown,
}
impl std::fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "attachment: {self:?}")
    }
}
impl std::error::Error for AttachmentError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PatternList {
    Filename,
    ContentType,
    ArchiveFilename,
}

#[derive(Debug)]
pub(crate) struct AttachmentItem {
    pub(crate) filename: Vec<u16>,
    pub(crate) ctype: Vec<u16>,
    pub(crate) extension: Vec<u16>,
    pub(crate) md5: String,
    pub(crate) bytes: u64,
}
#[derive(Debug)]
pub(crate) struct AttachmentNotes {
    pub(crate) message_uuid: String,
    pub(crate) source_key: String,
    pub(crate) policy_version: u64,
    pub(crate) attachments: Vec<AttachmentItem>,
    pub(crate) ctypes: Vec<Vec<u16>>,
    pub(crate) files: Vec<Vec<u16>>,
    pub(crate) archive_files: Vec<Vec<u16>>,
    pub(crate) invalid_patterns: Vec<(PatternList, usize)>,
    /// Retained profile provenance; captured Source's error-string mismatch
    /// means this flag does not turn "archive encrypted" into a DENY.
    pub(crate) configured_allow_encrypted_archives: bool,
}
#[derive(Debug)]
pub(crate) enum AttachmentOutcome {
    Allowed(AttachmentNotes),
    Denied(Vec<u16>),
    SoftFailure(Vec<u16>),
}

#[derive(Clone)]
pub(crate) struct AttachmentService {
    inner: Arc<Service>,
}
struct Service {
    policy: AttachmentPolicy,
    archives: VerifiedBsdtar,
    caps: AttachmentHardCaps,
    diagnostics: Mutex<DiagnosticRing>,
    #[cfg(all(test, target_os = "linux"))]
    barriers: Arc<ScanBarriers>,
}

impl AttachmentService {
    pub(crate) fn validate_configuration(
        policy: &AttachmentPolicy,
        caps: AttachmentHardCaps,
    ) -> Result<(), AttachmentError> {
        caps.validate()?;
        validate_policy(policy)
    }
    pub(crate) fn new(
        policy: AttachmentPolicy,
        archives: VerifiedBsdtar,
        caps: AttachmentHardCaps,
    ) -> Result<Self, AttachmentError> {
        Self::validate_configuration(&policy, caps)?;
        Ok(Self {
            inner: Arc::new(Service {
                policy,
                archives,
                caps,
                diagnostics: Mutex::new(DiagnosticRing::default()),
                #[cfg(all(test, target_os = "linux"))]
                barriers: Arc::new(ScanBarriers::default()),
            }),
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    #[allow(dead_code)]
    pub(crate) fn test_barriers(&self) -> Arc<ScanBarriers> {
        Arc::clone(&self.inner.barriers)
    }

    /// Called before the SAME owner is allowed to enter DATA. No caller relay
    /// bool is accepted: this path requires the actual AUTH235 origin.
    pub(crate) async fn begin(
        &self,
        origin: &AuthenticatedSubmissionOrigin,
        input: &SenderMessageInput,
    ) -> Result<OwnerAttachments, AttachmentError> {
        if !origin.is_live() {
            return Err(AttachmentError::InvalidOrigin);
        }
        let stamp = origin.stamp();
        let identity = input.identity();
        let message_uuid = input
            .stream_metadata()
            .ok_or(AttachmentError::InvalidState)?
            .uuid()
            .to_owned();
        let primitives = AttachmentPrimitiveFactory::new()
            .await
            .map_err(primitive_error)?;
        let compiled =
            CompiledPolicy::compile(self.inner.policy.clone(), &primitives, self.inner.caps).await;
        let compiled = match compiled {
            Ok(compiled) => compiled,
            Err(error) => {
                primitives
                    .close()
                    .await
                    .map_err(|_| AttachmentError::CleanupUnknown)?;
                return Err(error);
            }
        };
        if !origin.is_live() || !identity.matches(input) {
            primitives
                .close()
                .await
                .map_err(|_| AttachmentError::CleanupUnknown)?;
            return Err(AttachmentError::InvalidOrigin);
        }
        let notes = AttachmentNotes {
            message_uuid,
            source_key: compiled.policy.source_key.clone(),
            policy_version: compiled.policy.version,
            attachments: Vec::new(),
            ctypes: Vec::new(),
            files: Vec::new(),
            archive_files: Vec::new(),
            invalid_patterns: compiled.invalid_patterns.clone(),
            configured_allow_encrypted_archives: compiled.policy.allow_encrypted_archives,
        };
        self.inner
            .diagnostics
            .lock()
            .map_err(|_| AttachmentError::Unavailable)?
            .profile(&notes);
        Ok(OwnerAttachments {
            service: self.inner.clone(),
            compiled,
            primitives,
            stamp,
            identity,
            parts: Vec::new(),
            notes: Some(notes),
            stored_failure: None,
            events: 0,
            decoded_bytes: 0,
            note_units: 0,
            regex_tests: self.inner.caps.max_regex_tests,
            deadline: Instant::now() + self.inner.caps.total_timeout,
            busy: false,
            finished: false,
            closed: false,
            scan_tasks: tokio::task::JoinSet::new(),
            #[cfg(all(test, target_os = "linux"))]
            barriers: Arc::clone(&self.inner.barriers),
        })
    }

    /// Service shutdown follows draining/closing its actual owners.
    pub(crate) async fn close(&self) -> Result<(), AttachmentError> {
        self.inner
            .archives
            .close()
            .await
            .map_err(|_| AttachmentError::CleanupUnknown)
    }

    /// Bounded local observations only. Snapshot access creates no SMTP proof.
    pub(crate) fn diagnostics(&self) -> Result<AttachmentDiagnosticSnapshot, AttachmentError> {
        Ok(self
            .inner
            .diagnostics
            .lock()
            .map_err(|_| AttachmentError::Unavailable)?
            .snapshot())
    }

    /// The actual Core consumes its completed stage observations before its
    /// queue-unready reply. This records Allowed, never clean/delivery success.
    pub(crate) fn record_allowed(&self, notes: AttachmentNotes) -> Result<(), AttachmentError> {
        self.inner
            .diagnostics
            .lock()
            .map_err(|_| AttachmentError::Unavailable)?
            .completion(&notes, AttachmentDiagnosticDisposition::Allowed);
        Ok(())
    }
}

pub(crate) struct OwnerAttachments {
    service: Arc<Service>,
    compiled: CompiledPolicy,
    primitives: AttachmentPrimitiveFactory,
    stamp: Weak<SubmissionStamp>,
    identity: MessageInputIdentity,
    parts: Vec<Part>,
    notes: Option<AttachmentNotes>,
    stored_failure: Option<StageFailure>,
    events: u64,
    decoded_bytes: u64,
    note_units: usize,
    regex_tests: u64,
    deadline: Instant,
    // A cancelled operation leaves busy set; only close remains valid.
    busy: bool,
    finished: bool,
    closed: bool,
    scan_tasks: tokio::task::JoinSet<TopLevelScanOutcome>,
    #[cfg(all(test, target_os = "linux"))]
    barriers: Arc<ScanBarriers>,
}
struct Part {
    id: PartId,
    ctype: Vec<u16>,
    filename: Vec<u16>,
    hasher: Option<Md5>,
    bytes: u64,
    archive: Option<ArchiveRun>,
    ended: bool,
}
impl Part {
    fn new(id: PartId, ctype: Vec<u16>, filename: Vec<u16>, archive: Option<ArchiveRun>) -> Self {
        Self {
            id,
            ctype,
            filename,
            hasher: Some(Md5::new()),
            bytes: 0,
            archive,
            ended: false,
        }
    }
    fn update(&mut self, bytes: &[u8]) -> Result<(), AttachmentError> {
        if self.ended {
            return Err(AttachmentError::InvalidState);
        }
        self.bytes = self
            .bytes
            .checked_add(bytes.len() as u64)
            .ok_or(AttachmentError::Resource)?;
        self.hasher
            .as_mut()
            .ok_or(AttachmentError::InvalidState)?
            .update(bytes);
        Ok(())
    }
}

enum ArchiveStart {
    Ready,
    TempIo,
}

/// The caller must first persist `part` in its owner. Synchronous admission
/// returns the cleanup capability before any worker-startup await can cancel.
async fn start_archive(
    part: &mut Part,
    provider: &VerifiedBsdtar,
) -> Result<ArchiveStart, AttachmentError> {
    if part.archive.is_some() || part.ended {
        return Err(AttachmentError::InvalidState);
    }
    part.archive = Some(provider.begin_open().map_err(archive_error)?);
    let run = part.archive.as_mut().ok_or(AttachmentError::InvalidState)?;
    match run.started().await {
        Ok(()) => Ok(ArchiveStart::Ready),
        Err(ArchiveError::Io) => {
            // Keep the capability inside Part even if this close await drops.
            // No filename/hash continuation can hide a still-cleaning startup.
            run.close()
                .await
                .map_err(|_| AttachmentError::CleanupUnknown)?;
            part.archive.take();
            Ok(ArchiveStart::TempIo)
        }
        Err(error) => Err(archive_error(error)),
    }
}

impl OwnerAttachments {
    fn live(&self) -> Result<(), AttachmentError> {
        if !self.stamp.upgrade().is_some_and(|stamp| stamp.is_live()) {
            return Err(AttachmentError::InvalidOrigin);
        }
        if self.closed || self.finished || self.busy {
            return Err(AttachmentError::InvalidState);
        }
        if Instant::now() >= self.deadline {
            return Err(AttachmentError::Resource);
        }
        Ok(())
    }
    fn require_origin(&self) -> Result<(), AttachmentError> {
        if self.stamp.upgrade().is_some_and(|stamp| stamp.is_live()) {
            Ok(())
        } else {
            Err(AttachmentError::InvalidOrigin)
        }
    }
    fn remaining_primitive(&self) -> Result<Duration, AttachmentError> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or(AttachmentError::Resource)?;
        Ok(remaining.min(self.service.caps.primitive_timeout))
    }
    fn admit_units(&mut self, units: usize) -> Result<(), AttachmentError> {
        self.note_units = self
            .note_units
            .checked_add(units)
            .filter(|n| *n <= self.service.caps.max_note_units)
            .ok_or(AttachmentError::Resource)?;
        Ok(())
    }
    pub(crate) async fn observe(
        &mut self,
        batch: AttachmentEventBatch,
    ) -> Result<Vec<PartId>, AttachmentError> {
        self.live()?;
        if !self.identity.same_as(batch.identity()) {
            return Err(AttachmentError::InvalidState);
        }
        self.busy = true;
        let mut starts = Vec::new();
        for event in batch.into_events() {
            self.events = self
                .events
                .checked_add(1)
                .filter(|n| *n <= self.service.caps.max_events)
                .ok_or(AttachmentError::Resource)?;
            let start = match &event {
                BodyEvent::AttachmentStart { part, .. } => Some(*part),
                _ => None,
            };
            timeout_at(self.deadline, self.observe_inner(event))
                .await
                .map_err(|_| AttachmentError::Resource)??;
            self.require_origin()?;
            if let Some(id) = start {
                push(&mut starts, id)?;
            }
        }
        self.busy = false;
        Ok(starts)
    }
    async fn observe_inner(&mut self, event: BodyEvent) -> Result<(), AttachmentError> {
        match event {
            BodyEvent::AttachmentStart {
                part,
                content_type,
                filename,
                ..
            } => {
                if self.parts.len() >= self.service.caps.max_parts
                    || self.parts.iter().any(|p| p.id == part)
                {
                    return Err(AttachmentError::Resource);
                }
                if content_type.len() > 65_536 || filename.len() > 65_536 {
                    return Err(AttachmentError::Resource);
                }
                self.admit_units(
                    content_type
                        .len()
                        .checked_add(
                            filename
                                .len()
                                .checked_mul(2)
                                .ok_or(AttachmentError::Resource)?,
                        )
                        .ok_or(AttachmentError::Resource)?,
                )?;
                let is_archive = if !filename.is_empty() {
                    let ext = self
                        .primitives
                        .string(
                            StringPrimitive::FileExtension,
                            &filename,
                            self.remaining_primitive()?,
                        )
                        .await
                        .map_err(primitive_error)?
                        .unwrap_or_default();
                    self.compiled.is_archive(&ext)
                } else {
                    false
                };
                // Every fallible reservation/copy precedes archive admission.
                // Once a run exists, the same owner already retains its Part.
                self.parts
                    .try_reserve(1)
                    .map_err(|_| AttachmentError::Resource)?;
                if !filename.is_empty() {
                    let mut note = Vec::new();
                    note.try_reserve_exact(filename.len())
                        .map_err(|_| AttachmentError::Resource)?;
                    note.extend_from_slice(&filename);
                    let files = &mut self
                        .notes
                        .as_mut()
                        .ok_or(AttachmentError::InvalidState)?
                        .files;
                    files
                        .try_reserve(1)
                        .map_err(|_| AttachmentError::Resource)?;
                    files.push(note);
                }
                let index = self.parts.len();
                self.parts
                    .push(Part::new(part, content_type, filename, None));
                if is_archive {
                    let part = &mut self.parts[index];
                    match start_archive(part, &self.service.archives).await {
                        Ok(ArchiveStart::Ready) => {}
                        Ok(ArchiveStart::TempIo) => {
                            self.stored_failure = Some(StageFailure::Soft(units(
                                "Error writing attachment tempfile",
                            )));
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            BodyEvent::AttachmentData { part, data } => {
                self.decoded_bytes = self
                    .decoded_bytes
                    .checked_add(data.len() as u64)
                    .filter(|n| *n <= self.service.caps.max_decoded_bytes)
                    .ok_or(AttachmentError::Resource)?;
                let part = self
                    .parts
                    .iter_mut()
                    .find(|p| p.id == part)
                    .ok_or(AttachmentError::InvalidState)?;
                part.update(&data)?;
                if let Some(run) = part.archive.as_mut() {
                    for chunk in data.chunks(65_536) {
                        run.append(chunk.to_vec()).await.map_err(archive_error)?;
                    }
                }
            }
            BodyEvent::AttachmentEnd { part } => self.end_part(part).await?,
            BodyEvent::AttachmentError { .. } => return Err(AttachmentError::Body),
        }
        Ok(())
    }
    async fn end_part(&mut self, id: PartId) -> Result<(), AttachmentError> {
        let index = self
            .parts
            .iter()
            .position(|p| p.id == id)
            .ok_or(AttachmentError::InvalidState)?;
        if self.parts[index].ended {
            return Err(AttachmentError::InvalidState);
        }
        let duration = self.remaining_primitive()?;
        let raw_ct = self
            .primitives
            .string(
                StringPrimitive::ContentType,
                &self.parts[index].ctype,
                duration,
            )
            .await
            .map_err(primitive_error)?;
        let ctype = match raw_ct.as_ref() {
            Some(raw) => self
                .primitives
                .string(StringPrimitive::Lowercase, raw, self.remaining_primitive()?)
                .await
                .map_err(primitive_error)?
                .ok_or(AttachmentError::Protocol)?,
            None => units("unknown/unknown"),
        };
        let extension = self
            .primitives
            .string(
                StringPrimitive::FileExtension,
                &self.parts[index].filename,
                self.remaining_primitive()?,
            )
            .await
            .map_err(primitive_error)?
            .unwrap_or_default();
        let metadata_units = ctype
            .len()
            .checked_add(extension.len())
            .and_then(|n| n.checked_add(self.parts[index].filename.len()))
            .and_then(|n| n.checked_add(raw_ct.as_ref().map_or(0, Vec::len)))
            .ok_or(AttachmentError::Resource)?;
        self.admit_units(metadata_units)?;
        let part = &mut self.parts[index];
        let digest = hex(&part
            .hasher
            .take()
            .ok_or(AttachmentError::InvalidState)?
            .finalize());
        let notes = self.notes.as_mut().ok_or(AttachmentError::InvalidState)?;
        if let Some(raw) = raw_ct {
            push(&mut notes.ctypes, raw)?;
        }
        let item = AttachmentItem {
            filename: part.filename.clone(),
            ctype,
            extension,
            md5: digest,
            bytes: part.bytes,
        };
        // Source emits the actual hash/metadata at stream End, even if later
        // filename/archive policy denies the same completed message.
        self.service
            .diagnostics
            .lock()
            .map_err(|_| AttachmentError::Unavailable)?
            .attachment(notes, &item);
        push(&mut notes.attachments, item)?;
        if let Some(run) = part.archive.as_mut() {
            let file = run.finish_upload().await.map_err(archive_error)?;
            let commands = run.commands().map_err(archive_error)?;
            let source_deadline = Instant::now() + self.compiled.policy.timeout;
            let filename = part.filename.clone();
            let part_id = part.id;
            let primitives = self.primitives.clone();
            let compiled = self.compiled.clone();
            let caps = self.service.caps;
            let hard_deadline = self.deadline;
            let stamp = self.stamp.clone();
            #[cfg(all(test, target_os = "linux"))]
            let barriers = Arc::clone(&self.barriers);

            self.scan_tasks.spawn(async move {
                scan_archive_task(TopLevelScanRequest {
                    part_id,
                    commands,
                    file,
                    filename,
                    primitives,
                    compiled,
                    caps,
                    hard_deadline,
                    source_deadline,
                    stamp,
                    #[cfg(all(test, target_os = "linux"))]
                    barriers,
                })
                .await
            });
        }
        self.parts[index].ended = true;
        Ok(())
    }

    /// The view is minted only by actual DATA dot+finish+live I/O. A free MIME
    /// summary or reference collector cannot satisfy this completion barrier.
    pub(crate) async fn finish(
        &mut self,
        finished: &FinishedDataInput<'_>,
    ) -> Result<AttachmentOutcome, AttachmentError> {
        self.live()?;
        if !self.identity.matches(finished.input()) || !self.parts.iter().all(|p| p.ended) {
            return Err(AttachmentError::InvalidState);
        }
        let (enabled, generated, pending) = finished
            .input()
            .body_metadata()
            .ok_or(AttachmentError::InvalidState)?
            .attachment_event_barrier();
        if !enabled || generated != self.events || pending {
            return Err(AttachmentError::InvalidState);
        }
        self.busy = true;
        let result = timeout_at(self.deadline, self.finish_inner(finished.input()))
            .await
            .map_err(|_| AttachmentError::Resource)?;
        self.require_origin()?;
        if result.is_ok() {
            let disposition = match &result {
                Ok(AttachmentOutcome::Denied(_)) => Some(AttachmentDiagnosticDisposition::Denied),
                Ok(AttachmentOutcome::SoftFailure(_)) => {
                    Some(AttachmentDiagnosticDisposition::SoftFailure)
                }
                _ => None,
            };
            if let Some(disposition) = disposition {
                let notes = self.notes.as_ref().ok_or(AttachmentError::InvalidState)?;
                self.service
                    .diagnostics
                    .lock()
                    .map_err(|_| AttachmentError::Unavailable)?
                    .completion(notes, disposition);
            }
            self.busy = false;
            self.finished = true;
        }
        result
    }
    async fn finish_inner(
        &mut self,
        input: &SenderMessageInput,
    ) -> Result<AttachmentOutcome, AttachmentError> {
        while let Some(res) = self.scan_tasks.join_next().await {
            let outcome = res.map_err(|_| AttachmentError::Unavailable)?;
            outcome.result?;
            if let Some(run) = self
                .parts
                .iter_mut()
                .find(|p| p.id == outcome.part_id)
                .and_then(|p| p.archive.as_mut())
            {
                let cleanup = run.close().await;
                cleanup.map_err(|_| AttachmentError::CleanupUnknown)?;
            }
            for item in outcome.items {
                self.admit_units(item.len())?;
                let max_files = self.service.caps.max_archive_files;
                let notes = self.notes.as_mut().ok_or(AttachmentError::InvalidState)?;
                if notes.archive_files.len() >= max_files {
                    return Err(AttachmentError::Resource);
                }
                push(&mut notes.archive_files, item)?;
            }
            if let Some(failure) = outcome.context.failure() {
                let result = match failure {
                    ArchiveFailure::Depth => Some(StageFailure::Deny(units(
                        "Message contains nested archives exceeding the maximum depth",
                    ))),
                    ArchiveFailure::Bytes => Some(StageFailure::Deny(units(
                        "Message contains an archive whose decompressed size exceeds the limit",
                    ))),
                    ArchiveFailure::Entries => Some(StageFailure::Deny(units(
                        "Message contains an archive whose entry count exceeds the limit",
                    ))),
                    ArchiveFailure::Other => None,
                };
                if let Some(result) = result {
                    self.stored_failure = Some(result);
                }
            }
        }
        if let Some(failure) = self.stored_failure.take() {
            return Ok(match failure {
                StageFailure::Deny(text) => AttachmentOutcome::Denied(text),
                StageFailure::Soft(text) => AttachmentOutcome::SoftFailure(text),
            });
        }
        let tree = input.body_metadata().ok_or(AttachmentError::InvalidState)?;
        let mut pending = vec![tree.root()];
        let mut visited = 0usize;
        while let Some(id) = pending.pop() {
            visited = visited
                .checked_add(1)
                .filter(|n| *n <= self.service.caps.max_parts)
                .ok_or(AttachmentError::Resource)?;
            let part = tree.part(id).ok_or(AttachmentError::InvalidState)?;
            if let Some(raw) = input
                .observed_content_type(id)
                .map_err(|_| AttachmentError::Body)?
            {
                let mut raw_units = Vec::new();
                for unit in raw.source_utf16() {
                    if raw_units.len() >= 65_536 {
                        return Err(AttachmentError::Resource);
                    }
                    push(&mut raw_units, unit)?;
                }
                if let Some(ctype) = self
                    .primitives
                    .string(
                        StringPrimitive::ContentType,
                        &raw_units,
                        self.remaining_primitive()?,
                    )
                    .await
                    .map_err(primitive_error)?
                {
                    self.admit_units(ctype.len())?;
                    push(
                        &mut self
                            .notes
                            .as_mut()
                            .ok_or(AttachmentError::InvalidState)?
                            .ctypes,
                        ctype,
                    )?;
                }
            }
            pending
                .try_reserve(part.children.len())
                .map_err(|_| AttachmentError::Resource)?;
            pending.extend(part.children.iter().rev().copied());
        }
        let notes = self.notes.as_ref().ok_or(AttachmentError::InvalidState)?;
        if let Some(pattern) = self.compiled.bad_extension.as_ref() {
            for list in [&notes.files, &notes.archive_files] {
                if let Some(item) = match_patterns(
                    &self.primitives,
                    std::slice::from_ref(pattern),
                    list,
                    &mut self.regex_tests,
                    self.deadline,
                    self.service.caps.primitive_timeout,
                )
                .await?
                {
                    let extension = item.rsplit(|u| *u == u16::from(b'.')).next().unwrap_or(&[]);
                    if !extension.is_empty() {
                        return Ok(AttachmentOutcome::Denied(reply_text(
                            "Message contains disallowed file extension (",
                            extension,
                            ")",
                            self.service.caps.max_note_units,
                        )?));
                    }
                }
            }
        }
        for (patterns, items, prefix) in [
            (
                &self.compiled.ctype_regex,
                &notes.ctypes,
                "Message contains unacceptable content type (",
            ),
            (
                &self.compiled.filename_regex,
                &notes.files,
                "Message contains unacceptable attachment (",
            ),
            (
                &self.compiled.archive_filename_regex,
                &notes.archive_files,
                "Message contains unacceptable attachment (",
            ),
        ] {
            if let Some(item) = match_patterns(
                &self.primitives,
                patterns,
                items,
                &mut self.regex_tests,
                self.deadline,
                self.service.caps.primitive_timeout,
            )
            .await?
            {
                return Ok(AttachmentOutcome::Denied(reply_text(
                    prefix,
                    &item,
                    ")",
                    self.service.caps.max_note_units,
                )?));
            }
        }
        Ok(AttachmentOutcome::Allowed(
            self.notes.take().ok_or(AttachmentError::InvalidState)?,
        ))
    }
    pub(crate) async fn close(&mut self) -> Result<(), AttachmentError> {
        self.closed = true;
        self.scan_tasks.shutdown().await;
        let mut result = Ok(());
        for part in &mut self.parts {
            if let Some(run) = part.archive.as_mut()
                && run.close().await.is_err()
            {
                result = Err(AttachmentError::CleanupUnknown);
            }
        }
        if self.primitives.close().await.is_err() {
            result = Err(AttachmentError::CleanupUnknown);
        }
        if result.is_ok() {
            self.parts.clear();
        }
        result
    }

    #[cfg(all(test, target_os = "linux"))]
    #[allow(dead_code)]
    pub(crate) fn test_barriers(&self) -> Arc<ScanBarriers> {
        Arc::clone(&self.barriers)
    }
}

enum StageFailure {
    Deny(Vec<u16>),
    Soft(Vec<u16>),
}
#[derive(Clone)]
struct CompiledPolicy {
    policy: AttachmentPolicy,
    archive_extensions: Vec<Vec<u16>>,
    bad_extension: Option<Vec<u16>>,
    filename_regex: Vec<Vec<u16>>,
    ctype_regex: Vec<Vec<u16>>,
    archive_filename_regex: Vec<Vec<u16>>,
    invalid_patterns: Vec<(PatternList, usize)>,
}
impl CompiledPolicy {
    async fn compile(
        mut policy: AttachmentPolicy,
        primitives: &AttachmentPrimitiveFactory,
        caps: AttachmentHardCaps,
    ) -> Result<Self, AttachmentError> {
        validate_policy(&policy)?;
        caps.validate()?;
        if policy.timeout.is_zero() {
            policy.timeout = Duration::from_secs(30);
        }
        if policy.archive_extensions.is_empty() {
            policy.archive_extensions = units("zip tar tgz taz z gz rar 7z");
        }
        if policy.max_depth == 0 {
            policy.max_depth = 5;
        }
        if policy.max_total_bytes == 0 {
            policy.max_total_bytes = 104_857_600;
        }
        if policy.max_total_entries == 0 {
            policy.max_total_entries = 1000;
        }
        let deadline = Instant::now() + caps.total_timeout;
        let lower = primitives
            .string(
                StringPrimitive::Lowercase,
                &policy.archive_extensions,
                caps.primitive_timeout,
            )
            .await
            .map_err(primitive_error)?
            .ok_or(AttachmentError::Protocol)?;
        let archive_extensions = options(&lower);
        let bad_extension = bad_extension_pattern(&policy.disallowed_extensions);
        if let Some(pattern) = bad_extension.as_ref()
            && primitives
                .regex_i(pattern, &[], caps.primitive_timeout)
                .await
                .map_err(primitive_error)?
                == RegexResult::InvalidPattern
        {
            return Err(AttachmentError::InvalidPolicy);
        }
        let mut compiled = Self {
            policy,
            archive_extensions,
            bad_extension,
            filename_regex: Vec::new(),
            ctype_regex: Vec::new(),
            archive_filename_regex: Vec::new(),
            invalid_patterns: Vec::new(),
        };
        for (list, raw, valid) in [
            (
                PatternList::Filename,
                &compiled.policy.filename_regex,
                &mut compiled.filename_regex,
            ),
            (
                PatternList::ContentType,
                &compiled.policy.ctype_regex,
                &mut compiled.ctype_regex,
            ),
            (
                PatternList::ArchiveFilename,
                &compiled.policy.archive_filename_regex,
                &mut compiled.archive_filename_regex,
            ),
        ] {
            for (index, pattern) in raw.iter().enumerate() {
                let duration = deadline
                    .checked_duration_since(Instant::now())
                    .ok_or(AttachmentError::Resource)?
                    .min(caps.primitive_timeout);
                match primitives
                    .regex_i(pattern, &[], duration)
                    .await
                    .map_err(primitive_error)?
                {
                    RegexResult::InvalidPattern => {
                        push(&mut compiled.invalid_patterns, (list, index))?
                    }
                    RegexResult::Match(_) => push(valid, pattern.clone())?,
                }
            }
        }
        Ok(compiled)
    }
    fn is_archive(&self, ext: &[u16]) -> bool {
        self.archive_extensions.iter().any(|value| value == ext)
            || (ext.first() == Some(&u16::from(b'.'))
                && self
                    .archive_extensions
                    .iter()
                    .any(|value| value == &ext[1..]))
    }
}
fn validate_policy(policy: &AttachmentPolicy) -> Result<(), AttachmentError> {
    let integers = [
        policy.max_depth,
        policy.max_total_bytes,
        policy.max_total_entries,
    ];
    let lists = [
        &policy.filename_regex,
        &policy.ctype_regex,
        &policy.archive_filename_regex,
    ];
    let mut units = policy
        .archive_extensions
        .len()
        .checked_add(policy.disallowed_extensions.len())
        .ok_or(AttachmentError::Resource)?;
    for list in lists {
        if list.len() > 1024 {
            return Err(AttachmentError::InvalidPolicy);
        }
        for pattern in list {
            if pattern.len() > 16_384 {
                return Err(AttachmentError::InvalidPolicy);
            }
            units = units
                .checked_add(pattern.len())
                .ok_or(AttachmentError::Resource)?;
        }
    }
    if policy.source_key.is_empty()
        || policy.source_key.len() > 256
        || policy.version == 0
        || policy.timeout > Duration::from_secs(300)
        || policy.archive_extensions.len() > 16_384
        || policy.disallowed_extensions.len() > 8192
        || units > 1_048_576
        || integers
            .iter()
            .any(|n| !(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(n))
    {
        return Err(AttachmentError::InvalidPolicy);
    }
    Ok(())
}
fn options(value: &[u16]) -> Vec<Vec<u16>> {
    value
        .split(|unit| {
            matches!(*unit, 0x002c | 0x003b) || crate::ecma_string::is_whitespace(u32::from(*unit))
        })
        .filter(|part| !part.is_empty())
        .map(<[u16]>::to_vec)
        .collect()
}
fn bad_extension_pattern(value: &[u16]) -> Option<Vec<u16>> {
    if value.is_empty() {
        return None;
    }
    let mut pattern = units(r"\.(?:");
    for (index, part) in options(value).iter().enumerate() {
        if index != 0 {
            pattern.push(u16::from(b'|'));
        }
        pattern.extend_from_slice(part);
    }
    pattern.extend(units(")$"));
    Some(pattern)
}
async fn match_patterns(
    primitives: &AttachmentPrimitiveFactory,
    patterns: &[Vec<u16>],
    items: &[Vec<u16>],
    tests: &mut u64,
    deadline: Instant,
    primitive_timeout: Duration,
) -> Result<Option<Vec<u16>>, AttachmentError> {
    for pattern in patterns {
        for item in items {
            *tests = tests.checked_sub(1).ok_or(AttachmentError::Resource)?;
            let duration = deadline
                .checked_duration_since(Instant::now())
                .ok_or(AttachmentError::Resource)?
                .min(primitive_timeout);
            match primitives
                .regex_i(pattern, item, duration)
                .await
                .map_err(primitive_error)?
            {
                RegexResult::Match(true) => return Ok(Some(item.clone())),
                RegexResult::Match(false) => {}
                RegexResult::InvalidPattern => return Err(AttachmentError::Protocol),
            }
        }
    }
    Ok(None)
}

#[derive(Default)]
struct ArchiveContext {
    timeouted: bool,
    encrypted: bool,
    depth_exceeded: bool,
    bytes_exceeded: bool,
    entries_exceeded: bool,
    total_bytes: u64,
    total_entries: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveFailure {
    Other,
    Bytes,
    Entries,
    Depth,
}
impl ArchiveContext {
    fn failure(&self) -> Option<ArchiveFailure> {
        if self.timeouted {
            Some(ArchiveFailure::Other)
        } else if self.bytes_exceeded {
            Some(ArchiveFailure::Bytes)
        } else if self.entries_exceeded {
            Some(ArchiveFailure::Entries)
        } else if self.depth_exceeded {
            Some(ArchiveFailure::Depth)
        } else if self.encrypted {
            Some(ArchiveFailure::Other)
        } else {
            None
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[derive(Clone, Default)]
pub(crate) struct ScanBarriers {
    pub(crate) extracts: Arc<Mutex<std::collections::HashMap<String, ProcessControl>>>,
    pub(crate) lists: Arc<Mutex<std::collections::HashMap<String, ProcessControl>>>,
}

#[cfg(all(test, target_os = "linux"))]
impl ScanBarriers {
    pub(crate) fn set_extract(&self, name: &str, control: ProcessControl) {
        self.extracts
            .lock()
            .unwrap()
            .insert(name.to_string(), control);
    }
    pub(crate) fn get_extract_control(&self, name: &[u16]) -> ProcessControl {
        let s = String::from_utf16_lossy(name);
        self.extracts.lock().unwrap().remove(&s).unwrap_or_default()
    }
    pub(crate) fn set_list(&self, prefix: &str, control: ProcessControl) {
        self.lists
            .lock()
            .unwrap()
            .insert(prefix.to_string(), control);
    }
    pub(crate) fn get_list_control(&self, prefix: &[u16]) -> ProcessControl {
        let s = String::from_utf16_lossy(prefix);
        self.lists.lock().unwrap().remove(&s).unwrap_or_default()
    }
}

struct TopLevelScanOutcome {
    part_id: PartId,
    context: ArchiveContext,
    items: Vec<Vec<u16>>,
    result: Result<(), AttachmentError>,
}

enum ScanEvent {
    ListDone {
        group_id: usize,
        result: Result<RawArchiveObservation, ArchiveError>,
    },
    ExtractDone {
        group_id: usize,
        result: Result<ExtractedArchive, ArchiveError>,
    },
}

struct GroupNode {
    parent_id: Option<usize>,
    file: ArchiveFileId,
    prefix: Vec<u16>,
    depth: usize,
    items: Vec<Vec<u16>>,
    pending_children: usize,
    listed: bool,
}

fn complete_group(mut id: usize, groups: &mut [GroupNode]) -> Option<usize> {
    loop {
        if !groups[id].listed || groups[id].pending_children != 0 {
            return None;
        }
        if let Some(parent_id) = groups[id].parent_id {
            let child_items = std::mem::take(&mut groups[id].items);
            groups[parent_id].items.extend(child_items);
            groups[parent_id].pending_children =
                groups[parent_id].pending_children.saturating_sub(1);
            id = parent_id;
        } else {
            return Some(id);
        }
    }
}

async fn check_is_archive(
    primitives: &AttachmentPrimitiveFactory,
    compiled: &CompiledPolicy,
    name: &[u16],
    hard_deadline: Instant,
    stamp: &Weak<SubmissionStamp>,
    primitive_timeout: Duration,
) -> Result<bool, AttachmentError> {
    if !stamp.upgrade().is_some_and(|s| s.is_live()) {
        return Err(AttachmentError::InvalidOrigin);
    }
    let duration = hard_deadline
        .checked_duration_since(Instant::now())
        .ok_or(AttachmentError::Resource)?
        .min(primitive_timeout);
    let lower = primitives
        .string(StringPrimitive::Lowercase, name, duration)
        .await
        .map_err(primitive_error)?
        .ok_or(AttachmentError::Protocol)?;
    let extension = primitives
        .string(StringPrimitive::PosixExtname, &lower, duration)
        .await
        .map_err(primitive_error)?
        .ok_or(AttachmentError::Protocol)?;
    Ok(compiled.is_archive(&extension))
}

fn check_observation(
    observation: &RawArchiveObservation,
    context: &mut ArchiveContext,
    stamp: &Weak<SubmissionStamp>,
    hard_deadline: Instant,
) -> Result<bool, AttachmentError> {
    if !stamp.upgrade().is_some_and(|s| s.is_live()) {
        return Err(AttachmentError::InvalidOrigin);
    }
    if Instant::now() >= hard_deadline {
        return Err(AttachmentError::Resource);
    }
    if observation
        .stderr
        .windows(b"Incorrect passphrase".len())
        .any(|part| part == b"Incorrect passphrase")
    {
        context.encrypted = true;
    }
    match observation.stop {
        ArchiveStop::Exited => Ok(observation.exit_code == Some(0) && observation.signal.is_none()),
        ArchiveStop::Deadline(ArchiveDeadline::Caller) => {
            context.timeouted = true;
            Ok(false)
        }
        ArchiveStop::Deadline(_) | ArchiveStop::TargetCap(_) => Err(AttachmentError::Resource),
        ArchiveStop::Cancelled => Err(AttachmentError::InvalidState),
        ArchiveStop::Spawn | ArchiveStop::Io => Err(AttachmentError::Unavailable),
    }
}

struct TopLevelScanRequest {
    part_id: PartId,
    commands: ArchiveCommands,
    file: ArchiveFileId,
    filename: Vec<u16>,
    primitives: AttachmentPrimitiveFactory,
    compiled: CompiledPolicy,
    caps: AttachmentHardCaps,
    hard_deadline: Instant,
    source_deadline: Instant,
    stamp: Weak<SubmissionStamp>,
    #[cfg(all(test, target_os = "linux"))]
    barriers: Arc<ScanBarriers>,
}

async fn scan_archive_task(req: TopLevelScanRequest) -> TopLevelScanOutcome {
    let TopLevelScanRequest {
        part_id,
        commands,
        file,
        filename,
        primitives,
        compiled,
        caps,
        hard_deadline,
        source_deadline,
        stamp,
        #[cfg(all(test, target_os = "linux"))]
        barriers,
    } = req;
    let mut context = ArchiveContext::default();
    let mut groups: Vec<GroupNode> = Vec::new();
    let mut join_set: tokio::task::JoinSet<ScanEvent> = tokio::task::JoinSet::new();

    let check_live = || -> Result<(), AttachmentError> {
        if !stamp.upgrade().is_some_and(|s| s.is_live()) {
            return Err(AttachmentError::InvalidOrigin);
        }
        if Instant::now() >= hard_deadline {
            return Err(AttachmentError::Resource);
        }
        Ok(())
    };
    if let Err(e) = check_live() {
        return TopLevelScanOutcome {
            part_id,
            context,
            items: Vec::new(),
            result: Err(e),
        };
    }

    groups.push(GroupNode {
        parent_id: None,
        file: file.clone(),
        prefix: filename.clone(),
        depth: 0,
        items: Vec::new(),
        pending_children: 0,
        listed: false,
    });

    {
        let cmd = commands.clone();
        #[cfg(all(test, target_os = "linux"))]
        let control = barriers.get_list_control(&filename);
        join_set.spawn(async move {
            #[cfg(all(test, target_os = "linux"))]
            let res = cmd
                .test_list_with_control(&file, source_deadline, control)
                .await;
            #[cfg(not(all(test, target_os = "linux")))]
            let res = cmd.list(&file, source_deadline).await;
            ScanEvent::ListDone {
                group_id: 0,
                result: res,
            }
        });
    }

    let mut final_items = Vec::new();
    let mut root_done = false;

    while let Some(join_result) = join_set.join_next().await {
        if let Err(e) = check_live() {
            join_set.shutdown().await;
            return TopLevelScanOutcome {
                part_id,
                context,
                items: Vec::new(),
                result: Err(e),
            };
        }
        if Instant::now() >= source_deadline {
            context.timeouted = true;
        }

        let event = match join_result {
            Ok(ev) => ev,
            Err(_) => {
                join_set.shutdown().await;
                return TopLevelScanOutcome {
                    part_id,
                    context,
                    items: Vec::new(),
                    result: Err(AttachmentError::Resource),
                };
            }
        };

        match event {
            ScanEvent::ListDone { group_id, result } => {
                let observation = match result {
                    Ok(obs) => obs,
                    Err(err) => {
                        join_set.shutdown().await;
                        return TopLevelScanOutcome {
                            part_id,
                            context,
                            items: Vec::new(),
                            result: Err(archive_error(err)),
                        };
                    }
                };
                let successful =
                    match check_observation(&observation, &mut context, &stamp, hard_deadline) {
                        Ok(s) => s,
                        Err(e) => {
                            join_set.shutdown().await;
                            return TopLevelScanOutcome {
                                part_id,
                                context,
                                items: Vec::new(),
                                result: Err(e),
                            };
                        }
                    };
                let files = if successful {
                    match archive_lines(&observation.stdout, caps.max_archive_files) {
                        Ok(f) => f,
                        Err(e) => {
                            join_set.shutdown().await;
                            return TopLevelScanOutcome {
                                part_id,
                                context,
                                items: Vec::new(),
                                result: Err(e),
                            };
                        }
                    }
                } else {
                    Vec::new()
                };

                let new_total = match context.total_entries.checked_add(files.len()) {
                    Some(t) => t,
                    None => {
                        join_set.shutdown().await;
                        return TopLevelScanOutcome {
                            part_id,
                            context,
                            items: Vec::new(),
                            result: Err(AttachmentError::Resource),
                        };
                    }
                };
                context.total_entries = new_total;
                if context.total_entries as f64 > compiled.policy.max_total_entries as f64 {
                    context.entries_exceeded = true;
                }

                groups[group_id].listed = true;

                if !context.entries_exceeded && !context.timeouted && !context.bytes_exceeded {
                    let group_prefix = groups[group_id].prefix.clone();
                    let group_depth = groups[group_id].depth;
                    let parent_file = groups[group_id].file.clone();

                    for name in files {
                        let is_archive = match check_is_archive(
                            &primitives,
                            &compiled,
                            &name,
                            hard_deadline,
                            &stamp,
                            caps.primitive_timeout,
                        )
                        .await
                        {
                            Ok(isa) => isa,
                            Err(e) => {
                                join_set.shutdown().await;
                                return TopLevelScanOutcome {
                                    part_id,
                                    context,
                                    items: Vec::new(),
                                    result: Err(e),
                                };
                            }
                        };

                        if !is_archive {
                            let full = match joined(&group_prefix, &name, caps.max_note_units) {
                                Ok(u) => u,
                                Err(e) => {
                                    join_set.shutdown().await;
                                    return TopLevelScanOutcome {
                                        part_id,
                                        context,
                                        items: Vec::new(),
                                        result: Err(e),
                                    };
                                }
                            };
                            groups[group_id].items.push(full);
                        } else {
                            if group_depth as i64 >= compiled.policy.max_depth {
                                context.depth_exceeded = true;
                                continue;
                            }
                            if group_depth >= caps.max_archive_depth {
                                join_set.shutdown().await;
                                return TopLevelScanOutcome {
                                    part_id,
                                    context,
                                    items: Vec::new(),
                                    result: Err(AttachmentError::Resource),
                                };
                            }
                            let full = match joined(&group_prefix, &name, caps.max_note_units) {
                                Ok(u) => u,
                                Err(e) => {
                                    join_set.shutdown().await;
                                    return TopLevelScanOutcome {
                                        part_id,
                                        context,
                                        items: Vec::new(),
                                        result: Err(e),
                                    };
                                }
                            };
                            let child_id = groups.len();
                            groups[group_id].pending_children += 1;
                            groups.push(GroupNode {
                                parent_id: Some(group_id),
                                file: parent_file.clone(),
                                prefix: full.clone(),
                                depth: group_depth + 1,
                                items: vec![full],
                                pending_children: 0,
                                listed: false,
                            });

                            let cmd = commands.clone();
                            let member_name = name.clone();
                            let pf = parent_file.clone();
                            #[cfg(all(test, target_os = "linux"))]
                            let control = barriers.get_extract_control(&member_name);
                            join_set.spawn(async move {
                                #[cfg(all(test, target_os = "linux"))]
                                let res = cmd
                                    .test_extract_with_control(
                                        &pf,
                                        &member_name,
                                        source_deadline,
                                        control,
                                    )
                                    .await;
                                #[cfg(not(all(test, target_os = "linux")))]
                                let res = cmd.extract(&pf, &member_name, source_deadline).await;
                                ScanEvent::ExtractDone {
                                    group_id: child_id,
                                    result: res,
                                }
                            });
                        }
                    }
                }

                if let Some(root) = complete_group(group_id, &mut groups) {
                    final_items = std::mem::take(&mut groups[root].items);
                    root_done = true;
                    break;
                }
            }

            ScanEvent::ExtractDone { group_id, result } => {
                let extracted = match result {
                    Ok(ext) => ext,
                    Err(err) => {
                        join_set.shutdown().await;
                        return TopLevelScanOutcome {
                            part_id,
                            context,
                            items: Vec::new(),
                            result: Err(archive_error(err)),
                        };
                    }
                };
                let successful = match check_observation(
                    &extracted.observation,
                    &mut context,
                    &stamp,
                    hard_deadline,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        join_set.shutdown().await;
                        return TopLevelScanOutcome {
                            part_id,
                            context,
                            items: Vec::new(),
                            result: Err(e),
                        };
                    }
                };

                let new_bytes = match context
                    .total_bytes
                    .checked_add(extracted.observation.output_bytes)
                {
                    Some(b) => b,
                    None => {
                        join_set.shutdown().await;
                        return TopLevelScanOutcome {
                            part_id,
                            context,
                            items: Vec::new(),
                            result: Err(AttachmentError::Resource),
                        };
                    }
                };
                context.total_bytes = new_bytes;
                if context.total_bytes as f64 > compiled.policy.max_total_bytes as f64 {
                    context.bytes_exceeded = true;
                }

                let can_recurse = successful
                    && !context.bytes_exceeded
                    && !context.timeouted
                    && !context.entries_exceeded;
                let depth = groups[group_id].depth;

                if can_recurse {
                    if (depth as i64) < compiled.policy.max_depth && depth < caps.max_archive_depth
                    {
                        groups[group_id].file = extracted.file.clone();
                        let cmd = commands.clone();
                        let ext_file = extracted.file.clone();
                        #[cfg(all(test, target_os = "linux"))]
                        let control = barriers.get_list_control(&groups[group_id].prefix);
                        join_set.spawn(async move {
                            #[cfg(all(test, target_os = "linux"))]
                            let res = cmd
                                .test_list_with_control(&ext_file, source_deadline, control)
                                .await;
                            #[cfg(not(all(test, target_os = "linux")))]
                            let res = cmd.list(&ext_file, source_deadline).await;
                            ScanEvent::ListDone {
                                group_id,
                                result: res,
                            }
                        });
                    } else {
                        if depth as i64 >= compiled.policy.max_depth {
                            context.depth_exceeded = true;
                        }
                        groups[group_id].listed = true;
                        if let Some(root) = complete_group(group_id, &mut groups) {
                            final_items = std::mem::take(&mut groups[root].items);
                            root_done = true;
                            break;
                        }
                    }
                } else {
                    groups[group_id].listed = true;
                    if let Some(root) = complete_group(group_id, &mut groups) {
                        final_items = std::mem::take(&mut groups[root].items);
                        root_done = true;
                        break;
                    }
                }
            }
        }
    }

    if !root_done && !groups.is_empty() {
        final_items = std::mem::take(&mut groups[0].items);
    }
    join_set.shutdown().await;

    TopLevelScanOutcome {
        part_id,
        context,
        items: final_items,
        result: Ok(()),
    }
}
fn archive_lines(bytes: &[u8], cap: usize) -> Result<Vec<Vec<u16>>, AttachmentError> {
    let text = String::from_utf8_lossy(bytes);
    let mut result = Vec::new();
    let newlines = text.as_bytes().iter().filter(|b| **b == b'\n').count();
    for (index, part) in text.split('\n').enumerate() {
        let has_newline = newlines > index;
        let part = if has_newline {
            part.strip_suffix('\r').unwrap_or(part)
        } else {
            part
        };
        if part.is_empty() {
            continue;
        }
        if result.len() >= cap {
            return Err(AttachmentError::Resource);
        }
        push(&mut result, units(part))?;
    }
    Ok(result)
}
fn joined(prefix: &[u16], name: &[u16], cap: usize) -> Result<Vec<u16>, AttachmentError> {
    let length = prefix
        .len()
        .checked_add(name.len())
        .and_then(|n| n.checked_add(usize::from(!prefix.is_empty())))
        .filter(|n| *n <= cap)
        .ok_or(AttachmentError::Resource)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| AttachmentError::Resource)?;
    output.extend_from_slice(prefix);
    if !prefix.is_empty() {
        output.push(u16::from(b'/'));
    }
    output.extend_from_slice(name);
    Ok(output)
}
fn reply_text(
    prefix: &str,
    item: &[u16],
    suffix: &str,
    cap: usize,
) -> Result<Vec<u16>, AttachmentError> {
    let mut output = units(prefix);
    let length = output
        .len()
        .checked_add(item.len())
        .and_then(|n| n.checked_add(suffix.encode_utf16().count()))
        .filter(|n| *n <= cap)
        .ok_or(AttachmentError::Resource)?;
    output
        .try_reserve_exact(length - output.len())
        .map_err(|_| AttachmentError::Resource)?;
    output.extend_from_slice(item);
    output.extend(suffix.encode_utf16());
    Ok(output)
}
fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(output, "{byte:02x}").expect("String write");
    }
    output
}
fn push<T>(items: &mut Vec<T>, item: T) -> Result<(), AttachmentError> {
    items
        .try_reserve(1)
        .map_err(|_| AttachmentError::Resource)?;
    items.push(item);
    Ok(())
}
fn primitive_error(error: PrimitiveError) -> AttachmentError {
    match error {
        PrimitiveError::Limit => AttachmentError::Resource,
        PrimitiveError::Timeout => AttachmentError::Timeout,
        PrimitiveError::Protocol => AttachmentError::Protocol,
        PrimitiveError::InvalidInput => AttachmentError::InvalidPolicy,
        PrimitiveError::Busy | PrimitiveError::Unavailable | PrimitiveError::Profile => {
            AttachmentError::Unavailable
        }
    }
}
fn archive_error(error: ArchiveError) -> AttachmentError {
    match error {
        ArchiveError::Resource | ArchiveError::Busy => AttachmentError::Resource,
        ArchiveError::CleanupUnknown => AttachmentError::CleanupUnknown,
        ArchiveError::Closed | ArchiveError::InvalidInput => AttachmentError::InvalidState,
        _ => AttachmentError::Unavailable,
    }
}

#[cfg(test)]
#[path = "attachment/tests.rs"]
mod tests;
