//! Bounded local observations, never SMTP/clean/queue authority or telemetry.
use super::{AttachmentItem, AttachmentNotes, PatternList};
use std::collections::VecDeque;

const RECORDS: usize = 128;
const UNITS: usize = 65_536;
const TEXT_UNITS: usize = 4096;
const PATTERNS: usize = 128;

#[derive(Clone, Debug)]
pub struct AttachmentDiagnosticText {
    units: Box<[u16]>,
    omitted_units: u64,
}
impl AttachmentDiagnosticText {
    pub fn units(&self) -> &[u16] {
        &self.units
    }
    pub fn omitted_units(&self) -> u64 {
        self.omitted_units
    }
    pub fn is_truncated(&self) -> bool {
        self.omitted_units != 0
    }
    fn capture(input: impl Iterator<Item = u16>) -> Self {
        let mut units = Vec::new();
        let mut omitted_units = 0u64;
        for unit in input {
            if units.len() < TEXT_UNITS {
                units.push(unit);
            } else {
                omitted_units = omitted_units.saturating_add(1);
            }
        }
        Self {
            units: units.into_boxed_slice(),
            omitted_units,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachmentDiagnosticDisposition {
    Allowed,
    Denied,
    SoftFailure,
}

/// These are actual stage observations, not evidence that a reply was written
/// or a message was accepted. UTF16 remains data, including lone surrogates.
#[derive(Clone, Debug)]
pub enum AttachmentDiagnosticRecord {
    Profile {
        message_uuid: AttachmentDiagnosticText,
        source_key: AttachmentDiagnosticText,
        policy_version: u64,
        configured_allow_encrypted_archives: bool,
        invalid_patterns: Vec<(&'static str, usize)>,
        omitted_patterns: u64,
    },
    Attachment {
        message_uuid: AttachmentDiagnosticText,
        source_key: AttachmentDiagnosticText,
        policy_version: u64,
        filename: AttachmentDiagnosticText,
        ctype: AttachmentDiagnosticText,
        extension: AttachmentDiagnosticText,
        md5: AttachmentDiagnosticText,
        bytes: u64,
    },
    Completion {
        message_uuid: AttachmentDiagnosticText,
        source_key: AttachmentDiagnosticText,
        policy_version: u64,
        disposition: AttachmentDiagnosticDisposition,
        attachments: usize,
        ctypes: usize,
        files: usize,
        archive_files: usize,
    },
}
impl AttachmentDiagnosticRecord {
    fn units(&self) -> usize {
        match self {
            Self::Profile {
                message_uuid,
                source_key,
                ..
            }
            | Self::Completion {
                message_uuid,
                source_key,
                ..
            } => message_uuid.units.len() + source_key.units.len(),
            Self::Attachment {
                message_uuid,
                source_key,
                filename,
                ctype,
                extension,
                md5,
                ..
            } => [message_uuid, source_key, filename, ctype, extension, md5]
                .iter()
                .map(|text| text.units.len())
                .sum(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AttachmentDiagnosticSnapshot {
    records: Vec<AttachmentDiagnosticRecord>,
    dropped_records: u64,
    retained_units: usize,
}
impl AttachmentDiagnosticSnapshot {
    pub fn records(&self) -> &[AttachmentDiagnosticRecord] {
        &self.records
    }
    pub fn dropped_records(&self) -> u64 {
        self.dropped_records
    }
    pub fn retained_units(&self) -> usize {
        self.retained_units
    }
}

#[derive(Default)]
pub(super) struct DiagnosticRing {
    records: VecDeque<AttachmentDiagnosticRecord>,
    dropped: u64,
    units: usize,
}
impl DiagnosticRing {
    fn push(&mut self, record: AttachmentDiagnosticRecord) {
        let units = record.units();
        while self.records.len() >= RECORDS || self.units + units > UNITS {
            if let Some(old) = self.records.pop_front() {
                self.units -= old.units();
                self.dropped = self.dropped.saturating_add(1);
            } else {
                self.dropped = self.dropped.saturating_add(1);
                return;
            }
        }
        self.units += units;
        self.records.push_back(record);
    }
    pub(super) fn profile(&mut self, notes: &AttachmentNotes) {
        let invalid_patterns = notes
            .invalid_patterns
            .iter()
            .take(PATTERNS)
            .map(|(list, index)| {
                let name = match list {
                    PatternList::Filename => "filename",
                    PatternList::ContentType => "ctype",
                    PatternList::ArchiveFilename => "archive-filename",
                };
                (name, *index)
            })
            .collect();
        self.push(AttachmentDiagnosticRecord::Profile {
            message_uuid: AttachmentDiagnosticText::capture(notes.message_uuid.encode_utf16()),
            source_key: AttachmentDiagnosticText::capture(notes.source_key.encode_utf16()),
            policy_version: notes.policy_version,
            configured_allow_encrypted_archives: notes.configured_allow_encrypted_archives,
            invalid_patterns,
            omitted_patterns: notes.invalid_patterns.len().saturating_sub(PATTERNS) as u64,
        });
    }
    pub(super) fn attachment(&mut self, notes: &AttachmentNotes, item: &AttachmentItem) {
        let capture = |units: &[u16]| AttachmentDiagnosticText::capture(units.iter().copied());
        self.push(AttachmentDiagnosticRecord::Attachment {
            message_uuid: AttachmentDiagnosticText::capture(notes.message_uuid.encode_utf16()),
            source_key: AttachmentDiagnosticText::capture(notes.source_key.encode_utf16()),
            policy_version: notes.policy_version,
            filename: capture(&item.filename),
            ctype: capture(&item.ctype),
            extension: capture(&item.extension),
            md5: AttachmentDiagnosticText::capture(item.md5.encode_utf16()),
            bytes: item.bytes,
        });
    }
    pub(super) fn completion(
        &mut self,
        notes: &AttachmentNotes,
        disposition: AttachmentDiagnosticDisposition,
    ) {
        self.push(AttachmentDiagnosticRecord::Completion {
            message_uuid: AttachmentDiagnosticText::capture(notes.message_uuid.encode_utf16()),
            source_key: AttachmentDiagnosticText::capture(notes.source_key.encode_utf16()),
            policy_version: notes.policy_version,
            disposition,
            attachments: notes.attachments.len(),
            ctypes: notes.ctypes.len(),
            files: notes.files.len(),
            archive_files: notes.archive_files.len(),
        });
    }
    pub(super) fn snapshot(&self) -> AttachmentDiagnosticSnapshot {
        AttachmentDiagnosticSnapshot {
            records: self.records.iter().cloned().collect(),
            dropped_records: self.dropped,
            retained_units: self.units,
        }
    }
}
