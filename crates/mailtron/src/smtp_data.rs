//! Bounded Haraka 3.3.5 DATA octet framing (MIT; LICENSES/haraka-MIT.txt).
//! A wire Dot and a reply boundary are not MIME, hook or queue completion.
mod response;
mod session;
mod socket;
pub(crate) use response::{
    CommandWriteAck, ConnectionIdentity, FinalRefusalCompletion, FinishedDataInput,
    PreparedPolicyRefusal,
};
pub use response::{
    ConnectionIoActor, DataIoGuard, DataResponseError, DataResponseLimits, DataResponseSession,
    RefusalReply,
};
pub use session::{DataSessionError, DataSocketSession, ObservedDataLine};
pub use socket::{DataSocketBoundary, DataSocketError, DataSocketReader, DataSocketTimeouts};

pub const MAX_POST_DATA_BYTES: usize = 8_192;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Explicit effective source setting, including the LF search window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataFramingProfile {
    pub line_length: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct DataFramingLimits {
    pub max_wire_bytes: u64,
    pub max_frames: u64,
    pub work_units: u64,
}
impl Default for DataFramingLimits {
    fn default() -> Self {
        Self {
            max_wire_bytes: 1_073_741_824,
            max_frames: 1_048_576,
            work_units: 4_294_967_296,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataFramingPhase {
    Receiving,
    AwaitingReply,
    RejectedBareLf,
    Failed,
    ReplyBoundary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataFramingError {
    InvalidProfile,
    InvalidLimits,
    InvalidState,
    WireLimit,
    FrameLimit,
    WorkLimit,
    PostDataFlood,
}
impl std::fmt::Display for DataFramingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DATA framing: {self:?}")
    }
}
impl std::error::Error for DataFramingError {}

/// Owns the unchanged physical frame; no formatting or authorization traits.
pub struct DataFrame {
    bytes: Vec<u8>,
}
impl DataFrame {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn is_dot(&self) -> bool {
        self.bytes == b".\r\n"
    }
    pub fn is_bare_lf(&self) -> bool {
        self.bytes.len() < 2 || self.bytes[self.bytes.len() - 2] != b'\r'
    }
}

pub struct DataFeed {
    consumed: usize,
    frame: Option<DataFrame>,
}
impl DataFeed {
    pub fn consumed(&self) -> usize {
        self.consumed
    }
    pub fn into_frame(self) -> Option<DataFrame> {
        self.frame
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostDataSummary {
    pub buffered_bytes: usize,
    /// Every LF-terminated quarantined command needs a separate 503 response.
    /// The future SMTP writer supplies those responses; nothing is dispatched.
    pub refused_commands: usize,
}

/// At most line_length+1 DATA bytes, or 8192 post-Dot bytes, are retained.
/// `feed(&[])` can drain a complete remainder produced by source line wrapping.
pub struct DataFramer {
    profile: DataFramingProfile,
    limits: DataFramingLimits,
    phase: DataFramingPhase,
    pending: Vec<u8>,
    wire_bytes: u64,
    emitted_bytes: u64,
    frames: u64,
    work: u64,
    line_length_exceeded: bool,
}
impl DataFramer {
    pub fn new(
        profile: DataFramingProfile,
        limits: DataFramingLimits,
    ) -> Result<Self, DataFramingError> {
        if !(4..=65_536).contains(&profile.line_length) {
            return Err(DataFramingError::InvalidProfile);
        }
        if [limits.max_wire_bytes, limits.max_frames, limits.work_units]
            .iter()
            .any(|&n| n == 0 || n > MAX_SAFE_INTEGER)
        {
            return Err(DataFramingError::InvalidLimits);
        }
        Ok(Self {
            profile,
            limits,
            phase: DataFramingPhase::Receiving,
            pending: Vec::with_capacity((profile.line_length + 1).max(MAX_POST_DATA_BYTES)),
            wire_bytes: 0,
            emitted_bytes: 0,
            frames: 0,
            work: 0,
            line_length_exceeded: false,
        })
    }
    pub fn phase(&self) -> DataFramingPhase {
        self.phase
    }
    pub fn pending_bytes(&self) -> &[u8] {
        &self.pending
    }
    pub fn wire_bytes(&self) -> u64 {
        self.wire_bytes
    }
    pub fn emitted_bytes(&self) -> u64 {
        self.emitted_bytes
    }
    pub fn frames(&self) -> u64 {
        self.frames
    }
    pub fn line_length_exceeded(&self) -> bool {
        self.line_length_exceeded
    }

    /// Emits at most one frame. The caller must retry the unconsumed suffix,
    /// including an empty suffix while a frame was emitted on the last call.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<DataFeed, DataFramingError> {
        match self.phase {
            DataFramingPhase::AwaitingReply => return self.quarantine(chunk),
            DataFramingPhase::Receiving => (),
            _ => return Err(DataFramingError::InvalidState),
        }
        if self.pending.last() == Some(&b'\n') {
            return self.emit(0);
        }
        for (index, &byte) in chunk.iter().enumerate() {
            if self.wire_bytes == self.limits.max_wire_bytes {
                return Err(self.fail(DataFramingError::WireLimit));
            }
            self.charge(1)?;
            self.wire_bytes += 1;
            self.pending.push(byte);
            // indexOfLF searches only offsets strictly less than maxlength.
            // Thus a new LF at offset maxlength still requires source wrapping.
            if self.pending.len() > self.profile.line_length {
                return self.wrap(index + 1);
            }
            if byte == b'\n' {
                return self.emit(index + 1);
            }
        }
        Ok(DataFeed {
            consumed: chunk.len(),
            frame: None,
        })
    }

    pub fn reply_boundary(&mut self) -> Result<PostDataSummary, DataFramingError> {
        if self.phase != DataFramingPhase::AwaitingReply {
            return Err(DataFramingError::InvalidState);
        }
        self.charge(self.pending.len() as u64 + 1)?;
        let summary = PostDataSummary {
            buffered_bytes: self.pending.len(),
            refused_commands: self.pending.iter().filter(|&&byte| byte == b'\n').count(),
        };
        self.pending.clear();
        self.phase = DataFramingPhase::ReplyBoundary;
        Ok(summary)
    }

    fn emit(&mut self, consumed: usize) -> Result<DataFeed, DataFramingError> {
        self.book_frame(self.pending.len())?;
        let frame = DataFrame {
            bytes: std::mem::replace(
                &mut self.pending,
                Vec::with_capacity((self.profile.line_length + 1).max(MAX_POST_DATA_BYTES)),
            ),
        };
        if frame.is_dot() {
            self.phase = DataFramingPhase::AwaitingReply;
        } else if frame.is_bare_lf() {
            self.phase = DataFramingPhase::RejectedBareLf;
        }
        Ok(DataFeed {
            consumed,
            frame: Some(frame),
        })
    }

    fn wrap(&mut self, consumed: usize) -> Result<DataFeed, DataFramingError> {
        self.book_frame(self.profile.line_length)?;
        self.line_length_exceeded = true;
        // pending has exactly maxlength+1 bytes. Split after maxlength-2,
        // append CRLF to that frame and prepend SP to the three-byte tail.
        let tail = self.pending.split_off(self.profile.line_length - 2);
        let mut bytes = std::mem::replace(
            &mut self.pending,
            Vec::with_capacity((self.profile.line_length + 1).max(MAX_POST_DATA_BYTES)),
        );
        bytes.extend_from_slice(b"\r\n");
        self.pending.push(b' ');
        self.pending.extend_from_slice(&tail);
        Ok(DataFeed {
            consumed,
            frame: Some(DataFrame { bytes }),
        })
    }

    fn quarantine(&mut self, chunk: &[u8]) -> Result<DataFeed, DataFramingError> {
        if chunk.len() > MAX_POST_DATA_BYTES - self.pending.len() {
            return Err(self.fail(DataFramingError::PostDataFlood));
        }
        self.charge(chunk.len() as u64 + 1)?;
        self.pending.extend_from_slice(chunk);
        Ok(DataFeed {
            consumed: chunk.len(),
            frame: None,
        })
    }
    fn book_frame(&mut self, length: usize) -> Result<(), DataFramingError> {
        if self.frames == self.limits.max_frames {
            return Err(self.fail(DataFramingError::FrameLimit));
        }
        if self.emitted_bytes > MAX_SAFE_INTEGER - length as u64 {
            return Err(self.fail(DataFramingError::WireLimit));
        }
        self.charge(4 * length as u64 + 32)?;
        self.frames += 1;
        self.emitted_bytes += length as u64;
        Ok(())
    }
    fn charge(&mut self, units: u64) -> Result<(), DataFramingError> {
        if units > self.limits.work_units - self.work {
            return Err(self.fail(DataFramingError::WorkLimit));
        }
        self.work += units;
        Ok(())
    }
    fn fail(&mut self, error: DataFramingError) -> DataFramingError {
        self.phase = DataFramingPhase::Failed;
        self.pending.clear();
        error
    }
}
