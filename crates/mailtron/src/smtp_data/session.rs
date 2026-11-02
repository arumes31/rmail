//! Concrete binding of the independent read task to one existing message owner.
use super::{
    DataFrame, DataFramingLimits, DataFramingProfile, DataSocketBoundary, DataSocketError,
    DataSocketReader, DataSocketTimeouts,
};
use crate::{
    data_headers::{DataPhase, DecodedDataError, LineDisposition},
    submission::SenderMessageInput,
};
use tokio::io::AsyncRead;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataSessionError {
    Socket(DataSocketError),
    Headers(DecodedDataError),
    InvalidState,
    LineProfileMismatch,
    MimeLimit,
}
impl std::fmt::Display for DataSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DATA socket session: {self:?}")
    }
}
impl std::error::Error for DataSessionError {}
impl From<DataSocketError> for DataSessionError {
    fn from(value: DataSocketError) -> Self {
        Self::Socket(value)
    }
}
impl From<DecodedDataError> for DataSessionError {
    fn from(value: DecodedDataError) -> Self {
        Self::Headers(value)
    }
}

/// Original frame and actual collector outcome. No body stream or MIME proof.
pub struct ObservedDataLine {
    frame: DataFrame,
    disposition: LineDisposition,
}
impl ObservedDataLine {
    pub(super) fn new(frame: DataFrame, disposition: LineDisposition) -> Self {
        Self { frame, disposition }
    }
    pub fn bytes(&self) -> &[u8] {
        self.frame.bytes()
    }
    pub fn disposition(&self) -> LineDisposition {
        self.disposition
    }
}

/// Holds the same owner through DATA and the asynchronous reply window.
/// Dropping an unfinished session aborts both capture and its owned read task.
pub struct DataSocketSession<'a, R: AsyncRead + Unpin + Send + 'static> {
    input: &'a mut SenderMessageInput,
    reader: Option<DataSocketReader<R>>,
    released: bool,
}
impl<'a, R: AsyncRead + Unpin + Send + 'static> DataSocketSession<'a, R> {
    /// The caller declares the successful 354 boundary. This library operation
    /// does not send 354 or accept MAIL/RCPT in the SMTP listener.
    pub fn start(
        input: &'a mut SenderMessageInput,
        reader: R,
        profile: DataFramingProfile,
        limits: DataFramingLimits,
        timeouts: DataSocketTimeouts,
    ) -> Result<Self, DataSessionError> {
        if input.headers().phase() != DataPhase::Before354 {
            return Err(DataSessionError::InvalidState);
        }
        if profile.line_length > input.framed_line_limit() {
            return Err(DataSessionError::LineProfileMismatch);
        }
        // Validate/start before changing the owner's 354 state. Spawned tasks
        // cannot poll until this synchronous constructor yields to the runtime.
        let mut reader = DataSocketReader::start(reader, profile, limits, timeouts)?;
        if let Err(error) = input.reset_counter_after_354() {
            reader.cancel();
            return Err(DataSessionError::Headers(error));
        }
        Ok(Self {
            input,
            reader: Some(reader),
            released: false,
        })
    }
    /// A mutable owner reference would allow replacing the entire message.
    pub fn input(&self) -> &SenderMessageInput {
        self.input
    }
    pub async fn next_line(
        &mut self,
        mime_count: u64,
    ) -> Result<ObservedDataLine, DataSessionError> {
        if self.input.headers().phase() != DataPhase::Receiving {
            return Err(DataSessionError::InvalidState);
        }
        let mut pending = PendingSession {
            session: self,
            finished: false,
        };
        let frame = pending
            .session
            .reader
            .as_mut()
            .ok_or(DataSessionError::InvalidState)?
            .next_frame()
            .await?;
        let line = observe_frame(pending.session.input, frame, mime_count).await?;
        pending.finished = true;
        Ok(line)
    }

    pub async fn finish_reference_headers(&mut self) -> Result<(), DataSessionError> {
        let mut pending = PendingSession {
            session: self,
            finished: false,
        };
        pending.session.input.finish_reference_headers().await?;
        pending.finished = true;
        Ok(())
    }

    /// Discard quarantined input and return the original endpoint. The SMTP
    /// writer must still write its response and the counted 503 replies.
    /// This is a read-side observation cutoff, not a response acknowledgment.
    /// A production response actor must couple it to its writer before opening
    /// command mode; this library operation does not establish that coupling.
    pub async fn reply_boundary(mut self) -> Result<DataSocketBoundary<R>, DataSessionError> {
        if !matches!(
            self.input.headers().phase(),
            DataPhase::EndSeen | DataPhase::RawFinished
        ) {
            return Err(DataSessionError::InvalidState);
        }
        let reader = self.reader.take().ok_or(DataSessionError::InvalidState)?;
        let boundary = reader.reply_boundary().await?;
        self.released = true;
        Ok(boundary)
    }

    pub async fn close(mut self) {
        self.input.abort();
        if let Some(reader) = self.reader.as_mut() {
            reader.shutdown().await;
        }
    }
    fn abort(&mut self) {
        self.input.abort();
        if let Some(reader) = self.reader.as_mut() {
            reader.cancel();
        }
    }
}

pub(super) async fn observe_frame(
    input: &mut SenderMessageInput,
    frame: DataFrame,
    mime_count: u64,
) -> Result<ObservedDataLine, DataSessionError> {
    let disposition = input.observe_framed_line(frame.bytes(), mime_count).await?;
    match disposition {
        LineDisposition::BareLfRejected => Err(DataSessionError::Socket(DataSocketError::BareLf)),
        LineDisposition::MimeLimitRejected => Err(DataSessionError::MimeLimit),
        _ => Ok(ObservedDataLine { frame, disposition }),
    }
}
impl<R: AsyncRead + Unpin + Send + 'static> Drop for DataSocketSession<'_, R> {
    fn drop(&mut self) {
        if !self.released {
            self.abort();
        }
    }
}
struct PendingSession<'s, 'a, R: AsyncRead + Unpin + Send + 'static> {
    session: &'s mut DataSocketSession<'a, R>,
    finished: bool,
}
impl<R: AsyncRead + Unpin + Send + 'static> Drop for PendingSession<'_, '_, R> {
    fn drop(&mut self) {
        if !self.finished {
            self.session.abort();
        }
    }
}
