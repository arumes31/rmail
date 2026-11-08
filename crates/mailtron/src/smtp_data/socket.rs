//! Owned asynchronous DATA reader; no SMTP command dispatch or message grant.
//! The read task keeps observing the bounded post-Dot quarantine independently
//! of the consumer's header/policy awaits. Reply handoff discards that remainder.
use super::response::{DataResponseError, DataResponseLimits};
use super::{
    DataFrame, DataFramer, DataFramingError, DataFramingLimits, DataFramingProfile, PostDataSummary,
};
use std::{future::poll_fn, pin::Pin, task::Poll, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug)]
pub struct DataSocketTimeouts {
    pub idle: Duration,
    pub total: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataSocketError {
    Framing(DataFramingError),
    Timeout,
    Closed,
    Io,
    Aborted,
    InvalidState,
    BareLf,
}
impl std::fmt::Display for DataSocketError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "DATA socket: {self:?}")
    }
}
impl std::error::Error for DataSocketError {}
impl From<DataFramingError> for DataSocketError {
    fn from(error: DataFramingError) -> Self {
        Self::Framing(error)
    }
}

pub struct DataSocketBoundary<R> {
    reader: R,
    summary: PostDataSummary,
    wire_bytes: u64,
    emitted_bytes: u64,
    line_length_exceeded: bool,
    deferred: Zeroizing<Vec<u8>>,
}

pub(crate) struct ResponseExchange<R, W> {
    pub(crate) reader: R,
    pub(crate) writer: W,
    pub(crate) summary: PostDataSummary,
    pub(crate) deferred: Zeroizing<Vec<u8>>,
}

enum FinishRequest {
    Boundary,
    Response {
        cutoff: oneshot::Sender<PostDataSummary>,
        written: oneshot::Receiver<()>,
        deferred_limit: usize,
    },
}
impl<R> DataSocketBoundary<R> {
    pub fn summary(&self) -> PostDataSummary {
        self.summary
    }
    pub fn wire_bytes(&self) -> u64 {
        self.wire_bytes
    }
    pub fn emitted_bytes(&self) -> u64 {
        self.emitted_bytes
    }
    pub fn line_length_exceeded(&self) -> bool {
        self.line_length_exceeded
    }
    pub fn into_reader(self) -> R {
        self.reader
    }
}

pub struct DataSocketReader<R: AsyncRead + Unpin + Send + 'static> {
    frames: mpsc::Receiver<DataFrame>,
    task: Option<JoinHandle<Result<DataSocketBoundary<R>, DataResponseError>>>,
    finish: Option<oneshot::Sender<FinishRequest>>,
    terminal: Option<DataSocketError>,
    dot_seen: bool,
    total_end: Instant,
}
pub(crate) struct PreparedDataRead {
    framer: DataFramer,
    timeouts: DataSocketTimeouts,
    runtime: tokio::runtime::Handle,
}
impl<R: AsyncRead + Unpin + Send + 'static> DataSocketReader<R> {
    pub(crate) fn awaiting_reply_is_live(&self) -> bool {
        self.dot_seen
            && self.terminal.is_none()
            && self.finish.is_some()
            && self.task.as_ref().is_some_and(|task| !task.is_finished())
    }
    pub(crate) fn prepare_start(
        profile: DataFramingProfile,
        limits: DataFramingLimits,
        timeouts: DataSocketTimeouts,
    ) -> Result<PreparedDataRead, DataSocketError> {
        let framer = DataFramer::new(profile, limits)?;
        Deadlines::validate(timeouts)?;
        Ok(PreparedDataRead {
            framer,
            timeouts,
            runtime: tokio::runtime::Handle::try_current()
                .map_err(|_| DataSocketError::InvalidState)?,
        })
    }
    pub fn start(
        reader: R,
        profile: DataFramingProfile,
        limits: DataFramingLimits,
        timeouts: DataSocketTimeouts,
    ) -> Result<Self, DataSocketError> {
        Self::start_prepared(reader, Self::prepare_start(profile, limits, timeouts)?)
    }
    pub(crate) fn start_prepared(
        reader: R,
        prepared: PreparedDataRead,
    ) -> Result<Self, DataSocketError> {
        Self::start_prepared_bounded(reader, prepared, None)
    }
    pub(crate) fn start_prepared_bounded(
        reader: R,
        prepared: PreparedDataRead,
        connection_deadline: Option<Instant>,
    ) -> Result<Self, DataSocketError> {
        let PreparedDataRead {
            framer,
            timeouts,
            runtime,
        } = prepared;
        // Preparation validates durations, but only activation anchors DATA
        // time. In the real entry path this is strictly after the 354 ACK.
        let mut deadlines = Deadlines::new(timeouts)?;
        if let Some(connection_deadline) = connection_deadline {
            deadlines.total_end = deadlines.total_end.min(connection_deadline);
        }
        let total_end = deadlines.total_end;
        let (sender, frames) = mpsc::channel(1);
        let (finish, requested) = oneshot::channel();
        let task = runtime.spawn(run(reader, framer, sender, requested, deadlines));
        Ok(Self {
            frames,
            task: Some(task),
            finish: Some(finish),
            terminal: None,
            dot_seen: false,
            total_end,
        })
    }

    pub async fn next_frame(&mut self) -> Result<DataFrame, DataSocketError> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        if self.dot_seen {
            return Err(DataSocketError::InvalidState);
        }
        let Some(frame) = self.frames.recv().await else {
            let error = self.task_error().await;
            self.terminal = Some(error);
            return Err(error);
        };
        if frame.is_dot() {
            // A same-read flood is rejected before Dot is sent at all. Also
            // preserve a task failure already observed before queued Dot is
            // delivered, rather than handing out an obsolete successful Dot.
            if self.task.as_ref().is_some_and(JoinHandle::is_finished) {
                let error = self.task_error().await;
                self.terminal = Some(error);
                return Err(error);
            }
            self.dot_seen = true;
        } else if frame.is_bare_lf() {
            // Deliver the original offending frame once so the collector can
            // perform source counting; every subsequent operation is terminal.
            self.terminal = Some(DataSocketError::BareLf);
        }
        Ok(frame)
    }

    pub async fn reply_boundary(mut self) -> Result<DataSocketBoundary<R>, DataSocketError> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        if !self.dot_seen {
            return Err(DataSocketError::InvalidState);
        }
        if let Some(finish) = self.finish.take() {
            // A closed request receiver means the read task already failed;
            // its actual error is obtained below, not replaced by a send error.
            let _ = finish.send(FinishRequest::Boundary);
        }
        self.join().await
    }

    /// Private full-response handoff. The task retains the reader through the
    /// actual writer acknowledgement; cancellation of this future aborts it.
    pub(crate) async fn write_refusal<W: AsyncWrite + Unpin + Send>(
        mut self,
        mut writer: W,
        primary: &[u8],
        limits: DataResponseLimits,
    ) -> Result<ResponseExchange<R, W>, DataResponseError> {
        if let Some(error) = self.terminal {
            return Err(DataResponseError::Socket(error));
        }
        if !self.dot_seen {
            return Err(DataResponseError::InvalidState);
        }
        let now = Instant::now();
        if limits.deferred_bytes == 0 || limits.reply_bytes == 0 || limits.write_timeout.is_zero() {
            return Err(DataResponseError::InvalidLimits);
        }
        let write_end = now
            .checked_add(limits.write_timeout)
            .ok_or(DataResponseError::InvalidLimits)?
            .min(self.total_end);
        let (cutoff, observed) = oneshot::channel();
        let (written, acknowledged) = oneshot::channel();
        let finish = self.finish.take().ok_or(DataResponseError::InvalidState)?;
        if finish
            .send(FinishRequest::Response {
                cutoff,
                written: acknowledged,
                deferred_limit: limits.deferred_bytes,
            })
            .is_err()
        {
            return Err(self.response_task_error().await);
        }
        // A dead/panicked task drops cutoff; join preserves the actual error.
        let cutoff_result = timeout_at(write_end, observed).await;
        if Instant::now() >= write_end {
            return Err(DataResponseError::Timeout);
        }
        let summary = match cutoff_result.map_err(|_| DataResponseError::Timeout)? {
            Ok(summary) => summary,
            Err(_) => return Err(self.response_task_error().await),
        };
        const REFUSED: &[u8] = b"503 Bad sequence of commands - pipelined after end of DATA\r\n";
        let refusals = summary.refused_commands;
        let reply_len = refusals
            .checked_mul(REFUSED.len())
            .and_then(|extra| primary.len().checked_add(extra))
            .filter(|length| *length <= limits.reply_bytes)
            .ok_or(DataResponseError::ReplyLimit)?;
        let mut reply = Zeroizing::new(Vec::new());
        reply
            .try_reserve_exact(reply_len)
            .map_err(|_| DataResponseError::ReplyLimit)?;
        reply.extend_from_slice(primary);
        for _ in 0..refusals {
            reply.extend_from_slice(REFUSED);
        }
        if Instant::now() >= write_end {
            return Err(DataResponseError::Timeout);
        }
        let write_result = {
            let write = timeout_at(write_end, async {
                writer
                    .write_all(&reply)
                    .await
                    .map_err(|_| DataResponseError::Io)?;
                writer.flush().await.map_err(|_| DataResponseError::Io)
            });
            tokio::pin!(write);
            tokio::select! {
                biased;
                task = self.join_response() => {
                    return Err(match task {
                        Err(error) => error,
                        Ok(_) => DataResponseError::InvalidState,
                    });
                }
                result = &mut write => result.map_err(|_| DataResponseError::Timeout)?,
            }
        };
        // A synchronous poll may return Ready only after the deadline. Tokio's
        // timeout cannot preempt it; check before propagating either result arm.
        if Instant::now() >= write_end {
            return Err(DataResponseError::Timeout);
        }
        write_result?;
        // No write success may conceal a task failure selected just afterward.
        if written.send(()).is_err() {
            return Err(self.response_task_error().await);
        }
        let boundary_result = timeout_at(write_end, self.join_response()).await;
        if Instant::now() >= write_end {
            return Err(DataResponseError::Timeout);
        }
        let boundary = boundary_result.map_err(|_| DataResponseError::Timeout)??;
        Ok(ResponseExchange {
            reader: boundary.reader,
            writer,
            summary: boundary.summary,
            deferred: boundary.deferred,
        })
    }

    pub fn cancel(&mut self) {
        self.terminal = Some(DataSocketError::Aborted);
        self.frames.close();
        self.finish.take();
        if let Some(task) = &self.task {
            task.abort();
        }
    }

    /// Explicit owner cleanup additionally waits for the aborted reader task.
    /// The handle stays owned by self if this cleanup future is itself dropped.
    pub(crate) async fn shutdown(&mut self) {
        self.cancel();
        if self.task.is_some() {
            let _ = self.join().await;
        }
    }

    async fn join(&mut self) -> Result<DataSocketBoundary<R>, DataSocketError> {
        self.join_response().await.map_err(|error| match error {
            DataResponseError::Socket(error) => error,
            _ => DataSocketError::InvalidState,
        })
    }

    async fn join_response(&mut self) -> Result<DataSocketBoundary<R>, DataResponseError> {
        let Some(task) = self.task.as_mut() else {
            return Err(DataResponseError::InvalidState);
        };
        // Await IN PLACE: cancellation must leave ownership of the handle in
        // self, so Drop can abort the task and its reader instead of detaching.
        let result = task.await;
        self.task.take();
        match result {
            Ok(result) => result,
            Err(error) if error.is_cancelled() => {
                Err(DataResponseError::Socket(DataSocketError::Aborted))
            }
            Err(_) => Err(DataResponseError::Socket(DataSocketError::Io)),
        }
    }

    async fn response_task_error(&mut self) -> DataResponseError {
        match self.join_response().await {
            Err(error) => error,
            Ok(_) => DataResponseError::InvalidState,
        }
    }

    async fn task_error(&mut self) -> DataSocketError {
        match self.join().await {
            Err(error) => error,
            // Boundary success is only possible after this owner requested it.
            // next_frame never makes such a request; fail closed on a mismatch.
            Ok(_) => DataSocketError::InvalidState,
        }
    }
}
impl<R: AsyncRead + Unpin + Send + 'static> Drop for DataSocketReader<R> {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

struct Deadlines {
    idle: Duration,
    idle_end: Instant,
    total_end: Instant,
}
impl Deadlines {
    fn validate(timeouts: DataSocketTimeouts) -> Result<(), DataSocketError> {
        if timeouts.idle.is_zero() || timeouts.total.is_zero() {
            return Err(DataFramingError::InvalidLimits.into());
        }
        let now = Instant::now();
        if now.checked_add(timeouts.idle).is_none() || now.checked_add(timeouts.total).is_none() {
            return Err(DataFramingError::InvalidLimits.into());
        }
        Ok(())
    }
    fn new(timeouts: DataSocketTimeouts) -> Result<Self, DataSocketError> {
        Self::validate(timeouts)?;
        let now = Instant::now();
        let idle_end = now
            .checked_add(timeouts.idle)
            .ok_or(DataFramingError::InvalidLimits)?;
        let total_end = now
            .checked_add(timeouts.total)
            .ok_or(DataFramingError::InvalidLimits)?;
        Ok(Self {
            idle: timeouts.idle,
            idle_end,
            total_end,
        })
    }
    fn end(&self) -> Instant {
        self.idle_end.min(self.total_end)
    }
    fn check(&self) -> Result<(), DataSocketError> {
        if Instant::now() >= self.end() {
            Err(DataSocketError::Timeout)
        } else {
            Ok(())
        }
    }
    fn received(&mut self) -> Result<(), DataSocketError> {
        self.idle_end = Instant::now()
            .checked_add(self.idle)
            .ok_or(DataFramingError::InvalidLimits)?;
        Ok(())
    }
}

async fn send_frame(
    sender: &mpsc::Sender<DataFrame>,
    frame: DataFrame,
    deadlines: &Deadlines,
) -> Result<(), DataSocketError> {
    deadlines.check()?;
    let result = timeout_at(deadlines.end(), sender.send(frame)).await;
    deadlines.check()?;
    result
        .map_err(|_| DataSocketError::Timeout)?
        .map_err(|_| DataSocketError::Aborted)
}

async fn run<R: AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    mut framer: DataFramer,
    sender: mpsc::Sender<DataFrame>,
    finish: oneshot::Receiver<FinishRequest>,
    mut deadlines: Deadlines,
) -> Result<DataSocketBoundary<R>, DataResponseError> {
    let mut buffer = [0u8; 4096];
    loop {
        deadlines.check()?;
        let result = timeout_at(deadlines.end(), reader.read(&mut buffer)).await;
        deadlines.check()?;
        let count = result
            .map_err(|_| DataSocketError::Timeout)?
            .map_err(|_| DataSocketError::Io)?;
        if count == 0 {
            return Err(DataResponseError::Socket(DataSocketError::Closed));
        }
        deadlines.received()?;
        let mut offset = 0;
        loop {
            deadlines.check()?;
            let step = framer.feed(&buffer[offset..count]);
            deadlines.check()?;
            let step = step.map_err(DataSocketError::from)?;
            let consumed = step.consumed();
            if consumed > count - offset {
                return Err(DataResponseError::Socket(DataSocketError::InvalidState));
            }
            offset += consumed;
            let Some(frame) = step.into_frame() else {
                if offset < count {
                    if consumed == 0 {
                        return Err(DataResponseError::Socket(DataSocketError::InvalidState));
                    }
                    continue;
                }
                break;
            };
            if frame.is_dot() {
                // The entire remainder of THIS read is admitted before Dot can
                // reach the consumer. A known flood cannot become a stale Dot.
                quarantine(&mut framer, &buffer[offset..count], &deadlines)?;
                send_frame(&sender, frame, &deadlines).await?;
                return post_dot(reader, framer, finish, deadlines, buffer).await;
            }
            let bare_lf = frame.is_bare_lf();
            send_frame(&sender, frame, &deadlines).await?;
            if bare_lf {
                return Err(DataResponseError::Socket(DataSocketError::BareLf));
            }
            // Even an empty suffix can emit an LF-bearing tail created by
            // source overlong-line wrapping. Do not wait for another read.
        }
    }
}

fn quarantine(
    framer: &mut DataFramer,
    bytes: &[u8],
    deadlines: &Deadlines,
) -> Result<(), DataSocketError> {
    deadlines.check()?;
    let step = framer.feed(bytes);
    deadlines.check()?;
    let step = step?;
    if step.consumed() != bytes.len() || step.into_frame().is_some() {
        return Err(DataSocketError::InvalidState);
    }
    Ok(())
}

async fn post_dot<R: AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    mut framer: DataFramer,
    mut finish: oneshot::Receiver<FinishRequest>,
    mut deadlines: Deadlines,
    mut buffer: [u8; 4096],
) -> Result<DataSocketBoundary<R>, DataResponseError> {
    loop {
        deadlines.check()?;
        tokio::select! {
            biased;
            requested = &mut finish => {
                let requested = requested.map_err(|_| DataSocketError::Aborted)?;
                deadlines.check()?;
                drain_ready(&mut reader, &mut framer, &mut buffer, &mut deadlines).await?;
                let summary = framer.reply_boundary().map_err(DataSocketError::from)?;
                deadlines.check()?;
                let deferred = match requested {
                    FinishRequest::Boundary => Zeroizing::new(Vec::new()),
                    FinishRequest::Response { cutoff, written, deferred_limit } => {
                        cutoff.send(summary).map_err(|_| DataSocketError::Aborted)?;
                        after_cutoff(&mut reader, written, deferred_limit, &mut deadlines, &mut buffer).await?
                    }
                };
                return Ok(DataSocketBoundary {
                    reader, summary, wire_bytes: framer.wire_bytes(),
                    emitted_bytes: framer.emitted_bytes(),
                    line_length_exceeded: framer.line_length_exceeded(),
                    deferred,
                });
            }
            result = timeout_at(deadlines.end(), reader.read(&mut buffer)) => {
                deadlines.check()?;
                let count = result.map_err(|_| DataSocketError::Timeout)?
                    .map_err(|_| DataSocketError::Io)?;
                if count == 0 { return Err(DataResponseError::Socket(DataSocketError::Closed)); }
                deadlines.received()?;
                quarantine(&mut framer, &buffer[..count], &deadlines)?;
            }
        }
    }
}

/// The source cutoff has cleared the old quarantine. Continue observing a
/// separate command buffer while the writer is pending, without dispatching it.
async fn after_cutoff<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut written: oneshot::Receiver<()>,
    limit: usize,
    deadlines: &mut Deadlines,
    buffer: &mut [u8; 4096],
) -> Result<Zeroizing<Vec<u8>>, DataResponseError> {
    let mut deferred = Zeroizing::new(Vec::new());
    loop {
        deadlines.check()?;
        tokio::select! {
            biased;
            acknowledged = &mut written => {
                acknowledged.map_err(|_| DataSocketError::Aborted)?;
                deadlines.check()?;
                // Pending bounds this observation, not physical kernel state.
                loop {
                    deadlines.check()?;
                    let result = read_ready(reader, buffer).await;
                    deadlines.check()?;
                    match result? {
                        None => return Ok(deferred),
                        Some(0) => return Err(DataSocketError::Closed.into()),
                        Some(count) => {
                            deadlines.received()?;
                            append_deferred(&mut deferred, &buffer[..count], limit)?;
                        }
                    }
                }
            }
            result = timeout_at(deadlines.end(), reader.read(&mut *buffer)) => {
                deadlines.check()?;
                let count = result.map_err(|_| DataSocketError::Timeout)?
                    .map_err(|_| DataSocketError::Io)?;
                if count == 0 { return Err(DataSocketError::Closed.into()); }
                deadlines.received()?;
                append_deferred(&mut deferred, &buffer[..count], limit)?;
            }
        }
    }
}

fn append_deferred(
    deferred: &mut Zeroizing<Vec<u8>>,
    bytes: &[u8],
    limit: usize,
) -> Result<(), DataResponseError> {
    let needed = deferred
        .len()
        .checked_add(bytes.len())
        .filter(|length| *length <= limit)
        .ok_or(DataResponseError::DeferredLimit)?;
    if needed > deferred.capacity() {
        let capacity = deferred.capacity().saturating_mul(2).max(needed).min(limit);
        let mut replacement = Zeroizing::new(Vec::new());
        replacement
            .try_reserve_exact(capacity)
            .map_err(|_| DataResponseError::DeferredLimit)?;
        replacement.extend_from_slice(deferred);
        // Ordinary Vec reallocation would release old credential-bearing
        // storage without zeroizing it. Drop the old wrapped allocation here.
        *deferred = replacement;
    }
    deferred.extend_from_slice(bytes);
    Ok(())
}

async fn read_ready<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8; 4096],
) -> Result<Option<usize>, DataSocketError> {
    poll_fn(|cx| {
        let mut output = ReadBuf::new(&mut *buffer);
        match Pin::new(&mut *reader).poll_read(cx, &mut output) {
            Poll::Pending => Poll::Ready(Ok(None)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(Some(output.filled().len()))),
            Poll::Ready(Err(_)) => Poll::Ready(Err(DataSocketError::Io)),
        }
    })
    .await
}

async fn drain_ready<R: AsyncRead + Unpin>(
    reader: &mut R,
    framer: &mut DataFramer,
    buffer: &mut [u8; 4096],
    deadlines: &mut Deadlines,
) -> Result<(), DataSocketError> {
    loop {
        deadlines.check()?;
        // One poll only: Pending ends the reply-boundary observation. There is
        // no blocking read or unbounded wait for future bytes. Continually ready
        // input is bounded by the framer's 8192-byte quarantine and work limit.
        let result = read_ready(reader, buffer).await;
        deadlines.check()?;
        match result? {
            None => return Ok(()),
            // Once EOF is actually observed it is terminal, irrespective of
            // whether a finish request or a read branch was selected first.
            Some(0) => return Err(DataSocketError::Closed),
            Some(count) => {
                deadlines.received()?;
                quarantine(framer, &buffer[..count], deadlines)?;
            }
        }
    }
}
