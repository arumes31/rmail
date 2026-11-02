//! Owned asynchronous DATA reader; no SMTP command dispatch or message grant.
//! The read task keeps observing the bounded post-Dot quarantine independently
//! of the consumer's header/policy awaits. Reply handoff discards that remainder.
use super::{
    DataFrame, DataFramer, DataFramingError, DataFramingLimits, DataFramingProfile, PostDataSummary,
};
use std::{future::poll_fn, pin::Pin, task::Poll, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, timeout_at},
};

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
    task: Option<JoinHandle<Result<DataSocketBoundary<R>, DataSocketError>>>,
    finish: Option<oneshot::Sender<()>>,
    terminal: Option<DataSocketError>,
    dot_seen: bool,
}
impl<R: AsyncRead + Unpin + Send + 'static> DataSocketReader<R> {
    pub fn start(
        reader: R,
        profile: DataFramingProfile,
        limits: DataFramingLimits,
        timeouts: DataSocketTimeouts,
    ) -> Result<Self, DataSocketError> {
        let framer = DataFramer::new(profile, limits)?;
        let deadlines = Deadlines::new(timeouts)?;
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| DataSocketError::InvalidState)?;
        let (sender, frames) = mpsc::channel(1);
        let (finish, requested) = oneshot::channel();
        let task = runtime.spawn(run(reader, framer, sender, requested, deadlines));
        Ok(Self {
            frames,
            task: Some(task),
            finish: Some(finish),
            terminal: None,
            dot_seen: false,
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
            let _ = finish.send(());
        }
        self.join().await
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
        let Some(task) = self.task.as_mut() else {
            return Err(DataSocketError::InvalidState);
        };
        // Await IN PLACE: cancellation must leave ownership of the handle in
        // self, so Drop can abort the task and its reader instead of detaching.
        let result = task.await;
        self.task.take();
        match result {
            Ok(result) => result,
            Err(error) if error.is_cancelled() => Err(DataSocketError::Aborted),
            Err(_) => Err(DataSocketError::Io),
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
    fn new(timeouts: DataSocketTimeouts) -> Result<Self, DataSocketError> {
        if timeouts.idle.is_zero() || timeouts.total.is_zero() {
            return Err(DataFramingError::InvalidLimits.into());
        }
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
    finish: oneshot::Receiver<()>,
    mut deadlines: Deadlines,
) -> Result<DataSocketBoundary<R>, DataSocketError> {
    let mut buffer = [0u8; 4096];
    loop {
        deadlines.check()?;
        let result = timeout_at(deadlines.end(), reader.read(&mut buffer)).await;
        deadlines.check()?;
        let count = result
            .map_err(|_| DataSocketError::Timeout)?
            .map_err(|_| DataSocketError::Io)?;
        if count == 0 {
            return Err(DataSocketError::Closed);
        }
        deadlines.received()?;
        let mut offset = 0;
        loop {
            deadlines.check()?;
            let step = framer.feed(&buffer[offset..count]);
            deadlines.check()?;
            let step = step?;
            let consumed = step.consumed();
            if consumed > count - offset {
                return Err(DataSocketError::InvalidState);
            }
            offset += consumed;
            let Some(frame) = step.into_frame() else {
                if offset < count {
                    if consumed == 0 {
                        return Err(DataSocketError::InvalidState);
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
                return Err(DataSocketError::BareLf);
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
    mut finish: oneshot::Receiver<()>,
    mut deadlines: Deadlines,
    mut buffer: [u8; 4096],
) -> Result<DataSocketBoundary<R>, DataSocketError> {
    loop {
        deadlines.check()?;
        tokio::select! {
            biased;
            requested = &mut finish => {
                requested.map_err(|_| DataSocketError::Aborted)?;
                deadlines.check()?;
                drain_ready(&mut reader, &mut framer, &mut buffer, &mut deadlines).await?;
                let summary = framer.reply_boundary()?;
                deadlines.check()?;
                return Ok(DataSocketBoundary {
                    reader, summary, wire_bytes: framer.wire_bytes(),
                    emitted_bytes: framer.emitted_bytes(),
                    line_length_exceeded: framer.line_length_exceeded(),
                });
            }
            result = timeout_at(deadlines.end(), reader.read(&mut buffer)) => {
                deadlines.check()?;
                let count = result.map_err(|_| DataSocketError::Timeout)?
                    .map_err(|_| DataSocketError::Io)?;
                if count == 0 { return Err(DataSocketError::Closed); }
                deadlines.received()?;
                quarantine(&mut framer, &buffer[..count], &deadlines)?;
            }
        }
    }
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
        let result = poll_fn(|cx| {
            let mut output = ReadBuf::new(&mut *buffer);
            match Pin::new(&mut *reader).poll_read(cx, &mut output) {
                Poll::Pending => Poll::Ready(Ok(None)),
                Poll::Ready(Ok(())) => Poll::Ready(Ok(Some(output.filled().len()))),
                Poll::Ready(Err(_)) => Poll::Ready(Err(DataSocketError::Io)),
            }
        })
        .await;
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
