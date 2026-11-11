//! Bounded MessageStream storage/replay adapted from haraka-message-stream2.0.8.
//! See LICENSES/haraka-message-stream-MIT.txt. No MIME, hook or queue authority.
#[cfg(test)]
mod body_buffer_tests;
mod storage;
#[cfg(test)]
mod tests;
mod transform;
pub use storage::SpoolService;
pub use transform::{ChunkEmitter, HeaderSkipper, LineTransformer};

use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    InvalidLimits,
    InvalidState,
    Resource,
    HeaderSize,
    Io,
    Timeout,
    Closed,
}
impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "message stream: {self:?}")
    }
}
impl std::error::Error for StreamError {}

#[derive(Clone, Copy, Debug)]
pub struct TransformLimits {
    pub max_buffer_bytes: usize,
    pub max_input_bytes: u64,
    pub max_output_bytes: u64,
    pub work_units: u64,
}
impl Default for TransformLimits {
    fn default() -> Self {
        Self {
            max_buffer_bytes: 2 * 1024 * 1024,
            max_input_bytes: 64 * 1024 * 1024,
            max_output_bytes: 64 * 1024 * 1024,
            work_units: 256 * 1024 * 1024,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LineEndings {
    #[default]
    CrLf,
    Lf,
}
impl LineEndings {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::CrLf => b"\r\n",
            Self::Lf => b"\n",
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct TransformOptions {
    pub line_endings: LineEndings,
    pub dot_stuffed: bool,
    pub ending_dot: bool,
    pub clamd_style: bool,
}
impl Default for TransformOptions {
    fn default() -> Self {
        Self {
            line_endings: LineEndings::CrLf,
            dot_stuffed: true,
            ending_dot: false,
            clamd_style: false,
        }
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct ReplayOptions {
    pub line_endings: LineEndings,
    pub dot_stuffed: Option<bool>,
    pub dot_stuffing: Option<bool>,
    pub ending_dot: bool,
    pub clamd_style: bool,
    pub skip_headers: bool,
}
impl ReplayOptions {
    fn transform(self) -> TransformOptions {
        TransformOptions {
            line_endings: self.line_endings,
            dot_stuffed: !self.ending_dot
                && self
                    .dot_stuffed
                    .unwrap_or_else(|| self.dot_stuffing.map(|n| !n).unwrap_or(true)),
            ending_dot: self.ending_dot,
            clamd_style: self.clamd_style,
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct MessageStreamProfile {
    pub spool_after: Option<u64>,
}
impl Default for MessageStreamProfile {
    fn default() -> Self {
        Self {
            spool_after: Some(25 * 1024 * 1024),
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct StreamLimits {
    pub transforms: TransformLimits,
    pub max_line_bytes: usize,
    pub max_bytes: u64,
    pub memory_bytes: usize,
    pub operation_timeout: Duration,
}
impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            transforms: TransformLimits::default(),
            max_line_bytes: 65_536,
            max_bytes: 64 * 1024 * 1024,
            memory_bytes: 32 * 1024 * 1024,
            operation_timeout: Duration::from_secs(30),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamIndexEntry {
    pub key: String,
    pub start: Option<u64>,
    pub end: Option<u64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplaySummary {
    pub bytes_written: u64,
}

// The store and all replay operations live in this owner's private state.
pub struct MessageStream {
    uuid: String,
    service: storage::ServiceRef,
    emitter: ChunkEmitter,
    profile: MessageStreamProfile,
    limits: StreamLimits,
    memory: std::collections::VecDeque<zeroize::Zeroizing<Vec<u8>>>,
    memory_len: usize,
    disk: Option<storage::Disk>,
    bytes: u64,
    emitted: u64,
    body: bool,
    index: Vec<StreamIndexEntry>,
    index_bytes: usize,
    finished: bool,
    poisoned: bool,
    work: u64,
}
impl MessageStream {
    pub fn new(
        service: &SpoolService,
        uuid: &str,
        profile: MessageStreamProfile,
        limits: StreamLimits,
    ) -> Result<Self, StreamError> {
        if uuid.is_empty()
            || uuid.len() > 256
            || limits.max_line_bytes == 0
            || limits.max_bytes == 0
            || limits.memory_bytes == 0
            || limits.operation_timeout.is_zero()
            || tokio::time::Instant::now()
                .checked_add(limits.operation_timeout)
                .is_none()
        {
            return Err(StreamError::InvalidLimits);
        }
        let emitter = ChunkEmitter::new(65_536, limits.transforms)?;
        Ok(Self {
            uuid: uuid.to_owned(),
            service: service.reference()?,
            emitter,
            profile,
            limits,
            memory: Default::default(),
            memory_len: 0,
            disk: None,
            bytes: 0,
            emitted: 0,
            body: false,
            index: Vec::new(),
            index_bytes: 0,
            finished: false,
            poisoned: false,
            work: limits.transforms.work_units,
        })
    }
    pub fn uuid(&self) -> &str {
        &self.uuid
    }
    pub fn bytes_read(&self) -> u64 {
        self.bytes
    }
    pub fn spooling(&self) -> bool {
        self.disk.is_some()
    }
    pub fn is_finished(&self) -> bool {
        self.finished && !self.poisoned
    }
    pub fn index(&self) -> &[StreamIndexEntry] {
        &self.index
    }
    pub(crate) fn abort(&mut self) {
        self.poison();
    }
    fn ready(&self) -> Result<(), StreamError> {
        if self.poisoned || self.service.closing() {
            Err(StreamError::Closed)
        } else {
            Ok(())
        }
    }
    fn charge(&mut self, n: usize) -> Result<(), StreamError> {
        self.work = self
            .work
            .checked_sub(n as u64)
            .ok_or(StreamError::Resource)?;
        Ok(())
    }
    fn poison(&mut self) {
        self.poisoned = true;
        if let Some(disk) = self.disk.as_ref() {
            disk.cancel();
        }
        self.memory.clear();
        self.memory_len = 0;
    }
    pub async fn add_line(&mut self, line: &[u8]) -> Result<(), StreamError> {
        self.add_buffer(line, false).await
    }
    /// A single Source add_line result can contain a buffered, filtered body.
    /// Its logical call is indexed once; only byte storage is transported in
    /// chunks. Internal chunk edges must never manufacture MIME index entries.
    pub(crate) async fn add_body_buffer(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        self.add_buffer(bytes, true).await
    }
    async fn add_buffer(&mut self, line: &[u8], body_output: bool) -> Result<(), StreamError> {
        self.ready()?;
        if self.finished {
            return Err(StreamError::InvalidState);
        }
        let mut pending = PendingStream {
            stream: self,
            done: false,
        };
        let deadline = tokio::time::Instant::now() + pending.stream.limits.operation_timeout;
        if !body_output
            && (line.len() > pending.stream.limits.max_line_bytes
                || line.len() > pending.stream.limits.transforms.max_buffer_bytes)
        {
            return Err(StreamError::Resource);
        }
        let size = pending
            .stream
            .bytes
            .checked_add(line.len() as u64)
            .filter(|n| *n <= pending.stream.limits.max_bytes)
            .ok_or(StreamError::Resource)?;
        pending.stream.charge(line.len())?;
        pending.stream.bytes = size;
        pending.stream.record_index(line)?;
        let chunk_limit = pending
            .stream
            .limits
            .max_line_bytes
            .min(pending.stream.limits.transforms.max_buffer_bytes);
        for part in line.chunks(chunk_limit) {
            let chunks = pending.stream.emitter.feed(part)?;
            pending.stream.store(chunks, deadline).await?;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(StreamError::Timeout);
        }
        pending.done = true;
        Ok(())
    }
    fn record_index(&mut self, line: &[u8]) -> Result<(), StreamError> {
        if !self.body && line == b"\r\n" {
            self.insert_index("headers", Some(0), Some(self.bytes - 2))?;
            self.insert_index("body", Some(self.bytes), None)?;
            self.body = true;
        }
        if self.body && line.len() > 4 && line.starts_with(b"--") {
            // Node Buffer.toString replaces invalid UTF8; trimEnd is ECMAScript.
            let bytes = &line[2..];
            let decoded = match std::str::from_utf8(bytes) {
                Ok(value) => std::borrow::Cow::Borrowed(value),
                Err(_) => {
                    if bytes
                        .len()
                        .checked_mul(3)
                        .is_none_or(|n| n > self.limits.transforms.max_buffer_bytes)
                    {
                        return Err(StreamError::Resource);
                    }
                    String::from_utf8_lossy(bytes)
                }
            };
            let mut boundary =
                decoded.trim_end_matches(|c: char| crate::ecma_string::is_whitespace(c as u32));
            self.charge(boundary.len())?;
            let closing = boundary.ends_with("--");
            if closing {
                boundary = &boundary[..boundary.len() - 2];
            }
            let mut found = None;
            for i in 0..self.index.len() {
                self.charge(
                    boundary
                        .len()
                        .checked_add(self.index[i].key.len())
                        .and_then(|n| n.checked_add(8))
                        .ok_or(StreamError::Resource)?,
                )?;
                if self.index[i].key == boundary {
                    found = Some(i);
                    break;
                }
            }
            if let Some(i) = found {
                if closing {
                    self.index[i].end = Some(self.bytes);
                }
            } else if !closing && self.index.len() < 1000 {
                self.insert_index(boundary, Some(self.bytes - line.len() as u64), None)?;
            }
        }
        Ok(())
    }
    fn insert_index(
        &mut self,
        key: &str,
        start: Option<u64>,
        end: Option<u64>,
    ) -> Result<(), StreamError> {
        let size = self
            .index_bytes
            .checked_add(key.len())
            .and_then(|n| n.checked_add(std::mem::size_of::<StreamIndexEntry>()))
            .filter(|n| {
                *n <= self.limits.memory_bytes && *n <= self.limits.transforms.max_buffer_bytes
            })
            .ok_or(StreamError::Resource)?;
        self.index.reserve_exact(1);
        let entry = StreamIndexEntry {
            key: key.to_owned(),
            start,
            end,
        };
        if let Some(number) = crate::ecma_string::array_index(key) {
            let at = self
                .index
                .iter()
                .position(|e| {
                    crate::ecma_string::array_index(&e.key).is_none_or(|old| old > number)
                })
                .unwrap_or(self.index.len());
            self.index.insert(at, entry);
        } else {
            self.index.push(entry);
        }
        self.index_bytes = size;
        Ok(())
    }
    async fn store(
        &mut self,
        chunks: Vec<Vec<u8>>,
        deadline: tokio::time::Instant,
    ) -> Result<(), StreamError> {
        for chunk in chunks {
            if tokio::time::Instant::now() >= deadline {
                return Err(StreamError::Timeout);
            }
            self.emitted = self
                .emitted
                .checked_add(chunk.len() as u64)
                .filter(|n| *n <= self.limits.max_bytes)
                .ok_or(StreamError::Resource)?;
            if self.disk.is_none() && self.profile.spool_after.is_some_and(|n| self.emitted > n) {
                self.disk = Some(self.service.open(deadline).await?);
                while let Some(chunk) = self.memory.pop_front() {
                    self.memory_len -= chunk.len();
                    self.disk
                        .as_mut()
                        .ok_or(StreamError::Closed)?
                        .append(chunk.to_vec(), deadline)
                        .await?;
                }
            }
            if let Some(disk) = self.disk.as_mut() {
                disk.append(chunk, deadline).await?;
            } else {
                self.memory_len = self
                    .memory_len
                    .checked_add(chunk.len())
                    .filter(|n| *n <= self.limits.memory_bytes)
                    .ok_or(StreamError::Resource)?;
                self.memory.push_back(zeroize::Zeroizing::new(chunk));
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(StreamError::Timeout);
        }
        Ok(())
    }
    pub async fn finish(&mut self) -> Result<(), StreamError> {
        self.ready()?;
        if self.finished {
            return Err(StreamError::InvalidState);
        }
        let mut pending = PendingStream {
            stream: self,
            done: false,
        };
        let deadline = tokio::time::Instant::now() + pending.stream.limits.operation_timeout;
        if let Some(body) = pending.stream.index.iter_mut().find(|e| e.key == "body") {
            body.end = Some(pending.stream.bytes);
        }
        let chunks = pending.stream.emitter.finish()?;
        pending.stream.store(chunks, deadline).await?;
        pending.stream.finished = true;
        pending.done = true;
        Ok(())
    }
    pub async fn replay_to<W: tokio::io::AsyncWrite + Unpin>(
        &mut self,
        headers: &[String],
        options: ReplayOptions,
        destination: &mut W,
    ) -> Result<ReplaySummary, StreamError> {
        self.ready()?;
        if !self.finished {
            return Err(StreamError::InvalidState);
        }
        let mut pending = PendingStream {
            stream: self,
            done: false,
        };
        let deadline = tokio::time::Instant::now() + pending.stream.limits.operation_timeout;
        let opts = options.transform();
        let mut transformer = LineTransformer::new(opts, pending.stream.limits.transforms)?;
        let mut skipper = HeaderSkipper::new(pending.stream.limits.transforms)?;
        let mut written = 0u64;
        if !headers.is_empty() && !options.skip_headers {
            for header in headers {
                pending.stream.charge(header.len())?;
                let data = encode_header(
                    header,
                    options.line_endings,
                    opts.dot_stuffed || options.ending_dot,
                    pending.stream.limits.transforms.max_buffer_bytes,
                )?;
                let chunks = transformer.feed(&data)?;
                write_chunks(destination, chunks, &mut written, deadline).await?;
            }
            let chunks = transformer.feed(options.line_endings.bytes())?;
            write_chunks(destination, chunks, &mut written, deadline).await?;
        }
        let skip = !headers.is_empty() || options.skip_headers;
        let mut offset = 0u64;
        loop {
            let data = if let Some(disk) = pending.stream.disk.as_mut() {
                disk.read(offset, deadline).await?
            } else {
                let index = usize::try_from(offset).map_err(|_| StreamError::Resource)?;
                match pending.stream.memory.get(index) {
                    Some(data) => data.to_vec(),
                    None => Vec::new(),
                }
            };
            if data.is_empty() {
                if pending.stream.disk.is_some() && offset != pending.stream.emitted {
                    return Err(StreamError::Io);
                }
                break;
            }
            offset = offset
                .checked_add(if pending.stream.disk.is_some() {
                    data.len() as u64
                } else {
                    1
                })
                .ok_or(StreamError::Resource)?;
            pending.stream.charge(data.len())?;
            let data = if skip { skipper.feed(&data)? } else { data };
            let chunks = transformer.feed(&data)?;
            write_chunks(destination, chunks, &mut written, deadline).await?;
        }
        if skip {
            let data = skipper.finish()?;
            let chunks = transformer.feed(&data)?;
            write_chunks(destination, chunks, &mut written, deadline).await?;
        }
        let chunks = transformer.finish()?;
        write_chunks(destination, chunks, &mut written, deadline).await?;
        use tokio::io::AsyncWriteExt;
        let flushed = tokio::time::timeout_at(deadline, destination.flush()).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(StreamError::Timeout);
        }
        flushed
            .map_err(|_| StreamError::Timeout)?
            .map_err(|_| StreamError::Io)?;
        pending.done = true;
        Ok(ReplaySummary {
            bytes_written: written,
        })
    }
    pub async fn close(&mut self) -> Result<(), StreamError> {
        self.poison();
        if let Some(disk) = self.disk.as_mut() {
            disk.close(tokio::time::Instant::now() + self.limits.operation_timeout)
                .await?;
        }
        Ok(())
    }
}
impl Drop for MessageStream {
    fn drop(&mut self) {
        self.poison();
    }
}
struct PendingStream<'a> {
    stream: &'a mut MessageStream,
    done: bool,
}
impl Drop for PendingStream<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.stream.poison();
        }
    }
}

fn encode_header(
    text: &str,
    endings: LineEndings,
    stuffing: bool,
    cap: usize,
) -> Result<Vec<u8>, StreamError> {
    let mut out = Vec::new();
    let mut start = true;
    let bytes = text.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let extra =
            if bytes[pos] == b'\n' || (bytes[pos] == b'\r' && bytes.get(pos + 1) == Some(&b'\n')) {
                endings.bytes()
            } else {
                &bytes[pos..pos + 1]
            };
        let dot = stuffing && start && bytes[pos] == b'.';
        let size = out
            .len()
            .checked_add(extra.len() + usize::from(dot))
            .filter(|n| *n <= cap)
            .ok_or(StreamError::Resource)?;
        out.reserve_exact(size - out.len());
        if dot {
            out.push(b'.');
        }
        out.extend_from_slice(extra);
        if bytes[pos] == b'\r' && bytes.get(pos + 1) == Some(&b'\n') {
            pos += 1;
        }
        start = extra.ends_with(b"\n");
        pos += 1;
    }
    Ok(out)
}
async fn write_chunks<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    chunks: Vec<Vec<u8>>,
    written: &mut u64,
    deadline: tokio::time::Instant,
) -> Result<(), StreamError> {
    use tokio::io::AsyncWriteExt;
    for chunk in chunks {
        let result = tokio::time::timeout_at(deadline, writer.write_all(&chunk)).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(StreamError::Timeout);
        }
        result
            .map_err(|_| StreamError::Timeout)?
            .map_err(|_| StreamError::Io)?;
        *written = written
            .checked_add(chunk.len() as u64)
            .ok_or(StreamError::Resource)?;
    }
    Ok(())
}
