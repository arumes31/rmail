//! Connection ownership through a DATA refusal and local write acknowledgment.
//! Neither declared DATA entry nor this negative reply accepts a message.
use super::{
    DataFrame, DataFramingLimits, DataFramingProfile, DataSessionError, DataSocketReader,
    DataSocketTimeouts, ObservedDataLine, PostDataSummary,
};
use crate::{
    data_headers::DataPhase,
    mime_body::{BodyError, BodyEvent, PartId},
    submission::{SenderMessageInput, StreamInputError},
};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf},
    time::Instant,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReply {
    TemporaryFailure,
    Denied,
    SoftFailure,
}
impl RefusalReply {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::TemporaryFailure => b"451 Internal Server Error\r\n",
            Self::Denied => b"550 Message denied\r\n",
            Self::SoftFailure => b"450 Message denied temporarily\r\n",
        }
    }
}

/// Bounded negative policy text, not arbitrary SMTP bytes or policy readiness.
/// Construction preserves the captured response line formatting and Node's
/// UTF-16 replacement encoding. Rejecting CR/control characters and an empty
/// resulting response is explicit target hardening over Source `respond`.
pub(crate) struct PreparedPolicyRefusal {
    bytes: Zeroizing<Vec<u8>>,
}
impl PreparedPolicyRefusal {
    pub(crate) fn new(
        reply: RefusalReply,
        message: &[u16],
        message_limit: usize,
    ) -> Result<Self, DataResponseError> {
        if message_limit == 0 || message_limit > 1_048_576 {
            return Err(DataResponseError::InvalidLimits);
        }
        // Bound preparation work even for text later discarded as blank.
        // The same limit also bounds the complete encoded primary reply.
        if message.len() > message_limit {
            return Err(DataResponseError::ReplyLimit);
        }
        if message.iter().any(|&unit| {
            (unit < 0x20 && unit != 0x09 && unit != 0x0a) || (0x7f..=0x9f).contains(&unit)
        }) {
            return Err(DataResponseError::InvalidState);
        }
        let mut lines = 0_usize;
        let mut wire_bytes = 0_usize;
        for line in message
            .split(|&unit| unit == 0x0a)
            .filter(|line| policy_nonblank(line))
        {
            lines += 1;
            wire_bytes = wire_bytes
                .checked_add(6)
                .ok_or(DataResponseError::ReplyLimit)?;
            for character in char::decode_utf16(line.iter().copied()) {
                let character = character.unwrap_or(char::REPLACEMENT_CHARACTER);
                wire_bytes = wire_bytes
                    .checked_add(character.len_utf8())
                    .ok_or(DataResponseError::ReplyLimit)?;
                if wire_bytes > message_limit {
                    return Err(DataResponseError::ReplyLimit);
                }
            }
        }
        if lines == 0 {
            return Err(DataResponseError::InvalidState);
        }
        if wire_bytes > message_limit {
            return Err(DataResponseError::ReplyLimit);
        }
        let code = match reply {
            RefusalReply::TemporaryFailure => b"451",
            RefusalReply::Denied => b"550",
            RefusalReply::SoftFailure => b"450",
        };
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(wire_bytes)
            .map_err(|_| DataResponseError::ReplyLimit)?;
        for (index, line) in message
            .split(|&unit| unit == 0x0a)
            .filter(|line| policy_nonblank(line))
            .enumerate()
        {
            bytes.extend_from_slice(code);
            bytes.push(if index + 1 == lines { b' ' } else { b'-' });
            for character in char::decode_utf16(line.iter().copied()) {
                let character = character.unwrap_or(char::REPLACEMENT_CHARACTER);
                let mut encoded = [0_u8; 4];
                bytes.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
            }
            bytes.extend_from_slice(b"\r\n");
        }
        Ok(Self { bytes })
    }
}

fn policy_nonblank(line: &[u16]) -> bool {
    // ECMAScript WhiteSpace + LineTerminator, not Rust's broader whitespace
    // predicate. Only LF splits Source's response string into separate lines.
    line.iter().any(|&unit| {
        !matches!(unit,
            0x0009..=0x000d | 0x0020 | 0x00a0 | 0x1680 | 0x2000..=0x200a
            | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000 | 0xfeff
        )
    })
}

#[derive(Clone, Copy, Debug)]
pub struct DataResponseLimits {
    pub deferred_bytes: usize,
    pub reply_bytes: usize,
    pub write_timeout: Duration,
}
impl Default for DataResponseLimits {
    fn default() -> Self {
        Self {
            deferred_bytes: 65_536,
            reply_bytes: 1_048_576,
            write_timeout: Duration::from_secs(30),
        }
    }
}
impl DataResponseLimits {
    pub(crate) fn validate(self) -> Result<(), DataResponseError> {
        if self.deferred_bytes == 0
            || self.deferred_bytes > 1_048_576
            || self.reply_bytes == 0
            || self.reply_bytes > 1_048_576
            || self.write_timeout.is_zero()
            || Instant::now().checked_add(self.write_timeout).is_none()
        {
            return Err(DataResponseError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataResponseError {
    Stream(crate::submission::StreamInputError),
    Socket(super::DataSocketError),
    Session(DataSessionError),
    InvalidState,
    InvalidLimits,
    DeferredLimit,
    ReplyLimit,
    Timeout,
    Io,
    Closed,
}
impl From<super::DataSocketError> for DataResponseError {
    fn from(value: super::DataSocketError) -> Self {
        Self::Socket(value)
    }
}
impl From<DataSessionError> for DataResponseError {
    fn from(value: DataSessionError) -> Self {
        Self::Session(value)
    }
}
impl From<crate::submission::StreamInputError> for DataResponseError {
    fn from(value: crate::submission::StreamInputError) -> Self {
        Self::Stream(value)
    }
}
impl std::fmt::Display for DataResponseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DATA response: {self:?}")
    }
}
impl std::error::Error for DataResponseError {}

/// The real connection is available to command I/O only before DATA or after
/// successful local write_all/flush acknowledgment. No SMTP state is invented.
pub struct ConnectionIoActor<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    io: Option<BufferedIo<S>>,
    identity: Arc<ConnectionState>,
    acknowledgment: Option<Arc<()>>,
}
struct ConnectionState {
    live: AtomicBool,
}
impl ConnectionState {
    fn is_live(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }

    fn close(&self) {
        self.live.store(false, Ordering::Release);
    }
}
/// A local write/flush completion, never peer receipt or message acceptance.
/// Private construction and identity prevent transferring it to another actor.
pub(crate) struct CommandWriteAck {
    identity: Arc<ConnectionState>,
    operation: Arc<()>,
}
/// Only an actual final refusal write/flush and restoration can construct this
/// completion. A post-Dot summary or an earlier354 ACK is insufficient.
pub(crate) struct FinalRefusalCompletion {
    acknowledgment: Option<CommandWriteAck>,
    summary: PostDataSummary,
    connection_deadline: Option<Instant>,
}
impl Drop for FinalRefusalCompletion {
    fn drop(&mut self) {
        if let Some(acknowledgment) = &self.acknowledgment {
            acknowledgment.identity.close();
        }
    }
}

/// A bounded transport/input preparation, not policy readiness or SMTP
/// admission authority. No DATA clock, socket read or counter reset starts here.
pub(crate) struct PreparedDataEntry<'a, S: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    actor: Option<&'a mut ConnectionIoActor<S>>,
    input: Option<&'a mut SenderMessageInput>,
    prepared: Option<super::socket::PreparedDataRead>,
    profile: DataFramingProfile,
    response_limits: DataResponseLimits,
    connection_deadline: Instant,
}
/// Identity of this actual actor incarnation; no public constructor or wire
/// representation. STARTTLS wrapping creates a distinct identity.
#[derive(Clone)]
pub(crate) struct ConnectionIdentity(Arc<ConnectionState>);
impl ConnectionIdentity {
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(crate) fn is_live(&self) -> bool {
        self.0.is_live()
    }
}

#[cfg(test)]
impl ConnectionIdentity {
    #[allow(dead_code)]
    pub(crate) fn test_live() -> Self {
        Self(Arc::new(ConnectionState {
            live: AtomicBool::new(true),
        }))
    }
}

/// A taken command transport is never returned by a failed or cancelled write.
/// Invalidate outstanding origins before the local I/O value is dropped.
struct PendingCommandWrite {
    identity: Arc<ConnectionState>,
    restored: bool,
}
impl Drop for PendingCommandWrite {
    fn drop(&mut self) {
        if !self.restored {
            self.identity.close();
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ConnectionIoActor<S> {
    pub(crate) fn transport_identity(&self) -> ConnectionIdentity {
        ConnectionIdentity(self.identity.clone())
    }
    pub(crate) fn command_transport_available(&self) -> bool {
        self.identity.is_live() && self.io.is_some()
    }
    pub fn new(stream: S) -> Self {
        Self {
            io: Some(BufferedIo {
                stream,
                prefix: Zeroizing::new(Vec::new()),
                cursor: 0,
            }),
            identity: Arc::new(ConnectionState {
                live: AtomicBool::new(true),
            }),
            acknowledgment: None,
        }
    }
    pub(crate) fn close(&mut self) {
        self.identity.close();
        self.io = None;
        self.acknowledgment = None;
    }

    pub(crate) fn acknowledges(&mut self, ack: CommandWriteAck) -> bool {
        let matches = self.identity.is_live()
            && self.io.is_some()
            && Arc::ptr_eq(&self.identity, &ack.identity)
            && self
                .acknowledgment
                .as_ref()
                .is_some_and(|operation| Arc::ptr_eq(operation, &ack.operation));
        if matches {
            self.acknowledgment = None;
        }
        matches
    }

    pub(crate) fn complete_final_refusal(
        &mut self,
        mut completion: FinalRefusalCompletion,
    ) -> Result<PostDataSummary, DataResponseError> {
        if completion
            .connection_deadline
            .is_some_and(|end| Instant::now() >= end)
        {
            self.close();
            return Err(DataResponseError::Timeout);
        }
        let ack = completion
            .acknowledgment
            .take()
            .ok_or(DataResponseError::InvalidState)?;
        let identity = ack.identity.clone();
        if !self.acknowledges(ack) {
            self.close();
            identity.close();
            return Err(DataResponseError::InvalidState);
        }
        Ok(completion.summary)
    }

    pub(crate) fn prepare_data_entry<'a>(
        &'a mut self,
        input: &'a mut SenderMessageInput,
        profile: DataFramingProfile,
        limits: DataFramingLimits,
        timeouts: DataSocketTimeouts,
        response_limits: DataResponseLimits,
        connection_deadline: Instant,
    ) -> Result<PreparedDataEntry<'a, S>, DataResponseError> {
        response_limits.validate()?;
        if response_limits.reply_bytes < b"354 go ahead, make my day\r\n".len() {
            return Err(DataResponseError::ReplyLimit);
        }
        if !self.command_transport_available() {
            return Err(DataResponseError::Closed);
        }
        if Instant::now() >= connection_deadline {
            return Err(DataResponseError::Timeout);
        }
        if input.headers().phase() != DataPhase::Before354 {
            return Err(DataResponseError::InvalidState);
        }
        if profile.line_length > input.framed_line_limit() {
            return Err(DataSessionError::LineProfileMismatch.into());
        }
        let prepared =
            DataSocketReader::<ReadHalf<BufferedIo<S>>>::prepare_start(profile, limits, timeouts)?;
        Ok(PreparedDataEntry {
            actor: Some(self),
            input: Some(input),
            prepared: Some(prepared),
            profile,
            response_limits,
            connection_deadline,
        })
    }

    /// Taking the actual transport before the first await makes every error,
    /// timeout and dropped future close it. Only a known local flush restores it.
    pub(crate) async fn write_command(
        &mut self,
        bytes: &[u8],
        deadline: Instant,
    ) -> io::Result<CommandWriteAck> {
        use tokio::io::AsyncWriteExt;
        self.acknowledgment = None;
        if !self.identity.is_live() {
            self.close();
            return Err(closed());
        }
        let mut io = self.io.take().ok_or_else(closed)?;
        let mut pending = PendingCommandWrite {
            identity: self.identity.clone(),
            restored: false,
        };
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "command reply timeout",
            ));
        }
        tokio::time::timeout_at(deadline, async {
            io.write_all(bytes).await?;
            io.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "command reply timeout"))??;
        // A synchronously ready write/flush can finish after the timer deadline.
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "command reply timeout",
            ));
        }
        self.io = Some(io);
        let operation = Arc::new(());
        self.acknowledgment = Some(operation.clone());
        pending.restored = true;
        Ok(CommandWriteAck {
            identity: self.identity.clone(),
            operation,
        })
    }
    /// A transport declaration, not accepted MAIL/RCPT or a generated 354 reply.
    pub fn begin_declared_data(
        &mut self,
        profile: DataFramingProfile,
        limits: DataFramingLimits,
        timeouts: DataSocketTimeouts,
        response_limits: DataResponseLimits,
    ) -> Result<DataIoGuard<'_, S>, DataResponseError> {
        response_limits.validate()?;
        // Validate before taking ownership out of the command path.
        let prepared =
            DataSocketReader::<ReadHalf<BufferedIo<S>>>::prepare_start(profile, limits, timeouts)?;
        if !self.identity.is_live() {
            self.close();
            return Err(DataResponseError::Closed);
        }
        self.acknowledgment = None;
        let io = self.io.take().ok_or(DataResponseError::Closed)?;
        let (reader, writer) = tokio::io::split(io);
        let reader = match DataSocketReader::start_prepared(reader, prepared) {
            Ok(reader) => reader,
            Err(error) => {
                self.close();
                return Err(error.into());
            }
        };
        Ok(DataIoGuard {
            actor: self,
            reader: Some(reader),
            writer: Some(writer),
            profile,
            response_limits,
            connection_deadline: None,
            pristine: true,
            restored: false,
        })
    }
    /// STARTTLS may take an unbuffered command transport. Deferred plaintext
    /// must never be silently dropped or carried across the TLS boundary.
    pub fn into_inner(mut self) -> Result<S, DataResponseError> {
        if !self.identity.is_live() {
            self.close();
            return Err(DataResponseError::Closed);
        }
        let io = self.io.take().ok_or(DataResponseError::Closed)?;
        if io.remaining() != 0 {
            return Err(DataResponseError::InvalidState);
        }
        Ok(io.stream)
    }
}
impl<'a, S: AsyncRead + AsyncWrite + Unpin + Send + 'static> PreparedDataEntry<'a, S> {
    pub(crate) async fn write_354_and_start(
        mut self,
    ) -> Result<DataResponseSession<'a, S>, DataResponseError> {
        let write_end = Instant::now()
            .checked_add(self.response_limits.write_timeout)
            .ok_or(DataResponseError::InvalidLimits)?
            .min(self.connection_deadline);
        let actor = self.actor.as_deref_mut().ok_or(DataResponseError::Closed)?;
        let ack = actor
            .write_command(b"354 go ahead, make my day\r\n", write_end)
            .await
            .map_err(|error| {
                if error.kind() == io::ErrorKind::TimedOut {
                    DataResponseError::Timeout
                } else {
                    DataResponseError::Io
                }
            })?;
        if !actor.acknowledges(ack) {
            return Err(DataResponseError::InvalidState);
        }
        if Instant::now() >= self.connection_deadline {
            return Err(DataResponseError::Timeout);
        }
        // This is the only reset in this entry path. All reset/start failures
        // still leave both borrows owned by self's aborting Drop implementation.
        self.input
            .as_deref_mut()
            .ok_or(DataResponseError::Closed)?
            .reset_counter_after_354()
            .map_err(DataSessionError::from)?;
        let io = actor.io.take().ok_or(DataResponseError::Closed)?;
        let (reader, writer) = tokio::io::split(io);
        let prepared = self
            .prepared
            .take()
            .ok_or(DataResponseError::InvalidState)?;
        let reader = DataSocketReader::start_prepared_bounded(
            reader,
            prepared,
            Some(self.connection_deadline),
        )?;
        let actor = self.actor.take().ok_or(DataResponseError::Closed)?;
        let input = self.input.take().ok_or(DataResponseError::Closed)?;
        let transport = actor.transport_identity();
        Ok(DataResponseSession {
            io: Some(DataIoGuard {
                actor,
                reader: Some(reader),
                writer: Some(writer),
                profile: self.profile,
                response_limits: self.response_limits,
                connection_deadline: Some(self.connection_deadline),
                pristine: false,
                restored: false,
            }),
            input,
            transport,
            stream_dot_seen: false,
            stream_finished: false,
        })
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for PreparedDataEntry<'_, S> {
    fn drop(&mut self) {
        if let Some(input) = self.input.as_deref_mut() {
            input.abort();
        }
        if let Some(actor) = self.actor.as_deref_mut() {
            actor.close();
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for ConnectionIoActor<S> {
    fn drop(&mut self) {
        self.close();
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for ConnectionIoActor<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.identity.is_live() {
            this.close();
            return Poll::Ready(Err(closed()));
        }
        this.acknowledgment = None;
        let filled = buf.filled().len();
        let can_read = buf.remaining() != 0;
        let result = match this.io.as_mut() {
            Some(io) => Pin::new(io).poll_read(cx, buf),
            None => Poll::Ready(Err(closed())),
        };
        if matches!(&result, Poll::Ready(Err(_)))
            || (can_read && matches!(&result, Poll::Ready(Ok(()))) && buf.filled().len() == filled)
        {
            this.close();
        }
        result
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for ConnectionIoActor<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.identity.is_live() {
            this.close();
            return Poll::Ready(Err(closed()));
        }
        this.acknowledgment = None;
        let result = match this.io.as_mut() {
            Some(io) => Pin::new(io).poll_write(cx, bytes),
            None => Poll::Ready(Err(closed())),
        };
        if matches!(&result, Poll::Ready(Err(_)))
            || (!bytes.is_empty() && matches!(&result, Poll::Ready(Ok(0))))
        {
            this.close();
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.identity.is_live() {
            this.close();
            return Poll::Ready(Err(closed()));
        }
        this.acknowledgment = None;
        let result = match this.io.as_mut() {
            Some(io) => Pin::new(io).poll_flush(cx),
            None => Poll::Ready(Err(closed())),
        };
        if matches!(&result, Poll::Ready(Err(_))) {
            this.close();
        }
        result
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.identity.is_live() {
            this.close();
            return Poll::Ready(Err(closed()));
        }
        this.acknowledgment = None;
        let result = match this.io.as_mut() {
            Some(io) => Pin::new(io).poll_shutdown(cx),
            None => Poll::Ready(Err(closed())),
        };
        if result.is_ready() {
            this.close();
        }
        result
    }
}

struct BufferedIo<S> {
    stream: S,
    prefix: Zeroizing<Vec<u8>>,
    cursor: usize,
}
impl<S> BufferedIo<S> {
    fn remaining(&self) -> usize {
        self.prefix.len() - self.cursor
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for BufferedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.remaining() != 0 {
            let length = output.remaining().min(this.remaining());
            output.put_slice(&this.prefix[this.cursor..this.cursor + length]);
            this.prefix[this.cursor..this.cursor + length].zeroize();
            this.cursor += length;
            if this.cursor == this.prefix.len() {
                this.prefix.zeroize();
                this.cursor = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, output)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for BufferedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "connection actor is closed")
}

/// Owns both split directions, with an exclusive borrow of the command actor.
pub struct DataIoGuard<'a, S: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    actor: &'a mut ConnectionIoActor<S>,
    reader: Option<DataSocketReader<ReadHalf<BufferedIo<S>>>>,
    writer: Option<WriteHalf<BufferedIo<S>>>,
    profile: DataFramingProfile,
    response_limits: DataResponseLimits,
    connection_deadline: Option<Instant>,
    pristine: bool,
    restored: bool,
}
impl<'a, S: AsyncRead + AsyncWrite + Unpin + Send + 'static> DataIoGuard<'a, S> {
    pub async fn next_frame(&mut self) -> Result<DataFrame, DataResponseError> {
        let mut pending = PendingIo {
            guard: self,
            finished: false,
        };
        pending.guard.pristine = false;
        if pending.guard.writer.is_none() {
            return Err(DataResponseError::Closed);
        }
        let frame = pending
            .guard
            .reader
            .as_mut()
            .ok_or(DataResponseError::Closed)?
            .next_frame()
            .await?;
        pending.finished = true;
        Ok(frame)
    }
    pub fn bind_input(
        self,
        input: &'a mut SenderMessageInput,
    ) -> Result<DataResponseSession<'a, S>, DataResponseError> {
        if !self.pristine || self.reader.is_none() || self.writer.is_none() {
            return Err(DataResponseError::InvalidState);
        }
        if input.headers().phase() != DataPhase::Before354 {
            return Err(DataResponseError::InvalidState);
        }
        if self.profile.line_length > input.framed_line_limit() {
            return Err(DataSessionError::LineProfileMismatch.into());
        }
        input
            .reset_counter_after_354()
            .map_err(DataSessionError::from)?;
        let transport = self.actor.transport_identity();
        Ok(DataResponseSession {
            io: Some(self),
            input,
            transport,
            stream_dot_seen: false,
            stream_finished: false,
        })
    }
    pub async fn write_refusal(
        mut self,
        reply: RefusalReply,
    ) -> Result<PostDataSummary, DataResponseError> {
        let completion = self.write_refusal_inner(reply.bytes()).await?;
        self.actor.complete_final_refusal(completion)
    }
    // Fixed-text convenience for actual completion-boundary tests. The Core
    // uses the bounded policy-text path and the same private write/flush core.
    #[cfg(test)]
    pub(crate) async fn write_final_refusal(
        mut self,
        reply: RefusalReply,
    ) -> Result<FinalRefusalCompletion, DataResponseError> {
        self.write_refusal_inner(reply.bytes()).await
    }
    pub(crate) async fn write_policy_refusal(
        mut self,
        reply: PreparedPolicyRefusal,
    ) -> Result<FinalRefusalCompletion, DataResponseError> {
        self.write_refusal_inner(&reply.bytes).await
    }
    async fn write_refusal_inner(
        &mut self,
        primary: &[u8],
    ) -> Result<FinalRefusalCompletion, DataResponseError> {
        if self
            .connection_deadline
            .is_some_and(|end| Instant::now() >= end)
        {
            return Err(DataResponseError::Timeout);
        }
        let reader = self.reader.take().ok_or(DataResponseError::Closed)?;
        let writer = self.writer.take().ok_or(DataResponseError::Closed)?;
        let exchange = reader
            .write_refusal(writer, primary, self.response_limits)
            .await?;
        let mut io = exchange.reader.unsplit(exchange.writer);
        if io.remaining() != 0 {
            return Err(DataResponseError::InvalidState);
        }
        io.prefix = exchange.deferred;
        io.cursor = 0;
        if !self.actor.identity.is_live() {
            return Err(DataResponseError::Closed);
        }
        self.actor.io = Some(io);
        if self
            .connection_deadline
            .is_some_and(|end| Instant::now() >= end)
        {
            self.actor.close();
            return Err(DataResponseError::Timeout);
        }
        let operation = Arc::new(());
        self.actor.acknowledgment = Some(operation.clone());
        let acknowledgment = CommandWriteAck {
            identity: self.actor.identity.clone(),
            operation,
        };
        self.restored = true;
        Ok(FinalRefusalCompletion {
            acknowledgment: Some(acknowledgment),
            summary: exchange.summary,
            connection_deadline: self.connection_deadline,
        })
    }
    fn abort(&mut self) {
        if self.restored {
            return;
        }
        if let Some(reader) = self.reader.as_mut() {
            reader.cancel();
        }
        self.writer.take();
        self.actor.close();
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for DataIoGuard<'_, S> {
    fn drop(&mut self) {
        self.abort();
    }
}
struct PendingIo<'s, 'a, S: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    guard: &'s mut DataIoGuard<'a, S>,
    finished: bool,
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for PendingIo<'_, '_, S> {
    fn drop(&mut self) {
        if !self.finished {
            self.guard.abort();
        }
    }
}

/// Same concrete message owner through parsing, policy awaits and the refusal.
pub struct DataResponseSession<'a, S: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    io: Option<DataIoGuard<'a, S>>,
    input: &'a mut SenderMessageInput,
    transport: ConnectionIdentity,
    stream_dot_seen: bool,
    stream_finished: bool,
}
/// Point-in-time observation of this session's actual stream Dot, completed
/// same input and live owned transport. It is neither a final write completion
/// nor a queue/durability receipt. Only the session can mint this readonly view.
pub(crate) struct FinishedDataInput<'a> {
    input: &'a SenderMessageInput,
}
impl FinishedDataInput<'_> {
    pub(crate) fn input(&self) -> &SenderMessageInput {
        self.input
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> DataResponseSession<'_, S> {
    pub fn input(&self) -> &SenderMessageInput {
        self.input
    }
    pub(crate) fn finished_input(&self) -> Result<FinishedDataInput<'_>, DataResponseError> {
        let io = self.io.as_ref().ok_or(DataResponseError::Closed)?;
        if !self.stream_dot_seen
            || !self.stream_finished
            || self.input.headers().phase() != DataPhase::RawFinished
            || !self
                .input
                .stream_metadata()
                .is_some_and(|stream| stream.is_finished())
            || !self.transport.is_live()
            || !self.transport.same_as(&io.actor.transport_identity())
            || io.actor.io.is_some()
            || io.restored
            || io.writer.is_none()
            || !io
                .reader
                .as_ref()
                .is_some_and(|reader| reader.awaiting_reply_is_live())
        {
            return Err(DataResponseError::InvalidState);
        }
        if io
            .connection_deadline
            .is_some_and(|end| Instant::now() >= end)
        {
            return Err(DataResponseError::Timeout);
        }
        Ok(FinishedDataInput { input: self.input })
    }
    pub fn drain_body_events(&mut self) -> Vec<BodyEvent> {
        self.input.drain_body_events()
    }
    pub(crate) fn drain_attachment_events(&mut self) -> crate::submission::AttachmentEventBatch {
        self.input.drain_attachment_events()
    }
    pub fn pause_attachment(&mut self, part: PartId) -> Result<(), DataResponseError> {
        self.input.pause_attachment(part).map_err(Into::into)
    }
    pub fn resume_attachment(&mut self, part: PartId) -> Result<(), DataResponseError> {
        self.input.resume_attachment(part).map_err(Into::into)
    }
    pub fn force_attachment_end(&mut self, part: PartId) -> Result<(), DataResponseError> {
        self.input.force_attachment_end(part).map_err(Into::into)
    }
    pub fn set_attachment_binary(&mut self, part: PartId) -> Result<(), DataResponseError> {
        self.input.set_attachment_binary(part).map_err(Into::into)
    }
    pub async fn next_stream_line(&mut self) -> Result<ObservedDataLine, DataResponseError> {
        if self.input.headers().phase() != DataPhase::Receiving
            || self.input.stream_metadata().is_none()
        {
            return Err(DataResponseError::InvalidState);
        }
        if self
            .input
            .body_metadata()
            .is_some_and(|body| body.is_paused())
        {
            return Err(StreamInputError::Body(BodyError::Paused).into());
        }
        let mut pending = PendingOwner {
            session: self,
            finished: false,
        };
        let frame = pending
            .session
            .io
            .as_mut()
            .ok_or(DataResponseError::Closed)?
            .next_frame()
            .await?;
        let disposition = pending
            .session
            .input
            .observe_stream_line(frame.bytes())
            .await?;
        match disposition {
            crate::data_headers::LineDisposition::BareLfRejected => {
                return Err(super::DataSocketError::BareLf.into());
            }
            crate::data_headers::LineDisposition::MimeLimitRejected => {
                return Err(DataSessionError::MimeLimit.into());
            }
            _ => {}
        }
        if frame.is_dot() {
            if disposition != crate::data_headers::LineDisposition::EndSeen {
                return Err(DataResponseError::InvalidState);
            }
            pending.session.stream_dot_seen = true;
        }
        pending.finished = true;
        Ok(ObservedDataLine::new(frame, disposition))
    }
    pub async fn finish_stream(&mut self) -> Result<(), DataResponseError> {
        let mut pending = PendingOwner {
            session: self,
            finished: false,
        };
        pending.session.input.finish_stream().await?;
        pending.session.stream_finished = pending.session.stream_dot_seen;
        pending.finished = true;
        Ok(())
    }
    pub async fn replay_stream_to<W: AsyncWrite + Unpin>(
        &mut self,
        options: crate::message_stream::ReplayOptions,
        destination: &mut W,
    ) -> Result<crate::message_stream::ReplaySummary, DataResponseError> {
        let mut pending = PendingOwner {
            session: self,
            finished: false,
        };
        let result = pending
            .session
            .input
            .replay_stream_to(options, destination)
            .await?;
        pending.finished = true;
        Ok(result)
    }
    pub async fn next_line(
        &mut self,
        mime_count: u64,
    ) -> Result<ObservedDataLine, DataResponseError> {
        if self.input.headers().phase() != DataPhase::Receiving {
            return Err(DataResponseError::InvalidState);
        }
        let mut pending = PendingOwner {
            session: self,
            finished: false,
        };
        let frame = pending
            .session
            .io
            .as_mut()
            .ok_or(DataResponseError::Closed)?
            .next_frame()
            .await?;
        let line = super::session::observe_frame(pending.session.input, frame, mime_count).await?;
        pending.finished = true;
        Ok(line)
    }
    pub async fn finish_reference_headers(&mut self) -> Result<(), DataResponseError> {
        let mut pending = PendingOwner {
            session: self,
            finished: false,
        };
        pending
            .session
            .input
            .finish_reference_headers()
            .await
            .map_err(DataSessionError::from)?;
        pending.finished = true;
        Ok(())
    }
    pub async fn write_refusal(
        mut self,
        reply: RefusalReply,
    ) -> Result<PostDataSummary, DataResponseError> {
        if !matches!(
            self.input.headers().phase(),
            DataPhase::EndSeen | DataPhase::RawFinished
        ) {
            return Err(DataResponseError::InvalidState);
        }
        let io = self.io.take().ok_or(DataResponseError::Closed)?;
        if self.input.stream_metadata().is_some() {
            self.input.close_stream().await?;
        }
        let result = io.write_refusal(reply).await;
        // A negative final reply discards the transaction even if the same
        // authenticated connection remains usable for a fresh MAIL owner.
        self.input.abort();
        result
    }
    // Fixed-text convenience for actual completion-boundary tests. The Core
    // uses the bounded policy-text path and the same private write/flush core.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) async fn write_final_refusal(
        mut self,
        reply: RefusalReply,
    ) -> Result<FinalRefusalCompletion, DataResponseError> {
        if !matches!(
            self.input.headers().phase(),
            DataPhase::EndSeen | DataPhase::RawFinished
        ) {
            return Err(DataResponseError::InvalidState);
        }
        let io = self.io.take().ok_or(DataResponseError::Closed)?;
        if self.input.stream_metadata().is_some() {
            self.input.close_stream().await?;
        }
        let result = io.write_final_refusal(reply).await;
        self.input.abort();
        result
    }
    pub(crate) async fn write_policy_refusal(
        mut self,
        reply: PreparedPolicyRefusal,
    ) -> Result<FinalRefusalCompletion, DataResponseError> {
        if !matches!(
            self.input.headers().phase(),
            DataPhase::EndSeen | DataPhase::RawFinished
        ) {
            return Err(DataResponseError::InvalidState);
        }
        let io = self.io.take().ok_or(DataResponseError::Closed)?;
        if self.input.stream_metadata().is_some() {
            self.input.close_stream().await?;
        }
        let result = io.write_policy_refusal(reply).await;
        self.input.abort();
        result
    }
    fn abort(&mut self) {
        self.stream_dot_seen = false;
        self.stream_finished = false;
        self.input.abort();
        if let Some(io) = self.io.as_mut() {
            io.abort();
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for DataResponseSession<'_, S> {
    fn drop(&mut self) {
        self.abort();
    }
}
struct PendingOwner<'s, 'a, S: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    session: &'s mut DataResponseSession<'a, S>,
    finished: bool,
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for PendingOwner<'_, '_, S> {
    fn drop(&mut self) {
        if !self.finished {
            self.session.abort();
        }
    }
}

#[cfg(test)]
#[path = "entry_transition_tests.rs"]
mod entry_transition_tests;

#[cfg(test)]
#[path = "policy_refusal_tests.rs"]
mod policy_refusal_tests;

#[cfg(test)]
#[path = "finished_input_tests.rs"]
mod finished_input_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn consumed_deferred_credentials_are_erased_before_the_next_command() {
        let (_peer, socket) = tokio::io::duplex(64);
        let mut io = BufferedIo {
            stream: socket,
            prefix: Zeroizing::new(b"AUTHsecret\r\nNOOP\r\n".to_vec()),
            cursor: 0,
        };
        let mut consumed = [0; 4];
        io.read_exact(&mut consumed).await.unwrap();
        assert_eq!(&consumed, b"AUTH");
        assert!(io.prefix[..4].iter().all(|&byte| byte == 0));
        assert_eq!(&io.prefix[4..], b"secret\r\nNOOP\r\n");
    }
}
