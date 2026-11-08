//! Concrete, pinned codec process. This module makes no header decisions.
use super::HeaderDecodeError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, MutexGuard, OwnedSemaphorePermit, Semaphore, watch};

const ROOT: &str = "/usr/local/lib/mailtron/codec";
const FRAME_CAP: usize = 32 * 1024 * 1024;
const UNIT_CAP: usize = 1_048_576;
const BYTE_CAP: usize = 4_194_304;
const CHARSET_CAP: usize = 1024;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const WORKER: &[u8] = include_bytes!("../../../../codec/worker.cjs");
const COMPONENTS: &[u8] = include_bytes!("../../../../codec/components.json");
static PROCESS_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

/// Verified runtime identity for separate primitive workers. This grants no
/// Header/Body or SMTP completion and does not change the codec protocol.
pub(crate) struct VerifiedNodeRuntime {
    root: std::path::PathBuf,
    epoch: String,
}

impl VerifiedNodeRuntime {
    pub(crate) fn verify() -> Result<Self, HeaderDecodeError> {
        Self::verify_at(Path::new(ROOT))
    }

    fn verify_at(root: &Path) -> Result<Self, HeaderDecodeError> {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err(HeaderDecodeError::UnsupportedProfile);
        }
        verify_component_files(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            epoch: digest(COMPONENTS),
        })
    }

    #[cfg(test)]
    pub(crate) fn verify_test_root(root: &Path) -> Result<Self, HeaderDecodeError> {
        Self::verify_at(root)
    }

    pub(crate) fn epoch(&self) -> &str {
        &self.epoch
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn command(&self) -> Command {
        let runtime = self.root.join("runtime");
        let mut command = Command::new(runtime.join("ld-linux-x86-64.so.2"));
        command
            .arg("--library-path")
            .arg(&runtime)
            .arg(runtime.join("node"))
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        command
    }
}

#[derive(Clone)]
pub(super) struct CodecFactory {
    inner: Arc<FactoryInner>,
}

struct FactoryInner {
    epoch: String,
    worker: Mutex<WorkerState>,
    closing: watch::Sender<bool>,
}

struct WorkerState {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    sequence: u32,
    healthy: bool,
    busy: bool,
    body_batch: bool,
    closed: bool,
    permit: Option<OwnedSemaphorePermit>,
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    read_barrier: Option<Arc<ReadBarrier>>,
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[derive(Default)]
struct ReadBarrier {
    arrived: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

pub(super) struct CodecLease<'a> {
    state: MutexGuard<'a, WorkerState>,
    epoch: &'a str,
    closing: watch::Receiver<bool>,
}

impl CodecFactory {
    pub(super) async fn new() -> Result<Self, HeaderDecodeError> {
        Self::new_at(Path::new(ROOT)).await
    }

    // The public/server-facing constructor always uses ROOT. A private root
    // argument lets regression tests observe pre-exec behavior on owned files.
    async fn new_at(root: &Path) -> Result<Self, HeaderDecodeError> {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err(HeaderDecodeError::UnsupportedProfile);
        }
        let permit = PROCESS_SLOTS
            .get_or_init(|| Arc::new(Semaphore::new(4)))
            .clone()
            .try_acquire_owned()
            .map_err(|_| HeaderDecodeError::CodecUnavailable)?;
        let startup = async move {
            let check_root = root.to_path_buf();
            // A dropped startup future cannot release this slot while its
            // blocking hash task is still running. That task cannot spawn.
            let permit = tokio::task::spawn_blocking(move || {
                verify_component_files(&check_root)?;
                Ok::<_, HeaderDecodeError>(permit)
            })
            .await
            .map_err(|_| HeaderDecodeError::CodecUnavailable)??;
            let epoch = digest(COMPONENTS);
            let runtime = root.join("runtime");
            let mut child = Command::new(runtime.join("ld-linux-x86-64.so.2"))
                .arg("--library-path")
                .arg(&runtime)
                .arg(runtime.join("node"))
                .arg("--max-old-space-size=256")
                .arg(root.join("worker.cjs"))
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|_| HeaderDecodeError::CodecUnavailable)?;
            let stdin = child
                .stdin
                .take()
                .ok_or(HeaderDecodeError::CodecUnavailable)?;
            let mut stdout = child
                .stdout
                .take()
                .ok_or(HeaderDecodeError::CodecUnavailable)?;
            let frame = read_frame(&mut stdout, 1024).await?;
            let startup: StartupReply =
                serde_json::from_slice(&frame).map_err(|_| HeaderDecodeError::CodecProtocol)?;
            match startup {
                StartupReply::Ready(reply)
                    if reply.v == 1
                        && reply.id == 0
                        && reply.epoch == epoch
                        && reply.ok
                        && reply.profile == "native-present"
                        && reply.worker_sha256 == digest(WORKER) => {}
                StartupReply::Ready(_) => return Err(HeaderDecodeError::UnsupportedProfile),
                StartupReply::Error(reply) => {
                    if reply.v != 1 || reply.id != 0 || reply.ok {
                        return Err(HeaderDecodeError::CodecProtocol);
                    }
                    if reply.epoch != epoch {
                        return Err(HeaderDecodeError::UnsupportedProfile);
                    }
                    return Err(reply.error.failure());
                }
            }
            Ok(Self {
                inner: Arc::new(FactoryInner {
                    epoch,
                    closing: watch::channel(false).0,
                    worker: Mutex::new(WorkerState {
                        child,
                        stdin,
                        stdout,
                        sequence: 0,
                        healthy: true,
                        busy: false,
                        body_batch: false,
                        closed: false,
                        permit: Some(permit),
                        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
                        read_barrier: None,
                    }),
                }),
            })
        };
        tokio::time::timeout(STARTUP_TIMEOUT, startup)
            .await
            .map_err(|_| HeaderDecodeError::CodecTimeout)?
    }

    pub(super) fn epoch(&self) -> &str {
        &self.inner.epoch
    }

    pub(super) async fn lease(
        &self,
        timeout: Duration,
    ) -> Result<CodecLease<'_>, HeaderDecodeError> {
        if timeout.is_zero() {
            return Err(HeaderDecodeError::CodecTimeout);
        }
        let mut closing = self.inner.closing.subscribe();
        if *closing.borrow() {
            return Err(HeaderDecodeError::CodecUnavailable);
        }
        let mut state = tokio::select! {
            biased;
            _ = closing.changed() => return Err(HeaderDecodeError::CodecUnavailable),
            state = tokio::time::timeout(timeout, self.inner.worker.lock()) => {
                state.map_err(|_| HeaderDecodeError::CodecTimeout)?
            }
        };
        if *closing.borrow() || state.busy || state.body_batch || !state.healthy || state.closed {
            state.healthy = false;
            return Err(HeaderDecodeError::CodecUnavailable);
        }
        Ok(CodecLease {
            state,
            epoch: self.epoch(),
            closing,
        })
    }

    pub(super) async fn close(&self) -> Result<(), HeaderDecodeError> {
        // Signal without the worker mutex so pending I/O can release its lease.
        self.inner.closing.send_replace(true);
        tokio::time::timeout(CLOSE_TIMEOUT, async {
            close_worker(&mut *self.inner.worker.lock().await).await
        })
        .await
        .map_err(|_| HeaderDecodeError::CodecTimeout)?
    }

    /// Consuming the last owner avoids a uniqueness-check/clone race.
    pub(super) async fn close_if_last(self) -> Result<(), HeaderDecodeError> {
        match Arc::try_unwrap(self.inner) {
            Ok(inner) => {
                inner.closing.send_replace(true);
                tokio::time::timeout(CLOSE_TIMEOUT, close_worker(&mut inner.worker.into_inner()))
                    .await
                    .map_err(|_| HeaderDecodeError::CodecTimeout)?
            }
            Err(_) => Ok(()),
        }
    }
}

async fn close_worker(state: &mut WorkerState) -> Result<(), HeaderDecodeError> {
    if state.closed {
        return Ok(());
    }
    state.healthy = false;
    state.busy = true;
    match state.child.try_wait() {
        Ok(Some(_)) => {}
        Ok(None) => {
            state
                .child
                .start_kill()
                .map_err(|_| HeaderDecodeError::CodecUnavailable)?;
            state
                .child
                .wait()
                .await
                .map_err(|_| HeaderDecodeError::CodecUnavailable)?;
        }
        Err(_) => return Err(HeaderDecodeError::CodecUnavailable),
    }
    state.closed = true;
    drop(state.permit.take());
    Ok(())
}

impl CodecLease<'_> {
    pub(super) fn begin_body(&mut self) -> Result<(), HeaderDecodeError> {
        if self.state.busy || self.state.body_batch || !self.state.healthy || self.state.closed {
            return Err(HeaderDecodeError::CodecUnavailable);
        }
        self.state.body_batch = true;
        Ok(())
    }

    pub(super) fn finish_body(&mut self) {
        self.state.body_batch = false;
    }

    pub(super) async fn body_exchange<O: Serialize, R: DeserializeOwned>(
        &mut self,
        operation: &O,
        timeout: Duration,
    ) -> Result<(u32, R), HeaderDecodeError> {
        const BODY_FRAME: usize = 65_536;
        if self.state.busy || !self.state.body_batch || !self.state.healthy || self.state.closed {
            return Err(HeaderDecodeError::CodecUnavailable);
        }
        if timeout.is_zero() {
            return Err(HeaderDecodeError::CodecTimeout);
        }
        let mut closing = self.closing.clone();
        if *closing.borrow() {
            return Err(HeaderDecodeError::CodecUnavailable);
        }
        let id = self
            .state
            .sequence
            .checked_add(1)
            .ok_or(HeaderDecodeError::LimitExceeded)?;
        #[derive(Serialize)]
        struct BodyRequest<'a, O> {
            v: u8,
            id: u32,
            epoch: &'a str,
            #[serde(flatten)]
            operation: &'a O,
        }
        let request = BodyRequest {
            v: 1,
            id,
            epoch: self.epoch,
            operation,
        };
        let mut writer = CappedWriter(Vec::with_capacity(BODY_FRAME));
        serde_json::to_writer(&mut writer, &request)
            .map_err(|_| HeaderDecodeError::LimitExceeded)?;
        if writer.0.len() > BODY_FRAME {
            return Err(HeaderDecodeError::LimitExceeded);
        }
        self.state.busy = true;
        let result = tokio::time::timeout(timeout, async {
            tokio::select! {
                biased;
                _ = closing.changed() => Err(HeaderDecodeError::CodecUnavailable),
                result = async {
                    write_frame(&mut self.state.stdin, &writer.0).await?;
                    let bytes = read_frame(&mut self.state.stdout, BODY_FRAME).await?;
                    serde_json::from_slice::<R>(&bytes).map_err(decode_error)
                } => result,
            }
        })
        .await
        .map_err(|_| HeaderDecodeError::CodecTimeout)
        .and_then(|result| result);
        match result {
            Ok(reply) => {
                self.state.sequence = id;
                self.state.busy = false;
                Ok((id, reply))
            }
            Err(error) => {
                self.state.healthy = false;
                Err(error)
            }
        }
    }

    pub(super) async fn charset_with_branch(
        &mut self,
        bytes: &[u8],
        charset: &[u16],
        timeout: Duration,
    ) -> Result<(Vec<u16>, super::body_codec::CharsetBranch), HeaderDecodeError> {
        use super::body_codec::CharsetBranch;
        match self
            .exchange(Operation::CharsetDecode { bytes, charset }, timeout)
            .await?
        {
            Reply::Charset(reply) => Ok((
                reply.units,
                match reply.branch {
                    Branch::Lite => CharsetBranch::Lite,
                    Branch::Native => CharsetBranch::Native,
                    Branch::Utf8Fallback => CharsetBranch::Utf8Fallback,
                },
            )),
            _ => Err(HeaderDecodeError::CodecProtocol),
        }
    }
    pub(super) async fn charset(
        &mut self,
        bytes: &[u8],
        charset: &[u16],
        timeout: Duration,
    ) -> Result<Vec<u16>, HeaderDecodeError> {
        match self
            .exchange(Operation::CharsetDecode { bytes, charset }, timeout)
            .await?
        {
            Reply::Charset(reply) => Ok(reply.units),
            _ => Err(HeaderDecodeError::CodecProtocol),
        }
    }

    pub(super) async fn qp(
        &mut self,
        units: &[u16],
        timeout: Duration,
    ) -> Result<Vec<u8>, HeaderDecodeError> {
        self.bytes(Operation::QuotedPrintableDecode { units }, timeout)
            .await
    }

    pub(super) async fn base64(
        &mut self,
        units: &[u16],
        timeout: Duration,
    ) -> Result<Vec<u8>, HeaderDecodeError> {
        self.bytes(Operation::Base64Decode { units }, timeout).await
    }

    pub(super) async fn utf8(
        &mut self,
        units: &[u16],
        timeout: Duration,
    ) -> Result<Vec<u8>, HeaderDecodeError> {
        self.bytes(Operation::Utf16ToUtf8 { units }, timeout).await
    }

    async fn bytes(
        &mut self,
        operation: Operation<'_>,
        timeout: Duration,
    ) -> Result<Vec<u8>, HeaderDecodeError> {
        match self.exchange(operation, timeout).await? {
            Reply::Bytes(reply) => Ok(reply.bytes),
            _ => Err(HeaderDecodeError::CodecProtocol),
        }
    }

    pub(super) async fn uri(
        &mut self,
        units: &[u16],
        timeout: Duration,
    ) -> Result<Option<Vec<u16>>, HeaderDecodeError> {
        match self
            .exchange(Operation::DecodeUriComponent { units }, timeout)
            .await?
        {
            Reply::Units(reply) => Ok(Some(reply.units)),
            Reply::Error(_) => Ok(None),
            _ => Err(HeaderDecodeError::CodecProtocol),
        }
    }

    async fn exchange(
        &mut self,
        operation: Operation<'_>,
        timeout: Duration,
    ) -> Result<Reply, HeaderDecodeError> {
        if self.state.busy || self.state.body_batch || !self.state.healthy || self.state.closed {
            return Err(HeaderDecodeError::CodecUnavailable);
        }
        let mut closing = self.closing.clone();
        if *closing.borrow() {
            return Err(HeaderDecodeError::CodecUnavailable);
        }
        if timeout.is_zero() {
            return Err(HeaderDecodeError::CodecTimeout);
        }
        let id = self
            .state
            .sequence
            .checked_add(1)
            .ok_or(HeaderDecodeError::LimitExceeded)?;
        let expected = operation.expected();
        let capacity = operation.capacity()?;
        let request = Request {
            v: 1,
            id,
            epoch: self.epoch,
            operation,
        };
        let mut writer = CappedWriter(Vec::with_capacity(capacity));
        serde_json::to_writer(&mut writer, &request)
            .map_err(|_| HeaderDecodeError::LimitExceeded)?;
        // Cancellation from here leaves busy set, poisoning subsequent leases.
        self.state.busy = true;
        let exchange = async {
            write_frame(&mut self.state.stdin, &writer.0).await?;
            #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
            if let Some(barrier) = &self.state.read_barrier {
                barrier.arrived.notify_one();
                barrier.release.notified().await;
            }
            let bytes = read_frame(&mut self.state.stdout, FRAME_CAP).await?;
            let wire: WireReply = serde_json::from_slice(&bytes).map_err(decode_error)?;
            let reply = wire.into_reply()?;
            reply.validate(id, self.epoch, expected)?;
            Ok(reply)
        };
        let result = tokio::time::timeout(timeout, async {
            tokio::select! {
                biased;
                _ = closing.changed() => Err(HeaderDecodeError::CodecUnavailable),
                result = exchange => result,
            }
        })
        .await
        .map_err(|_| HeaderDecodeError::CodecTimeout)
        .and_then(|result| result);
        match result {
            Ok(reply) => {
                self.state.sequence = id;
                self.state.busy = false;
                Ok(reply)
            }
            Err(error) => {
                self.state.healthy = false;
                Err(error)
            }
        }
    }
}

impl Drop for CodecLease<'_> {
    fn drop(&mut self) {
        if self.state.busy || self.state.body_batch {
            // A cancelled upload/pull must never leave aggregated private data
            // alive in a worker that can be leased by another message.
            self.state.healthy = false;
            let _ = self.state.child.start_kill();
        }
    }
}

#[derive(Serialize)]
struct Request<'a> {
    v: u8,
    id: u32,
    epoch: &'a str,
    #[serde(flatten)]
    operation: Operation<'a>,
}

#[derive(Serialize)]
#[serde(tag = "op")]
enum Operation<'a> {
    CharsetDecode { bytes: &'a [u8], charset: &'a [u16] },
    QuotedPrintableDecode { units: &'a [u16] },
    Base64Decode { units: &'a [u16] },
    DecodeUriComponent { units: &'a [u16] },
    Utf16ToUtf8 { units: &'a [u16] },
}

#[derive(Clone, Copy)]
enum Expected {
    Charset,
    Bytes,
    Uri,
}

impl Operation<'_> {
    fn expected(&self) -> Expected {
        match self {
            Self::CharsetDecode { .. } => Expected::Charset,
            Self::DecodeUriComponent { .. } => Expected::Uri,
            _ => Expected::Bytes,
        }
    }

    fn capacity(&self) -> Result<usize, HeaderDecodeError> {
        let (bytes, units) = match self {
            Self::CharsetDecode { bytes, charset } => {
                if bytes.len() > BYTE_CAP || charset.len() > CHARSET_CAP {
                    return Err(HeaderDecodeError::LimitExceeded);
                }
                (bytes.len(), charset.len())
            }
            Self::QuotedPrintableDecode { units }
            | Self::Base64Decode { units }
            | Self::DecodeUriComponent { units }
            | Self::Utf16ToUtf8 { units } => {
                if units.len() > UNIT_CAP {
                    return Err(HeaderDecodeError::LimitExceeded);
                }
                (0, units.len())
            }
        };
        bytes
            .checked_mul(4)
            .and_then(|n| units.checked_mul(6).and_then(|m| n.checked_add(m)))
            .and_then(|n| n.checked_add(512))
            .filter(|n| *n <= FRAME_CAP)
            .ok_or(HeaderDecodeError::LimitExceeded)
    }
}

struct CappedWriter(Vec<u8>);
impl Write for CappedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > FRAME_CAP.saturating_sub(self.0.len()) {
            return Err(io::Error::other("codec frame limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StartupReply {
    Ready(Startup),
    Error(ErrorReply),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Startup {
    v: u8,
    id: u32,
    epoch: String,
    ok: bool,
    profile: String,
    worker_sha256: String,
}

enum Reply {
    Charset(CharsetReply),
    Units(UnitsReply),
    Bytes(BytesReply),
    Error(ErrorReply),
}

// One deserialize pass, without untagged-enum payload copies. A present null
// remains invalid rather than masquerading as an absent optional field.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireReply {
    v: u8,
    id: u32,
    epoch: String,
    ok: bool,
    #[serde(default)]
    units: Field<BoundedVec<u16, UNIT_CAP>>,
    #[serde(default)]
    bytes: Field<BoundedVec<u8, BYTE_CAP>>,
    #[serde(default)]
    branch: Field<Branch>,
    #[serde(default)]
    diagnostics: Field<BoundedVec<Diagnostic, 1>>,
    #[serde(default)]
    error: Field<ErrorCategory>,
}

impl WireReply {
    fn into_reply(self) -> Result<Reply, HeaderDecodeError> {
        let Self {
            v,
            id,
            epoch,
            ok,
            units,
            bytes,
            branch,
            diagnostics,
            error,
        } = self;
        match (units.0, bytes.0, branch.0, diagnostics.0, error.0) {
            (Some(units), None, Some(branch), Some(diagnostics), None) => {
                Ok(Reply::Charset(CharsetReply {
                    v,
                    id,
                    epoch,
                    ok,
                    units: units.0,
                    branch,
                    diagnostics: diagnostics.0,
                }))
            }
            (Some(units), None, None, None, None) => Ok(Reply::Units(UnitsReply {
                v,
                id,
                epoch,
                ok,
                units: units.0,
            })),
            (None, Some(bytes), None, None, None) => Ok(Reply::Bytes(BytesReply {
                v,
                id,
                epoch,
                ok,
                bytes: bytes.0,
            })),
            (None, None, None, None, Some(error)) => Ok(Reply::Error(ErrorReply {
                v,
                id,
                epoch,
                ok,
                error,
            })),
            _ => Err(HeaderDecodeError::CodecProtocol),
        }
    }
}

struct Field<T>(Option<T>);
impl<T> Default for Field<T> {
    fn default() -> Self {
        Self(None)
    }
}
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Field<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(|value| Self(Some(value)))
    }
}

const OUTPUT_LIMIT: &str = "codec output array limit";
struct BoundedVec<T, const CAP: usize>(Vec<T>);
impl<'de, T: Deserialize<'de>, const CAP: usize> Deserialize<'de> for BoundedVec<T, CAP> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor<T, const N: usize>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const N: usize> serde::de::Visitor<'de> for Visitor<T, N> {
            type Value = BoundedVec<T, N>;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("bounded codec array")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                if sequence.size_hint().is_some_and(|size| size > N) {
                    return Err(serde::de::Error::custom(OUTPUT_LIMIT));
                }
                let mut values = Vec::with_capacity(sequence.size_hint().unwrap_or(0).min(N));
                while let Some(value) = sequence.next_element()? {
                    if values.len() == N {
                        return Err(serde::de::Error::custom(OUTPUT_LIMIT));
                    }
                    values.push(value);
                }
                Ok(BoundedVec(values))
            }
        }
        deserializer.deserialize_seq(Visitor::<T, CAP>(PhantomData))
    }
}

fn decode_error(error: serde_json::Error) -> HeaderDecodeError {
    if error.to_string().starts_with(OUTPUT_LIMIT) {
        HeaderDecodeError::LimitExceeded
    } else {
        HeaderDecodeError::CodecProtocol
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnitsReply {
    v: u8,
    id: u32,
    epoch: String,
    ok: bool,
    units: Vec<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BytesReply {
    v: u8,
    id: u32,
    epoch: String,
    ok: bool,
    bytes: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CharsetReply {
    v: u8,
    id: u32,
    epoch: String,
    ok: bool,
    units: Vec<u16>,
    branch: Branch,
    diagnostics: Vec<Diagnostic>,
}

#[derive(Deserialize)]
enum Branch {
    #[serde(rename = "lite")]
    Lite,
    #[serde(rename = "native")]
    Native,
    #[serde(rename = "utf8-fallback")]
    Utf8Fallback,
}

#[derive(Deserialize)]
enum Diagnostic {
    #[serde(rename = "charset-fallback")]
    CharsetFallback,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorReply {
    v: u8,
    id: u32,
    epoch: String,
    ok: bool,
    error: ErrorCategory,
}

#[derive(Deserialize)]
enum ErrorCategory {
    #[serde(rename = "uri-malformed")]
    UriMalformed,
    #[serde(rename = "protocol")]
    Protocol,
    #[serde(rename = "limit")]
    Limit,
    #[serde(rename = "internal")]
    Internal,
    #[serde(rename = "profile")]
    Profile,
}

impl ErrorCategory {
    fn failure(&self) -> HeaderDecodeError {
        match self {
            Self::UriMalformed | Self::Protocol => HeaderDecodeError::CodecProtocol,
            Self::Limit => HeaderDecodeError::LimitExceeded,
            Self::Internal => HeaderDecodeError::CodecUnavailable,
            Self::Profile => HeaderDecodeError::UnsupportedProfile,
        }
    }
}

impl Reply {
    fn validate(
        &self,
        request_id: u32,
        profile_epoch: &str,
        expected: Expected,
    ) -> Result<(), HeaderDecodeError> {
        let (v, id, epoch, ok) = match self {
            Self::Charset(r) => (r.v, r.id, &r.epoch, r.ok),
            Self::Units(r) => (r.v, r.id, &r.epoch, r.ok),
            Self::Bytes(r) => (r.v, r.id, &r.epoch, r.ok),
            Self::Error(r) => (r.v, r.id, &r.epoch, r.ok),
        };
        if v != 1 || id != request_id || epoch != profile_epoch {
            return Err(HeaderDecodeError::CodecProtocol);
        }
        match (self, expected) {
            (Self::Charset(r), Expected::Charset) if ok => {
                if r.units.len() > UNIT_CAP {
                    return Err(HeaderDecodeError::LimitExceeded);
                }
                let diagnostics_match = match r.branch {
                    Branch::Lite | Branch::Native => r.diagnostics.is_empty(),
                    Branch::Utf8Fallback => {
                        matches!(r.diagnostics.as_slice(), [Diagnostic::CharsetFallback])
                    }
                };
                if diagnostics_match {
                    Ok(())
                } else {
                    Err(HeaderDecodeError::CodecProtocol)
                }
            }
            (Self::Units(r), Expected::Uri) if ok => {
                if r.units.len() <= UNIT_CAP {
                    Ok(())
                } else {
                    Err(HeaderDecodeError::LimitExceeded)
                }
            }
            (Self::Bytes(r), Expected::Bytes) if ok => {
                if r.bytes.len() <= BYTE_CAP {
                    Ok(())
                } else {
                    Err(HeaderDecodeError::LimitExceeded)
                }
            }
            (Self::Error(r), Expected::Uri)
                if !ok && matches!(r.error, ErrorCategory::UriMalformed) =>
            {
                Ok(())
            }
            (Self::Error(r), _) if !ok => Err(r.error.failure()),
            _ => Err(HeaderDecodeError::CodecProtocol),
        }
    }
}

async fn write_frame(stdin: &mut ChildStdin, bytes: &[u8]) -> Result<(), HeaderDecodeError> {
    let size = u32::try_from(bytes.len()).map_err(|_| HeaderDecodeError::LimitExceeded)?;
    stdin
        .write_all(&size.to_be_bytes())
        .await
        .map_err(|_| HeaderDecodeError::CodecUnavailable)?;
    stdin
        .write_all(bytes)
        .await
        .map_err(|_| HeaderDecodeError::CodecUnavailable)?;
    stdin
        .flush()
        .await
        .map_err(|_| HeaderDecodeError::CodecUnavailable)
}

async fn read_frame(stdout: &mut ChildStdout, cap: usize) -> Result<Vec<u8>, HeaderDecodeError> {
    let mut prefix = [0; 4];
    stdout
        .read_exact(&mut prefix)
        .await
        .map_err(|_| HeaderDecodeError::CodecUnavailable)?;
    let size = usize::try_from(u32::from_be_bytes(prefix))
        .map_err(|_| HeaderDecodeError::LimitExceeded)?;
    if size > cap {
        return Err(HeaderDecodeError::LimitExceeded);
    }
    if size == 0 {
        return Err(HeaderDecodeError::CodecProtocol);
    }
    let mut bytes = vec![0; size];
    stdout
        .read_exact(&mut bytes)
        .await
        .map_err(|_| HeaderDecodeError::CodecUnavailable)?;
    Ok(bytes)
}

#[derive(Deserialize)]
struct ComponentInventory {
    files: Vec<ComponentPin>,
    existing_runtime_notices: Vec<ComponentPin>,
    public_license_texts: Vec<ComponentPin>,
}

#[derive(Deserialize)]
struct ComponentPin {
    path: String,
    bytes: u64,
    sha256: String,
}

fn verify_component_files(root: &Path) -> Result<(), HeaderDecodeError> {
    if !root.is_absolute() {
        return Err(HeaderDecodeError::UnsupportedProfile);
    }
    // Reject symlinked ancestors as well as a symlink at the bundle root.
    let mut directory = std::path::PathBuf::new();
    for component in root.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::Normal(_) => {}
            _ => return Err(HeaderDecodeError::UnsupportedProfile),
        }
        directory.push(component.as_os_str());
        verify_directory(&directory)?;
    }
    verify_component_file(root, "worker.cjs", WORKER.len() as u64, &digest(WORKER))?;
    verify_component_file(
        root,
        "components.json",
        COMPONENTS.len() as u64,
        &digest(COMPONENTS),
    )?;
    // Parse the compiled trusted inventory, not request or unverified file data.
    let inventory: ComponentInventory =
        serde_json::from_slice(COMPONENTS).map_err(|_| HeaderDecodeError::UnsupportedProfile)?;
    if inventory.files.len() != 42
        || inventory.existing_runtime_notices.len() != 3
        || inventory.public_license_texts.len() != 4
    {
        return Err(HeaderDecodeError::UnsupportedProfile);
    }
    let mut names = HashSet::from(["worker.cjs".to_owned(), "components.json".to_owned()]);
    for pin in inventory
        .files
        .into_iter()
        .chain(inventory.existing_runtime_notices)
        .chain(inventory.public_license_texts)
    {
        if !names.insert(pin.path.clone()) {
            return Err(HeaderDecodeError::UnsupportedProfile);
        }
        verify_component_file(root, &pin.path, pin.bytes, &pin.sha256)?;
    }
    Ok(())
}

fn verify_directory(path: &Path) -> Result<(), HeaderDecodeError> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| HeaderDecodeError::CodecUnavailable)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(HeaderDecodeError::UnsupportedProfile);
    }
    Ok(())
}

fn verify_component_file(
    root: &Path,
    relative: &str,
    expected_size: u64,
    expected_hash: &str,
) -> Result<(), HeaderDecodeError> {
    let mut filename = root.to_path_buf();
    let mut components = Path::new(relative).components().peekable();
    if components.peek().is_none() || expected_hash.len() != 64 {
        return Err(HeaderDecodeError::UnsupportedProfile);
    }
    while let Some(component) = components.next() {
        if !matches!(component, std::path::Component::Normal(_)) {
            return Err(HeaderDecodeError::UnsupportedProfile);
        }
        filename.push(component.as_os_str());
        if components.peek().is_some() {
            verify_directory(&filename)?;
        }
    }
    let metadata =
        std::fs::symlink_metadata(&filename).map_err(|_| HeaderDecodeError::CodecUnavailable)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != expected_size {
        return Err(HeaderDecodeError::UnsupportedProfile);
    }
    let mut file =
        std::fs::File::open(&filename).map_err(|_| HeaderDecodeError::CodecUnavailable)?;
    let opened = file
        .metadata()
        .map_err(|_| HeaderDecodeError::CodecUnavailable)?;
    if !opened.is_file() || opened.len() != expected_size {
        return Err(HeaderDecodeError::UnsupportedProfile);
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 65_536];
    let mut count = 0u64;
    loop {
        let n =
            Read::read(&mut file, &mut buffer).map_err(|_| HeaderDecodeError::CodecUnavailable)?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .filter(|&n| n <= expected_size)
            .ok_or(HeaderDecodeError::UnsupportedProfile)?;
        hash.update(&buffer[..n]);
    }
    if count != expected_size || hex_digest(&hash.finalize()) != expected_hash {
        return Err(HeaderDecodeError::UnsupportedProfile);
    }
    Ok(())
}

fn digest(bytes: &[u8]) -> String {
    hex_digest(&Sha256::digest(bytes))
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(64);
    for &byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 15)]));
    }
    text
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod regression_tests {
    use super::*;
    use crate::header_decode::{HeaderDecodeFactory, HeaderDecodeLimits, HeaderDecodePhase};
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn close_deadline_includes_waiting_for_a_live_native_lease() {
        let factory = CodecFactory::new()
            .await
            .expect("installed verified native bundle");
        let lease = factory
            .lease(Duration::from_secs(1))
            .await
            .expect("live native lease");
        let result = tokio::time::timeout(Duration::from_secs(3), factory.close()).await;
        // Always release and reap before asserting, including on the original bug.
        drop(lease);
        let cleanup = factory.close().await;
        assert!(cleanup.is_ok(), "owned native worker was not reaped");
        assert!(
            matches!(result, Ok(Err(HeaderDecodeError::CodecTimeout))),
            "close must return its own two-second timeout while its lease remains held"
        );
    }

    #[tokio::test]
    async fn dropping_a_real_request_after_write_poisoned_backend_never_completes_session() {
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("installed verified native bundle");
        let barrier = Arc::new(ReadBarrier::default());
        factory.codec.inner.worker.lock().await.read_barrier = Some(barrier.clone());
        let mut session = factory
            .session(HeaderDecodeLimits::default())
            .await
            .expect("bounded session");
        let lines = ["Subject: =?UTF-8?Q?private_synthetic_value?=\r\n"];
        let mut parse = Box::pin(session.parse_headers(&lines));
        let reached_after_write = tokio::select! {
            () = barrier.arrived.notified() => true,
            _ = &mut parse => false,
            () = tokio::time::sleep(Duration::from_secs(2)) => false,
        };
        // The real request was flushed. The private barrier suspends only the
        // response read, without changing or replacing the native worker.
        drop(parse);
        let phase = session.phase();
        let completed = session.completion().is_some();
        let retry = session.parse_headers(&[]).await;
        let poisoned = matches!(
            factory.codec.lease(Duration::from_secs(1)).await,
            Err(HeaderDecodeError::CodecUnavailable)
        );
        let session_cleanup = session.close().await;
        let worker_cleanup = factory.close().await;
        assert!(
            session_cleanup.is_ok() && worker_cleanup.is_ok(),
            "owned worker cleanup"
        );
        assert!(
            reached_after_write,
            "test must cancel after actual request write"
        );
        assert_eq!(phase, HeaderDecodePhase::Decoding);
        assert!(!completed);
        assert_eq!(retry, Err(HeaderDecodeError::InvalidState));
        assert!(
            poisoned,
            "a dropped in-flight request must not heal its protocol state"
        );
    }

    #[tokio::test]
    async fn close_interrupts_a_real_active_request_and_reaps_its_worker() {
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("installed verified native bundle");
        let barrier = Arc::new(ReadBarrier::default());
        factory.codec.inner.worker.lock().await.read_barrier = Some(barrier.clone());
        let mut session = factory
            .session(HeaderDecodeLimits::default())
            .await
            .expect("bounded session");
        let lines = ["Subject: =?UTF-8?B?QQ==?=\r\n"];
        let mut parse = Box::pin(session.parse_headers(&lines));
        let reached_after_write = tokio::select! {
            () = barrier.arrived.notified() => true,
            _ = &mut parse => false,
            () = tokio::time::sleep(Duration::from_secs(2)) => false,
        };
        if !reached_after_write {
            drop(parse);
            session
                .close()
                .await
                .expect("session cleanup before failed barrier assertion");
            factory
                .close()
                .await
                .expect("worker cleanup before failed barrier assertion");
            panic!("test must reach actual request write before close");
        }
        let (parsed, closed) = tokio::join!(&mut parse, factory.close());
        drop(parse);
        let phase = session.phase();
        let completed = session.completion().is_some();
        let session_cleanup = session.close().await;
        let worker_cleanup = factory.close().await;
        assert!(
            session_cleanup.is_ok() && worker_cleanup.is_ok(),
            "owned worker cleanup"
        );
        assert!(reached_after_write);
        assert_eq!(parsed, Err(HeaderDecodeError::CodecUnavailable));
        assert!(
            closed.is_ok(),
            "close must interrupt I/O instead of waiting for its request deadline"
        );
        assert_eq!(phase, HeaderDecodePhase::Failed);
        assert!(!completed);
    }

    fn owned_bundle() -> tempfile::TempDir {
        let destination = tempfile::Builder::new()
            .prefix("mailtron-codec-preexec-")
            .tempdir_in("/tmp")
            .expect("owned executable temporary directory");
        let manifest: serde_json::Value =
            serde_json::from_slice(COMPONENTS).expect("pinned inventory");
        let mut count = 0;
        for list in ["files", "existing_runtime_notices", "public_license_texts"] {
            for item in manifest[list].as_array().expect("pinned file list") {
                let relative = item["path"].as_str().expect("pinned relative path");
                let target = destination.path().join(relative);
                std::fs::create_dir_all(target.parent().expect("component parent"))
                    .expect("owned directory");
                std::fs::copy(Path::new(ROOT).join(relative), target)
                    .expect("copy known local bundle file");
                count += 1;
            }
        }
        for relative in ["worker.cjs", "components.json"] {
            std::fs::copy(
                Path::new(ROOT).join(relative),
                destination.path().join(relative),
            )
            .expect("copy pinned metadata");
            count += 1;
        }
        assert_eq!(count, 51, "complete known bundle, with notices");
        destination
    }

    #[tokio::test]
    async fn altered_loader_is_rejected_before_any_loader_code_executes() {
        let bundle = owned_bundle();
        let loader = bundle.path().join("runtime/ld-linux-x86-64.so.2");
        // Fixed shell builtins and the owned script's own directory only.
        // No request value, environment value or external/private path enters it.
        std::fs::write(
            &loader,
            b"#!/bin/sh\nprintf executed > \"${0%/*}/../loader-executed\"\nexit 23\n",
        )
        .expect("controlled marker executable");
        std::fs::set_permissions(&loader, std::fs::Permissions::from_mode(0o755))
            .expect("owned executable mode");
        let status = match CodecFactory::new_at(bundle.path()).await {
            Ok(factory) => {
                factory.close().await.expect("unexpected worker cleanup");
                Ok(())
            }
            Err(error) => Err(error),
        };
        let executed = bundle.path().join("loader-executed").exists();
        assert!(
            status == Err(HeaderDecodeError::UnsupportedProfile) && !executed,
            "altered executable must fail before spawn: status={status:?}, marker={executed}"
        );
    }

    #[tokio::test]
    async fn symlinked_bundle_root_is_rejected_before_spawn() {
        let bundle = owned_bundle();
        let holder = tempfile::Builder::new()
            .prefix("mailtron-codec-root-link-")
            .tempdir_in("/tmp")
            .expect("owned link directory");
        let link = holder.path().join("bundle");
        std::os::unix::fs::symlink(bundle.path(), &link).expect("owned root link");
        let status = match CodecFactory::new_at(&link).await {
            Ok(factory) => {
                factory.close().await.expect("unexpected worker cleanup");
                Ok(())
            }
            Err(error) => Err(error),
        };
        assert_eq!(status, Err(HeaderDecodeError::UnsupportedProfile));
    }

    async fn encoded_data_before_separator() -> (
        HeaderDecodeFactory,
        crate::data_headers::DecodedDataHeaderCollector,
        Arc<ReadBarrier>,
        usize,
    ) {
        use crate::data_headers::{
            DataCollectionProfile, DataCollectorLimits, DecodedDataHeaderCollector, LineDisposition,
        };
        use crate::smtp_input::BufferEncoding;

        let factory = HeaderDecodeFactory {
            codec: CodecFactory::new()
                .await
                .expect("installed verified native bundle"),
        };
        let barrier = Arc::new(ReadBarrier::default());
        factory.codec.inner.worker.lock().await.read_barrier = Some(barrier.clone());
        let profile = DataCollectionProfile {
            transaction_encoding: BufferEncoding::Utf8,
            source_max_header_lines: Some(1_000),
            max_message_bytes: None,
            max_mime_parts: 1_000,
        };
        let mut collector = DecodedDataHeaderCollector::new(
            &factory,
            profile,
            DataCollectorLimits::default(),
            HeaderDecodeLimits::default(),
        )
        .await
        .expect("bounded concrete decoder collector");
        collector
            .reset_counter_after_354()
            .expect("explicit 354 boundary");
        let original = b"Subject: =?UTF-8?Q?before_cancel?=\r\n";
        assert_eq!(
            collector
                .observe_framed_line(original, 0)
                .await
                .expect("capture original header"),
            LineDisposition::CapturedHeader
        );
        assert_eq!(collector.header_revision(), 0);
        assert_eq!(collector.raw_parse_count(), 0);
        assert_eq!(collector.completed_decode_count(), 0);
        assert!(collector.header_completion().is_none());
        (factory, collector, barrier, original.len() + 2)
    }

    #[tokio::test]
    async fn cancelled_data_separator_after_real_codec_write_preserves_terminal_prefix() {
        use crate::data_headers::{DataError, DataPhase, DecodedDataError};

        let (factory, mut collector, barrier, expected_bytes) =
            encoded_data_before_separator().await;
        let captured_generation = collector.capture_generation();
        let mut separator = Box::pin(collector.observe_framed_line(b"\r\n", 0));
        let reached_after_write = tokio::select! {
            () = barrier.arrived.notified() => true,
            _ = &mut separator => false,
            () = tokio::time::sleep(Duration::from_secs(2)) => false,
        };
        // Drop the actual adapter future after a flushed native codec request.
        // The response may already be in the pipe; no fake backend or delay op.
        drop(separator);
        let phase = collector.phase();
        let failure = collector.failure();
        let position = collector.header_position();
        let separated = collector.separator_found();
        let recovered = collector.recovery_applied();
        let proof = collector.header_completion().is_some();
        let counts = (
            collector.data_bytes(),
            collector.input_bytes(),
            collector.observed_lines(),
            collector.remaining_work(),
            collector.raw_parse_count(),
            collector.header_revision(),
            collector.completed_decode_count(),
            collector.capture_generation(),
            collector.parsed_capture_generation(),
        );
        let original_capture = collector.header_lines().to_vec();
        let raw_fields = collector.raw_headers().fields().len();
        let retry = collector.observe_framed_line(b"X:late\r\n", 0).await;
        let counters_after_retry = (
            collector.data_bytes(),
            collector.input_bytes(),
            collector.observed_lines(),
            collector.remaining_work(),
            collector.raw_parse_count(),
            collector.header_revision(),
            collector.completed_decode_count(),
            collector.capture_generation(),
            collector.parsed_capture_generation(),
        );
        let poisoned = matches!(
            factory.codec.lease(Duration::from_secs(1)).await,
            Err(HeaderDecodeError::CodecUnavailable)
        );
        let collector_cleanup = collector.close().await;
        let worker_cleanup = factory.close().await;
        let mut state = factory.codec.inner.worker.lock().await;
        let reaped = state.closed
            && state
                .child
                .try_wait()
                .expect("owned child status")
                .is_some();
        drop(state);

        assert!(
            collector_cleanup.is_ok() && worker_cleanup.is_ok() && reaped,
            "owned native worker cleanup"
        );
        assert!(
            reached_after_write,
            "must cancel only after actual codec write"
        );
        assert_eq!(phase, DataPhase::Incomplete);
        assert_eq!(failure, Some(DataError::Aborted));
        assert_eq!(position, 0);
        assert!(!separated && !recovered && !proof);
        assert_eq!(counts.0, expected_bytes as u64);
        assert_eq!(counts.1, expected_bytes as u64);
        assert_eq!(counts.2, 2, "separator observation remains counted");
        assert_eq!(counts.4, 1, "raw commit precedes suspended codec read");
        assert_eq!(counts.5, 1);
        assert_eq!(counts.6, 0);
        assert_eq!(counts.7, captured_generation);
        assert_eq!(raw_fields, 1);
        assert_eq!(original_capture, ["Subject: =?UTF-8?Q?before_cancel?=\n"]);
        assert!(matches!(
            retry,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        ));
        assert_eq!(
            counts, counters_after_retry,
            "rejected retry cannot advance counters or generations"
        );
        assert!(poisoned, "cancelled DATA must not reuse an unread response");
    }

    #[tokio::test]
    async fn factory_close_during_data_separator_decode_leaves_no_postparse_flags() {
        use crate::data_headers::{DataError, DataPhase, DecodedDataError};

        let (factory, mut collector, barrier, expected_bytes) =
            encoded_data_before_separator().await;
        let mut separator = Box::pin(collector.observe_framed_line(b"\r\n", 0));
        let reached_after_write = tokio::select! {
            () = barrier.arrived.notified() => true,
            _ = &mut separator => false,
            () = tokio::time::sleep(Duration::from_secs(2)) => false,
        };
        if !reached_after_write {
            drop(separator);
            collector
                .close()
                .await
                .expect("collector cleanup before failed barrier assertion");
            factory
                .close()
                .await
                .expect("worker cleanup before failed barrier assertion");
            panic!("test must reach actual request write before close");
        }
        let (result, closed) = tokio::join!(&mut separator, factory.close());
        drop(separator);
        let phase = collector.phase();
        let post_flags = (
            collector.header_position(),
            collector.separator_found(),
            collector.recovery_applied(),
        );
        let proof = collector.header_completion().is_some();
        let counts = (
            collector.data_bytes(),
            collector.input_bytes(),
            collector.observed_lines(),
            collector.remaining_work(),
            collector.raw_parse_count(),
            collector.header_revision(),
            collector.completed_decode_count(),
            collector.capture_generation(),
            collector.parsed_capture_generation(),
        );
        let retry = collector.observe_framed_line(b"X:late\r\n", 0).await;
        let counters_after_retry = (
            collector.data_bytes(),
            collector.input_bytes(),
            collector.observed_lines(),
            collector.remaining_work(),
            collector.raw_parse_count(),
            collector.header_revision(),
            collector.completed_decode_count(),
            collector.capture_generation(),
            collector.parsed_capture_generation(),
        );
        let collector_cleanup = collector.close().await;
        let worker_cleanup = factory.close().await;
        let mut state = factory.codec.inner.worker.lock().await;
        let reaped = state.closed
            && state
                .child
                .try_wait()
                .expect("owned child status")
                .is_some();
        drop(state);

        assert!(
            closed.is_ok() && collector_cleanup.is_ok() && worker_cleanup.is_ok() && reaped,
            "close interrupts and reaps owned native worker"
        );
        assert!(matches!(
            result,
            Err(DecodedDataError::Decoder(
                HeaderDecodeError::CodecUnavailable
            ))
        ));
        assert_eq!(phase, DataPhase::Incomplete);
        assert_eq!(post_flags, (0, false, false));
        assert!(!proof);
        assert_eq!(counts.0, expected_bytes as u64);
        assert_eq!(counts.1, expected_bytes as u64);
        assert_eq!(counts.2, 2);
        assert_eq!(counts.4, 1);
        assert_eq!(counts.5, 1);
        assert_eq!(counts.6, 0);
        assert!(matches!(
            retry,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        ));
        assert_eq!(counts, counters_after_retry);
    }

    #[derive(Debug, PartialEq, Eq)]
    struct DataMutationSnapshot {
        phase: crate::data_headers::DataPhase,
        failure: Option<crate::data_headers::DataError>,
        position: usize,
        separator: bool,
        recovery: bool,
        completion: bool,
        revision: u64,
        parses: u64,
        decodes: u64,
        generation: u64,
        parsed_generation: Option<u64>,
        counters: (u64, u64, u64),
        remaining: u64,
        list: Vec<String>,
        subject_raw: Option<Vec<String>>,
        subject_decoded: Option<usize>,
    }

    fn data_mutation_snapshot(
        collector: &crate::data_headers::DecodedDataHeaderCollector,
    ) -> DataMutationSnapshot {
        DataMutationSnapshot {
            phase: collector.phase(),
            failure: collector.failure(),
            position: collector.header_position(),
            separator: collector.separator_found(),
            recovery: collector.recovery_applied(),
            completion: collector.header_completion().is_some(),
            revision: collector.header_revision(),
            parses: collector.raw_parse_count(),
            decodes: collector.completed_decode_count(),
            generation: collector.capture_generation(),
            parsed_generation: collector.parsed_capture_generation(),
            counters: (
                collector.data_bytes(),
                collector.input_bytes(),
                collector.observed_lines(),
            ),
            remaining: collector.remaining_work(),
            list: collector.raw_headers().header_list().to_vec(),
            subject_raw: collector
                .raw_headers()
                .fields()
                .find(|field| field.name() == "subject")
                .map(|field| field.values().to_vec()),
            subject_decoded: collector
                .decoded_fields()
                .find(|field| field.name() == "subject")
                .map(|field| field.values().len()),
        }
    }

    async fn decoded_data_before_header_mutation() -> (
        HeaderDecodeFactory,
        crate::data_headers::DecodedDataHeaderCollector,
        Arc<ReadBarrier>,
    ) {
        use crate::data_headers::{
            DataCollectionProfile, DataCollectorLimits, DecodedDataHeaderCollector,
        };
        use crate::smtp_input::BufferEncoding;
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("installed verified native bundle");
        let mut collector = DecodedDataHeaderCollector::new(
            &factory,
            DataCollectionProfile {
                transaction_encoding: BufferEncoding::Utf8,
                source_max_header_lines: Some(1_000),
                max_message_bytes: None,
                max_mime_parts: 1_000,
            },
            DataCollectorLimits::default(),
            HeaderDecodeLimits::default(),
        )
        .await
        .expect("bounded concrete collector");
        collector
            .reset_counter_after_354()
            .expect("explicit 354 boundary");
        collector
            .observe_framed_line(b"From: first@example.invalid\r\n", 0)
            .await
            .expect("actual captured From");
        collector
            .observe_framed_line(b"\r\n", 0)
            .await
            .expect("completed initial separator");
        assert_eq!(collector.header_position(), 1);
        assert_eq!(collector.header_revision(), 1);
        assert_eq!(collector.raw_parse_count(), 1);
        assert_eq!(collector.completed_decode_count(), 1);
        assert!(collector.header_completion().is_some());
        // Install only after the real initial parse has completed.
        let barrier = Arc::new(ReadBarrier::default());
        factory.codec.inner.worker.lock().await.read_barrier = Some(barrier.clone());
        (factory, collector, barrier)
    }

    fn assert_unfinished_data_mutation(
        observed: &DataMutationSnapshot,
        before: &DataMutationSnapshot,
    ) {
        use crate::data_headers::DataPhase;
        assert_eq!(observed.phase, DataPhase::Incomplete);
        assert_eq!(
            observed.position, 1,
            "Transaction reset_headers is still pending"
        );
        assert!(observed.separator && !observed.recovery && !observed.completion);
        assert_eq!(
            (observed.revision, observed.parses, observed.decodes),
            (2, 1, 1)
        );
        assert_eq!(
            observed.counters, before.counters,
            "programmatic add is not a DATA observation"
        );
        assert_eq!(observed.generation, before.generation);
        assert_eq!(observed.parsed_generation, before.parsed_generation);
        assert!(before.remaining > 0);
        assert_eq!(
            observed.remaining, 0,
            "terminal failure seals remaining collector work"
        );
        assert_eq!(observed.list, ["From: first@example.invalid\n"]);
        assert_eq!(
            observed.subject_raw,
            Some(vec!["=?UTF-8?Q?pending?=".to_owned()])
        );
        assert_eq!(observed.subject_decoded, Some(0));
    }

    #[tokio::test]
    async fn cancelled_collector_add_after_real_codec_write_keeps_map_without_list_commit() {
        use crate::data_headers::{DataError, DecodedDataError};
        use crate::header_decode::HeaderPlacement;
        let (factory, mut collector, barrier) = decoded_data_before_header_mutation().await;
        let before = data_mutation_snapshot(&collector);
        let mut addition = Box::pin(collector.add_header(
            "Subject",
            "=?UTF-8?Q?pending?=",
            HeaderPlacement::Append,
        ));
        let reached = tokio::select! {
            () = barrier.arrived.notified() => true,
            _ = &mut addition => false,
            () = tokio::time::sleep(Duration::from_secs(2)) => false,
        };
        drop(addition);
        let observed = data_mutation_snapshot(&collector);
        let add_retry = collector
            .add_header("Late", "x", HeaderPlacement::Append)
            .await;
        let remove_retry = collector.remove_header("subject");
        let wire_retry = collector.observe_framed_line(b"Late:x\r\n", 0).await;
        let after_retry = data_mutation_snapshot(&collector);
        let poisoned = matches!(
            factory.codec.lease(Duration::from_secs(1)).await,
            Err(HeaderDecodeError::CodecUnavailable)
        );
        let collector_cleanup = collector.close().await;
        let factory_cleanup = factory.close().await;
        let mut state = factory.codec.inner.worker.lock().await;
        let reaped = state.closed
            && state
                .child
                .try_wait()
                .expect("owned child status")
                .is_some();
        drop(state);
        assert!(collector_cleanup.is_ok() && factory_cleanup.is_ok() && reaped);
        assert!(reached, "cancel follows an actual flushed codec request");
        assert_unfinished_data_mutation(&observed, &before);
        assert_eq!(observed.failure, Some(DataError::Aborted));
        assert!(matches!(
            add_retry,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        ));
        assert!(matches!(
            remove_retry,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        ));
        assert!(matches!(
            wire_retry,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        ));
        assert_eq!(
            observed, after_retry,
            "rejected retries cannot book the mutation receipt twice"
        );
        assert!(
            poisoned,
            "unread codec response cannot heal the failed message"
        );
    }

    #[tokio::test]
    async fn factory_close_during_collector_add_prevents_list_commit_and_transaction_reset() {
        use crate::data_headers::{DataError, DecodedDataError};
        use crate::header_decode::HeaderPlacement;
        let (factory, mut collector, barrier) = decoded_data_before_header_mutation().await;
        let before = data_mutation_snapshot(&collector);
        let mut addition = Box::pin(collector.add_header(
            "Subject",
            "=?UTF-8?Q?pending?=",
            HeaderPlacement::Append,
        ));
        let reached = tokio::select! {
            () = barrier.arrived.notified() => true,
            _ = &mut addition => false,
            () = tokio::time::sleep(Duration::from_secs(2)) => false,
        };
        if !reached {
            drop(addition);
            collector
                .close()
                .await
                .expect("collector cleanup before failed barrier assertion");
            factory
                .close()
                .await
                .expect("worker cleanup before failed barrier assertion");
            panic!("test must reach actual codec write before factory close");
        }
        let (result, closed) = tokio::join!(&mut addition, factory.close());
        drop(addition);
        let observed = data_mutation_snapshot(&collector);
        let add_retry = collector
            .add_header("Late", "x", HeaderPlacement::Append)
            .await;
        let remove_retry = collector.remove_header("subject");
        let wire_retry = collector.observe_framed_line(b"Late:x\r\n", 0).await;
        let after_retry = data_mutation_snapshot(&collector);
        let collector_cleanup = collector.close().await;
        let factory_cleanup = factory.close().await;
        let mut state = factory.codec.inner.worker.lock().await;
        let reaped = state.closed
            && state
                .child
                .try_wait()
                .expect("owned child status")
                .is_some();
        drop(state);
        assert!(closed.is_ok() && collector_cleanup.is_ok() && factory_cleanup.is_ok() && reaped);
        assert_eq!(
            result,
            Err(DecodedDataError::Decoder(
                HeaderDecodeError::CodecUnavailable
            ))
        );
        assert_unfinished_data_mutation(&observed, &before);
        assert_eq!(observed.failure, Some(DataError::DecoderFailure));
        assert!(matches!(
            add_retry,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        ));
        assert!(matches!(
            remove_retry,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        ));
        assert!(matches!(
            wire_retry,
            Err(DecodedDataError::Collection(DataError::InvalidState))
        ));
        assert_eq!(observed, after_retry);
    }
}
