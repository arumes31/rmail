//! Concrete ECMAScript/String/Calendar primitives. No mail decisions or grants.
use crate::header_decode::{HeaderDecodeError, VerifiedNodeRuntime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::{Instant, timeout, timeout_at};

const WORKER: &str = include_str!("../../../codec/attachment-primitives.cjs");
const FRAME_CAP: usize = 2 * 1024 * 1024;
const UNIT_CAP: usize = 65_536;
const PATTERN_CAP: usize = 16_384;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
static PROCESS_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrimitiveError {
    InvalidInput,
    Limit,
    Busy,
    Unavailable,
    Timeout,
    Protocol,
    Profile,
}
impl std::fmt::Display for PrimitiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "attachment primitive: {self:?}")
    }
}
impl std::error::Error for PrimitiveError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegexResult {
    InvalidPattern,
    Match(bool),
}

#[derive(Debug, Clone, Copy, Serialize)]
pub(crate) enum StringPrimitive {
    ContentType,
    FileExtension,
    Lowercase,
    PosixExtname,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CalendarFields {
    pub(crate) year: i32,
    pub(crate) month: u8,
    pub(crate) day: u8,
    pub(crate) dow: u8,
    pub(crate) hour: u8,
    pub(crate) minute: u8,
    pub(crate) second: u8,
    /// JavaScript getTimezoneOffset: west of UTC positive, east negative.
    pub(crate) offset_minutes: i32,
}

#[derive(Clone)]
pub(crate) struct AttachmentPrimitiveFactory {
    inner: Arc<FactoryInner>,
}
struct FactoryInner {
    requests: mpsc::Sender<Job>,
    closing: watch::Sender<bool>,
    done: watch::Receiver<bool>,
    // Retain the supervisor handle while the factory exists. Last-owner Drop
    // signals cleanup; the bounded supervisor retains its slot through wait().
    _supervisor: tokio::task::JoinHandle<()>,
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    pid: u32,
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    writes: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    test_control: Arc<NativeTestControl>,
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
struct NativeTestControl {
    writes: Arc<std::sync::atomic::AtomicU64>,
    barrier: std::sync::Mutex<Option<Arc<PrimitiveRequestBarrier>>>,
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[derive(Default)]
pub(crate) struct PrimitiveRequestBarrier {
    pub(crate) entered: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
}
impl Drop for FactoryInner {
    fn drop(&mut self) {
        self.closing.send_replace(true);
    }
}

struct CancelOnDrop {
    closing: watch::Sender<bool>,
    armed: bool,
}
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.closing.send_replace(true);
        }
    }
}
struct Job {
    operation: Operation,
    deadline: Instant,
    reply: oneshot::Sender<Result<Output, PrimitiveError>>,
}

#[derive(Serialize)]
#[serde(tag = "op")]
enum Operation {
    RegexI {
        pattern: Vec<u16>,
        item: Vec<u16>,
    },
    String {
        primitive: StringPrimitive,
        units: Vec<u16>,
    },
    Calendar {
        epoch_milliseconds: i64,
        timezone: String,
    },
}
#[derive(Serialize)]
struct Request<'a> {
    v: u8,
    id: u32,
    epoch: &'a str,
    #[serde(flatten)]
    operation: &'a Operation,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    v: u8,
    id: u32,
    epoch: String,
    kind: String,
    protocol: String,
    worker_sha256: String,
}
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Output {
    #[serde(rename = "regex")]
    Regex { matched: bool },
    #[serde(rename = "invalid-pattern")]
    InvalidPattern,
    #[serde(rename = "string")]
    String { units: Option<Vec<u16>> },
    #[serde(rename = "calendar")]
    Calendar { fields: CalendarFields },
    #[serde(rename = "invalid-input")]
    InvalidInput,
}

impl AttachmentPrimitiveFactory {
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn test_hold_next_flushed_request(
        &self,
    ) -> Result<Arc<PrimitiveRequestBarrier>, PrimitiveError> {
        if *self.inner.closing.borrow() || *self.inner.done.borrow() {
            return Err(PrimitiveError::Unavailable);
        }
        let mut held = self
            .inner
            .test_control
            .barrier
            .lock()
            .map_err(|_| PrimitiveError::Unavailable)?;
        if held.is_some() {
            return Err(PrimitiveError::Busy);
        }
        let barrier = Arc::new(PrimitiveRequestBarrier::default());
        *held = Some(barrier.clone());
        Ok(barrier)
    }

    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn test_pid(&self) -> u32 {
        self.inner.pid
    }

    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn test_is_reaped(&self) -> bool {
        *self.inner.done.borrow()
    }

    pub(crate) async fn new() -> Result<Self, PrimitiveError> {
        Self::new_inner(None).await
    }

    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    async fn new_at(root: Option<PathBuf>) -> Result<Self, PrimitiveError> {
        Self::new_inner(root).await
    }

    async fn new_inner(root: Option<PathBuf>) -> Result<Self, PrimitiveError> {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err(PrimitiveError::Profile);
        }
        let permit = PROCESS_SLOTS
            .get_or_init(|| Arc::new(Semaphore::new(4)))
            .clone()
            .try_acquire_owned()
            .map_err(|_| PrimitiveError::Busy)?;
        let (requests, receiver) = mpsc::channel(1);
        let (closing, closed) = watch::channel(false);
        let (done_sender, done) = watch::channel(false);
        let (ready_sender, ready) = oneshot::channel();
        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
        let writes = Arc::new(std::sync::atomic::AtomicU64::new(0));
        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
        let test_control = Arc::new(NativeTestControl {
            writes: writes.clone(),
            barrier: std::sync::Mutex::new(None),
        });
        let supervisor = tokio::spawn(supervise(
            root,
            permit,
            receiver,
            closed,
            ready_sender,
            done_sender,
            #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
            test_control.clone(),
        ));
        let mut cancellation = CancelOnDrop {
            closing: closing.clone(),
            armed: true,
        };
        let pid = timeout(STARTUP_TIMEOUT, ready)
            .await
            .map_err(|_| PrimitiveError::Timeout)?
            .map_err(|_| PrimitiveError::Unavailable)??;
        cancellation.armed = false;
        #[cfg(not(all(test, target_os = "linux", target_arch = "x86_64")))]
        let _ = pid;
        Ok(Self {
            inner: Arc::new(FactoryInner {
                requests,
                closing,
                done,
                _supervisor: supervisor,
                #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
                pid,
                #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
                writes,
                #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
                test_control,
            }),
        })
    }

    pub(crate) async fn regex_i(
        &self,
        pattern: &[u16],
        item: &[u16],
        duration: Duration,
    ) -> Result<RegexResult, PrimitiveError> {
        let operation = Operation::RegexI {
            pattern: copy_units(pattern, PATTERN_CAP)?,
            item: copy_units(item, UNIT_CAP)?,
        };
        match self.call(operation, duration).await? {
            Output::Regex { matched } => Ok(RegexResult::Match(matched)),
            Output::InvalidPattern => Ok(RegexResult::InvalidPattern),
            _ => {
                self.inner.closing.send_replace(true);
                Err(PrimitiveError::Protocol)
            }
        }
    }

    pub(crate) async fn string(
        &self,
        primitive: StringPrimitive,
        units: &[u16],
        duration: Duration,
    ) -> Result<Option<Vec<u16>>, PrimitiveError> {
        let operation = Operation::String {
            primitive,
            units: copy_units(units, UNIT_CAP)?,
        };
        match self.call(operation, duration).await? {
            Output::String { units }
                if units.as_ref().is_none_or(|v| v.len() <= UNIT_CAP)
                    && (units.is_some()
                        || matches!(
                            primitive,
                            StringPrimitive::ContentType | StringPrimitive::FileExtension
                        )) =>
            {
                Ok(units)
            }
            _ => {
                self.inner.closing.send_replace(true);
                Err(PrimitiveError::Protocol)
            }
        }
    }

    pub(crate) async fn calendar(
        &self,
        epoch_milliseconds: i64,
        timezone: &str,
        duration: Duration,
    ) -> Result<CalendarFields, PrimitiveError> {
        if !(-8_640_000_000_000_000..=8_640_000_000_000_000).contains(&epoch_milliseconds) {
            return Err(PrimitiveError::Limit);
        }
        if timezone.is_empty()
            || timezone.len() > 256
            || !timezone
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_+-.".contains(&b))
            || !timezone.as_bytes()[0].is_ascii_alphabetic()
        {
            return Err(PrimitiveError::InvalidInput);
        }
        match self
            .call(
                Operation::Calendar {
                    epoch_milliseconds,
                    timezone: timezone.to_owned(),
                },
                duration,
            )
            .await?
        {
            Output::Calendar { fields }
                if (-271_821..=275_760).contains(&fields.year)
                    && (1..=12).contains(&fields.month)
                    && (1..=31).contains(&fields.day)
                    && fields.dow <= 6
                    && fields.hour <= 23
                    && fields.minute <= 59
                    && fields.second <= 59
                    && (-1440..=1440).contains(&fields.offset_minutes) =>
            {
                Ok(fields)
            }
            Output::InvalidInput => Err(PrimitiveError::InvalidInput),
            _ => {
                self.inner.closing.send_replace(true);
                Err(PrimitiveError::Protocol)
            }
        }
    }

    async fn call(
        &self,
        operation: Operation,
        duration: Duration,
    ) -> Result<Output, PrimitiveError> {
        if *self.inner.closing.borrow() || *self.inner.done.borrow() {
            return Err(PrimitiveError::Unavailable);
        }
        if duration.is_zero() || duration > Duration::from_secs(30) {
            return Err(PrimitiveError::Limit);
        }
        let deadline = Instant::now() + duration;
        let (reply, received) = oneshot::channel();
        self.inner
            .requests
            .try_send(Job {
                operation,
                deadline,
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => PrimitiveError::Busy,
                mpsc::error::TrySendError::Closed(_) => PrimitiveError::Unavailable,
            })?;
        let mut cancellation = CancelOnDrop {
            closing: self.inner.closing.clone(),
            armed: true,
        };
        let result = timeout_at(deadline, received)
            .await
            .map_err(|_| PrimitiveError::Timeout)?
            .map_err(|_| PrimitiveError::Unavailable)?;
        cancellation.armed = false;
        result
    }

    /// A timeout never releases the global process slot. The supervisor still
    /// owns the child, pipes and permit until actual kill+wait completion.
    pub(crate) async fn close(&self) -> Result<(), PrimitiveError> {
        self.inner.closing.send_replace(true);
        let mut done = self.inner.done.clone();
        timeout(CLOSE_TIMEOUT, async {
            loop {
                if *done.borrow() {
                    return Ok(());
                }
                done.changed()
                    .await
                    .map_err(|_| PrimitiveError::Unavailable)?;
            }
        })
        .await
        .map_err(|_| PrimitiveError::Timeout)?
    }
}

fn copy_units(input: &[u16], cap: usize) -> Result<Vec<u16>, PrimitiveError> {
    if input.len() > cap {
        return Err(PrimitiveError::Limit);
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(input.len())
        .map_err(|_| PrimitiveError::Limit)?;
    output.extend_from_slice(input);
    Ok(output)
}

async fn supervise(
    root: Option<PathBuf>,
    permit: OwnedSemaphorePermit,
    mut requests: mpsc::Receiver<Job>,
    mut closing: watch::Receiver<bool>,
    ready: oneshot::Sender<Result<u32, PrimitiveError>>,
    done: watch::Sender<bool>,
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))] test_control: Arc<
        NativeTestControl,
    >,
) {
    // This task is never aborted by owner/request cancellation. At most four
    // tasks can own verification/startup/children; the permit includes reaping.
    let verified = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        if let Some(root) = root {
            return VerifiedNodeRuntime::verify_test_root(&root);
        }
        #[cfg(not(test))]
        let _ = root;
        VerifiedNodeRuntime::verify()
    })
    .await;
    let runtime = match verified {
        Ok(Ok(runtime)) => runtime,
        Ok(Err(error)) => {
            let _ = ready.send(Err(profile_error(error)));
            drop(permit);
            done.send_replace(true);
            return;
        }
        Err(_) => {
            let _ = ready.send(Err(PrimitiveError::Unavailable));
            drop(permit);
            done.send_replace(true);
            return;
        }
    };
    if *closing.borrow() {
        let _ = ready.send(Err(PrimitiveError::Unavailable));
        drop(permit);
        done.send_replace(true);
        return;
    }
    let mut child = match runtime
        .command()
        .arg("--max-old-space-size=64")
        .arg("-e")
        .arg(WORKER)
        .arg(runtime.root())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            let _ = ready.send(Err(PrimitiveError::Unavailable));
            drop(permit);
            done.send_replace(true);
            return;
        }
    };
    let pid = child.id();
    let pipes = match (child.stdin.take(), child.stdout.take(), pid) {
        (Some(stdin), Some(stdout), Some(pid)) => Some((stdin, stdout, pid)),
        _ => None,
    };
    if let Some((mut stdin, mut stdout, pid)) = pipes {
        let startup = tokio::select! {
            biased;
            _ = closing.changed() => Err(PrimitiveError::Unavailable),
            result = timeout(STARTUP_TIMEOUT, startup_frame(&mut stdout,runtime.epoch())) => result.unwrap_or(Err(PrimitiveError::Timeout)),
        };
        match startup {
            Ok(()) => {
                if ready.send(Ok(pid)).is_ok() {
                    let mut id = 0u32;
                    loop {
                        if *closing.borrow() {
                            break;
                        }
                        let job = tokio::select! {
                            biased;
                            _ = closing.changed() => break,
                            job = requests.recv() => match job { Some(job) => job, None => break },
                        };
                        let Job {
                            operation,
                            deadline,
                            mut reply,
                        } = job;
                        let Some(next) = id.checked_add(1) else {
                            let _ = reply.send(Err(PrimitiveError::Limit));
                            break;
                        };
                        let result = tokio::select! {
                            biased;
                            _ = closing.changed() => Err(PrimitiveError::Unavailable),
                            _ = reply.closed() => Err(PrimitiveError::Unavailable),
                            result = timeout_at(deadline, exchange(&mut stdin,&mut stdout,runtime.epoch(),next,&operation,
                                #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
                                &test_control,
                            )) => result.unwrap_or(Err(PrimitiveError::Timeout)),
                        };
                        let failed = result.is_err();
                        let _ = reply.send(result);
                        if failed {
                            break;
                        }
                        id = next;
                    }
                }
            }
            Err(error) => {
                let _ = ready.send(Err(error));
            }
        }
        // Close pipes before waiting so no handle survives a completed cleanup.
        drop(stdin);
        drop(stdout);
    } else {
        let _ = ready.send(Err(PrimitiveError::Unavailable));
    }
    requests.close();
    while let Ok(job) = requests.try_recv() {
        let _ = job.reply.send(Err(PrimitiveError::Unavailable));
    }
    reap(&mut child).await;
    drop(permit);
    done.send_replace(true);
}

async fn reap(child: &mut Child) {
    loop {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        let _ = child.start_kill();
        if child.wait().await.is_ok() {
            return;
        }
        // A rare wait failure is not evidence of process death. Keep its slot
        // charged and retry; close() has its own deadline for callers.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn profile_error(error: HeaderDecodeError) -> PrimitiveError {
    match error {
        HeaderDecodeError::UnsupportedProfile => PrimitiveError::Profile,
        _ => PrimitiveError::Unavailable,
    }
}

async fn startup_frame(stdout: &mut ChildStdout, epoch: &str) -> Result<(), PrimitiveError> {
    let bytes = read_frame(stdout, 1024).await?;
    let ready: Ready = serde_json::from_slice(&bytes).map_err(|_| PrimitiveError::Protocol)?;
    if ready.v != 1
        || ready.id != 0
        || ready.epoch != epoch
        || ready.kind != "ready"
        || ready.protocol != "mailtron-attachment-primitives-v1"
        || ready.worker_sha256 != digest(WORKER.as_bytes())
    {
        return Err(PrimitiveError::Profile);
    }
    Ok(())
}

async fn exchange(
    stdin: &mut ChildStdin,
    stdout: &mut ChildStdout,
    epoch: &str,
    id: u32,
    operation: &Operation,
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))] test_control: &NativeTestControl,
) -> Result<Output, PrimitiveError> {
    let mut writer = CappedWriter(Vec::new());
    serde_json::to_writer(
        &mut writer,
        &Request {
            v: 1,
            id,
            epoch,
            operation,
        },
    )
    .map_err(|_| PrimitiveError::Limit)?;
    let length = u32::try_from(writer.0.len()).map_err(|_| PrimitiveError::Limit)?;
    stdin
        .write_all(&length.to_be_bytes())
        .await
        .map_err(|_| PrimitiveError::Unavailable)?;
    stdin
        .write_all(&writer.0)
        .await
        .map_err(|_| PrimitiveError::Unavailable)?;
    stdin
        .flush()
        .await
        .map_err(|_| PrimitiveError::Unavailable)?;
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    {
        test_control
            .writes
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        let barrier = test_control
            .barrier
            .lock()
            .map_err(|_| PrimitiveError::Unavailable)?
            .take();
        if let Some(barrier) = barrier {
            // Real request bytes are already flushed. Only response handling
            // waits; the outer actual supervisor cancellation still owns reap.
            barrier.entered.notify_one();
            barrier.release.notified().await;
        }
    }
    let bytes = read_frame(stdout, FRAME_CAP).await?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| PrimitiveError::Protocol)?;
    validate_reply_shape(&value)?;
    if value["v"].as_u64() != Some(1)
        || value["id"].as_u64() != Some(u64::from(id))
        || value["epoch"].as_str() != Some(epoch)
    {
        return Err(PrimitiveError::Protocol);
    }
    let serde_json::Value::Object(mut object) = value else {
        return Err(PrimitiveError::Protocol);
    };
    object.remove("v");
    object.remove("id");
    object.remove("epoch");
    serde_json::from_value(serde_json::Value::Object(object)).map_err(|_| PrimitiveError::Protocol)
}

fn validate_reply_shape(value: &serde_json::Value) -> Result<(), PrimitiveError> {
    let object = value.as_object().ok_or(PrimitiveError::Protocol)?;
    let extra = match object.get("kind").and_then(serde_json::Value::as_str) {
        Some("regex") => Some("matched"),
        Some("string") => Some("units"),
        Some("calendar") => Some("fields"),
        Some("invalid-pattern" | "invalid-input") => None,
        _ => return Err(PrimitiveError::Protocol),
    };
    if object.len() != 4 + usize::from(extra.is_some())
        || !["v", "id", "epoch", "kind"]
            .iter()
            .all(|key| object.contains_key(*key))
        || extra.is_some_and(|key| !object.contains_key(key))
    {
        return Err(PrimitiveError::Protocol);
    }
    Ok(())
}

async fn read_frame(stdout: &mut ChildStdout, cap: usize) -> Result<Vec<u8>, PrimitiveError> {
    let mut header = [0; 4];
    stdout
        .read_exact(&mut header)
        .await
        .map_err(|_| PrimitiveError::Unavailable)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > cap {
        return Err(PrimitiveError::Protocol);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| PrimitiveError::Limit)?;
    bytes.resize(length, 0);
    stdout
        .read_exact(&mut bytes)
        .await
        .map_err(|_| PrimitiveError::Unavailable)?;
    Ok(bytes)
}
struct CappedWriter(Vec<u8>);
impl Write for CappedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .0
            .len()
            .checked_add(bytes.len())
            .is_none_or(|n| n > FRAME_CAP)
        {
            return Err(io::Error::other("primitive frame cap"));
        }
        self.0
            .try_reserve(bytes.len())
            .map_err(|_| io::Error::other("primitive frame allocation"))?;
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(output, "{byte:02x}").expect("String write");
    }
    output
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "attachment_primitives/tests.rs"]
mod tests;
