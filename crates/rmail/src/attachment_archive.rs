//! Actual bounded bsdtar primitives, not SMTP/content policy or an archive verdict.
//! Deployment remains trusted: a privileged host can replace read-only mounts.
#[cfg(all(test, target_os = "linux"))]
mod tests;

use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tempfile::{TempDir, TempPath};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout_at},
};
use zeroize::Zeroizing;

const CHUNK: usize = 65_536;
const VERSION: &[u8] = b"bsdtar 3.6.2 - libarchive 3.6.2";
static GLOBAL_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
static GLOBAL_CHILD_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn global_child_slots() -> Arc<Semaphore> {
    GLOBAL_CHILD_SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(4)))
        .clone()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArchiveError {
    InvalidConfiguration,
    UntrustedDeployment,
    PinMismatch,
    VersionMismatch,
    Busy,
    Closed,
    InvalidInput,
    Resource,
    Io,
    CleanupUnknown,
}

#[derive(Clone)]
pub struct ArchiveComponent {
    pub path: PathBuf,
    pub sha256: [u8; 32],
}

/// Every component is an explicit regular file under this trusted root.
/// Native launch trusts the deployment's OS ABI; a loader bundle pins its
/// declared libraries too. It is not a proof against a malicious host/root.
#[derive(Clone)]
pub struct BsdtarLaunch {
    pub root: PathBuf,
    pub executable: ArchiveComponent,
    pub loader: Option<ArchiveComponent>,
    pub library_directory: Option<PathBuf>,
    pub libraries: Vec<ArchiveComponent>,
}

/// Target resource limits, deliberately separate from Source recursion limits.
#[derive(Clone, Copy)]
pub struct ArchiveHardCaps {
    pub runs: usize,
    pub upload_bytes: u64,
    pub temp_bytes: u64,
    pub temp_files: usize,
    pub commands: usize,
    pub max_inflight_commands: usize,
    pub max_pending_commands: usize,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub member_units: usize,
    pub command_timeout: Duration,
    pub run_timeout: Duration,
}
impl ArchiveHardCaps {
    pub(crate) fn validate(self) -> Result<Self, ArchiveError> {
        if !(1..=4).contains(&self.runs)
            || !(1..=67_108_864).contains(&self.upload_bytes)
            || self.temp_bytes < self.upload_bytes
            || self.temp_bytes > 268_435_456
            || !(1..=4096).contains(&self.temp_files)
            || !(1..=65_536).contains(&self.commands)
            || !(1..=32).contains(&self.max_inflight_commands)
            || !(1..=128).contains(&self.max_pending_commands)
            || self.max_inflight_commands > self.commands
            || !(1..=4_194_304).contains(&self.stdout_bytes)
            || !(1..=65_536).contains(&self.stderr_bytes)
            || !(1..=8192).contains(&self.member_units)
            || self.command_timeout.is_zero()
            || self.command_timeout > Duration::from_secs(60)
            || self.run_timeout.is_zero()
            || self.run_timeout > Duration::from_secs(300)
        {
            return Err(ArchiveError::InvalidConfiguration);
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArchiveCap {
    Stdout,
    Stderr,
    TempBytes,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArchiveDeadline {
    Caller,
    TargetCommand,
    TargetRun,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArchiveStop {
    Exited,
    Deadline(ArchiveDeadline),
    TargetCap(ArchiveCap),
    Cancelled,
    Spawn,
    Io,
}

/// Partial bytes and process status are facts. In particular, a nonzero exit
/// does not become a Source empty-list, relay exception or SMTP allow here.
pub(crate) struct RawArchiveObservation {
    pub(crate) stdout: Zeroizing<Vec<u8>>,
    pub(crate) stderr: Zeroizing<Vec<u8>>,
    pub(crate) exit_code: Option<i32>,
    pub(crate) signal: Option<i32>,
    pub(crate) stop: ArchiveStop,
    pub(crate) output_bytes: u64,
}
impl RawArchiveObservation {
    fn empty(stop: ArchiveStop) -> Self {
        Self {
            stdout: Zeroizing::new(Vec::new()),
            stderr: Zeroizing::new(Vec::new()),
            exit_code: None,
            signal: None,
            stop,
            output_bytes: 0,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ArchiveFileId {
    run: Arc<()>,
    index: usize,
}

#[cfg(test)]
impl ArchiveFileId {
    pub(crate) fn test_new(index: usize) -> Self {
        Self {
            run: Arc::new(()),
            index,
        }
    }
}
pub(crate) struct ExtractedArchive {
    pub(crate) file: ArchiveFileId,
    pub(crate) observation: RawArchiveObservation,
}

#[derive(Clone)]
pub(crate) struct VerifiedBsdtar {
    inner: Arc<Factory>,
}
struct Factory {
    requests: mpsc::Sender<Open>,
    closing: watch::Sender<bool>,
    done: watch::Receiver<Option<Result<(), ArchiveError>>>,
    slots: Arc<Semaphore>,
    member_units: usize,
    max_pending_commands: usize,
    #[cfg(all(test, target_os = "linux"))]
    startup_barrier: std::sync::Mutex<Option<Arc<StartupBarrier>>>,
}
impl Drop for Factory {
    fn drop(&mut self) {
        self.closing.send_replace(true);
    }
}
struct Open {
    permit: OwnedSemaphorePermit,
    global: OwnedSemaphorePermit,
    run: Arc<()>,
    upload_requests: mpsc::Receiver<RunRequest>,
    command_requests: mpsc::Receiver<CommandRequest>,
    cancel: watch::Receiver<bool>,
    cancel_sender: watch::Sender<bool>,
    done: watch::Sender<Option<Result<(), ArchiveError>>>,
    started: oneshot::Sender<Result<(), ArchiveError>>,
    #[cfg(all(test, target_os = "linux"))]
    startup_barrier: Option<Arc<StartupBarrier>>,
}
pub(crate) struct ArchiveRun {
    run: Arc<()>,
    upload_requests: mpsc::Sender<RunRequest>,
    command_requests: mpsc::Sender<CommandRequest>,
    cancel: watch::Sender<bool>,
    done: watch::Receiver<Option<Result<(), ArchiveError>>>,
    member_units: usize,
    started: Option<oneshot::Receiver<Result<(), ArchiveError>>>,
    startup: Option<Result<(), ArchiveError>>,
    sealed: bool,
}
impl Drop for ArchiveRun {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
    }
}
#[derive(Clone)]
pub(crate) struct ArchiveCommands {
    run: Arc<()>,
    requests: mpsc::Sender<CommandRequest>,
    member_units: usize,
}
struct Pending(watch::Sender<bool>, bool);
impl Drop for Pending {
    fn drop(&mut self) {
        if !self.1 {
            self.0.send_replace(true);
        }
    }
}
type Reply<T> = oneshot::Sender<Result<T, ArchiveError>>;
#[derive(Default)]
pub(crate) struct ProcessControl {
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) spawned: Option<Arc<SpawnBarrier>>,
}
#[cfg(all(test, target_os = "linux"))]
#[derive(Default)]
pub(crate) struct SpawnBarrier {
    pub(crate) started: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
    pub(crate) pid: std::sync::atomic::AtomicU32,
    pub(crate) hold_cleanup: std::sync::atomic::AtomicBool,
    pub(crate) cleanup_started: tokio::sync::Notify,
    pub(crate) cleanup_release: tokio::sync::Notify,
}
#[cfg(all(test, target_os = "linux"))]
#[derive(Default)]
pub(crate) struct StartupBarrier {
    pub(crate) entered: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
    pub(crate) cleanup_started: tokio::sync::Notify,
    pub(crate) cleanup_release: tokio::sync::Notify,
}
enum RunRequest {
    Append(Zeroizing<Vec<u8>>, Reply<()>),
    Finish(Reply<ArchiveFileId>),
}
enum CommandRequest {
    List {
        file_index: usize,
        deadline: Instant,
        control: ProcessControl,
        cancel: oneshot::Receiver<()>,
        reply: Reply<RawArchiveObservation>,
    },
    Extract {
        file_index: usize,
        member: String,
        deadline: Instant,
        control: ProcessControl,
        cancel: oneshot::Receiver<()>,
        reply: Reply<ExtractedArchive>,
    },
}

impl VerifiedBsdtar {
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn test_hold_startup(&self) -> Result<Arc<StartupBarrier>, ArchiveError> {
        let mut held = self
            .inner
            .startup_barrier
            .lock()
            .map_err(|_| ArchiveError::Io)?;
        if held.is_some() {
            return Err(ArchiveError::Busy);
        }
        let barrier = Arc::new(StartupBarrier::default());
        *held = Some(barrier.clone());
        Ok(barrier)
    }
    pub(crate) async fn new(
        launch: BsdtarLaunch,
        temp_root: PathBuf,
        caps: ArchiveHardCaps,
    ) -> Result<Self, ArchiveError> {
        let caps = caps.validate()?;
        let global = global_slot()?;
        let check = launch.clone();
        // Hash work owns its slot if the caller cancels; it cannot spawn.
        let global = tokio::task::spawn_blocking(move || {
            verify(&check)?;
            Ok::<_, ArchiveError>(global)
        })
        .await
        .map_err(|_| ArchiveError::Io)??;
        let (cancel, mut cancellation) = watch::channel(false);
        let mut pending = Pending(cancel, false);
        let (reply, result) = oneshot::channel();
        let probe_launch = launch.clone();
        let probe_caps = ArchiveHardCaps {
            stdout_bytes: 4096,
            stderr_bytes: 4096,
            command_timeout: Duration::from_secs(5),
            ..caps
        };
        let child_slot = global_child_slots()
            .try_acquire_owned()
            .map_err(|_| ArchiveError::Busy)?;
        tokio::spawn(async move {
            let _slot = global;
            let _child = child_slot;
            let mut output = None;
            let mut factory_cancel = cancellation.clone();
            let (_dummy_tx, mut dummy_rx) = oneshot::channel();
            let (observed, _) = process(ProcessRequest {
                launch: &probe_launch,
                args: vec!["--version".into()],
                cwd: &probe_launch.root,
                output: &mut output,
                budget: None,
                caps: probe_caps,
                deadline: Instant::now() + probe_caps.command_timeout,
                deadline_kind: ArchiveDeadline::TargetCommand,
                cancel: &mut cancellation,
                factory_cancel: &mut factory_cancel,
                command_cancel: &mut dummy_rx,
                control: ProcessControl::default(),
            })
            .await;
            let _ = reply.send(Ok(observed));
        });
        let observed = result.await.map_err(|_| ArchiveError::Io)??;
        pending.1 = true;
        if observed.stop != ArchiveStop::Exited
            || observed.exit_code != Some(0)
            || !observed.stdout.starts_with(VERSION)
        {
            return Err(ArchiveError::VersionMismatch);
        }
        let (requests, rx) = mpsc::channel(caps.runs);
        let (closing, cancelled) = watch::channel(false);
        let (completed, done) = watch::channel(None);
        tokio::spawn(supervise(launch, temp_root, caps, rx, cancelled, completed));
        Ok(Self {
            inner: Arc::new(Factory {
                requests,
                closing,
                done,
                slots: Arc::new(Semaphore::new(caps.runs)),
                member_units: caps.member_units,
                max_pending_commands: caps.max_pending_commands,
                #[cfg(all(test, target_os = "linux"))]
                startup_barrier: std::sync::Mutex::new(None),
            }),
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) async fn open(&self) -> Result<ArchiveRun, ArchiveError> {
        let mut run = self.begin_open()?;
        if let Err(error) = run.started().await {
            run.close().await?;
            return Err(error);
        }
        Ok(run)
    }

    /// No await precedes this cleanup owner. Store the run in its message owner
    /// before awaiting started(); cancellation then retains a cleanup receipt.
    pub(crate) fn begin_open(&self) -> Result<ArchiveRun, ArchiveError> {
        if *self.inner.closing.borrow() {
            return Err(ArchiveError::Closed);
        }
        let permit = self
            .inner
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ArchiveError::Busy)?;
        let global = global_slot()?;
        let (upload_requests, upload_rx) = mpsc::channel(1);
        let (command_requests, command_rx) = mpsc::channel(self.inner.max_pending_commands);
        let (cancel, cancellation) = watch::channel(false);
        let (completed, done) = watch::channel(None);
        let run = Arc::new(());
        let (started, rx) = oneshot::channel();
        #[cfg(all(test, target_os = "linux"))]
        let startup_barrier = self
            .inner
            .startup_barrier
            .lock()
            .map_err(|_| ArchiveError::Io)?
            .take();
        self.inner
            .requests
            .try_send(Open {
                permit,
                global,
                run: run.clone(),
                upload_requests: upload_rx,
                command_requests: command_rx,
                cancel: cancellation,
                cancel_sender: cancel.clone(),
                done: completed,
                started,
                #[cfg(all(test, target_os = "linux"))]
                startup_barrier,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => ArchiveError::Busy,
                mpsc::error::TrySendError::Closed(_) => ArchiveError::Closed,
            })?;
        Ok(ArchiveRun {
            run,
            upload_requests,
            command_requests,
            cancel,
            done,
            member_units: self.inner.member_units,
            started: Some(rx),
            startup: None,
            sealed: false,
        })
    }

    /// Close signals without a worker lock; the independent supervisor retains
    /// all join handles until each worker has reaped and removed its private dir.
    /// A dropped/late close future does not drop those resources.
    pub(crate) async fn close(&self) -> Result<(), ArchiveError> {
        self.inner.closing.send_replace(true);
        let mut done = self.inner.done.clone();
        timeout_at(Instant::now() + Duration::from_secs(5), async {
            loop {
                if let Some(result) = *done.borrow() {
                    return result;
                }
                done.changed()
                    .await
                    .map_err(|_| ArchiveError::CleanupUnknown)?;
            }
        })
        .await
        .map_err(|_| ArchiveError::CleanupUnknown)?
    }
}
fn global_slot() -> Result<OwnedSemaphorePermit, ArchiveError> {
    GLOBAL_SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(4)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| ArchiveError::Busy)
}

impl ArchiveRun {
    pub(crate) async fn started(&mut self) -> Result<(), ArchiveError> {
        if *self.cancel.borrow() {
            return Err(ArchiveError::Closed);
        }
        if let Some(result) = self.startup {
            return result;
        }
        let mut pending = Pending(self.cancel.clone(), false);
        let receiver = self.started.as_mut().ok_or(ArchiveError::InvalidInput)?;
        let result = receiver.await.map_err(|_| ArchiveError::Closed)?;
        self.started = None;
        self.startup = Some(result);
        pending.1 = true;
        result
    }
    fn check_open(&self) -> Result<(), ArchiveError> {
        if *self.cancel.borrow() || self.done.borrow().is_some() {
            Err(ArchiveError::Closed)
        } else if self.startup != Some(Ok(())) {
            Err(ArchiveError::InvalidInput)
        } else {
            Ok(())
        }
    }
    pub(crate) async fn append(&mut self, bytes: Vec<u8>) -> Result<(), ArchiveError> {
        self.check_open()?;
        if self.sealed {
            return Err(ArchiveError::InvalidInput);
        }
        if bytes.len() > CHUNK {
            return Err(ArchiveError::Resource);
        }
        let mut pending = Pending(self.cancel.clone(), false);
        let (tx, rx) = oneshot::channel();
        self.upload_requests
            .send(RunRequest::Append(Zeroizing::new(bytes), tx))
            .await
            .map_err(|_| ArchiveError::Closed)?;
        let result = rx.await.map_err(|_| ArchiveError::Closed)?;
        pending.1 = true;
        result
    }
    pub(crate) async fn finish_upload(&mut self) -> Result<ArchiveFileId, ArchiveError> {
        self.check_open()?;
        if self.sealed {
            return Err(ArchiveError::InvalidInput);
        }
        let mut pending = Pending(self.cancel.clone(), false);
        let (tx, rx) = oneshot::channel();
        self.upload_requests
            .send(RunRequest::Finish(tx))
            .await
            .map_err(|_| ArchiveError::Closed)?;
        let result = rx.await.map_err(|_| ArchiveError::Closed)?;
        pending.1 = true;
        if result.is_ok() {
            self.sealed = true;
        }
        result
    }
    pub(crate) fn commands(&self) -> Result<ArchiveCommands, ArchiveError> {
        self.check_open()?;
        if !self.sealed {
            return Err(ArchiveError::InvalidInput);
        }
        Ok(ArchiveCommands {
            run: self.run.clone(),
            requests: self.command_requests.clone(),
            member_units: self.member_units,
        })
    }
    #[allow(dead_code)]
    pub(crate) async fn list(
        &mut self,
        id: &ArchiveFileId,
        deadline: Instant,
    ) -> Result<RawArchiveObservation, ArchiveError> {
        self.commands()?.list(id, deadline).await
    }
    #[allow(dead_code)]
    pub(crate) async fn extract(
        &mut self,
        id: &ArchiveFileId,
        member: &[u16],
        deadline: Instant,
    ) -> Result<ExtractedArchive, ArchiveError> {
        self.commands()?.extract(id, member, deadline).await
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn test_request_list(
        &mut self,
        file: &ArchiveFileId,
        deadline: Instant,
        control: ProcessControl,
    ) -> impl std::future::Future<Output = Result<RawArchiveObservation, ArchiveError>> {
        let commands = self.commands();
        async move {
            let commands = commands?;
            commands
                .test_list_with_control(file, deadline, control)
                .await
        }
    }
    #[cfg(all(test, target_os = "linux"))]
    #[allow(dead_code)]
    pub(crate) fn test_request_extract(
        &mut self,
        file: &ArchiveFileId,
        member: &[u16],
        deadline: Instant,
        control: ProcessControl,
    ) -> impl std::future::Future<Output = Result<ExtractedArchive, ArchiveError>> {
        let commands = self.commands();
        let member = member.to_vec();
        async move {
            let commands = commands?;
            commands
                .test_extract_with_control(file, &member, deadline, control)
                .await
        }
    }
    pub(crate) async fn close(&mut self) -> Result<(), ArchiveError> {
        self.cancel.send_replace(true);
        let mut done = self.done.clone();
        timeout_at(Instant::now() + Duration::from_secs(5), async {
            loop {
                if let Some(result) = *done.borrow() {
                    return result;
                }
                done.changed()
                    .await
                    .map_err(|_| ArchiveError::CleanupUnknown)?;
            }
        })
        .await
        .map_err(|_| ArchiveError::CleanupUnknown)?
    }
}

impl ArchiveCommands {
    fn check_file(&self, file: &ArchiveFileId) -> Result<(), ArchiveError> {
        if !Arc::ptr_eq(&self.run, &file.run) {
            Err(ArchiveError::InvalidInput)
        } else {
            Ok(())
        }
    }

    pub(crate) async fn list(
        &self,
        file: &ArchiveFileId,
        deadline: Instant,
    ) -> Result<RawArchiveObservation, ArchiveError> {
        self.test_list_internal(file, deadline, ProcessControl::default())
            .await
    }

    pub(crate) async fn extract(
        &self,
        file: &ArchiveFileId,
        member: &[u16],
        deadline: Instant,
    ) -> Result<ExtractedArchive, ArchiveError> {
        self.test_extract_internal(file, member, deadline, ProcessControl::default())
            .await
    }

    async fn test_extract_internal(
        &self,
        file: &ArchiveFileId,
        member: &[u16],
        deadline: Instant,
        control: ProcessControl,
    ) -> Result<ExtractedArchive, ArchiveError> {
        self.check_file(file)?;
        if member.len() > self.member_units {
            return Err(ArchiveError::Resource);
        }
        let member = String::from_utf16_lossy(member);
        if member.contains('\0') {
            return Err(ArchiveError::InvalidInput);
        }
        // Backpressure, not Busy: sibling archives of one listing are submitted
        // concurrently and may exceed the pending queue; every admitted command
        // is deadline-bounded, so capacity always returns.
        let permit = self
            .requests
            .reserve()
            .await
            .map_err(|_| ArchiveError::Closed)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx) = oneshot::channel();
        permit.send(CommandRequest::Extract {
            file_index: file.index,
            member,
            deadline,
            control,
            cancel: cancel_rx,
            reply: reply_tx,
        });
        let result = reply_rx.await.map_err(|_| ArchiveError::Closed)?;
        drop(cancel_tx);
        result
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) async fn test_extract_with_control(
        &self,
        file: &ArchiveFileId,
        member: &[u16],
        deadline: Instant,
        control: ProcessControl,
    ) -> Result<ExtractedArchive, ArchiveError> {
        self.test_extract_internal(file, member, deadline, control)
            .await
    }

    async fn test_list_internal(
        &self,
        file: &ArchiveFileId,
        deadline: Instant,
        control: ProcessControl,
    ) -> Result<RawArchiveObservation, ArchiveError> {
        self.check_file(file)?;
        // Backpressure, not Busy: sibling archives of one listing are submitted
        // concurrently and may exceed the pending queue; every admitted command
        // is deadline-bounded, so capacity always returns.
        let permit = self
            .requests
            .reserve()
            .await
            .map_err(|_| ArchiveError::Closed)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx) = oneshot::channel();
        permit.send(CommandRequest::List {
            file_index: file.index,
            deadline,
            control,
            cancel: cancel_rx,
            reply: reply_tx,
        });
        let result = reply_rx.await.map_err(|_| ArchiveError::Closed)?;
        drop(cancel_tx);
        result
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) async fn test_list_with_control(
        &self,
        file: &ArchiveFileId,
        deadline: Instant,
        control: ProcessControl,
    ) -> Result<RawArchiveObservation, ArchiveError> {
        self.test_list_internal(file, deadline, control).await
    }
}

async fn supervise(
    launch: BsdtarLaunch,
    temp_root: PathBuf,
    caps: ArchiveHardCaps,
    mut requests: mpsc::Receiver<Open>,
    mut closing: watch::Receiver<bool>,
    done: watch::Sender<Option<Result<(), ArchiveError>>>,
) {
    let mut jobs = JoinSet::new();
    let mut outcome = Ok(());
    loop {
        if *closing.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _=closing.changed()=>break,
            job=jobs.join_next(),if !jobs.is_empty()=> {
                if !matches!(job,Some(Ok(Ok(())))) { outcome=Err(ArchiveError::CleanupUnknown); }
            }
            request=requests.recv()=>match request {
                Some(open)=>{
                    let done=open.done.clone();
                    let launch=launch.clone();let temp_root=temp_root.clone();let closing=closing.clone();
                    jobs.spawn(async move {
                        let result=worker(launch,temp_root,caps,open,closing).await;
                        // The worker has returned only after child Wait, all
                        // file I/O, private-dir deletion and permit release.
                        done.send_replace(Some(result));
                        result
                    });
                }
                None=>break,
            }
        }
    }
    requests.close();
    while let Some(open) = requests.recv().await {
        let done = open.done.clone();
        open.cancel_sender.send_replace(true);
        let _ = open.started.send(Err(ArchiveError::Closed));
        drop(open.permit);
        drop(open.global);
        done.send_replace(Some(Ok(())));
    }
    // Existing workers also observe the factory closing watch. No abort_all:
    // their permits and private files remain owned through kill/wait/cleanup.
    while let Some(job) = jobs.join_next().await {
        if !matches!(job, Ok(Ok(()))) {
            outcome = Err(ArchiveError::CleanupUnknown);
        }
    }
    done.send_replace(Some(outcome));
}

struct StoredFile {
    path: TempPath,
    output: Option<File>,
    bytes: u64,
}
fn temporary(dir: &Path) -> Result<StoredFile, ArchiveError> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("part-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o600));
    }
    let (file, path) = builder
        .tempfile_in(dir)
        .map_err(|_| ArchiveError::Io)?
        .into_parts();
    Ok(StoredFile {
        path,
        output: Some(File::from_std(file)),
        bytes: 0,
    })
}
async fn seal(file: &mut StoredFile) -> Result<(), ArchiveError> {
    if let Some(mut output) = file.output.take() {
        let flushed = output.flush().await;
        // into_std waits for any Tokio file operation even if its earlier
        // future was cancelled. Retain the run/permit/tempdir throughout.
        drop(output.into_std().await);
        flushed.map_err(|_| ArchiveError::Io)?;
    }
    Ok(())
}

struct RunBudget {
    stored_bytes: u64,
    reserved_write_bytes: u64,
    temp_bytes_cap: u64,
    temp_files: usize,
    temp_files_cap: usize,
}

impl RunBudget {
    fn new(temp_bytes_cap: u64, temp_files_cap: usize) -> Self {
        Self {
            stored_bytes: 0,
            reserved_write_bytes: 0,
            temp_bytes_cap,
            temp_files: 1,
            temp_files_cap,
        }
    }

    fn reserve_file(&mut self) -> Result<(), ArchiveError> {
        if self.temp_files >= self.temp_files_cap {
            return Err(ArchiveError::Resource);
        }
        self.temp_files += 1;
        Ok(())
    }

    fn reserve_write(&mut self, requested: usize) -> Result<usize, ArchiveCap> {
        let total = self.stored_bytes.saturating_add(self.reserved_write_bytes);
        if total >= self.temp_bytes_cap {
            return Err(ArchiveCap::TempBytes);
        }
        let remaining = (self.temp_bytes_cap - total) as usize;
        let grant = requested.min(remaining);
        if grant == 0 {
            return Err(ArchiveCap::TempBytes);
        }
        self.reserved_write_bytes += grant as u64;
        Ok(grant)
    }

    fn commit_chunk(&mut self, reserved: usize, written: usize) {
        self.reserved_write_bytes = self.reserved_write_bytes.saturating_sub(reserved as u64);
        self.stored_bytes = self.stored_bytes.saturating_add(written as u64);
    }

    fn release_chunk_reservation(&mut self, reserved: usize) {
        self.reserved_write_bytes = self.reserved_write_bytes.saturating_sub(reserved as u64);
    }

    fn release_file(&mut self, bytes: u64, retain_charge: bool) {
        if !retain_charge {
            self.stored_bytes = self.stored_bytes.saturating_sub(bytes);
            self.temp_files = self.temp_files.saturating_sub(1);
        }
    }
}

#[allow(dead_code)]
enum FileEntry {
    Writing(PathBuf),
    Sealed { path: TempPath, bytes: u64 },
    Tombstone,
}

impl FileEntry {
    fn sealed_path(&self) -> Result<&Path, ArchiveError> {
        match self {
            Self::Sealed { path, .. } => Ok(path.as_ref()),
            _ => Err(ArchiveError::InvalidInput),
        }
    }
}

enum CommandOutcome {
    List {
        observation: RawArchiveObservation,
        reply: Reply<RawArchiveObservation>,
        was_command_cancel: bool,
    },
    Extract {
        output_index: usize,
        target_file: StoredFile,
        observation: RawArchiveObservation,
        result: Result<(), ArchiveError>,
        reply: Reply<ExtractedArchive>,
        was_command_cancel: bool,
    },
}

async fn worker(
    launch: BsdtarLaunch,
    temp_root: PathBuf,
    caps: ArchiveHardCaps,
    mut open: Open,
    mut factory_cancel: watch::Receiver<bool>,
) -> Result<(), ArchiveError> {
    let _permit = open.permit;
    let _global = open.global;
    let mut builder = tempfile::Builder::new();
    builder.prefix("rmail-archive-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let directory = match builder.tempdir_in(temp_root) {
        Ok(dir) => dir,
        Err(_) => {
            let _ = open.started.send(Err(ArchiveError::Io));
            return Ok(());
        }
    };
    #[cfg(all(test, target_os = "linux"))]
    if let Some(barrier) = &open.startup_barrier {
        barrier.entered.notify_one();
        tokio::select! {
            biased;
            _ = open.cancel.changed() => {},
            _ = factory_cancel.changed() => {},
            () = barrier.release.notified() => {},
        }
        if *open.cancel.borrow() || *factory_cancel.borrow() {
            barrier.cleanup_started.notify_one();
            barrier.cleanup_release.notified().await;
            cleanup(directory).await;
            let _ = open.started.send(Err(ArchiveError::Closed));
            return Ok(());
        }
    }
    let first = temporary(directory.path());
    let mut first_file = match first {
        Ok(first) => first,
        Err(error) => {
            cleanup(directory).await;
            let _ = open.started.send(Err(error));
            return Ok(());
        }
    };
    let end = Instant::now() + caps.run_timeout;
    let _ = open.started.send(Ok(()));

    // Phase 1: Upload (Append & Finish)
    let mut upload_total = 0u64;
    let mut upload_sealed = false;
    loop {
        if *open.cancel.borrow() || *factory_cancel.borrow() {
            break;
        }
        let request = tokio::select! {
            biased;
            _ = open.cancel.changed() => break,
            _ = factory_cancel.changed() => break,
            _ = tokio::time::sleep_until(end) => break,
            request = open.upload_requests.recv() => match request {
                Some(r) => r,
                None => break,
            },
        };
        match request {
            RunRequest::Append(bytes, reply) => {
                let next = upload_total.checked_add(bytes.len() as u64);
                if upload_sealed {
                    let _ = reply.send(Err(ArchiveError::InvalidInput));
                    continue;
                }
                if next.is_none_or(|next| next > caps.upload_bytes || next > caps.temp_bytes) {
                    let _ = reply.send(Err(ArchiveError::Resource));
                    continue;
                }
                let Some(write) = first_file.output.as_mut() else {
                    let _ = reply.send(Err(ArchiveError::Closed));
                    break;
                };
                let result = tokio::select! {
                    biased;
                    _ = open.cancel.changed() => Err(ArchiveError::Closed),
                    _ = factory_cancel.changed() => Err(ArchiveError::Closed),
                    _ = tokio::time::sleep_until(end) => Err(ArchiveError::Resource),
                    res = write.write_all(&bytes) => res.map_err(|_| ArchiveError::Io),
                };
                if result.is_ok() {
                    upload_total = next.unwrap_or(upload_total);
                    first_file.bytes = upload_total;
                }
                let terminal = result.is_err();
                if terminal {
                    open.cancel_sender.send_replace(true);
                }
                let _ = reply.send(result);
                if terminal {
                    break;
                }
            }
            RunRequest::Finish(reply) => {
                let seal_res = seal(&mut first_file).await;
                if seal_res.is_err() {
                    let _ = reply.send(Err(ArchiveError::Io));
                    open.cancel_sender.send_replace(true);
                    break;
                }
                match tokio::fs::metadata(&first_file.path).await {
                    Ok(meta) => {
                        first_file.bytes = meta.len();
                        upload_total = meta.len();
                        upload_sealed = true;
                        let _ = reply.send(Ok(ArchiveFileId {
                            run: open.run.clone(),
                            index: 0,
                        }));
                        break;
                    }
                    Err(_) => {
                        let _ = reply.send(Err(ArchiveError::Io));
                        open.cancel_sender.send_replace(true);
                        break;
                    }
                }
            }
        }
    }

    if !upload_sealed {
        open.cancel_sender.send_replace(true);
        let _ = seal(&mut first_file).await;
        cleanup(directory).await;
        drop(_global);
        drop(_permit);
        return Ok(());
    }

    // Phase 2: Concurrent Commands Coordinator
    let mut files = vec![FileEntry::Sealed {
        path: first_file.path,
        bytes: upload_total,
    }];
    let budget = Arc::new(std::sync::Mutex::new(RunBudget::new(
        caps.temp_bytes,
        caps.temp_files,
    )));
    budget.lock().unwrap().stored_bytes = upload_total;

    let mut inflight_commands = 0usize;
    let mut total_commands = 0usize;
    let mut join_set = JoinSet::<CommandOutcome>::new();
    #[cfg(all(test, target_os = "linux"))]
    let mut cleanup_barrier: Option<Arc<SpawnBarrier>> = None;

    loop {
        if *open.cancel.borrow() || *factory_cancel.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = open.cancel.changed() => break,
            _ = factory_cancel.changed() => break,
            _ = tokio::time::sleep_until(end) => break,
            outcome = join_set.join_next(), if !join_set.is_empty() => {
                if let Some(Ok(outcome)) = outcome {
                    inflight_commands = inflight_commands.saturating_sub(1);
                    match outcome {
                        CommandOutcome::List { observation, reply, was_command_cancel } => {
                            let terminal = observation.stop != ArchiveStop::Exited && !was_command_cancel;
                            if terminal {
                                open.cancel_sender.send_replace(true);
                            }
                            let _ = reply.send(Ok(observation));
                            if terminal {
                                break;
                            }
                        }
                        CommandOutcome::Extract {
                            output_index,
                            target_file,
                            observation,
                            result,
                            reply,
                            was_command_cancel,
                        } => {
                            let success = result.is_ok() && observation.stop == ArchiveStop::Exited;
                            if success {
                                files[output_index] = FileEntry::Sealed {
                                    path: target_file.path,
                                    bytes: target_file.bytes,
                                };
                                let _ = reply.send(Ok(ExtractedArchive {
                                    file: ArchiveFileId {
                                        run: open.run.clone(),
                                        index: output_index,
                                    },
                                    observation,
                                }));
                            } else {
                                let removed = tokio::fs::remove_file(&target_file.path).await.is_ok();
                                budget.lock().unwrap().release_file(target_file.bytes, !removed);
                                files[output_index] = FileEntry::Tombstone;
                                let terminal = observation.stop != ArchiveStop::Exited && !was_command_cancel;
                                if terminal {
                                    open.cancel_sender.send_replace(true);
                                }
                                let _ = reply.send(Err(result.err().unwrap_or(ArchiveError::Resource)));
                                if terminal {
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    inflight_commands = inflight_commands.saturating_sub(1);
                }
            }
            request = open.command_requests.recv(), if inflight_commands < caps.max_inflight_commands => {
                match request {
                    Some(CommandRequest::List { file_index, deadline, control, mut cancel, reply }) => {
                        if reply.is_closed() {
                            continue;
                        }
                        if file_index >= files.len() {
                            let _ = reply.send(Err(ArchiveError::InvalidInput));
                            continue;
                        }
                        let input_path = match files[file_index].sealed_path() {
                            Ok(p) => p.to_path_buf(),
                            Err(e) => {
                                let _ = reply.send(Err(e));
                                continue;
                            }
                        };
                        if total_commands >= caps.commands {
                            let _ = reply.send(Err(ArchiveError::Resource));
                            continue;
                        }
                        #[cfg(all(test, target_os = "linux"))]
                        if let Some(barrier) = &control.spawned
                            && barrier.hold_cleanup.load(std::sync::atomic::Ordering::Acquire)
                        {
                            cleanup_barrier = Some(barrier.clone());
                        }
                        total_commands += 1;
                        inflight_commands += 1;
                        let launch_clone = launch.clone();
                        let dir_path = directory.path().to_path_buf();
                        let mut cancel_watch = open.cancel.clone();
                        let mut factory_watch = factory_cancel.clone();
                        join_set.spawn(async move {
                            let (deadline, deadline_kind) = process_deadline(deadline, end, caps.command_timeout);
                            let mut observation = RawArchiveObservation::empty(ArchiveStop::Exited);
                            let child_permit = tokio::select! {
                                biased;
                                _ = cancel_watch.changed() => { observation.stop = ArchiveStop::Cancelled; return CommandOutcome::List { observation, reply, was_command_cancel: false }; }
                                _ = factory_watch.changed() => { observation.stop = ArchiveStop::Cancelled; return CommandOutcome::List { observation, reply, was_command_cancel: false }; }
                                _ = &mut cancel => { observation.stop = ArchiveStop::Cancelled; return CommandOutcome::List { observation, reply, was_command_cancel: true }; }
                                _ = tokio::time::sleep_until(deadline) => { observation.stop = ArchiveStop::Deadline(deadline_kind); return CommandOutcome::List { observation, reply, was_command_cancel: false }; }
                                permit = global_child_slots().acquire_owned() => match permit {
                                    Ok(p) => p,
                                    Err(_) => { observation.stop = ArchiveStop::Io; return CommandOutcome::List { observation, reply, was_command_cancel: false }; }
                                },
                            };
                            let args = vec![
                                "-tf".into(),
                                input_path.into_os_string(),
                                "--passphrase".into(),
                                "deliberately_invalid".into(),
                            ];
                            let mut output = None;
                            let (observed, was_command_cancel) = process(ProcessRequest {
                                launch: &launch_clone,
                                args,
                                cwd: &dir_path,
                                output: &mut output,
                                budget: None,
                                caps,
                                deadline,
                                deadline_kind,
                                cancel: &mut cancel_watch,
                                factory_cancel: &mut factory_watch,
                                command_cancel: &mut cancel,
                                control,
                            }).await;
                            drop(child_permit);
                            CommandOutcome::List { observation: observed, reply, was_command_cancel }
                        });
                    }
                    Some(CommandRequest::Extract {
                        file_index,
                        member,
                        deadline,
                        control,
                        mut cancel,
                        reply,
                    }) => {
                        if reply.is_closed() {
                            continue;
                        }
                        if file_index >= files.len() {
                            let _ = reply.send(Err(ArchiveError::InvalidInput));
                            continue;
                        }
                        let input_path = match files[file_index].sealed_path() {
                            Ok(p) => p.to_path_buf(),
                            Err(e) => {
                                let _ = reply.send(Err(e));
                                continue;
                            }
                        };
                        if total_commands >= caps.commands {
                            let _ = reply.send(Err(ArchiveError::Resource));
                            continue;
                        }
                        if let Err(e) = budget.lock().unwrap().reserve_file() {
                            let _ = reply.send(Err(e));
                            continue;
                        }
                        let mut target_file = match temporary(directory.path()) {
                            Ok(f) => f,
                            Err(e) => {
                                budget.lock().unwrap().release_file(0, false);
                                let _ = reply.send(Err(e));
                                continue;
                            }
                        };
                        let output_index = files.len();
                        files.push(FileEntry::Writing(target_file.path.to_path_buf()));
                        total_commands += 1;
                        inflight_commands += 1;
                        let launch_clone = launch.clone();
                        let dir_path = directory.path().to_path_buf();
                        let mut cancel_watch = open.cancel.clone();
                        let mut factory_watch = factory_cancel.clone();
                        let budget_clone = budget.clone();
                        join_set.spawn(async move {
                            let (deadline, deadline_kind) = process_deadline(deadline, end, caps.command_timeout);
                            let mut observation = RawArchiveObservation::empty(ArchiveStop::Exited);
                            let child_permit = tokio::select! {
                                biased;
                                _ = cancel_watch.changed() => { observation.stop = ArchiveStop::Cancelled; return CommandOutcome::Extract { output_index, target_file, observation, result: Err(ArchiveError::Closed), reply, was_command_cancel: false }; }
                                _ = factory_watch.changed() => { observation.stop = ArchiveStop::Cancelled; return CommandOutcome::Extract { output_index, target_file, observation, result: Err(ArchiveError::Closed), reply, was_command_cancel: false }; }
                                _ = &mut cancel => { observation.stop = ArchiveStop::Cancelled; return CommandOutcome::Extract { output_index, target_file, observation, result: Err(ArchiveError::Closed), reply, was_command_cancel: true }; }
                                _ = tokio::time::sleep_until(deadline) => { observation.stop = ArchiveStop::Deadline(deadline_kind); return CommandOutcome::Extract { output_index, target_file, observation, result: Err(ArchiveError::Resource), reply, was_command_cancel: false }; }
                                permit = global_child_slots().acquire_owned() => match permit {
                                    Ok(p) => p,
                                    Err(_) => { observation.stop = ArchiveStop::Io; return CommandOutcome::Extract { output_index, target_file, observation, result: Err(ArchiveError::Io), reply, was_command_cancel: false }; }
                                },
                            };
                            let args = vec![
                                "-Oxf".into(),
                                input_path.into_os_string(),
                                format!("--include={member}").into(),
                                "--passphrase".into(),
                                "deliberately_invalid".into(),
                            ];
                            let (mut observed, was_command_cancel) = process(ProcessRequest {
                                launch: &launch_clone,
                                args,
                                cwd: &dir_path,
                                output: &mut target_file.output,
                                budget: Some(&budget_clone),
                                caps,
                                deadline,
                                deadline_kind,
                                cancel: &mut cancel_watch,
                                factory_cancel: &mut factory_watch,
                                command_cancel: &mut cancel,
                                control,
                            }).await;
                            drop(child_permit);
                            let seal_result = seal(&mut target_file).await;
                            let (_bytes, result) = if seal_result.is_ok() {
                                match tokio::fs::metadata(&target_file.path).await {
                                    Ok(meta) => {
                                        target_file.bytes = meta.len();
                                        observed.output_bytes = meta.len();
                                        (meta.len(), Ok(()))
                                    }
                                    Err(_) => {
                                        observed.stop = ArchiveStop::Io;
                                        (0, Err(ArchiveError::Io))
                                    }
                                }
                            } else {
                                observed.stop = ArchiveStop::Io;
                                (0, Err(ArchiveError::Io))
                            };
                            CommandOutcome::Extract {
                                output_index,
                                target_file,
                                observation: observed,
                                result,
                                reply,
                                was_command_cancel,
                            }
                        });
                    }
                    None => {
                        if join_set.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
    }

    open.cancel_sender.send_replace(true);
    // No abort: every command task observes the cancel watch, kills and waits
    // its child, then releases its child slot. Aborting would drop the Child
    // (kill_on_drop without wait) and free the slot while it is still alive.
    while join_set.join_next().await.is_some() {}
    drop(files);
    #[cfg(all(test, target_os = "linux"))]
    if let Some(barrier) = cleanup_barrier {
        barrier.cleanup_started.notify_one();
        barrier.cleanup_release.notified().await;
    }
    cleanup(directory).await;
    drop(_global);
    drop(_permit);
    Ok(())
}

async fn cleanup(directory: TempDir) {
    let path = directory.keep();
    loop {
        match tokio::fs::remove_dir_all(&path).await {
            Ok(()) => return,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            // A deletion failure does not free the retained run's slot. Factory
            // close may wait; runtime shutdown is a separate operator boundary.
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    }
}

fn command(launch: &BsdtarLaunch) -> Command {
    let mut command = Command::new(
        launch
            .loader
            .as_ref()
            .map_or(&launch.executable.path, |loader| &loader.path),
    );
    if launch.loader.is_some() {
        if let Some(library) = &launch.library_directory {
            command.arg("--library-path").arg(library);
        }
        command.arg(&launch.executable.path);
    }
    command
        .env_clear()
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn process_deadline(
    caller: Instant,
    run: Instant,
    command: Duration,
) -> (Instant, ArchiveDeadline) {
    let command = Instant::now() + command;
    if run <= caller && run <= command {
        (run, ArchiveDeadline::TargetRun)
    } else if command <= caller {
        (command, ArchiveDeadline::TargetCommand)
    } else {
        (caller, ArchiveDeadline::Caller)
    }
}

/// One admitted process operation borrows its actual run-owned files and
/// cancellation channels. Caps come from the validated factory; extraction's
/// remaining bytes come from that same run's accounting immediately above.
struct ProcessRequest<'a> {
    launch: &'a BsdtarLaunch,
    args: Vec<std::ffi::OsString>,
    cwd: &'a Path,
    output: &'a mut Option<File>,
    budget: Option<&'a Arc<std::sync::Mutex<RunBudget>>>,
    caps: ArchiveHardCaps,
    deadline: Instant,
    deadline_kind: ArchiveDeadline,
    cancel: &'a mut watch::Receiver<bool>,
    factory_cancel: &'a mut watch::Receiver<bool>,
    command_cancel: &'a mut oneshot::Receiver<()>,
    control: ProcessControl,
}

async fn process(request: ProcessRequest<'_>) -> (RawArchiveObservation, bool) {
    let ProcessRequest {
        launch,
        args,
        cwd,
        output,
        budget,
        caps,
        deadline,
        deadline_kind,
        cancel,
        factory_cancel,
        command_cancel,
        control,
    } = request;
    let mut observed = RawArchiveObservation::empty(ArchiveStop::Exited);
    let mut command_cancelled = false;
    if Instant::now() >= deadline {
        observed.stop = ArchiveStop::Deadline(deadline_kind);
        return (observed, false);
    }
    if *cancel.borrow() || *factory_cancel.borrow() {
        observed.stop = ArchiveStop::Cancelled;
        return (observed, false);
    }
    if matches!(
        command_cancel.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Closed)
    ) {
        observed.stop = ArchiveStop::Cancelled;
        return (observed, true);
    }
    let mut child = match command(launch).args(args).current_dir(cwd).spawn() {
        Ok(child) => child,
        Err(_) => {
            observed.stop = ArchiveStop::Spawn;
            return (observed, false);
        }
    };
    #[cfg(all(test, target_os = "linux"))]
    if let Some(barrier) = control.spawned {
        use std::sync::atomic::Ordering;
        barrier
            .pid
            .store(child.id().unwrap_or(0), Ordering::Release);
        barrier.started.notify_one();
        tokio::select! {
            biased;
            _ = cancel.changed() => observed.stop = ArchiveStop::Cancelled,
            _ = factory_cancel.changed() => observed.stop = ArchiveStop::Cancelled,
            _ = &mut *command_cancel => {
                observed.stop = ArchiveStop::Cancelled;
                command_cancelled = true;
            }
            _ = tokio::time::sleep_until(deadline) => observed.stop = ArchiveStop::Deadline(deadline_kind),
            () = barrier.release.notified() => {},
        }
        if observed.stop != ArchiveStop::Exited {
            let _ = child.start_kill();
            if let Ok(status) = child.wait().await {
                use std::os::unix::process::ExitStatusExt;
                observed.exit_code = status.code();
                observed.signal = status.signal();
            } else {
                observed.stop = ArchiveStop::Io;
            }
            return (observed, command_cancelled);
        }
    }
    #[cfg(not(all(test, target_os = "linux")))]
    let _ = control;
    let Some(mut stdout) = child.stdout.take() else {
        reap(&mut child).await;
        observed.stop = ArchiveStop::Io;
        return (observed, false);
    };
    let Some(mut stderr) = child.stderr.take() else {
        reap(&mut child).await;
        observed.stop = ArchiveStop::Io;
        return (observed, false);
    };
    let mut out = [0u8; 16_384];
    let mut err = [0u8; 4096];
    let mut stdout_closed = false;
    let mut stderr_closed = false;
    let mut status = None;
    loop {
        if stdout_closed && stderr_closed && status.is_some() {
            break;
        }
        tokio::select! {
            biased;
            _ = cancel.changed() => { observed.stop = ArchiveStop::Cancelled; break; }
            _ = factory_cancel.changed() => { observed.stop = ArchiveStop::Cancelled; break; }
            _ = &mut *command_cancel => {
                observed.stop = ArchiveStop::Cancelled;
                command_cancelled = true;
                break;
            }
            _ = tokio::time::sleep_until(deadline) => { observed.stop = ArchiveStop::Deadline(deadline_kind); break; }
            result = child.wait(), if status.is_none() => match result {
                Ok(value) => status = Some(value),
                Err(_) => { observed.stop = ArchiveStop::Io; break; }
            },
            result = stdout.read(&mut out), if !stdout_closed => match result {
                Ok(0) => stdout_closed = true,
                Ok(n) => {
                    if let Some(file) = output.as_mut() {
                        let b = budget.expect("budget required for file extraction");
                        let granted = match b.lock().unwrap().reserve_write(n) {
                            Ok(grant) => grant,
                            Err(cap) => {
                                observed.stop = ArchiveStop::TargetCap(cap);
                                break;
                            }
                        };
                        let written = tokio::select! {
                            biased;
                            _ = cancel.changed() => {
                                b.lock().unwrap().release_chunk_reservation(granted);
                                observed.stop = ArchiveStop::Cancelled;
                                break;
                            }
                            _ = factory_cancel.changed() => {
                                b.lock().unwrap().release_chunk_reservation(granted);
                                observed.stop = ArchiveStop::Cancelled;
                                break;
                            }
                            _ = &mut *command_cancel => {
                                b.lock().unwrap().release_chunk_reservation(granted);
                                observed.stop = ArchiveStop::Cancelled;
                                command_cancelled = true;
                                break;
                            }
                            _ = tokio::time::sleep_until(deadline) => {
                                b.lock().unwrap().release_chunk_reservation(granted);
                                observed.stop = ArchiveStop::Deadline(deadline_kind);
                                break;
                            }
                            res = file.write_all(&out[..granted]) => res,
                        };
                        if written.is_err() {
                            b.lock().unwrap().release_chunk_reservation(granted);
                            observed.stop = ArchiveStop::Io;
                            break;
                        }
                        b.lock().unwrap().commit_chunk(granted, granted);
                        observed.output_bytes += granted as u64;
                        if granted < n {
                            observed.stop = ArchiveStop::TargetCap(ArchiveCap::TempBytes);
                            break;
                        }
                    } else {
                        let remaining = caps.stdout_bytes.saturating_sub(observed.stdout.len());
                        let keep = n.min(remaining);
                        observed.stdout.extend_from_slice(&out[..keep]);
                        observed.output_bytes += keep as u64;
                        if keep < n {
                            observed.stop = ArchiveStop::TargetCap(ArchiveCap::Stdout);
                            break;
                        }
                    }
                }
                Err(_) => { observed.stop = ArchiveStop::Io; break; }
            },
            result = stderr.read(&mut err), if !stderr_closed => match result {
                Ok(0) => stderr_closed = true,
                Ok(n) => {
                    let keep = n.min(caps.stderr_bytes - observed.stderr.len());
                    observed.stderr.extend_from_slice(&err[..keep]);
                    if keep < n {
                        observed.stop = ArchiveStop::TargetCap(ArchiveCap::Stderr);
                        break;
                    }
                }
                Err(_) => { observed.stop = ArchiveStop::Io; break; }
            },
        }
    }
    if observed.stop != ArchiveStop::Exited || status.is_none() {
        let _ = child.start_kill();
        match child.wait().await {
            Ok(value) => status = Some(value),
            Err(_) => observed.stop = ArchiveStop::Io,
        }
    }
    if let Some(status) = status {
        observed.exit_code = status.code();
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            observed.signal = status.signal();
        }
    }
    (observed, command_cancelled)
}
async fn reap(child: &mut Child) {
    let _ = child.start_kill();
    let _ = child.wait().await;
}

fn verify(launch: &BsdtarLaunch) -> Result<(), ArchiveError> {
    if !cfg!(target_os = "linux") {
        return Err(ArchiveError::InvalidConfiguration);
    }
    if !launch.root.is_absolute()
        || launch
            .root
            .canonicalize()
            .map_err(|_| ArchiveError::UntrustedDeployment)?
            != launch.root
        || launch.libraries.len() > 64
        || launch.loader.is_some() != launch.library_directory.is_some()
    {
        return Err(ArchiveError::InvalidConfiguration);
    }
    let readonly = readonly_mount(&launch.root)?;
    let mut files = vec![&launch.executable];
    if let Some(loader) = &launch.loader {
        files.push(loader);
    }
    files.extend(&launch.libraries);
    for component in files {
        if !component.path.starts_with(&launch.root)
            || component.path == launch.root
            || component
                .path
                .canonicalize()
                .map_err(|_| ArchiveError::UntrustedDeployment)?
                != component.path
        {
            return Err(ArchiveError::UntrustedDeployment);
        }
        let metadata = std::fs::symlink_metadata(&component.path).map_err(|_| ArchiveError::Io)?;
        if !metadata.is_file() || metadata.len() > 67_108_864 {
            return Err(ArchiveError::UntrustedDeployment);
        }
        trusted(&component.path, &launch.root, readonly)?;
        let mut input = std::fs::File::open(&component.path).map_err(|_| ArchiveError::Io)?;
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 16_384];
        loop {
            use std::io::Read;
            let n = input.read(&mut buffer).map_err(|_| ArchiveError::Io)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        let actual: [u8; 32] = hash.finalize().into();
        if actual != component.sha256 {
            return Err(ArchiveError::PinMismatch);
        }
    }
    if let Some(library) = &launch.library_directory {
        if !library.starts_with(&launch.root)
            || !library.is_dir()
            || library
                .canonicalize()
                .map_err(|_| ArchiveError::UntrustedDeployment)?
                != *library
        {
            return Err(ArchiveError::UntrustedDeployment);
        }
        trusted(library, &launch.root, readonly)?;
    }
    Ok(())
}

fn trusted(path: &Path, root: &Path, readonly: bool) -> Result<(), ArchiveError> {
    #[cfg(not(unix))]
    let _ = root;
    if readonly && readonly_mount(path)? {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // This process must not itself be the trusted deployment owner.
        if effective_uid()? == 0 {
            return Err(ArchiveError::UntrustedDeployment);
        }
        let mut reached = false;
        for parent in path.ancestors() {
            let metadata = std::fs::symlink_metadata(parent).map_err(|_| ArchiveError::Io)?;
            if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(ArchiveError::UntrustedDeployment);
            }
            reached |= parent == root;
        }
        if reached {
            return Ok(());
        }
    }
    Err(ArchiveError::UntrustedDeployment)
}
#[cfg(unix)]
fn effective_uid() -> Result<u32, ArchiveError> {
    use std::io::Read;
    let file =
        std::fs::File::open("/proc/self/status").map_err(|_| ArchiveError::UntrustedDeployment)?;
    let mut bytes = Vec::new();
    file.take(65_537)
        .read_to_end(&mut bytes)
        .map_err(|_| ArchiveError::UntrustedDeployment)?;
    if bytes.len() > 65_536 {
        return Err(ArchiveError::UntrustedDeployment);
    }
    let mut effective = None;
    for line in bytes.split(|&byte| byte == b'\n') {
        let Some(rest) = line.strip_prefix(b"Uid:") else {
            continue;
        };
        if effective.is_some()
            || rest.len() > 128
            || !rest.first().is_some_and(u8::is_ascii_whitespace)
        {
            return Err(ArchiveError::UntrustedDeployment);
        }
        let mut fields = rest
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        let mut values = [0u32; 4];
        for value in &mut values {
            let field = fields.next().ok_or(ArchiveError::UntrustedDeployment)?;
            if !field.iter().all(u8::is_ascii_digit) {
                return Err(ArchiveError::UntrustedDeployment);
            }
            *value = std::str::from_utf8(field)
                .map_err(|_| ArchiveError::UntrustedDeployment)?
                .parse()
                .map_err(|_| ArchiveError::UntrustedDeployment)?;
        }
        if fields.next().is_some() {
            return Err(ArchiveError::UntrustedDeployment);
        }
        effective = Some(values[1]);
    }
    effective.ok_or(ArchiveError::UntrustedDeployment)
}
fn readonly_mount(root: &Path) -> Result<bool, ArchiveError> {
    #[cfg(target_os = "linux")]
    {
        let mounts = std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|_| ArchiveError::UntrustedDeployment)?;
        let mut longest = 0usize;
        let mut readonly = false;
        for line in mounts.lines() {
            let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
            if fields.len() < 6 {
                continue;
            }
            let decoded = fields[4]
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\");
            let path = Path::new(&decoded);
            if root.starts_with(path) && decoded.len() >= longest {
                longest = decoded.len();
                readonly = fields[5].split(',').any(|value| value == "ro");
            }
        }
        Ok(readonly)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = root;
        Err(ArchiveError::UntrustedDeployment)
    }
}
