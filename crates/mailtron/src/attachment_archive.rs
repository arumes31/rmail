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
    commands: mpsc::Receiver<Request>,
    cancel: watch::Receiver<bool>,
    cancel_sender: watch::Sender<bool>,
    done: watch::Sender<Option<Result<(), ArchiveError>>>,
    started: oneshot::Sender<Result<(), ArchiveError>>,
    #[cfg(all(test, target_os = "linux"))]
    startup_barrier: Option<Arc<StartupBarrier>>,
}
pub(crate) struct ArchiveRun {
    run: Arc<()>,
    requests: mpsc::Sender<Request>,
    cancel: watch::Sender<bool>,
    done: watch::Receiver<Option<Result<(), ArchiveError>>>,
    member_units: usize,
    started: Option<oneshot::Receiver<Result<(), ArchiveError>>>,
    startup: Option<Result<(), ArchiveError>>,
}
impl Drop for ArchiveRun {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
    }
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
struct ProcessControl {
    #[cfg(all(test, target_os = "linux"))]
    spawned: Option<Arc<SpawnBarrier>>,
}
#[cfg(all(test, target_os = "linux"))]
#[derive(Default)]
struct SpawnBarrier {
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    pid: std::sync::atomic::AtomicU32,
    hold_cleanup: std::sync::atomic::AtomicBool,
    cleanup_started: tokio::sync::Notify,
    cleanup_release: tokio::sync::Notify,
}
#[cfg(all(test, target_os = "linux"))]
#[derive(Default)]
pub(crate) struct StartupBarrier {
    pub(crate) entered: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
    pub(crate) cleanup_started: tokio::sync::Notify,
    pub(crate) cleanup_release: tokio::sync::Notify,
}
enum Request {
    Append(Zeroizing<Vec<u8>>, Reply<()>),
    Finish(Reply<ArchiveFileId>),
    List(usize, Instant, ProcessControl, Reply<RawArchiveObservation>),
    Extract(usize, String, Instant, Reply<ExtractedArchive>),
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
        tokio::spawn(async move {
            let _slot = global;
            let mut output = None;
            let mut factory_cancel = cancellation.clone();
            let observed = process(ProcessRequest {
                launch: &probe_launch,
                args: vec!["--version".into()],
                cwd: &probe_launch.root,
                output: &mut output,
                temp_remaining: 0,
                caps: probe_caps,
                deadline: Instant::now() + probe_caps.command_timeout,
                deadline_kind: ArchiveDeadline::TargetCommand,
                cancel: &mut cancellation,
                factory_cancel: &mut factory_cancel,
                reply: &reply,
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
        let (requests, commands) = mpsc::channel(1);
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
                commands,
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
            requests,
            cancel,
            done,
            member_units: self.inner.member_units,
            started: Some(rx),
            startup: None,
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
    async fn request<T>(
        &mut self,
        make: impl FnOnce(Reply<T>) -> Request,
    ) -> Result<T, ArchiveError> {
        self.check_open()?;
        let mut pending = Pending(self.cancel.clone(), false);
        let (tx, rx) = oneshot::channel();
        self.requests
            .send(make(tx))
            .await
            .map_err(|_| ArchiveError::Closed)?;
        let result = rx.await.map_err(|_| ArchiveError::Closed)?;
        pending.1 = true;
        result
    }
    pub(crate) async fn append(&mut self, bytes: Vec<u8>) -> Result<(), ArchiveError> {
        self.check_open()?;
        if bytes.len() > CHUNK {
            return Err(ArchiveError::Resource);
        }
        self.request(|reply| Request::Append(Zeroizing::new(bytes), reply))
            .await
    }
    pub(crate) async fn finish_upload(&mut self) -> Result<ArchiveFileId, ArchiveError> {
        self.request(Request::Finish).await
    }
    fn file(&self, id: &ArchiveFileId) -> Result<usize, ArchiveError> {
        self.check_open()?;
        if !Arc::ptr_eq(&self.run, &id.run) {
            return Err(ArchiveError::InvalidInput);
        }
        Ok(id.index)
    }
    pub(crate) async fn list(
        &mut self,
        id: &ArchiveFileId,
        deadline: Instant,
    ) -> Result<RawArchiveObservation, ArchiveError> {
        let index = self.file(id)?;
        self.request(|reply| Request::List(index, deadline, ProcessControl::default(), reply))
            .await
    }
    pub(crate) async fn extract(
        &mut self,
        id: &ArchiveFileId,
        member: &[u16],
        deadline: Instant,
    ) -> Result<ExtractedArchive, ArchiveError> {
        let index = self.file(id)?;
        if member.len() > self.member_units {
            return Err(ArchiveError::Resource);
        }
        let member = String::from_utf16_lossy(member);
        if member.contains('\0') {
            return Err(ArchiveError::InvalidInput);
        }
        self.request(|reply| Request::Extract(index, member, deadline, reply))
            .await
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
    builder.prefix("mailtron-archive-");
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
            _=open.cancel.changed()=>{},
            _=factory_cancel.changed()=>{},
            ()=barrier.release.notified()=>{},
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
    let mut files = match first {
        Ok(first) => vec![first],
        Err(error) => {
            cleanup(directory).await;
            let _ = open.started.send(Err(error));
            return Ok(());
        }
    };
    let end = Instant::now() + caps.run_timeout;
    let mut total = 0u64;
    let mut commands = 0usize;
    let mut sealed = false;
    #[cfg(all(test, target_os = "linux"))]
    let mut cleanup_barrier: Option<Arc<SpawnBarrier>> = None;
    let _ = open.started.send(Ok(()));
    loop {
        if *open.cancel.borrow() || *factory_cancel.borrow() {
            break;
        }
        let request = tokio::select! {
            biased;
            _=open.cancel.changed()=>break,
            _=factory_cancel.changed()=>break,
            _=tokio::time::sleep_until(end)=>break,
            request=open.commands.recv()=>match request {Some(request)=>request,None=>break},
        };
        match request {
            Request::Append(bytes, reply) => {
                let next = total.checked_add(bytes.len() as u64);
                if sealed {
                    let _ = reply.send(Err(ArchiveError::InvalidInput));
                    continue;
                }
                if next.is_none_or(|next| next > caps.upload_bytes || next > caps.temp_bytes) {
                    let _ = reply.send(Err(ArchiveError::Resource));
                    continue;
                }
                let Some(write) = files[0].output.as_mut() else {
                    let _ = reply.send(Err(ArchiveError::Closed));
                    break;
                };
                let result = tokio::select! {
                    biased;
                    _=open.cancel.changed()=>Err(ArchiveError::Closed),
                    _=factory_cancel.changed()=>Err(ArchiveError::Closed),
                    _=tokio::time::sleep_until(end)=>Err(ArchiveError::Resource),
                    result=write.write_all(&bytes)=>result.map_err(|_|ArchiveError::Io),
                };
                if result.is_ok() {
                    total = next.unwrap_or(total);
                    files[0].bytes = total;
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
            Request::Finish(reply) => {
                let result = seal(&mut files[0]).await;
                sealed = result.is_ok();
                let _ = reply.send(result.map(|()| ArchiveFileId {
                    run: open.run.clone(),
                    index: 0,
                }));
                if !sealed {
                    break;
                }
            }
            Request::List(index, deadline, control, reply) => {
                #[cfg(all(test, target_os = "linux"))]
                if let Some(barrier) = &control.spawned
                    && barrier
                        .hold_cleanup
                        .load(std::sync::atomic::Ordering::Acquire)
                {
                    cleanup_barrier = Some(barrier.clone());
                }
                if !sealed || index >= files.len() {
                    let _ = reply.send(Err(ArchiveError::InvalidInput));
                    continue;
                }
                if commands >= caps.commands {
                    let _ = reply.send(Err(ArchiveError::Resource));
                    continue;
                }
                commands += 1;
                let args = vec![
                    "-tf".into(),
                    files[index].path.to_path_buf().into_os_string(),
                    "--passphrase".into(),
                    "deliberately_invalid".into(),
                ];
                let (deadline, deadline_kind) =
                    process_deadline(deadline, end, caps.command_timeout);
                let observed = process(ProcessRequest {
                    launch: &launch,
                    args,
                    cwd: directory.path(),
                    output: &mut None,
                    temp_remaining: 0,
                    caps,
                    deadline,
                    deadline_kind,
                    cancel: &mut open.cancel,
                    factory_cancel: &mut factory_cancel,
                    reply: &reply,
                    control,
                })
                .await;
                let terminal = observed.stop != ArchiveStop::Exited;
                if terminal {
                    open.cancel_sender.send_replace(true);
                }
                let _ = reply.send(Ok(observed));
                if terminal {
                    break;
                }
            }
            Request::Extract(index, member, deadline, reply) => {
                if !sealed || index >= files.len() {
                    let _ = reply.send(Err(ArchiveError::InvalidInput));
                    continue;
                }
                if commands >= caps.commands
                    || files.len() >= caps.temp_files
                    || total >= caps.temp_bytes
                {
                    let _ = reply.send(Err(ArchiveError::Resource));
                    continue;
                }
                let mut target = match temporary(directory.path()) {
                    Ok(file) => file,
                    Err(error) => {
                        let _ = reply.send(Err(error));
                        continue;
                    }
                };
                commands += 1;
                let args = vec![
                    "-Oxf".into(),
                    files[index].path.to_path_buf().into_os_string(),
                    format!("--include={member}").into(),
                    "--passphrase".into(),
                    "deliberately_invalid".into(),
                ];
                let (deadline, deadline_kind) =
                    process_deadline(deadline, end, caps.command_timeout);
                let mut observed = process(ProcessRequest {
                    launch: &launch,
                    args,
                    cwd: directory.path(),
                    output: &mut target.output,
                    temp_remaining: caps.temp_bytes - total,
                    caps,
                    deadline,
                    deadline_kind,
                    cancel: &mut open.cancel,
                    factory_cancel: &mut factory_cancel,
                    reply: &reply,
                    control: ProcessControl::default(),
                })
                .await;
                let result = seal(&mut target).await;
                let result = match tokio::fs::metadata(&target.path).await {
                    Ok(metadata) => {
                        target.bytes = metadata.len();
                        observed.output_bytes = target.bytes;
                        result
                    }
                    Err(_) => {
                        observed.stop = ArchiveStop::Io;
                        Err(ArchiveError::Io)
                    }
                };
                let terminal = observed.stop != ArchiveStop::Exited || result.is_err();
                if terminal {
                    open.cancel_sender.send_replace(true);
                }
                total += target.bytes;
                let index = files.len();
                files.push(target);
                let _ = reply.send(result.map(|()| ExtractedArchive {
                    file: ArchiveFileId {
                        run: open.run.clone(),
                        index,
                    },
                    observation: observed,
                }));
                if terminal {
                    break;
                }
            }
        }
    }
    open.cancel_sender.send_replace(true);
    for file in &mut files {
        let _ = seal(file).await;
    }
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
struct ProcessRequest<'a, T> {
    launch: &'a BsdtarLaunch,
    args: Vec<std::ffi::OsString>,
    cwd: &'a Path,
    output: &'a mut Option<File>,
    temp_remaining: u64,
    caps: ArchiveHardCaps,
    deadline: Instant,
    deadline_kind: ArchiveDeadline,
    cancel: &'a mut watch::Receiver<bool>,
    factory_cancel: &'a mut watch::Receiver<bool>,
    reply: &'a Reply<T>,
    control: ProcessControl,
}

async fn process<T>(request: ProcessRequest<'_, T>) -> RawArchiveObservation {
    let ProcessRequest {
        launch,
        args,
        cwd,
        output,
        temp_remaining,
        caps,
        deadline,
        deadline_kind,
        cancel,
        factory_cancel,
        reply,
        control,
    } = request;
    let mut observed = RawArchiveObservation::empty(ArchiveStop::Exited);
    if Instant::now() >= deadline {
        observed.stop = ArchiveStop::Deadline(deadline_kind);
        return observed;
    }
    if *cancel.borrow() || *factory_cancel.borrow() || reply.is_closed() {
        observed.stop = ArchiveStop::Cancelled;
        return observed;
    }
    let mut child = match command(launch).args(args).current_dir(cwd).spawn() {
        Ok(child) => child,
        Err(_) => {
            observed.stop = ArchiveStop::Spawn;
            return observed;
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
            _=cancel.changed()=>observed.stop=ArchiveStop::Cancelled,
            _=factory_cancel.changed()=>observed.stop=ArchiveStop::Cancelled,
            _=tokio::time::sleep_until(deadline)=>observed.stop=ArchiveStop::Deadline(deadline_kind),
            ()=barrier.release.notified()=>{},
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
            return observed;
        }
    }
    #[cfg(not(all(test, target_os = "linux")))]
    let _ = control;
    let Some(mut stdout) = child.stdout.take() else {
        reap(&mut child).await;
        observed.stop = ArchiveStop::Io;
        return observed;
    };
    let Some(mut stderr) = child.stderr.take() else {
        reap(&mut child).await;
        observed.stop = ArchiveStop::Io;
        return observed;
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
            _=cancel.changed()=>{observed.stop=ArchiveStop::Cancelled;break;}
            _=factory_cancel.changed()=>{observed.stop=ArchiveStop::Cancelled;break;}
            _=tokio::time::sleep_until(deadline)=>{observed.stop=ArchiveStop::Deadline(deadline_kind);break;}
            result=child.wait(),if status.is_none()=>match result {
                Ok(value)=>status=Some(value),Err(_)=>{observed.stop=ArchiveStop::Io;break;}
            },
            result=stdout.read(&mut out),if !stdout_closed=>match result {
                Ok(0)=>stdout_closed=true,
                Ok(n)=>{
                    let remaining=if output.is_some() {temp_remaining.saturating_sub(observed.output_bytes)}
                        else {(caps.stdout_bytes-observed.stdout.len()) as u64};
                    let keep=n.min(usize::try_from(remaining).unwrap_or(usize::MAX));
                    if let Some(file)=output.as_mut() {
                        let written=tokio::select! {
                            biased;
                            _=cancel.changed()=>{observed.stop=ArchiveStop::Cancelled;break;}
                            _=factory_cancel.changed()=>{observed.stop=ArchiveStop::Cancelled;break;}
                            _=tokio::time::sleep_until(deadline)=>{observed.stop=ArchiveStop::Deadline(deadline_kind);break;}
                            result=file.write_all(&out[..keep])=>result,
                        };
                        if written.is_err() {observed.stop=ArchiveStop::Io;break;}
                    } else {observed.stdout.extend_from_slice(&out[..keep]);}
                    observed.output_bytes+=keep as u64;
                    if keep<n {observed.stop=ArchiveStop::TargetCap(if output.is_some(){ArchiveCap::TempBytes}else{ArchiveCap::Stdout});break;}
                }
                Err(_)=>{observed.stop=ArchiveStop::Io;break;}
            },
            result=stderr.read(&mut err),if !stderr_closed=>match result {
                Ok(0)=>stderr_closed=true,
                Ok(n)=>{
                    let keep=n.min(caps.stderr_bytes-observed.stderr.len());
                    observed.stderr.extend_from_slice(&err[..keep]);
                    if keep<n {observed.stop=ArchiveStop::TargetCap(ArchiveCap::Stderr);break;}
                }
                Err(_)=>{observed.stop=ArchiveStop::Io;break;}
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
    observed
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
