//! A registry owns file tasks and permits until actual I/O and close finish.
use super::StreamError;
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::JoinHandle,
};

#[derive(Default)]
struct Closing {
    value: AtomicBool,
    notify: Notify,
}
impl Closing {
    fn set(&self) {
        self.value.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
    fn get(&self) -> bool {
        self.value.load(Ordering::Acquire)
    }
}
struct Job {
    id: u64,
    task: JoinHandle<()>,
}
struct ServiceState {
    root: PathBuf,
    limit: usize,
    permits: Arc<Semaphore>,
    closing: Arc<Closing>,
    jobs: Mutex<Vec<Job>>,
    next: std::sync::atomic::AtomicU64,
    runtime: tokio::runtime::Handle,
}
impl Drop for ServiceState {
    fn drop(&mut self) {
        self.closing.set();
        let jobs = std::mem::take(self.jobs.get_mut());
        // Final-owner fallback keeps outstanding filesystem work joined by a
        // runtime cleanup task. Normal shutdown must explicitly await shutdown.
        // OS-anonymous files also disappear on process termination.
        if !jobs.is_empty() {
            self.runtime.spawn(async move {
                for mut job in jobs {
                    let _ = (&mut job.task).await;
                }
            });
        }
    }
}
pub struct SpoolService {
    state: Arc<ServiceState>,
}
impl SpoolService {
    pub fn new(directory: PathBuf, max_open_files: usize) -> Result<Self, StreamError> {
        if max_open_files == 0 || max_open_files > 4096 {
            return Err(StreamError::InvalidLimits);
        }
        if !directory.is_dir() {
            return Err(StreamError::Io);
        }
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| StreamError::InvalidState)?;
        Ok(Self {
            state: Arc::new(ServiceState {
                root: directory,
                limit: max_open_files,
                permits: Arc::new(Semaphore::new(max_open_files)),
                closing: Arc::new(Closing::default()),
                jobs: Mutex::new(Vec::new()),
                next: Default::default(),
                runtime,
            }),
        })
    }
    pub fn active_files(&self) -> usize {
        self.state.limit - self.state.permits.available_permits()
    }
    pub(super) fn reference(&self) -> Result<ServiceRef, StreamError> {
        if self.state.closing.get() {
            Err(StreamError::Closed)
        } else {
            Ok(ServiceRef(self.state.clone()))
        }
    }
    pub async fn shutdown(&mut self) -> Result<(), StreamError> {
        self.state.closing.set();
        self.state.permits.close();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut jobs = tokio::time::timeout_at(deadline, self.state.jobs.lock())
            .await
            .map_err(|_| StreamError::Timeout)?;
        while !jobs.is_empty() {
            let i = jobs.len() - 1;
            join_job(&mut jobs, i, deadline).await?;
        }
        Ok(())
    }
}
impl Drop for SpoolService {
    fn drop(&mut self) {
        self.state.closing.set();
        self.state.permits.close();
    }
}
pub(super) struct ServiceRef(Arc<ServiceState>);
impl ServiceRef {
    pub(super) fn closing(&self) -> bool {
        self.0.closing.get()
    }
    pub(super) async fn open(&self, deadline: tokio::time::Instant) -> Result<Disk, StreamError> {
        if self.closing() {
            return Err(StreamError::Closed);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(StreamError::Timeout);
        }
        let permit = tokio::time::timeout_at(deadline, self.0.permits.clone().acquire_owned())
            .await
            .map_err(|_| StreamError::Timeout)?
            .map_err(|_| StreamError::Closed)?;
        let mut jobs = tokio::time::timeout_at(deadline, self.0.jobs.lock())
            .await
            .map_err(|_| StreamError::Timeout)?;
        let mut i = 0;
        while i < jobs.len() {
            if jobs[i].task.is_finished() {
                join_job(&mut jobs, i, deadline).await?;
            } else {
                i += 1;
            }
        }
        if self.closing() {
            return Err(StreamError::Closed);
        }
        let id = self.0.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(1);
        let closing = Arc::new(Closing::default());
        let (started_tx, started_rx) = oneshot::channel();
        let task = self.0.runtime.spawn(worker(
            self.0.root.clone(),
            rx,
            closing.clone(),
            self.0.closing.clone(),
            permit,
            started_tx,
        ));
        jobs.push(Job { id, task });
        drop(jobs);
        let disk = Disk {
            service: self.0.clone(),
            id,
            tx,
            closing,
        };
        let opened = tokio::time::timeout_at(deadline, started_rx).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(StreamError::Timeout);
        }
        match opened {
            Ok(Ok(Ok(()))) => Ok(disk),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(StreamError::Io),
            Err(_) => Err(StreamError::Timeout),
        }
    }
}
type Reply = oneshot::Sender<Result<Vec<u8>, StreamError>>;
enum Command {
    Append(zeroize::Zeroizing<Vec<u8>>, Reply),
    Read(u64, Reply),
}
pub(super) struct Disk {
    service: Arc<ServiceState>,
    id: u64,
    tx: mpsc::Sender<Command>,
    closing: Arc<Closing>,
}
impl Disk {
    pub(super) fn cancel(&self) {
        self.closing.set();
    }
    async fn request(
        &mut self,
        data: Option<Vec<u8>>,
        offset: u64,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, StreamError> {
        if tokio::time::Instant::now() >= deadline {
            self.cancel();
            return Err(StreamError::Timeout);
        }
        if self.closing.get() || self.service.closing.get() {
            return Err(StreamError::Closed);
        }
        let mut pending = PendingDisk {
            disk: self,
            done: false,
        };
        let (reply, rx) = oneshot::channel();
        let command = match data {
            Some(data) => Command::Append(zeroize::Zeroizing::new(data), reply),
            None => Command::Read(offset, reply),
        };
        let sent = tokio::time::timeout_at(deadline, pending.disk.tx.send(command)).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(StreamError::Timeout);
        }
        sent.map_err(|_| StreamError::Timeout)?
            .map_err(|_| StreamError::Closed)?;
        let result = tokio::time::timeout_at(deadline, rx).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(StreamError::Timeout);
        }
        let result = result
            .map_err(|_| StreamError::Timeout)?
            .map_err(|_| StreamError::Closed)??;
        pending.done = true;
        Ok(result)
    }
    pub(super) async fn append(
        &mut self,
        data: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> Result<(), StreamError> {
        self.request(Some(data), 0, deadline).await.map(|_| ())
    }
    pub(super) async fn read(
        &mut self,
        offset: u64,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, StreamError> {
        self.request(None, offset, deadline).await
    }
    pub(super) async fn close(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<(), StreamError> {
        self.cancel();
        let mut jobs = tokio::time::timeout_at(deadline, self.service.jobs.lock())
            .await
            .map_err(|_| StreamError::Timeout)?;
        if let Some(i) = jobs.iter().position(|job| job.id == self.id) {
            join_job(&mut jobs, i, deadline).await?;
        }
        Ok(())
    }
}
impl Drop for Disk {
    fn drop(&mut self) {
        self.cancel();
    }
}
struct PendingDisk<'a> {
    disk: &'a Disk,
    done: bool,
}
impl Drop for PendingDisk<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.disk.cancel();
        }
    }
}

async fn worker(
    root: PathBuf,
    mut rx: mpsc::Receiver<Command>,
    closing: Arc<Closing>,
    global: Arc<Closing>,
    permit: OwnedSemaphorePermit,
    started: oneshot::Sender<Result<(), StreamError>>,
) {
    let opened = tokio::task::spawn_blocking(move || anonymous_file(root)).await;
    let file = match opened {
        Ok(Ok(file)) => file,
        _ => {
            let _ = started.send(Err(StreamError::Io));
            return;
        }
    };
    let mut file = tokio::fs::File::from_std(file);
    file.set_max_buf_size(65_536);
    let _ = started.send(Ok(()));
    loop {
        let local_changed = closing.notify.notified();
        let global_changed = global.notify.notified();
        tokio::pin!(local_changed, global_changed);
        local_changed.as_mut().enable();
        global_changed.as_mut().enable();
        if closing.get() || global.get() {
            break;
        }
        let command = tokio::select! { biased;
            _ = local_changed => None,
            _ = global_changed => None,
            command = rx.recv() => command,
        };
        let Some(command) = command else {
            break;
        };
        let (result, reply) = match command {
            Command::Append(data, reply) => {
                let result = async {
                    file.seek(std::io::SeekFrom::End(0)).await?;
                    file.write_all(&data).await?;
                    file.flush().await?;
                    Ok::<_, std::io::Error>(Vec::new())
                }
                .await;
                (result, reply)
            }
            Command::Read(offset, reply) => {
                let result = async {
                    file.seek(std::io::SeekFrom::Start(offset)).await?;
                    let mut data = vec![0; 65_536];
                    let length = file.read(&mut data).await?;
                    data.truncate(length);
                    Ok::<_, std::io::Error>(data)
                }
                .await;
                (result, reply)
            }
        };
        let failed = result.is_err();
        let result = if closing.get() || global.get() {
            Err(StreamError::Closed)
        } else {
            result.map_err(|_| StreamError::Io)
        };
        if reply.send(result).is_err() || failed {
            break;
        }
    }
    // File::into_std awaits every outstanding blocking file operation before
    // the OS handle and capacity permit are actually released.
    drop(file.into_std().await);
    drop(permit);
}
#[cfg(target_os = "linux")]
fn anonymous_file(root: PathBuf) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_TMPFILE)
        .open(root)
}
#[cfg(target_os = "windows")]
fn anonymous_file(root: PathBuf) -> std::io::Result<std::fs::File> {
    tempfile::tempfile_in(root)
}
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn anonymous_file(_root: PathBuf) -> std::io::Result<std::fs::File> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(test)]
mod tests;

async fn join_job(
    jobs: &mut Vec<Job>,
    i: usize,
    deadline: tokio::time::Instant,
) -> Result<(), StreamError> {
    let result = tokio::time::timeout_at(deadline, &mut jobs[i].task).await;
    match result {
        Err(_) => Err(StreamError::Timeout), // still registered, never detached
        Ok(joined) => {
            jobs.swap_remove(i); // a consumed handle must never be polled twice
            if tokio::time::Instant::now() >= deadline {
                return Err(StreamError::Timeout);
            }
            joined.map_err(|_| StreamError::Io)
        }
    }
}
