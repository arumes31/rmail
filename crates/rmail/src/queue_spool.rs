//! Bounded durable queue job state and crash-safe spool.
//!
//! A job carries the envelope, per-recipient outcomes and the exact message
//! bytes. State is **derived** from the metadata and an explicit `now`:
//! `Pending`, `Deferred`, `Delivered` or `Failed`. No worker or SMTP authority
//! lives here; this module owns the durable representation.
//!
//! Publication is crash-safe: a job is serialized into `tmp/`, fsynced, then
//! renamed to `jobs/<id>.job`. A rewrite uses the same tmp+rename replace, so a
//! reader never sees a partial header or payload. The queue root and its
//! subdirectories reject symlinks; listing is entry-bounded and reports
//! truncation/skips instead of silently claiming completeness.

use crate::util::sync_dir;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;

pub const MAX_ID_BYTES: usize = 128;
pub const MAX_ADDRESS_BYTES: usize = 320;
pub const MAX_STATUS_BYTES: usize = 128;
pub const MAX_RECIPIENTS: usize = 1_000;
pub const MAX_JOB_BYTES: usize = 100 * 1024 * 1024;
pub const MAX_JOBS: usize = 100_000;
pub const MAX_ATTEMPTS: u32 = 100;
pub const MAX_RETRY_SECS: u64 = 24 * 60 * 60;
pub const MAX_EXPIRY_SECS: u64 = 30 * 24 * 60 * 60;

const HEADER_VERSION: &str = "rmail-queue 1";

/// Status prefix of an Opportunistic-TLS deferral: the peer advertised
/// STARTTLS but refused it or the handshake (incl. certificate checks) failed.
pub const TLS_DEFERRAL_STATUS: &str = "4.7.0 STARTTLS failed";
/// Fixed retry delays after the 1st..7th TLS failure of a recipient. Once all
/// are used up, the next attempt may fall back to cleartext.
pub const TLS_RETRY_DELAYS_SECS: [u64; 7] = [300, 600, 1_800, 3_600, 14_400, 43_200, 86_400];
const MAX_TLS_FAILURES: u32 = TLS_RETRY_DELAYS_SECS.len() as u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuePolicy {
    pub base_retry_secs: u64,
    pub max_retry_secs: u64,
    pub max_attempts: u32,
    pub expiry_secs: u64,
}

impl Default for QueuePolicy {
    fn default() -> Self {
        Self {
            base_retry_secs: 300,
            max_retry_secs: 4 * 60 * 60,
            // 300 s doubling to the 4 h cap needs ~35 attempts to span the
            // 5-day expiry; 60 leaves room so the expiry, not the attempt
            // count, ends a deferred job (20 bounced after ~57 h).
            max_attempts: 60,
            expiry_secs: 5 * 24 * 60 * 60,
        }
    }
}

impl QueuePolicy {
    pub fn validate(self) -> Result<(), QueueError> {
        if self.base_retry_secs == 0
            || self.base_retry_secs > self.max_retry_secs
            || self.max_retry_secs > MAX_RETRY_SECS
            || !(1..=MAX_ATTEMPTS).contains(&self.max_attempts)
            || self.expiry_secs < 60
            || self.expiry_secs > MAX_EXPIRY_SECS
        {
            return Err(QueueError::InvalidPolicy);
        }
        Ok(())
    }

    /// Exponential backoff: `base * 2^(attempt-1)`, capped at `max`.
    pub fn retry_delay(self, attempt: u32) -> u64 {
        if attempt == 0 {
            return 0;
        }
        let shift = (attempt - 1).min(31);
        self.base_retry_secs
            .saturating_mul(1u64 << shift)
            .min(self.max_retry_secs)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueState {
    Pending,
    Deferred,
    Delivered,
    Failed,
}

impl QueueState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Deferred => "deferred",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientOutcome {
    Pending,
    Delivered,
    Deferred,
    Failed,
}

impl RecipientOutcome {
    /// Still to be attempted: not delivered and not permanently failed.
    pub fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::Deferred)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Deferred => "deferred",
            Self::Failed => "failed",
        }
    }

    fn parse(value: &str) -> Result<Self, QueueError> {
        match value {
            "pending" => Ok(Self::Pending),
            "delivered" => Ok(Self::Delivered),
            "deferred" => Ok(Self::Deferred),
            "failed" => Ok(Self::Failed),
            _ => Err(QueueError::Corrupt),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientState {
    pub address: String,
    pub outcome: RecipientOutcome,
    /// Optional SMTP/DSN status such as `5.1.1` or `550 unknown user`.
    pub status: Option<String>,
    /// Opportunistic STARTTLS failures so far (persisted, capped at the
    /// schedule length).
    pub tls_failures: u32,
}

impl RecipientState {
    pub fn new(address: impl Into<String>) -> Result<Self, QueueError> {
        let address = address.into();
        validate_new_recipient(&address)?;
        Ok(Self {
            address,
            outcome: RecipientOutcome::Pending,
            status: None,
            tls_failures: 0,
        })
    }

    /// The last deferral was an Opportunistic STARTTLS failure.
    pub fn tls_deferred(&self) -> bool {
        self.outcome == RecipientOutcome::Deferred
            && self
                .status
                .as_deref()
                .is_some_and(|status| status.starts_with(TLS_DEFERRAL_STATUS))
    }

    /// Every scheduled TLS retry failed: cleartext delivery is now allowed.
    pub fn cleartext_fallback_allowed(&self) -> bool {
        self.tls_failures >= MAX_TLS_FAILURES
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueJob {
    pub id: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub attempts: u32,
    pub next_attempt_at: u64,
    pub sender: String,
    pub recipients: Vec<RecipientState>,
    pub payload: Vec<u8>,
    /// A "delayed" DSN was already sent for this job (at most one per job).
    pub delay_warned: bool,
    /// The mailbox that submitted a scheduled send (webmail "Send later"):
    /// only it may list or cancel the job. Such a job has `created_at` in the
    /// future and is never delivered before it ([`Self::held`]).
    pub owner: Option<String>,
}

impl QueueJob {
    pub fn new(
        id: impl Into<String>,
        sender: impl Into<String>,
        recipients: Vec<RecipientState>,
        payload: Vec<u8>,
        created_at: u64,
        policy: QueuePolicy,
    ) -> Result<Self, QueueError> {
        policy.validate()?;
        let job = Self {
            id: id.into(),
            created_at,
            expires_at: created_at.saturating_add(policy.expiry_secs),
            attempts: 0,
            next_attempt_at: created_at,
            sender: sender.into(),
            recipients,
            payload,
            delay_warned: false,
            owner: None,
        };
        job.validate(policy)?;
        Ok(job)
    }

    /// A scheduled send still waiting for its time: not delivered, whatever
    /// `next_attempt_at` says (an admin "retry now" must not release it early).
    pub fn held(&self, now: u64) -> bool {
        self.created_at > now
    }

    pub fn validate(&self, policy: QueuePolicy) -> Result<(), QueueError> {
        policy.validate()?;
        validate_id(&self.id)?;
        validate_sender(&self.sender)?;
        if let Some(owner) = &self.owner {
            validate_address(owner)?;
        }
        if self.recipients.is_empty() || self.recipients.len() > MAX_RECIPIENTS {
            return Err(QueueError::TooManyRecipients);
        }
        for recipient in &self.recipients {
            validate_recipient(&recipient.address)?;
            if let Some(status) = &recipient.status {
                validate_status(status)?;
            }
        }
        if self.attempts > policy.max_attempts {
            return Err(QueueError::InvalidJob);
        }
        if self.expires_at < self.created_at {
            return Err(QueueError::InvalidJob);
        }
        if self.payload.len() > MAX_JOB_BYTES {
            return Err(QueueError::TooLarge);
        }
        Ok(())
    }

    pub fn state(&self, now: u64, policy: QueuePolicy) -> QueueState {
        if self
            .recipients
            .iter()
            .all(|recipient| recipient.outcome == RecipientOutcome::Delivered)
        {
            return QueueState::Delivered;
        }
        if now >= self.expires_at || self.attempts >= policy.max_attempts {
            return QueueState::Failed;
        }
        let any_retryable = self.recipients.iter().any(|recipient| {
            matches!(
                recipient.outcome,
                RecipientOutcome::Pending | RecipientOutcome::Deferred
            )
        });
        if !any_retryable {
            return QueueState::Failed;
        }
        if self.attempts == 0
            && self
                .recipients
                .iter()
                .all(|recipient| recipient.outcome == RecipientOutcome::Pending)
        {
            QueueState::Pending
        } else {
            QueueState::Deferred
        }
    }

    pub fn all_delivered(&self) -> bool {
        self.recipients
            .iter()
            .all(|recipient| recipient.outcome == RecipientOutcome::Delivered)
    }

    /// Record one recipient outcome. Index or status errors leave the job
    /// unchanged.
    pub fn record_outcome(
        &mut self,
        index: usize,
        outcome: RecipientOutcome,
        status: Option<&str>,
    ) -> Result<(), QueueError> {
        if let Some(status) = status {
            validate_status(status)?;
        }
        let Some(recipient) = self.recipients.get_mut(index) else {
            return Err(QueueError::InvalidJob);
        };
        recipient.outcome = outcome;
        recipient.status = status.map(str::to_owned);
        if recipient.tls_deferred() {
            recipient.tls_failures = (recipient.tls_failures + 1).min(MAX_TLS_FAILURES);
        }
        Ok(())
    }

    /// Count one delivery attempt and schedule the next one. Returns `false`
    /// when the job is already delivered/failed or the attempt bound is hit.
    ///
    /// Recipients whose last deferral was a STARTTLS failure follow
    /// [`TLS_RETRY_DELAYS_SECS`] instead of the exponential backoff. When every
    /// retryable recipient is TLS-deferred the attempt does not count toward
    /// `max_attempts` (the schedule itself and `expires_at` bound it); a mixed
    /// job counts the attempt and waits for the longest applicable delay.
    pub fn schedule_next(&mut self, now: u64, policy: QueuePolicy) -> Result<bool, QueueError> {
        policy.validate()?;
        if self.state(now, policy) != QueueState::Deferred
            && self.state(now, policy) != QueueState::Pending
        {
            return Ok(false);
        }
        let retryable = self.recipients.iter().filter(|recipient| {
            matches!(
                recipient.outcome,
                RecipientOutcome::Pending | RecipientOutcome::Deferred
            )
        });
        let mut tls_delay = None;
        let mut other_retryable = false;
        for recipient in retryable {
            if recipient.tls_deferred() {
                let index = recipient.tls_failures.clamp(1, MAX_TLS_FAILURES) as usize - 1;
                tls_delay = tls_delay.max(Some(TLS_RETRY_DELAYS_SECS[index]));
            } else {
                other_retryable = true;
            }
        }
        let delay = match tls_delay {
            Some(delay) if !other_retryable => delay,
            _ => {
                if self.attempts >= policy.max_attempts {
                    return Ok(false);
                }
                self.attempts += 1;
                policy
                    .retry_delay(self.attempts)
                    .max(tls_delay.unwrap_or(0))
            }
        };
        self.next_attempt_at = now.saturating_add(delay).min(self.expires_at);
        Ok(true)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueError {
    InvalidPolicy,
    InvalidId,
    InvalidAddress,
    InvalidStatus,
    InvalidJob,
    TooManyRecipients,
    TooLarge,
    Corrupt,
    Conflict,
    InvalidRoot,
    Io,
}

impl fmt::Display for QueueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "invalid queue policy",
            Self::InvalidId => "invalid queue job id",
            Self::InvalidAddress => "invalid queue address",
            Self::InvalidStatus => "invalid queue status",
            Self::InvalidJob => "invalid queue job",
            Self::TooManyRecipients => "too many queue recipients",
            Self::TooLarge => "queue job exceeds the size limit",
            Self::Corrupt => "corrupt queue job file",
            Self::Conflict => "queue job already exists",
            Self::InvalidRoot => "invalid queue spool root",
            Self::Io => "queue spool I/O failed",
        })
    }
}

impl std::error::Error for QueueError {}

/// Serializes job rewrites in this process, paired with a cross-process
/// flock on `<root>/.lock`, so [`QueueSpool::reschedule`] cannot interleave
/// with a worker's [`QueueSpool::save`] on another instance.
static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Clone, Debug)]
pub struct QueueSpool {
    root: PathBuf,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueListing {
    pub jobs: Vec<(PathBuf, QueueJob)>,
    /// Recorded payload size of each job in `jobs`, read from its header.
    pub payload_bytes: std::collections::HashMap<String, u64>,
    pub truncated: bool,
    pub skipped: u64,
}

impl QueueSpool {
    pub fn create(root: impl Into<PathBuf>) -> Result<Self, QueueError> {
        let root = root.into();
        for path in [&root, &root.join("jobs"), &root.join("tmp")] {
            create_private_dir(path)?;
        }
        sweep_stale_tmp(&root.join("tmp"));
        Self::open(root)
    }

    pub fn open(root: impl Into<PathBuf>) -> Result<Self, QueueError> {
        let root = root.into();
        require_dir(&root)?;
        require_dir(&root.join("jobs"))?;
        require_dir(&root.join("tmp"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Publish one new job atomically. An existing id is never overwritten.
    pub fn publish(&self, job: &QueueJob) -> Result<PathBuf, QueueError> {
        validate_id(&job.id)?;
        let bytes = serialize(job)?;
        let target = self.job_path(&job.id);
        if fs::symlink_metadata(&target).is_ok() {
            return Err(QueueError::Conflict);
        }
        self.write_atomic(&job.id, &bytes, false)?;
        Ok(target)
    }

    /// Replace an existing job atomically (metadata rewrite, no partial file).
    pub fn save(&self, job: &QueueJob) -> Result<(), QueueError> {
        let _guard = WRITE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _flock =
            crate::util::lock_file(&self.root.join(".lock")).map_err(|_| QueueError::Io)?;
        self.save_locked(job)
    }

    /// Re-read job `id` and change only its `next_attempt_at`, under the same
    /// lock as [`Self::save`], so recipient outcomes a worker saved meanwhile
    /// are never reverted. `eligible` decides on the fresh copy; `Ok(None)`
    /// means it declined and nothing was written.
    pub fn reschedule(
        &self,
        id: &str,
        at: u64,
        eligible: impl FnOnce(&QueueJob) -> bool,
    ) -> Result<Option<QueueJob>, QueueError> {
        let _guard = WRITE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _flock =
            crate::util::lock_file(&self.root.join(".lock")).map_err(|_| QueueError::Io)?;
        let mut job = self.load(id)?;
        if !eligible(&job) {
            return Ok(None);
        }
        job.next_attempt_at = at;
        self.save_locked(&job)?;
        Ok(Some(job))
    }

    fn save_locked(&self, job: &QueueJob) -> Result<(), QueueError> {
        validate_id(&job.id)?;
        let bytes = serialize(job)?;
        let target = self.job_path(&job.id);
        if fs::symlink_metadata(&target).is_err() {
            return Err(QueueError::Io);
        }
        self.write_atomic(&job.id, &bytes, true)
    }

    /// Whether a job file currently exists (without reading it).
    pub fn contains(&self, id: &str) -> bool {
        validate_id(id).is_ok() && fs::symlink_metadata(self.job_path(id)).is_ok()
    }

    pub fn load(&self, id: &str) -> Result<QueueJob, QueueError> {
        validate_id(id)?;
        require_dir(&self.root.join("jobs"))?;
        let path = self.job_path(id);
        let metadata = fs::symlink_metadata(&path).map_err(|_| QueueError::Io)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(QueueError::InvalidRoot);
        }
        if metadata.len() > MAX_JOB_BYTES as u64 {
            return Err(QueueError::TooLarge);
        }
        let bytes = fs::read(&path).map_err(|_| QueueError::Io)?;
        parse(&bytes)
    }

    pub fn remove(&self, id: &str) -> Result<(), QueueError> {
        validate_id(id)?;
        require_dir(&self.root.join("jobs"))?;
        let path = self.job_path(id);
        let metadata = fs::symlink_metadata(&path).map_err(|_| QueueError::Io)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(QueueError::InvalidRoot);
        }
        fs::remove_file(&path).map_err(|_| QueueError::Io)?;
        sync_dir(&self.root.join("jobs"));
        Ok(())
    }

    /// List jobs in stable id order, bounded by `max_jobs`. A corrupt file fails
    /// the listing instead of being silently dropped.
    pub fn list(&self, max_jobs: usize) -> Result<QueueListing, QueueError> {
        self.list_filtered(max_jobs, |_| true)
    }

    /// Like [`Self::list`], but jobs rejected by `keep` are neither returned
    /// nor counted toward `max_jobs`, so retained terminal jobs cannot starve
    /// live ones out of the window.
    ///
    /// `keep` sees the job parsed from the file's head only (its payload is a
    /// prefix); the full file is read just for jobs it keeps.
    pub fn list_filtered(
        &self,
        max_jobs: usize,
        keep: impl Fn(&QueueJob) -> bool,
    ) -> Result<QueueListing, QueueError> {
        self.list_with(max_jobs, keep, true)
    }

    /// Like [`Self::list_filtered`], but never reads whole payloads: each
    /// job's `payload` holds only the first part of the message (enough for
    /// its header), for summaries and id-only work. Never deliver or save
    /// these jobs; [`Self::load`] the full one instead.
    pub fn list_heads(
        &self,
        max_jobs: usize,
        keep: impl Fn(&QueueJob) -> bool,
    ) -> Result<QueueListing, QueueError> {
        self.list_with(max_jobs, keep, false)
    }

    fn list_with(
        &self,
        max_jobs: usize,
        keep: impl Fn(&QueueJob) -> bool,
        full: bool,
    ) -> Result<QueueListing, QueueError> {
        if !(1..=MAX_JOBS).contains(&max_jobs) {
            return Err(QueueError::InvalidJob);
        }
        require_dir(&self.root.join("jobs"))?;
        let mut listing = QueueListing::default();
        // Sort names before applying the bound: directory order is filesystem
        // dependent, and a stable hash order would starve the same jobs.
        let mut paths = Vec::new();
        for entry in fs::read_dir(self.root.join("jobs")).map_err(|_| QueueError::Io)? {
            paths.push(entry.map_err(|_| QueueError::Io)?.path());
        }
        paths.sort();
        for path in paths {
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(_) => {
                    listing.skipped = listing.skipped.saturating_add(1);
                    continue;
                }
            };
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                listing.skipped = listing.skipped.saturating_add(1);
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                listing.skipped = listing.skipped.saturating_add(1);
                continue;
            };
            let Some(id) = name.strip_suffix(".job") else {
                listing.skipped = listing.skipped.saturating_add(1);
                continue;
            };
            if listing.jobs.len() >= max_jobs {
                listing.truncated = true;
                break;
            }
            if metadata.len() > MAX_JOB_BYTES as u64 {
                return Err(QueueError::TooLarge);
            }
            // A damaged file is skipped, not fatal: it must not stall the
            // whole queue or quarantine; `load` still reports it as Corrupt.
            let (job, payload_len) =
                match read_head(&path).map(|head| parse_with_size(&head, false)) {
                    Ok(Ok((job, size))) if job.id == id => (job, size),
                    _ => {
                        listing.skipped = listing.skipped.saturating_add(1);
                        continue;
                    }
                };
            if !keep(&job) {
                continue;
            }
            let job = if full {
                match fs::read(&path).map(|bytes| parse(&bytes)) {
                    Ok(Ok(job)) if job.id == id => job,
                    _ => {
                        listing.skipped = listing.skipped.saturating_add(1);
                        continue;
                    }
                }
            } else {
                job
            };
            listing.payload_bytes.insert(job.id.clone(), payload_len);
            listing.jobs.push((path, job));
        }
        listing.jobs.sort_by(|a, b| a.1.id.cmp(&b.1.id));
        Ok(listing)
    }

    /// Read only the queue metadata header (4 KiB prefix, falling back to full
    /// head when many recipients push `\n\n` past 4 KiB).
    pub fn read_meta(&self, id: &str) -> Result<QueueJob, QueueError> {
        use std::io::Read as _;
        validate_id(id)?;
        let path = self.job_path(id);
        let mut buf = Vec::new();
        File::open(&path)
            .map_err(|_| QueueError::Io)?
            .take(4096)
            .read_to_end(&mut buf)
            .map_err(|_| QueueError::Io)?;
        if !buf.windows(2).any(|w| w == b"\n\n") {
            buf = read_head(&path).map_err(|_| QueueError::Io)?;
        }
        parse_with_size(&buf, false).map(|(job, _)| job)
    }

    fn job_path(&self, id: &str) -> PathBuf {
        self.root.join("jobs").join(format!("{id}.job"))
    }

    fn write_atomic(&self, id: &str, bytes: &[u8], replace: bool) -> Result<(), QueueError> {
        require_dir(&self.root.join("tmp"))?;
        require_dir(&self.root.join("jobs"))?;
        // A unique name per write: concurrent saves of one job (worker and
        // admin retry) must never delete or swap in each other's temp file.
        // Random, not the pid: every container runs as pid 1 on a shared spool.
        let nonce = crate::util::random_hex(8).ok_or(QueueError::Io)?;
        let tmp = self.root.join("tmp").join(format!("{id}.{nonce}.tmp"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file: File = options.open(&tmp).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                QueueError::Conflict
            } else {
                QueueError::Io
            }
        })?;
        let outcome = (|| -> Result<(), QueueError> {
            file.write_all(bytes).map_err(|_| QueueError::Io)?;
            file.sync_all().map_err(|_| QueueError::Io)?;
            drop(file);
            if replace {
                replace_existing(&tmp, &self.job_path(id)).map_err(|_| QueueError::Io)?;
            } else {
                // `hard_link` fails atomically when the target exists, unlike a
                // check-then-rename race.
                match fs::hard_link(&tmp, self.job_path(id)) {
                    Ok(()) => {
                        let _ = fs::remove_file(&tmp);
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        return Err(QueueError::Conflict);
                    }
                    Err(_) => return Err(QueueError::Io),
                }
            }
            sync_dir(&self.root.join("jobs"));
            Ok(())
        })();
        if outcome.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        outcome
    }
}

fn validate_structural(job: &QueueJob) -> Result<(), QueueError> {
    validate_id(&job.id)?;
    validate_sender(&job.sender)?;
    if let Some(owner) = &job.owner {
        validate_address(owner)?;
    }
    if job.recipients.is_empty() || job.recipients.len() > MAX_RECIPIENTS {
        return Err(QueueError::TooManyRecipients);
    }
    for recipient in &job.recipients {
        validate_recipient(&recipient.address)?;
        if let Some(status) = &recipient.status {
            validate_status(status)?;
        }
        if recipient.tls_failures > MAX_TLS_FAILURES {
            return Err(QueueError::InvalidJob);
        }
    }
    if job.attempts > MAX_ATTEMPTS {
        return Err(QueueError::InvalidJob);
    }
    if job.payload.len() > MAX_JOB_BYTES {
        return Err(QueueError::TooLarge);
    }
    if job.expires_at < job.created_at {
        return Err(QueueError::InvalidJob);
    }
    Ok(())
}

fn serialize(job: &QueueJob) -> Result<Vec<u8>, QueueError> {
    validate_structural(job)?;
    let mut out = Vec::with_capacity(job.payload.len() + 512);
    out.extend_from_slice(HEADER_VERSION.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(format!("id {}\n", job.id).as_bytes());
    out.extend_from_slice(format!("created {}\n", job.created_at).as_bytes());
    out.extend_from_slice(format!("expires {}\n", job.expires_at).as_bytes());
    out.extend_from_slice(format!("attempts {}\n", job.attempts).as_bytes());
    out.extend_from_slice(format!("next {}\n", job.next_attempt_at).as_bytes());
    out.extend_from_slice(format!("sender {}\n", job.sender).as_bytes());
    // Optional line, only on scheduled sends (older files stay readable).
    if let Some(owner) = &job.owner {
        out.extend_from_slice(format!("owner {owner}\n").as_bytes());
    }
    for recipient in &job.recipients {
        let status = match &recipient.status {
            Some(status) => STANDARD_NO_PAD.encode(status.as_bytes()),
            None => "-".to_owned(),
        };
        out.extend_from_slice(
            format!(
                "recipient {} {} {}\n",
                recipient.outcome.as_str(),
                status,
                recipient.address
            )
            .as_bytes(),
        );
        // Optional line; omitted at 0 so files stay readable by older builds.
        if recipient.tls_failures > 0 {
            out.extend_from_slice(
                format!(
                    "tls {}
",
                    recipient.tls_failures
                )
                .as_bytes(),
            );
        }
    }
    // Optional line, written only once set (older files stay readable).
    if job.delay_warned {
        out.extend_from_slice(b"warned\n");
    }
    out.extend_from_slice(format!("payload {}\n", job.payload.len()).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&job.payload);
    if out.len() > MAX_JOB_BYTES {
        return Err(QueueError::TooLarge);
    }
    Ok(out)
}

/// Bytes of a job file read when listing: the queue header plus the start of
/// the payload, so filters and summaries do not read whole messages.
const LIST_HEAD_BYTES: u64 = 64 * 1024;

/// The first [`LIST_HEAD_BYTES`] of a job file, or all of it when the queue
/// header alone is longer (many recipients).
fn read_head(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut head = Vec::new();
    File::open(path)?
        .take(LIST_HEAD_BYTES)
        .read_to_end(&mut head)?;
    if head.len() as u64 == LIST_HEAD_BYTES && !head.windows(2).any(|w| w == b"\n\n") {
        return fs::read(path);
    }
    Ok(head)
}

fn parse(bytes: &[u8]) -> Result<QueueJob, QueueError> {
    parse_with_size(bytes, true).map(|(job, _)| job)
}

/// With `whole == false`, `bytes` may be a prefix of the file: the payload is
/// the part present and may be shorter than its recorded length.
fn parse_with_size(bytes: &[u8], whole: bool) -> Result<(QueueJob, u64), QueueError> {
    if bytes.len() > MAX_JOB_BYTES {
        return Err(QueueError::TooLarge);
    }
    let split = bytes
        .windows(2)
        .position(|window| window == b"\n\n")
        .ok_or(QueueError::Corrupt)?;
    let header = std::str::from_utf8(&bytes[..split]).map_err(|_| QueueError::Corrupt)?;
    let payload = &bytes[split + 2..];
    let mut lines = header.lines();
    if lines.next() != Some(HEADER_VERSION) {
        return Err(QueueError::Corrupt);
    }
    let id = field(lines.next(), "id ")?;
    validate_id(id)?;
    let created_at = number(field(lines.next(), "created ")?)?;
    let expires_at = number(field(lines.next(), "expires ")?)?;
    let attempts = u32::try_from(number(field(lines.next(), "attempts ")?)?)
        .map_err(|_| QueueError::Corrupt)?;
    if attempts > MAX_ATTEMPTS {
        return Err(QueueError::Corrupt);
    }
    let next_attempt_at = number(field(lines.next(), "next ")?)?;
    let sender = field(lines.next(), "sender ")?.to_owned();
    validate_sender(&sender)?;
    let mut recipients: Vec<RecipientState> = Vec::new();
    let mut delay_warned = false;
    let mut owner = None;
    let expected_payload;
    loop {
        let Some(line) = lines.next() else {
            return Err(QueueError::Corrupt);
        };
        if let Some(rest) = line.strip_prefix("payload ") {
            let expected = number(rest)?;
            if (whole && expected as usize != payload.len()) || (expected as usize) < payload.len()
            {
                return Err(QueueError::Corrupt);
            }
            if lines.next().is_some() {
                return Err(QueueError::Corrupt);
            }
            expected_payload = expected;
            break;
        }
        if let Some(rest) = line.strip_prefix("owner ") {
            if owner.is_some() || !recipients.is_empty() {
                return Err(QueueError::Corrupt);
            }
            validate_address(rest)?;
            owner = Some(rest.to_owned());
            continue;
        }
        if line == "warned" {
            if delay_warned || recipients.is_empty() {
                return Err(QueueError::Corrupt);
            }
            delay_warned = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("tls ") {
            let count = number(rest)?;
            let Some(recipient) = recipients.last_mut() else {
                return Err(QueueError::Corrupt);
            };
            if recipient.tls_failures != 0 || !(1..=u64::from(MAX_TLS_FAILURES)).contains(&count) {
                return Err(QueueError::Corrupt);
            }
            recipient.tls_failures = count as u32;
            continue;
        }
        let rest = line.strip_prefix("recipient ").ok_or(QueueError::Corrupt)?;
        let mut parts = rest.splitn(3, ' ');
        let outcome = RecipientOutcome::parse(parts.next().ok_or(QueueError::Corrupt)?)?;
        let status = parts.next().ok_or(QueueError::Corrupt)?;
        let address = parts.next().ok_or(QueueError::Corrupt)?;
        validate_recipient(address)?;
        let status = if status == "-" {
            None
        } else {
            let decoded = STANDARD_NO_PAD
                .decode(status)
                .map_err(|_| QueueError::Corrupt)?;
            let status = String::from_utf8(decoded).map_err(|_| QueueError::Corrupt)?;
            validate_status(&status)?;
            Some(status)
        };
        if recipients.len() >= MAX_RECIPIENTS {
            return Err(QueueError::TooManyRecipients);
        }
        recipients.push(RecipientState {
            address: address.to_owned(),
            outcome,
            status,
            tls_failures: 0,
        });
    }
    let job = QueueJob {
        id: id.to_owned(),
        created_at,
        expires_at,
        attempts,
        next_attempt_at,
        sender,
        recipients,
        payload: payload.to_vec(),
        delay_warned,
        owner,
    };
    if job.expires_at < job.created_at {
        return Err(QueueError::InvalidJob);
    }
    Ok((job, expected_payload))
}

fn field<'a>(line: Option<&'a str>, prefix: &str) -> Result<&'a str, QueueError> {
    line.and_then(|line| line.strip_prefix(prefix))
        .ok_or(QueueError::Corrupt)
}

fn number(value: &str) -> Result<u64, QueueError> {
    let number: u64 = value.parse().map_err(|_| QueueError::Corrupt)?;
    if number.to_string() != value {
        return Err(QueueError::Corrupt);
    }
    Ok(number)
}

fn validate_id(id: &str) -> Result<(), QueueError> {
    if id.is_empty()
        || id.len() > MAX_ID_BYTES
        || id.starts_with('.')
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(QueueError::InvalidId);
    }
    Ok(())
}

fn validate_sender(sender: &str) -> Result<(), QueueError> {
    if sender == "<>" {
        return Ok(());
    }
    // `/` is legal in a local part and common in SRS hashes (base64).
    validate_recipient(sender)
}

/// Recipients may carry `/` like senders: Maildir delivery resolves only
/// path-safe local parts (`user_mailbox::valid_user`).
fn validate_recipient(address: &str) -> Result<(), QueueError> {
    validate_envelope_address(address, &['<', '>', '\\'])
}

/// Whether the queue takes `address` as a recipient: SMTP refuses anything
/// else at RCPT instead of failing the whole message at DATA.
pub fn valid_recipient(address: &str) -> bool {
    validate_new_recipient(address).is_ok()
}

/// [`validate_recipient`] plus a domain without empty labels (`a@.`), which
/// could never be delivered. Jobs already spooled load without this check.
fn validate_new_recipient(address: &str) -> Result<(), QueueError> {
    validate_recipient(address)?;
    let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
    if domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .split('.')
        .any(str::is_empty)
    {
        return Err(QueueError::InvalidAddress);
    }
    Ok(())
}

fn validate_address(address: &str) -> Result<(), QueueError> {
    validate_envelope_address(address, &['<', '>', '/', '\\'])
}

fn validate_envelope_address(address: &str, forbidden: &[char]) -> Result<(), QueueError> {
    if address.is_empty()
        || address.len() > MAX_ADDRESS_BYTES
        || !address.contains('@')
        || address
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        || address.contains(forbidden)
    {
        return Err(QueueError::InvalidAddress);
    }
    Ok(())
}

fn validate_status(status: &str) -> Result<(), QueueError> {
    if status.is_empty()
        || status.len() > MAX_STATUS_BYTES
        || !status.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        return Err(QueueError::InvalidStatus);
    }
    Ok(())
}

fn require_dir(path: &Path) -> Result<(), QueueError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| QueueError::InvalidRoot)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(QueueError::InvalidRoot);
    }
    Ok(())
}

fn create_private_dir(path: &Path) -> Result<(), QueueError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(QueueError::InvalidRoot);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|_| QueueError::Io)?;
            require_dir(path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|_| QueueError::Io)?;
            }
        }
        Err(_) => return Err(QueueError::Io),
    }
    Ok(())
}

/// Temp files left by a crash mid-write. Writes finish in seconds, so an hour
/// old file is never in flight; bounded so startup stays fast.
fn sweep_stale_tmp(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.take(10_000).flatten() {
        let stale = entry
            .metadata()
            .ok()
            .filter(|metadata| metadata.is_file())
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age > std::time::Duration::from_secs(3600));
        if stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Replace `target` with `tmp` only while `target` still exists, so a save
/// never resurrects a job that `remove` (admin delete) unlinked meanwhile.
/// Linux swaps atomically (`RENAME_EXCHANGE` fails when `target` is gone) and
/// then drops the old content left at `tmp`.
#[cfg(target_os = "linux")]
fn replace_existing(tmp: &Path, target: &Path) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    renameat_with(CWD, tmp, CWD, target, RenameFlags::EXCHANGE).map_err(io::Error::from)?;
    let _ = fs::remove_file(tmp);
    Ok(())
}

/// shortcut: check-then-rename keeps a tiny race window off Linux; production
/// runs on Linux, upgrade if another platform becomes a deployment target.
#[cfg(not(target_os = "linux"))]
fn replace_existing(tmp: &Path, target: &Path) -> io::Result<()> {
    fs::symlink_metadata(target)?;
    fs::rename(tmp, target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> QueuePolicy {
        QueuePolicy {
            base_retry_secs: 10,
            max_retry_secs: 40,
            max_attempts: 3,
            expiry_secs: 100,
        }
    }

    fn spool() -> (tempfile::TempDir, QueueSpool) {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        (root, spool)
    }

    fn make_job(id: &str, payload: &[u8]) -> QueueJob {
        QueueJob::new(
            id,
            "sender@example.org",
            vec![
                RecipientState::new("alice@example.test").unwrap(),
                RecipientState::new("bob@example.test").unwrap(),
            ],
            payload.to_vec(),
            0,
            policy(),
        )
        .unwrap()
    }

    #[test]
    fn save_never_touches_another_writers_temp_file() {
        let (_root, spool) = spool();
        let job = make_job("a1", b"one");
        spool.publish(&job).unwrap();
        // A temp file another writer is still filling, using the old shared name.
        let foreign = spool.root().join("tmp").join("a1.tmp");
        fs::write(&foreign, b"in flight").unwrap();
        spool.save(&make_job("a1", b"two")).unwrap();
        assert_eq!(fs::read(&foreign).unwrap(), b"in flight");
        assert_eq!(spool.load("a1").unwrap().payload, b"two");
        assert!(spool.contains("a1"));
        spool.remove("a1").unwrap();
        assert!(!spool.contains("a1"));
    }

    #[test]
    fn round_trip_preserves_binary_payload_and_recipient_state() {
        let (_root, spool) = spool();
        let mut original = make_job("job-1", b"Subject: x\r\n\r\nbody\0\n..dot\r\n");
        original
            .record_outcome(0, RecipientOutcome::Deferred, Some("4.2.0 mailbox full"))
            .unwrap();
        spool.publish(&original).unwrap();
        assert_eq!(fs::read_dir(spool.root().join("tmp")).unwrap().count(), 0);
        assert_eq!(spool.load("job-1").unwrap(), original);

        original
            .record_outcome(1, RecipientOutcome::Delivered, None)
            .unwrap();
        spool.save(&original).unwrap();
        assert_eq!(spool.load("job-1").unwrap(), original);
        assert_eq!(fs::read_dir(spool.root().join("tmp")).unwrap().count(), 0);

        let listing = spool.list(10).unwrap();
        assert_eq!(listing.jobs.len(), 1);
        assert_eq!(listing.jobs[0].1, original);
        assert!(!listing.truncated);
        assert_eq!(listing.skipped, 0);
    }

    #[test]
    fn scheduled_owner_round_trips_and_holds_until_created_at() {
        let (_root, spool) = spool();
        let mut job = QueueJob::new(
            "later",
            "alias@example.org",
            vec![RecipientState::new("bob@example.test").unwrap()],
            b"x".to_vec(),
            500,
            policy(),
        )
        .unwrap();
        job.owner = Some("alice@example.org".into());
        spool.publish(&job).unwrap();
        assert_eq!(spool.load("later").unwrap(), job);
        assert!(job.held(499) && !job.held(500));
        assert_eq!(job.expires_at, 600, "expiry counts from the send time");
        let twice = b"rmail-queue 1\nid b\ncreated 0\nexpires 100\nattempts 0\nnext 0\nsender s@example.org\nowner a@example.org\nowner a@example.org\nrecipient pending - a@example.test\npayload 0\n\n";
        assert_eq!(parse(twice), Err(QueueError::Corrupt));
        job.owner = Some("not an address".into());
        assert_eq!(spool.save(&job), Err(QueueError::InvalidAddress));
    }

    #[test]
    fn delay_warned_flag_round_trips_and_defaults_to_false() {
        let (_root, spool) = spool();
        let mut job = make_job("warned", b"x");
        assert!(!job.delay_warned);
        job.delay_warned = true;
        spool.publish(&job).unwrap();
        assert_eq!(spool.load("warned").unwrap(), job);
        let old = b"rmail-queue 1\nid old\ncreated 0\nexpires 100\nattempts 1\nnext 10\nsender s@example.org\nrecipient deferred - a@example.test\npayload 1\n\nx";
        assert!(!parse(old).unwrap().delay_warned);
        let twice = b"rmail-queue 1\nid b\ncreated 0\nexpires 100\nattempts 0\nnext 0\nsender s@example.org\nrecipient pending - a@example.test\nwarned\nwarned\npayload 0\n\n";
        assert_eq!(parse(twice), Err(QueueError::Corrupt));
    }

    #[test]
    fn tls_failure_count_round_trips_and_old_jobs_parse_as_zero() {
        let (_root, spool) = spool();
        let mut job = make_job("tls", b"x");
        for _ in 0..3 {
            job.record_outcome(
                0,
                RecipientOutcome::Deferred,
                Some("4.7.0 STARTTLS failed: refused 454"),
            )
            .unwrap();
        }
        assert_eq!(job.recipients[0].tls_failures, 3);
        // A non-TLS deferral keeps the count; it is capped at the schedule length.
        job.record_outcome(1, RecipientOutcome::Deferred, Some("4.4.1 connect failed"))
            .unwrap();
        assert_eq!(job.recipients[1].tls_failures, 0);
        spool.publish(&job).unwrap();
        let bytes = fs::read(spool.root().join("jobs").join("tls.job")).unwrap();
        assert!(bytes.windows(6).any(|window| window == b"\ntls 3"));
        assert_eq!(spool.load("tls").unwrap(), job);

        // Format written before the field existed: no `tls` lines.
        let old = b"rmail-queue 1\nid old\ncreated 0\nexpires 100\nattempts 1\nnext 10\nsender s@example.org\nrecipient deferred - a@example.test\npayload 1\n\nx";
        let parsed = parse(old).unwrap();
        assert_eq!(parsed.recipients[0].tls_failures, 0);
        assert_eq!(serialize(&parsed).unwrap(), old.to_vec());

        // Out-of-range, orphaned or duplicated counts are corrupt.
        for bad in [
            &b"rmail-queue 1\nid b\ncreated 0\nexpires 100\nattempts 0\nnext 0\nsender s@example.org\nrecipient pending - a@example.test\ntls 8\npayload 0\n\n"[..],
            &b"rmail-queue 1\nid b\ncreated 0\nexpires 100\nattempts 0\nnext 0\nsender s@example.org\ntls 1\nrecipient pending - a@example.test\npayload 0\n\n"[..],
            &b"rmail-queue 1\nid b\ncreated 0\nexpires 100\nattempts 0\nnext 0\nsender s@example.org\nrecipient pending - a@example.test\ntls 1\ntls 1\npayload 0\n\n"[..],
        ] {
            assert_eq!(parse(bad), Err(QueueError::Corrupt));
        }
    }

    #[test]
    fn tls_deferrals_follow_the_fixed_schedule_without_using_attempts() {
        let policy = QueuePolicy {
            expiry_secs: MAX_EXPIRY_SECS,
            ..policy()
        };
        let mut job = QueueJob::new(
            "tls",
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"x".to_vec(),
            0,
            policy,
        )
        .unwrap();
        let mut now = 0;
        for (index, delay) in TLS_RETRY_DELAYS_SECS.iter().enumerate() {
            job.record_outcome(
                0,
                RecipientOutcome::Deferred,
                Some("4.7.0 STARTTLS failed: x"),
            )
            .unwrap();
            assert!(job.schedule_next(now, policy).unwrap());
            assert_eq!(job.recipients[0].tls_failures, index as u32 + 1);
            assert_eq!(job.next_attempt_at, now + delay);
            assert_eq!(job.attempts, 0);
            now = job.next_attempt_at;
        }
        assert!(job.recipients[0].cleartext_fallback_allowed());

        // A mixed job counts the attempt and waits for the longer delay.
        let mut mixed = make_job("mixed", b"x");
        mixed
            .record_outcome(
                0,
                RecipientOutcome::Deferred,
                Some("4.7.0 STARTTLS failed: x"),
            )
            .unwrap();
        mixed
            .record_outcome(1, RecipientOutcome::Deferred, Some("4.4.1 connect failed"))
            .unwrap();
        mixed.expires_at = MAX_EXPIRY_SECS;
        assert!(mixed.schedule_next(0, policy).unwrap());
        assert_eq!(mixed.attempts, 1);
        assert_eq!(mixed.next_attempt_at, TLS_RETRY_DELAYS_SECS[0]);
    }

    #[test]
    fn null_sender_is_preserved() {
        let (_root, spool) = spool();
        let job = QueueJob::new(
            "null",
            "<>",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"Subject: bounce\r\n\r\nbody\r\n".to_vec(),
            0,
            policy(),
        )
        .unwrap();
        spool.publish(&job).unwrap();
        assert_eq!(spool.load("null").unwrap(), job);
    }

    #[test]
    fn srs_sender_with_base64_slash_and_plus_is_accepted() {
        let (_root, spool) = spool();
        let job = QueueJob::new(
            "srs",
            "SRS0=a/b+=AB=example.net=sender@mx.test",
            // A bounce back to an SRS sender has `/` in its recipient.
            vec![RecipientState::new("SRS0=c/d=CD=example.org=x@relay.test").unwrap()],
            b"Subject: forward\r\n\r\nbody\r\n".to_vec(),
            0,
            policy(),
        )
        .unwrap();
        spool.publish(&job).unwrap();
        assert_eq!(spool.load("srs").unwrap(), job);
        assert!(valid_recipient("a/b@example.test"));
        assert!(!valid_recipient("postmaster"));
        assert!(!valid_recipient("<>"));
        // A domain without a label could never be delivered.
        for bad in ["bob@.", "bob@", "bob@a..test", "bob@.test"] {
            assert!(!valid_recipient(bad), "{bad}");
            assert!(RecipientState::new(bad).is_err(), "{bad}");
        }
        assert!(valid_recipient("bob@example.test."));
    }

    #[test]
    fn default_policy_retries_until_expiry_not_attempt_count() {
        let policy = QueuePolicy::default();
        policy.validate().unwrap();
        let mut job = QueueJob::new(
            "job-1",
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"x".to_vec(),
            0,
            policy,
        )
        .unwrap();
        let mut now = 0;
        while job.schedule_next(now, policy).unwrap() {
            assert!(now < job.expires_at, "retried at {now}");
            now = job.next_attempt_at;
        }
        assert_eq!(now, job.expires_at);
        assert!(job.attempts < policy.max_attempts, "{}", job.attempts);
        assert_eq!(job.state(now - 1, policy), QueueState::Deferred);
        assert_eq!(job.state(now, policy), QueueState::Failed);
    }

    #[test]
    fn state_machine_tracks_retry_expiry_and_delivery() {
        let mut job = make_job("job-1", b"x");
        assert_eq!(job.state(0, policy()), QueueState::Pending);
        assert!(job.schedule_next(0, policy()).unwrap());
        assert_eq!(job.attempts, 1);
        assert_eq!(job.next_attempt_at, 10);
        assert_eq!(job.state(0, policy()), QueueState::Deferred);
        assert!(job.schedule_next(10, policy()).unwrap());
        assert_eq!(job.next_attempt_at, 30);
        assert!(job.schedule_next(30, policy()).unwrap());
        assert_eq!(job.attempts, 3);
        assert!(!job.schedule_next(40, policy()).unwrap());
        assert_eq!(job.state(70, policy()), QueueState::Failed);

        assert_eq!(policy().retry_delay(0), 0);
        assert_eq!(policy().retry_delay(1), 10);
        assert_eq!(policy().retry_delay(2), 20);
        assert_eq!(policy().retry_delay(3), 40);
        assert_eq!(policy().retry_delay(9), 40);

        let mut delivered = make_job("job-2", b"x");
        delivered
            .record_outcome(0, RecipientOutcome::Delivered, None)
            .unwrap();
        delivered
            .record_outcome(1, RecipientOutcome::Delivered, Some("2.0.0 ok"))
            .unwrap();
        assert_eq!(delivered.state(0, policy()), QueueState::Delivered);
        assert!(delivered.all_delivered());
        assert!(!delivered.schedule_next(0, policy()).unwrap());
        assert_eq!(delivered.state(200, policy()), QueueState::Delivered);

        let mut expired = make_job("job-3", b"x");
        expired
            .record_outcome(1, RecipientOutcome::Failed, Some("5.1.1 unknown"))
            .unwrap();
        assert_eq!(expired.state(100, policy()), QueueState::Failed);
        assert_eq!(expired.state(0, policy()), QueueState::Deferred);
    }

    #[test]
    fn publication_rejects_duplicates_and_detects_corruption() {
        let (_root, spool) = spool();
        let original = make_job("job-1", b"payload");
        spool.publish(&original).unwrap();
        assert_eq!(
            spool.publish(&make_job("job-1", b"other")),
            Err(QueueError::Conflict)
        );
        assert_eq!(spool.load("job-1").unwrap().payload, b"payload");
        assert_eq!(fs::read_dir(spool.root().join("tmp")).unwrap().count(), 0);

        let path = spool.root().join("jobs").join("job-1.job");
        let mut bytes = fs::read(&path).unwrap();
        bytes.push(b'x');
        fs::write(&path, bytes).unwrap();
        assert_eq!(spool.load("job-1"), Err(QueueError::Corrupt));
        let listing = spool.list(10).unwrap();
        assert!(listing.jobs.is_empty());
        assert_eq!(listing.skipped, 1);

        let mut missing = make_job("job-2", b"x");
        missing.id = "job-2".into();
        assert_eq!(spool.save(&missing), Err(QueueError::Io));
    }

    #[test]
    fn bounds_and_field_validation_fail_closed() {
        for (id, expected) in [
            ("", QueueError::InvalidId),
            ("../escape", QueueError::InvalidId),
            (".hidden", QueueError::InvalidId),
            ("a b", QueueError::InvalidId),
        ] {
            assert_eq!(
                QueueJob::new(
                    id,
                    "sender@example.org",
                    vec![RecipientState::new("a@example.test").unwrap()],
                    b"x".to_vec(),
                    0,
                    policy()
                ),
                Err(expected),
                "{id:?}"
            );
        }
        assert_eq!(
            QueueJob::new(
                "job",
                "sender@example.org",
                Vec::new(),
                b"x".to_vec(),
                0,
                policy()
            ),
            Err(QueueError::TooManyRecipients)
        );
        let many: Vec<RecipientState> = (0..=MAX_RECIPIENTS)
            .map(|index| RecipientState::new(format!("u{index}@example.test")).unwrap())
            .collect();
        assert_eq!(
            QueueJob::new(
                "job",
                "sender@example.org",
                many,
                b"x".to_vec(),
                0,
                policy()
            ),
            Err(QueueError::TooManyRecipients)
        );
        let mut bad_address = make_job("job", b"x");
        bad_address.recipients[0].address = "bad address".into();
        assert_eq!(
            spool_roundtrip_error(bad_address),
            Some(QueueError::InvalidAddress)
        );
        let mut bad_status = make_job("job", b"x");
        bad_status.recipients[0].status = Some("bad\nstatus".into());
        assert_eq!(
            spool_roundtrip_error(bad_status),
            Some(QueueError::InvalidStatus)
        );
        let mut bad_id = make_job("job", b"x");
        bad_id.id = "bad/id".into();
        assert_eq!(spool_roundtrip_error(bad_id), Some(QueueError::InvalidId));
        for bad in [
            QueuePolicy {
                base_retry_secs: 0,
                ..policy()
            },
            QueuePolicy {
                base_retry_secs: 41,
                ..policy()
            },
            QueuePolicy {
                max_attempts: 0,
                ..policy()
            },
            QueuePolicy {
                expiry_secs: 59,
                ..policy()
            },
        ] {
            assert_eq!(bad.validate(), Err(QueueError::InvalidPolicy));
        }
    }

    fn spool_roundtrip_error(job: QueueJob) -> Option<QueueError> {
        let (_root, spool) = spool();
        spool.publish(&job).err()
    }

    #[test]
    fn listing_is_bounded_and_skips_non_job_entries() {
        let (_root, spool) = spool();
        for id in ["c", "a", "b"] {
            spool.publish(&make_job(id, b"x")).unwrap();
        }
        fs::write(spool.root().join("jobs").join("note.txt"), b"ignore").unwrap();
        let listing = spool.list(2).unwrap();
        assert_eq!(listing.jobs.len(), 2);
        assert!(listing.truncated);
        assert_eq!(listing.jobs[0].1.id, "a");
        assert_eq!(listing.jobs[1].1.id, "b");
        let complete = spool.list(10).unwrap();
        assert_eq!(complete.jobs.len(), 3);
        assert!(!complete.truncated);
        assert_eq!(complete.skipped, 1);
        assert_eq!(spool.list(0), Err(QueueError::InvalidJob));
    }

    #[test]
    fn head_listing_reads_only_the_start_of_large_payloads() {
        let (_root, spool) = spool();
        let mut payload = b"Subject: big\r\n\r\n".to_vec();
        payload.resize(LIST_HEAD_BYTES as usize * 3, b'x');
        spool.publish(&make_job("big", &payload)).unwrap();
        let heads = spool.list_heads(10, |_| true).unwrap();
        assert_eq!(heads.jobs.len(), 1);
        let head = &heads.jobs[0].1;
        assert!(head.payload.starts_with(b"Subject: big\r\n\r\n"));
        assert!(head.payload.len() < LIST_HEAD_BYTES as usize);
        assert_eq!(head.recipients.len(), 2);
        // The delivery listing still returns the whole payload.
        let full = spool.list_filtered(10, |job| job.id == "big").unwrap();
        assert_eq!(full.jobs[0].1.payload, payload);
        // A head claiming more payload than the file holds is still corrupt.
        let truncated = &fs::read(spool.root().join("jobs").join("big.job")).unwrap()[..1000];
        assert_eq!(parse(truncated), Err(QueueError::Corrupt));
        assert!(parse_with_size(truncated, false).is_ok());
    }

    #[test]
    fn filtered_listing_does_not_count_rejected_jobs() {
        let (_root, spool) = spool();
        for id in ["a-failed", "b-failed", "c-live"] {
            spool.publish(&make_job(id, b"x")).unwrap();
        }
        let listing = spool
            .list_filtered(1, |job| !job.id.ends_with("-failed"))
            .unwrap();
        assert_eq!(listing.jobs.len(), 1);
        assert_eq!(listing.jobs[0].1.id, "c-live");
    }

    #[test]
    fn reschedule_never_reverts_a_concurrent_delivery_save() {
        let (_root, spool) = spool();
        let job = make_job("race", b"x");
        spool.publish(&job).unwrap();
        // The worker holds its own copy and records a delivery meanwhile.
        let mut delivered = job.clone();
        delivered
            .record_outcome(0, RecipientOutcome::Delivered, None)
            .unwrap();
        let admin = {
            let spool = spool.clone();
            std::thread::spawn(move || {
                for at in 0..200 {
                    spool.reschedule("race", at, |_| true).unwrap();
                }
            })
        };
        for _ in 0..50 {
            spool.save(&delivered).unwrap();
        }
        admin.join().unwrap();
        let stored = spool.load("race").unwrap();
        assert_eq!(stored.recipients[0].outcome, RecipientOutcome::Delivered);

        // A declined reschedule writes nothing; a missing job is an I/O error.
        assert_eq!(spool.reschedule("race", 7, |_| false), Ok(None));
        assert_ne!(spool.load("race").unwrap().next_attempt_at, 7);
        assert_eq!(
            spool
                .reschedule("race", 9, |_| true)
                .unwrap()
                .unwrap()
                .next_attempt_at,
            9
        );
        spool.remove("race").unwrap();
        assert_eq!(spool.reschedule("race", 1, |_| true), Err(QueueError::Io));
    }

    #[test]
    fn save_does_not_resurrect_a_job_removed_after_the_check() {
        let (_root, spool) = spool();
        let job = make_job("gone", b"x");
        spool.publish(&job).unwrap();
        // The interleaving `save` is exposed to: tmp written, then the admin
        // deletes the job before the final replace.
        let tmp = spool.root().join("tmp").join("gone.tmp");
        fs::write(&tmp, serialize(&job).unwrap()).unwrap();
        spool.remove("gone").unwrap();
        assert!(replace_existing(&tmp, &spool.job_path("gone")).is_err());
        assert_eq!(spool.load("gone"), Err(QueueError::Io));
        assert_eq!(spool.save(&job), Err(QueueError::Io));
        assert_eq!(spool.load("gone"), Err(QueueError::Io));
        assert_eq!(fs::read_dir(spool.root().join("tmp")).unwrap().count(), 1);

        // A live job is still replaced and no tmp copy is left behind.
        fs::remove_file(&tmp).unwrap();
        spool.publish(&job).unwrap();
        let mut updated = job.clone();
        updated.attempts = 1;
        spool.save(&updated).unwrap();
        assert_eq!(spool.load("gone").unwrap().attempts, 1);
        assert_eq!(fs::read_dir(spool.root().join("tmp")).unwrap().count(), 0);
    }

    #[test]
    fn symlinked_roots_and_entries_are_rejected_or_skipped() {
        let root = tempfile::tempdir().unwrap();
        let queue = root.path().join("queue");
        fs::create_dir(&queue).unwrap();
        fs::create_dir(queue.join("jobs")).unwrap();
        fs::create_dir(queue.join("tmp")).unwrap();
        let spool = QueueSpool::open(&queue).unwrap();
        spool.publish(&make_job("real", b"x")).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = root.path().join("outside");
            fs::create_dir(&target).unwrap();
            fs::remove_file(queue.join("jobs").join("real.job")).unwrap();
            fs::remove_dir(queue.join("jobs")).unwrap();
            symlink(&target, queue.join("jobs")).unwrap();
            assert_eq!(
                QueueSpool::open(&queue).err(),
                Some(QueueError::InvalidRoot)
            );
            assert_eq!(spool.list(10), Err(QueueError::InvalidRoot));
        }
    }

    #[test]
    fn invalid_spool_roots_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            QueueSpool::open(root.path().join("missing")).err(),
            Some(QueueError::InvalidRoot)
        );
        fs::create_dir(root.path().join("queue")).unwrap();
        assert_eq!(
            QueueSpool::open(root.path().join("queue")).err(),
            Some(QueueError::InvalidRoot)
        );
        assert!(QueueSpool::create(root.path().join("queue")).is_ok());
    }
}
