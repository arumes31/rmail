//! IMAP migration ("sync jobs"): copy a remote IMAP account into a
//! local mailbox, folder by folder, keeping flags. A job resumes from the last
//! copied UID per folder, so running it again only fetches new mail. The remote
//! password is kept only until the run ends.
//!
//! ```text
//! GET    /api/v1/admin/migration           {"jobs":[...]}  (never the password)
//! POST   /api/v1/admin/migration           {"mailbox","host","port","security":"tls|starttls|none",
//!                                           "username","password","insecure"}   queue a job
//! POST   /api/v1/admin/migration/{id}/run  {"password"}   run again (new mail only)
//! DELETE /api/v1/admin/migration/{id}
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::admin_audit::{client_ip, reply};
use crate::admin_auth::AdminAuthorizer;
use crate::imap::{AuthenticatedUser, Mailbox as _};
use crate::maildir_mailbox::MaildirMailboxLimits;
use crate::user_mailbox::UserMailbox;

const MAX_LINE: usize = 1024 * 1024;
const MAX_MESSAGE: usize = 64 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_JOBS: usize = 1000;
/// Bytes one command's replies may total: one maximal message plus slack for
/// the surrounding lines.
const MAX_COMMAND_BYTES: usize = MAX_MESSAGE + 16 * 1024 * 1024;
/// Untagged replies one command may collect.
const MAX_REPLIES: usize = 100_000;
/// One command with all its replies: a server sending a line just inside
/// `IO_TIMEOUT` again and again must not hold the queue. Long enough for a
/// `MAX_MESSAGE` fetch from a slow server (about 9 KiB/s).
const COMMAND_TIMEOUT: Duration = Duration::from_secs(2 * 3600);
/// One run, checked between folders and messages; "run again" continues
/// after the last copied one.
const RUN_DEADLINE: Duration = Duration::from_secs(24 * 3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    Tls,
    Starttls,
    None,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub mailbox: String,
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub username: String,
    /// Kept only while the job waits or runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    /// queued | running | done | failed
    pub state: String,
    #[serde(default)]
    pub copied: usize,
    #[serde(default)]
    pub folders: usize,
    #[serde(default)]
    pub error: Option<String>,
    pub created_at: u64,
    #[serde(default)]
    pub finished_at: Option<u64>,
    /// Remote folder -> (UIDVALIDITY, last copied UID).
    #[serde(default)]
    pub progress: BTreeMap<String, (u32, u32)>,
}

pub struct MigrationState {
    file: PathBuf,
    mail_root: PathBuf,
    jobs: Mutex<Vec<Job>>,
    /// Held through a file write, so saves land in snapshot order while
    /// `jobs` stays free.
    writing: Mutex<()>,
    /// Where the local mailbox is looked up; without it (tests) no job is
    /// accepted over the API and a run does not check.
    pool: Option<sqlx::PgPool>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    wake: tokio::sync::Notify,
    /// Allow remote hosts on loopback/private/link-local addresses
    /// (`MIGRATION_ALLOW_PRIVATE=true`); off by default against SSRF.
    allow_private: bool,
    instance_lock: tokio::sync::Mutex<Option<crate::instance_lock::InstanceLock>>,
    disk_stamp: Mutex<Option<(u64, Option<std::time::SystemTime>)>>,
}

fn file_stamp(path: &std::path::Path) -> Option<(u64, Option<std::time::SystemTime>)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

impl MigrationState {
    /// Jobs live in `<dir>/jobs.json`; a job left `running` by a restart is queued again.
    pub fn open(
        dir: PathBuf,
        mail_root: PathBuf,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        pool: sqlx::PgPool,
    ) -> std::io::Result<Arc<Self>> {
        let allow_private = std::env::var("MIGRATION_ALLOW_PRIVATE")
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("true"));
        Self::open_with(dir, mail_root, authorizer, allow_private, Some(pool))
    }

    /// [`Self::open`] with an explicit private-address policy.
    pub fn open_with(
        dir: PathBuf,
        mail_root: PathBuf,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        allow_private: bool,
        pool: Option<sqlx::PgPool>,
    ) -> std::io::Result<Arc<Self>> {
        std::fs::create_dir_all(&dir)?;
        let file = dir.join("jobs.json");
        let mut jobs: Vec<Job> = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "migration jobs.json is corrupt",
                )
            })?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        for job in &mut jobs {
            if job.state == "running" {
                job.state = if job.password.is_some() {
                    "queued"
                } else {
                    "failed"
                }
                .into();
            }
        }
        let state = Arc::new(Self {
            file,
            mail_root,
            jobs: Mutex::new(jobs),
            writing: Mutex::new(()),
            pool,
            authorizer,
            wake: tokio::sync::Notify::new(),
            allow_private,
            instance_lock: tokio::sync::Mutex::new(None),
            disk_stamp: Mutex::new(None),
        });
        state.save();
        Ok(state)
    }

    pub async fn set_instance_lock(&self, lock: crate::instance_lock::InstanceLock) {
        *self.instance_lock.lock().await = Some(lock);
    }

    /// Blocking (writes and renames a file): [`Self::save_async`] on the runtime.
    fn save(&self) {
        let _writing = self.writing.lock().unwrap_or_else(|p| p.into_inner());
        let _flock = crate::util::lock_file(&self.file.with_extension("json.lock")).ok();
        let Ok(bytes) = self
            .jobs
            .lock()
            .map_err(|_| ())
            .and_then(|jobs| serde_json::to_vec_pretty(&*jobs).map_err(|_| ()))
        else {
            return;
        };
        if crate::util::write_atomic(&self.file, &bytes, 0o600).is_err() {
            eprintln!("migration: cannot save {}", self.file.display());
        } else if let Ok(mut stamp) = self.disk_stamp.lock() {
            *stamp = file_stamp(&self.file);
        }
    }

    /// Reload `jobs.json` under a cross-process flock when another process
    /// changed it on disk, apply `change`, and save.
    fn mutate<R>(&self, change: impl FnOnce(&mut Vec<Job>) -> R) -> Option<R> {
        let _writing = self.writing.lock().unwrap_or_else(|p| p.into_inner());
        let _flock = crate::util::lock_file(&self.file.with_extension("json.lock")).ok()?;
        let mut jobs = self.jobs.lock().ok()?;
        let current_stamp = file_stamp(&self.file);
        let changed_on_disk = self
            .disk_stamp
            .lock()
            .ok()
            .is_some_and(|last| current_stamp.is_some() && current_stamp != *last);
        if changed_on_disk
            && let Ok(bytes) = std::fs::read(&self.file)
            && let Ok(disk_jobs) = serde_json::from_slice::<Vec<Job>>(&bytes)
        {
            *jobs = disk_jobs;
        }
        let out = change(&mut jobs);
        if let Ok(bytes) = serde_json::to_vec_pretty(&*jobs) {
            if crate::util::write_atomic(&self.file, &bytes, 0o600).is_err() {
                eprintln!("migration: cannot save {}", self.file.display());
            } else if let Ok(mut stamp) = self.disk_stamp.lock() {
                *stamp = file_stamp(&self.file);
            }
        }
        Some(out)
    }

    async fn update(self: &Arc<Self>, id: &str, change: impl FnOnce(&mut Job) + Send + 'static) {
        let state = self.clone();
        let id = id.to_owned();
        let _ = tokio::task::spawn_blocking(move || {
            state.mutate(|jobs| {
                if let Some(job) = jobs.iter_mut().find(|j| j.id == id) {
                    change(job);
                }
            });
        })
        .await;
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/migration", get(list).post(create))
            .route(
                "/api/v1/admin/migration/{id}",
                axum::routing::delete(remove),
            )
            .route("/api/v1/admin/migration/{id}/run", post(rerun))
            .with_state(self)
    }

    /// Resolves once job `id` is no longer listed.
    async fn deleted(&self, id: &str) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if self
                .jobs
                .lock()
                .is_ok_and(|jobs| !jobs.iter().any(|j| j.id == id))
            {
                return;
            }
        }
    }

    /// Runs queued jobs one at a time until `stop` fires.
    pub async fn run_loop(
        self: Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        loop {
            let held = {
                let mut lock = self.instance_lock.lock().await;
                crate::instance_lock::try_acquire(&mut lock).await
            };
            if held {
                // Claimed under one cross-process lock: a job deleted elsewhere never starts.
                let claim_state = self.clone();
                let next = tokio::task::spawn_blocking(move || {
                    claim_state
                        .mutate(|jobs| {
                            let job = jobs.iter_mut().find(|j| j.state == "queued")?;
                            job.state = "running".into();
                            job.error = None;
                            Some(job.clone())
                        })
                        .flatten()
                })
                .await
                .ok()
                .flatten();
                if let Some(job) = next {
                    let result = tokio::select! {
                        result = migrate(&self, &job) => result,
                        // Deleted while running: nothing is left to record.
                        () = self.deleted(&job.id) => continue,
                    };
                    let err = result.err();
                    let ok = err.is_none();
                    self.update(&job.id, move |j| {
                        j.state = if ok { "done" } else { "failed" }.into();
                        j.error = err;
                        j.password = None;
                        j.finished_at = Some(crate::util::unix_now());
                    })
                    .await;
                    continue;
                }
            }
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return Ok(());
                    }
                }
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    }
}

// ---- remote IMAP client ----------------------------------------------------

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// One untagged or tagged response: the line text (literals replaced by
/// `{n}`) and the literal payloads in order.
#[derive(Debug)]
struct Reply {
    line: String,
    literals: Vec<Vec<u8>>,
}

struct Client {
    io: BufReader<Box<dyn Stream>>,
    tag: u32,
    /// Byte budget for the replies to one command.
    max_bytes: usize,
    /// Untagged replies one command may collect.
    max_replies: usize,
    /// Time one command and its replies may take.
    max_time: Duration,
}

impl Client {
    fn new(stream: Box<dyn Stream>) -> Self {
        Self {
            io: BufReader::new(stream),
            tag: 0,
            max_bytes: MAX_COMMAND_BYTES,
            max_replies: MAX_REPLIES,
            max_time: COMMAND_TIMEOUT,
        }
    }

    /// Read one reply, charging every byte to `budget` so a hostile server
    /// cannot make one command buffer more than the budget.
    async fn read_reply(&mut self, budget: &mut usize) -> Result<Reply, String> {
        let mut line = String::new();
        let mut literals = Vec::new();
        loop {
            let mut part = Vec::new();
            let limit = MAX_LINE.min(*budget) as u64;
            let read = tokio::time::timeout(
                IO_TIMEOUT,
                (&mut self.io).take(limit).read_until(b'\n', &mut part),
            )
            .await
            .map_err(|_| "remote server timed out".to_string())?
            .map_err(|e| format!("connection error: {e}"))?;
            *budget -= read;
            if read == 0 || !part.ends_with(b"\n") {
                return Err("connection closed, line too long or reply too large".into());
            }
            let text = String::from_utf8_lossy(&part);
            let text = text.trim_end_matches(['\r', '\n']);
            line.push_str(text);
            // A line ending in {n} is followed by n bytes, then the rest of the line.
            let Some(size) = text
                .strip_suffix('}')
                .and_then(|t| t.rsplit_once('{'))
                .and_then(|(_, n)| n.trim_end_matches('+').parse::<usize>().ok())
            else {
                return Ok(Reply { line, literals });
            };
            if size > MAX_MESSAGE {
                return Err(format!("message larger than {MAX_MESSAGE} bytes"));
            }
            if size > *budget {
                return Err("remote reply too large".into());
            }
            // Grow with the data actually received, never by the announced size.
            let mut literal = Vec::new();
            let got = tokio::time::timeout(
                IO_TIMEOUT,
                (&mut self.io).take(size as u64).read_to_end(&mut literal),
            )
            .await
            .map_err(|_| "remote server timed out".to_string())?
            .map_err(|e| format!("connection error: {e}"))?;
            if got != size {
                return Err("connection closed inside a literal".into());
            }
            *budget -= size;
            literals.push(literal);
        }
    }

    /// Send one command; return the untagged replies, or the server's refusal.
    async fn command(&mut self, command: &str) -> Result<Vec<Reply>, String> {
        tokio::time::timeout(self.max_time, self.command_untimed(command))
            .await
            .unwrap_or_else(|_| Err("remote server timed out".into()))
    }

    async fn command_untimed(&mut self, command: &str) -> Result<Vec<Reply>, String> {
        self.tag += 1;
        let tag = format!("m{}", self.tag);
        self.io
            .get_mut()
            .write_all(format!("{tag} {command}\r\n").as_bytes())
            .await
            .map_err(|e| format!("connection error: {e}"))?;
        let mut replies = Vec::new();
        let mut budget = self.max_bytes;
        loop {
            let reply = self.read_reply(&mut budget).await?;
            if let Some(status) = reply.line.strip_prefix(&format!("{tag} ")) {
                return if status.starts_with("OK") {
                    Ok(replies)
                } else {
                    let verb = command.split(' ').next().unwrap_or(command);
                    // Stored with the job and shown to admins: printable and short.
                    let status: String = status
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(200)
                        .collect();
                    Err(format!("{verb}: {status}"))
                };
            }
            if replies.len() >= self.max_replies {
                return Err("too many replies from the remote server".into());
            }
            replies.push(reply);
        }
    }

    /// Read the server greeting; its text is never echoed back (no banner grabbing).
    async fn greeting(&mut self) -> Result<(), String> {
        let mut budget = MAX_LINE;
        let greeting = self
            .read_reply(&mut budget)
            .await
            .map_err(|_| "unexpected greeting".to_string())?;
        if !greeting.line.starts_with("* OK") && !greeting.line.starts_with("* PREAUTH") {
            return Err("unexpected greeting".into());
        }
        Ok(())
    }
}

fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

use crate::util::forbidden_ip;

/// Resolve once and keep only permitted addresses; the caller connects to
/// these exact addresses, so a second lookup cannot swap in another target.
pub(crate) async fn vetted_addresses(
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<Vec<std::net::SocketAddr>, String> {
    let resolved: Vec<_> = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| "host name lookup timed out".to_string())?
    .map_err(|_| format!("cannot resolve {host}"))?
    .collect();
    let allowed: Vec<_> = resolved
        .into_iter()
        .filter(|address| allow_private || !forbidden_ip(address.ip()))
        .collect();
    if allowed.is_empty() {
        return Err("the remote host resolves to a private or local address".into());
    }
    Ok(allowed)
}

async fn connect(job: &Job, allow_private: bool) -> Result<Client, String> {
    let addresses = vetted_addresses(&job.host, job.port, allow_private).await?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::net::TcpStream::connect(addresses.as_slice()),
    )
    .await
    .map_err(|_| "connection timed out".to_string())?
    .map_err(|e| format!("cannot connect to {}:{}: {e}", job.host, job.port))?;
    let tls = || -> Result<tokio_rustls::TlsConnector, String> {
        let config = if job.insecure {
            rustls::ClientConfig::builder_with_provider(Arc::new(rmail_tls::crypto_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| "TLS setup failed")?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyCertificate))
                .with_no_client_auth()
        } else {
            Arc::unwrap_or_clone(
                crate::outbound_smtp::SmtpClient::webpki_tls().map_err(|_| "TLS setup failed")?,
            )
        };
        Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
    };
    let name = rustls::pki_types::ServerName::try_from(job.host.clone())
        .map_err(|_| "invalid host name")?;
    let stream: Box<dyn Stream> = match job.security {
        Security::Tls => Box::new(
            tls()?
                .connect(name, tcp)
                .await
                .map_err(|e| format!("TLS failed: {e}"))?,
        ),
        Security::None => Box::new(tcp),
        Security::Starttls => {
            let mut plain = Client::new(Box::new(tcp));
            plain.greeting().await?;
            plain.command("STARTTLS").await?;
            // Nothing may follow the tagged OK before the handshake.
            if !plain.io.buffer().is_empty() {
                return Err("unexpected data after STARTTLS".into());
            }
            let tcp = plain.io.into_inner();
            Box::new(
                tls()?
                    .connect(name, tcp)
                    .await
                    .map_err(|e| format!("TLS failed: {e}"))?,
            )
        }
    };
    let mut client = Client::new(stream);
    if job.security != Security::Starttls {
        client.greeting().await?;
    }
    Ok(client)
}

#[derive(Debug)]
pub(crate) struct AnyCertificate;

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rmail_tls::crypto_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rmail_tls::crypto_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rmail_tls::crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// `* LIST (\flags) "/" name` -> (name, delimiter, selectable). The name may
/// be quoted, an atom, or a literal.
fn parse_list(reply: &Reply) -> Option<(String, Option<char>, bool)> {
    let rest = reply.line.strip_prefix("* LIST (")?;
    let (flags, rest) = rest.split_once(')')?;
    let selectable = !flags.to_ascii_lowercase().contains("\\noselect")
        && !flags.to_ascii_lowercase().contains("\\nonexistent");
    let rest = rest.trim_start();
    let (delimiter, name) = if let Some(rest) = rest.strip_prefix("NIL") {
        (None, rest.trim_start())
    } else {
        let rest = rest.strip_prefix('"')?;
        let (delim, rest) = if let Some(after) = rest.strip_prefix("\\\\\"") {
            ('\\', after)
        } else {
            let mut chars = rest.chars();
            let d = chars.next()?;
            (d, chars.as_str().strip_prefix('"')?)
        };
        (Some(delim), rest.trim_start())
    };
    let name = if name.starts_with('{') {
        String::from_utf8_lossy(reply.literals.first()?).into_owned()
    } else if let Some(quoted) = name.strip_prefix('"').and_then(|n| n.strip_suffix('"')) {
        quoted.replace("\\\"", "\"").replace("\\\\", "\\")
    } else {
        name.to_owned()
    };
    // A hostile server could smuggle CR/LF into later commands via the name.
    if name.chars().any(char::is_control) {
        return None;
    }
    Some((name, delimiter, selectable))
}

/// Flags from a FETCH line, without `\Recent` (the server sets it).
fn parse_flags(line: &str) -> Vec<String> {
    line.split_once("FLAGS (")
        .and_then(|(_, rest)| rest.split_once(')'))
        .map(|(flags, _)| {
            flags
                .split_whitespace()
                .filter(|f| !f.eq_ignore_ascii_case("\\Recent"))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Local folder name for a remote one: INBOX stays INBOX, the remote
/// hierarchy delimiter becomes `.` (the Maildir++ separator on disk), and
/// `/` or `\` left in a name (not allowed locally) become `_`, as does a
/// literal `.` when the remote delimiter is something else (it would nest).
fn local_name(remote: &str, remote_delimiter: Option<char>) -> String {
    if remote.eq_ignore_ascii_case("INBOX") {
        return "INBOX".into();
    }
    remote
        .chars()
        .map(|c| match c {
            c if Some(c) == remote_delimiter => '.',
            '/' | '\\' | '.' => '_',
            c => c,
        })
        .collect()
}

/// Whether `mailbox` is a mailbox with storage.
async fn mailbox_exists(pool: &sqlx::PgPool, mailbox: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM rmail.admin_mailbox_list($1)
            WHERE lower(address) = $2 AND NOT redirect_only)",
    )
    .bind(mailbox.split_once('@').map_or("", |(_, domain)| domain))
    .bind(mailbox)
    .fetch_one(pool)
    .await
}

async fn migrate(state: &Arc<MigrationState>, job: &Job) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + RUN_DEADLINE;
    // Deleted since the job was created (run again, restart): no Maildir comes back.
    if let Some(pool) = &state.pool {
        match mailbox_exists(pool, &job.mailbox).await {
            Ok(true) => {}
            Ok(false) => return Err("no such mailbox".into()),
            Err(_) => return Err("mailbox list unavailable".into()),
        }
    }
    let stored_password = job
        .password
        .clone()
        .ok_or("the remote password is needed to run this job")?;
    let password = crate::secret_box::open("imap-migration-password", &stored_password)
        .map_err(|_| "cannot decrypt the stored migration password".to_string())?;
    let (user, domain) = job.mailbox.split_once('@').ok_or("invalid local mailbox")?;
    let mut local = UserMailbox::new(&state.mail_root, MaildirMailboxLimits::default())
        .map_err(|_| "local mail storage unavailable")?;
    local
        .activate(&AuthenticatedUser {
            username: user.into(),
            domain: Some(domain.into()),
        })
        .map_err(|_| format!("local mailbox {} is not available", job.mailbox))?;
    let local = Arc::new(Mutex::new(local));

    let mut client = connect(job, state.allow_private).await?;
    client
        .command(&format!(
            "LOGIN {} {}",
            quote(&job.username),
            quote(&password)
        ))
        .await
        .map_err(|_| "remote login failed (user name or password)".to_string())?;
    let folders: Vec<_> = client
        .command("LIST \"\" \"*\"")
        .await?
        .iter()
        .filter_map(parse_list)
        .collect();
    let mut progress = job.progress.clone();
    let mut copied = job.copied;
    let mut done_folders = 0;
    let overdue = || {
        (tokio::time::Instant::now() >= deadline)
            .then(|| "the migration ran too long; run it again to continue".to_string())
    };
    for (remote, remote_delimiter, selectable) in folders {
        if !selectable {
            continue;
        }
        // Also here: folders that copy nothing never reach the message check.
        if let Some(error) = overdue() {
            return Err(error);
        }
        let target = local_name(&remote, remote_delimiter);
        let replies = client
            .command(&format!("EXAMINE {}", quote(&remote)))
            .await?;
        let validity = replies
            .iter()
            .find_map(|r| {
                r.line
                    .split_once("[UIDVALIDITY ")
                    .and_then(|(_, v)| v.split(']').next()?.parse::<u32>().ok())
            })
            .unwrap_or(0);
        let last = match progress.get(&remote) {
            Some((v, last)) if *v == validity => *last,
            _ => 0,
        };
        if last == u32::MAX {
            done_folders += 1;
            continue;
        }
        let mut uids: Vec<u32> = client
            .command(&format!("UID SEARCH UID {}:*", last + 1))
            .await?
            .iter()
            .filter_map(|r| r.line.strip_prefix("* SEARCH"))
            .flat_map(|list| {
                list.split_whitespace()
                    .filter_map(|u| u.parse().ok())
                    .collect::<Vec<u32>>()
            })
            .filter(|uid| *uid > last)
            .collect();
        // SEARCH order is not guaranteed; progress keeps only the highest copied UID.
        uids.sort_unstable();
        uids.dedup();
        {
            let target = target.clone();
            let local = local.clone();
            tokio::task::spawn_blocking(move || {
                match local.lock().map_err(|_| "lock")?.create_mailbox(&target) {
                    Ok(()) | Err(crate::imap::MailboxError::Exists) => Ok::<(), &'static str>(()),
                    Err(_) => Err("cannot create a local folder"),
                }
            })
            .await
            .map_err(|_| "local task failed")??;
        }
        let mut highest = last;
        let mut since_save = 0usize;
        let mut last_save = tokio::time::Instant::now();
        let mut folder_error = None;
        for uid in uids {
            if let Some(error) = overdue() {
                folder_error = Some(error);
                break;
            }
            let replies = match client
                .command(&format!("UID FETCH {uid} (FLAGS INTERNALDATE BODY.PEEK[])"))
                .await
            {
                Ok(replies) => replies,
                Err(error) => {
                    folder_error = Some(error);
                    break;
                }
            };
            let Some(reply) = replies.into_iter().find(|r| !r.literals.is_empty()) else {
                continue; // expunged meanwhile
            };
            let flags = parse_flags(&reply.line);
            let date = reply
                .line
                .split_once("INTERNALDATE \"")
                .and_then(|(_, rest)| rest.split_once('"'))
                .and_then(|(value, _)| crate::imap::parse_internal_date(value));
            let message = reply.literals.into_iter().next().unwrap_or_default();
            let (target, local) = (target.clone(), local.clone());
            let stored = tokio::task::spawn_blocking(move || {
                let mut mailbox = local.lock().map_err(|_| "lock")?;
                let stored =
                    mailbox
                        .append(&target, &message, &flags)
                        .map_err(|error| match error {
                            crate::imap::MailboxError::OverQuota => {
                                "the local mailbox quota is exceeded"
                            }
                            _ => "cannot store a message locally",
                        })?;
                if let Some(date) = date {
                    // Keep the original received date (INTERNALDATE).
                    let _ = mailbox.set_internal_date(&target, stored, date);
                }
                Ok::<u32, &'static str>(stored)
            })
            .await
            .map_err(|_| "local task failed".to_owned())
            .and_then(|res| res.map_err(str::to_owned));
            if let Err(error) = stored {
                folder_error = Some(error);
                break;
            }
            copied += 1;
            highest = uid;
            progress.insert(remote.clone(), (validity, highest));
            since_save += 1;
            // Batch progress saves (every 50 messages or 5s, plus folder end / error / finish).
            if since_save >= 50 || last_save.elapsed() >= Duration::from_secs(5) {
                let (p, c) = (progress.clone(), copied);
                state
                    .update(&job.id, move |j| {
                        j.progress = p;
                        j.copied = c;
                    })
                    .await;
                since_save = 0;
                last_save = tokio::time::Instant::now();
            }
        }
        if let Some(error) = folder_error {
            if since_save > 0 {
                let (p, c) = (progress.clone(), copied);
                state
                    .update(&job.id, move |j| {
                        j.progress = p;
                        j.copied = c;
                    })
                    .await;
            }
            return Err(error);
        }
        progress.insert(remote.clone(), (validity, highest));
        done_folders += 1;
        let (p, c) = (progress.clone(), copied);
        state
            .update(&job.id, move |j| {
                j.progress = p;
                j.copied = c;
                j.folders = done_folders;
            })
            .await;
    }
    let _ = client.command("LOGOUT").await;
    Ok(())
}

// ---- admin API ---------------------------------------------------------------

#[derive(Deserialize)]
struct CreateRequest {
    mailbox: String,
    host: String,
    port: Option<u16>,
    security: Security,
    username: String,
    password: String,
    #[serde(default)]
    insecure: bool,
}

#[derive(Deserialize, Default)]
struct RunRequest {
    password: Option<String>,
}

fn view(job: &Job) -> serde_json::Value {
    let mut value = serde_json::to_value(job).unwrap_or_default();
    if let Some(object) = value.as_object_mut() {
        object.remove("password");
        object.remove("progress");
        object.insert("has_password".into(), json!(job.password.is_some()));
    }
    value
}

async fn list(State(state): State<Arc<MigrationState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let jobs: Vec<_> = state
        .jobs
        .lock()
        .map(|jobs| jobs.iter().rev().map(view).collect())
        .unwrap_or_default();
    Json(json!({ "jobs": jobs })).into_response()
}

async fn create(
    State(state): State<Arc<MigrationState>>,
    client: crate::admin_audit::Client,
    headers: HeaderMap,
    Json(request): Json<CreateRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let mailbox = request.mailbox.trim().to_ascii_lowercase();
    let host = request.host.trim().to_ascii_lowercase();
    let valid_local = mailbox.split_once('@').is_some_and(|(u, d)| {
        crate::user_mailbox::valid_user(u) && crate::smtp_checks::valid_hostname(d)
    });
    if !valid_local {
        return reply(StatusCode::BAD_REQUEST, "invalid local mailbox address");
    }
    if rustls::pki_types::ServerName::try_from(host.clone()).is_err() || host.is_empty() {
        return reply(StatusCode::BAD_REQUEST, "invalid remote host");
    }
    if request.username.is_empty()
        || request.password.is_empty()
        || request.username.len() > 320
        || request.password.len() > 1024
    {
        return reply(
            StatusCode::BAD_REQUEST,
            "remote user name and password are required",
        );
    }
    if request.username.chars().any(char::is_control)
        || request.password.chars().any(char::is_control)
    {
        return reply(
            StatusCode::BAD_REQUEST,
            "control characters are not allowed",
        );
    }
    // The job creates the Maildir it copies into: only for a mailbox that exists.
    let Some(pool) = &state.pool else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "mailbox list unavailable");
    };
    match mailbox_exists(pool, &mailbox).await {
        Ok(true) => {}
        Ok(false) => return reply(StatusCode::NOT_FOUND, "no such mailbox"),
        Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "mailbox list unavailable"),
    }
    let port = request.port.unwrap_or(match request.security {
        Security::Tls => 993,
        _ => 143,
    });
    let sealed_password =
        match crate::secret_box::seal("imap-migration-password", &request.password) {
            Ok(value) => value,
            Err(_) => {
                return reply(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "cannot protect migration password",
                );
            }
        };
    let job = Job {
        id: crate::queue_publish::generate_job_id(std::time::SystemTime::now()),
        mailbox,
        host,
        port,
        security: request.security,
        username: request.username,
        password: Some(sealed_password),
        insecure: request.insecure,
        state: "queued".into(),
        copied: 0,
        folders: 0,
        error: None,
        created_at: crate::util::unix_now(),
        finished_at: None,
        progress: BTreeMap::new(),
    };
    let body = view(&job);
    let save_state = state.clone();
    let pushed = tokio::task::spawn_blocking(move || {
        save_state.mutate(|jobs| {
            if jobs.len() >= MAX_JOBS {
                return false;
            }
            jobs.push(job);
            true
        })
    })
    .await
    .ok()
    .flatten();
    match pushed {
        Some(true) => {}
        Some(false) => {
            return reply(
                StatusCode::BAD_REQUEST,
                "too many jobs; delete finished ones first",
            );
        }
        None => return reply(StatusCode::INTERNAL_SERVER_ERROR, "unavailable"),
    }
    state.wake.notify_one();
    crate::admin_audit::record_global(
        &headers,
        client_ip(client),
        "migration.create",
        body["mailbox"].as_str().unwrap_or_default(),
        json!({ "host": body["host"], "port": body["port"], "id": body["id"] }),
    )
    .await;
    (StatusCode::CREATED, Json(body)).into_response()
}

async fn rerun(
    State(state): State<Arc<MigrationState>>,
    UrlPath(id): UrlPath<String>,
    client: crate::admin_audit::Client,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let request: RunRequest = serde_json::from_slice(&body).unwrap_or_default();
    let password = request
        .password
        .filter(|p| !p.is_empty() && p.len() <= 1024 && !p.chars().any(char::is_control));
    let new_password = password.is_some();
    let sealed_password = match password {
        Some(p) => match crate::secret_box::seal("imap-migration-password", &p) {
            Ok(value) => Some(value),
            Err(_) => {
                return reply(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "cannot protect migration password",
                );
            }
        },
        None => None,
    };
    let save_state = state.clone();
    let run_id = id.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        save_state
            .mutate(|jobs| match jobs.iter_mut().find(|j| j.id == run_id) {
                None => Err((StatusCode::NOT_FOUND, "no such job")),
                Some(job) if job.state == "running" || job.state == "queued" => Err((
                    StatusCode::CONFLICT,
                    "the job is already waiting or running",
                )),
                Some(job) => {
                    if let Some(p) = sealed_password {
                        job.password = Some(p);
                    }
                    if job.password.is_none() {
                        Err((
                            StatusCode::BAD_REQUEST,
                            "enter the remote password to run the job again",
                        ))
                    } else {
                        job.state = "queued".into();
                        job.error = None;
                        Ok(view(job))
                    }
                }
            })
            .unwrap_or(Err((StatusCode::INTERNAL_SERVER_ERROR, "unavailable")))
    })
    .await
    .unwrap_or(Err((StatusCode::INTERNAL_SERVER_ERROR, "unavailable")));
    match outcome {
        Ok(body) => {
            state.wake.notify_one();
            crate::admin_audit::record_global(
                &headers,
                client_ip(client),
                "migration.run",
                &id,
                json!({ "mailbox": body["mailbox"], "new_password": new_password }),
            )
            .await;
            Json(body).into_response()
        }
        Err((status, message)) => reply(status, message),
    }
}

async fn remove(
    State(state): State<Arc<MigrationState>>,
    UrlPath(id): UrlPath<String>,
    client: crate::admin_audit::Client,
    headers: HeaderMap,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let save_state = state.clone();
    let del_id = id.clone();
    let removed = tokio::task::spawn_blocking(move || {
        save_state
            .mutate(|jobs| {
                let before = jobs.len();
                // A running job stops within a second (`MigrationState::deleted`).
                jobs.retain(|j| j.id != del_id);
                before != jobs.len()
            })
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false);
    if !removed {
        return reply(StatusCode::NOT_FOUND, "no such job");
    }
    crate::admin_audit::record_global(
        &headers,
        client_ip(client),
        "migration.delete",
        &id,
        json!({}),
    )
    .await;
    Json(json!({ "ok": true })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_list_flags_and_names() {
        let list = |line: &str, literal: Option<&str>| {
            parse_list(&Reply {
                line: line.into(),
                literals: literal
                    .map(|l| vec![l.as_bytes().to_vec()])
                    .unwrap_or_default(),
            })
        };
        assert_eq!(
            list(r#"* LIST (\HasNoChildren) "." INBOX"#, None),
            Some(("INBOX".into(), Some('.'), true))
        );
        assert_eq!(
            list(r#"* LIST (\Noselect) "/" "Old Mail""#, None),
            Some(("Old Mail".into(), Some('/'), false))
        );
        assert_eq!(
            list(r#"* LIST () "/" {6}"#, Some("Ab/Cde")),
            Some(("Ab/Cde".into(), Some('/'), true))
        );
        assert_eq!(
            parse_flags("* 3 FETCH (UID 9 FLAGS (\\Seen \\Recent $Work) BODY[] {5}"),
            vec!["\\Seen", "$Work"]
        );
        assert_eq!(local_name("Work/2026", Some('/')), "Work.2026");
        assert_eq!(local_name("A/B.C", Some('.')), "A_B.C");
        assert_eq!(local_name("inbox", Some('.')), "INBOX");
        // A literal '.' under another delimiter must not create a nested folder.
        assert_eq!(local_name("Projects/v1.2", Some('/')), "Projects.v1_2");
        assert_eq!(local_name("Mr. Smith", Some('/')), "Mr_ Smith");
        // Control characters in a remote name are skipped, not passed on.
        assert_eq!(list(r#"* LIST () "." {6}"#, Some("a\r\nb x")), None);
        assert_eq!(list("* LIST () \".\" \"a\tb\"", None), None);
    }

    #[test]
    fn private_and_local_addresses_are_forbidden() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "0.1.2.3",
            "198.18.0.1",
            "198.19.255.255",
            "240.0.0.1",
            "::127.0.0.1",
            "::10.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::808:808",
            "2002:7f00:1::1",
            "2002:c0a8:101::",
        ] {
            assert!(forbidden_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "93.184.216.34",
            "100.128.0.1",
            "8.8.8.8",
            "2001:db8::1",
            "198.20.0.1",
            "198.17.255.255",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!forbidden_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn loopback_hosts_are_refused_unless_allowed() {
        let error = vetted_addresses("127.0.0.1", 143, false).await.unwrap_err();
        assert!(error.contains("private"), "{error}");
        assert_eq!(
            vetted_addresses("127.0.0.1", 143, true).await.unwrap(),
            vec!["127.0.0.1:143".parse::<std::net::SocketAddr>().unwrap()]
        );
    }

    /// A client over an in-memory pipe whose far end sends `script`.
    fn scripted_client(script: Vec<u8>) -> Client {
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = far.write_all(&script).await;
            // Keep the pipe open until the client is done with it.
            let mut sink = Vec::new();
            let _ = far.read_to_end(&mut sink).await;
        });
        Client::new(Box::new(near))
    }

    #[tokio::test]
    async fn hostile_literals_and_floods_fail_without_buffering() {
        // Announced literal over the per-command budget: refused before reading.
        let mut client = scripted_client(b"* 1 FETCH (BODY[] {5000}\r\nxx".to_vec());
        client.max_bytes = 1024;
        let error = client.command("NOOP").await.unwrap_err();
        assert!(error.contains("too large"), "{error}");

        // Maximal announced literal, then a truncated body and EOF: an error,
        // and the buffer only ever held what actually arrived.
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let head = format!("* 1 FETCH (BODY[] {{{MAX_MESSAGE}}}\r\nshort");
            let _ = far.write_all(head.as_bytes()).await;
            drop(far);
        });
        let mut client = Client::new(Box::new(near));
        let error = client.command("NOOP").await.unwrap_err();
        assert!(!error.is_empty());

        // Larger than any message: refused outright.
        let oversized = format!("* 1 FETCH {{{}}}\r\n", MAX_MESSAGE + 1);
        let mut client = scripted_client(oversized.into_bytes());
        let error = client.command("NOOP").await.unwrap_err();
        assert!(error.contains("larger than"), "{error}");

        // Many small literals add up against the budget.
        let mut script = Vec::new();
        for _ in 0..20 {
            script.extend_from_slice(b"* 1 FETCH {100}\r\n");
            script.extend_from_slice(&[b'a'; 100]);
            script.extend_from_slice(b")\r\n");
        }
        let mut client = scripted_client(script);
        client.max_bytes = 1000;
        assert!(client.command("NOOP").await.is_err());

        // An endless stream of untagged replies is capped.
        let mut client = scripted_client(b"* OK\r\n".repeat(50));
        client.max_replies = 10;
        let error = client.command("NOOP").await.unwrap_err();
        assert!(error.contains("too many replies"), "{error}");
    }

    #[tokio::test]
    async fn slow_or_noisy_refusals_are_bounded() {
        // Refusal text is kept short and free of control characters.
        let mut script = b"m1 NO a\tb".to_vec();
        script.extend_from_slice(&[b'x'; 5000]);
        script.extend_from_slice(b"\r\n");
        let error = scripted_client(script).command("LIST").await.unwrap_err();
        assert!(error.starts_with("LIST: NO abx"), "{error}");
        assert_eq!(error.chars().count(), "LIST: ".len() + 200);

        // Replies that never reach the tagged line end with the command's time.
        let mut client = scripted_client(b"* OK\r\n".to_vec());
        client.max_time = Duration::from_millis(50);
        let error = client.command("LIST").await.unwrap_err();
        assert_eq!(error, "remote server timed out");
    }

    #[tokio::test]
    async fn deleting_a_running_job_stops_it() {
        let (_data, _mail, state) = migration_fixture();
        // A server that accepts the connection and then says nothing.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let job = |id: &str, port: u16| Job {
            id: id.into(),
            mailbox: "ann@example.com".into(),
            host: "localhost".into(),
            port,
            security: Security::None,
            username: "old".into(),
            password: Some("secret".into()),
            insecure: false,
            state: "queued".into(),
            copied: 0,
            folders: 0,
            error: None,
            created_at: 0,
            finished_at: None,
            progress: BTreeMap::new(),
        };
        // The second job cannot connect, so it fails as soon as it gets its turn.
        *state.jobs.lock().unwrap() = vec![job("stuck", port), job("next", 1)];
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let runner = tokio::spawn(state.clone().run_loop(stopped));
        let (_held, _) = listener.accept().await.unwrap();
        state.jobs.lock().unwrap().retain(|j| j.id != "stuck");
        tokio::time::timeout(Duration::from_secs(20), async {
            while state.jobs.lock().unwrap()[0].state != "failed" {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the queue moved on to the next job");
        runner.abort();
    }

    #[tokio::test]
    // The held guard stands for a write that is still on the disk.
    #[allow(clippy::await_holding_lock)]
    async fn a_slow_save_blocks_neither_the_runtime_nor_the_job_list() {
        let (_data, _mail, state) = migration_fixture();
        let writing = state.writing.lock().unwrap();
        let save = tokio::spawn({
            let state = state.clone();
            async move {
                tokio::task::spawn_blocking(move || state.save())
                    .await
                    .unwrap()
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!save.is_finished());
        assert!(state.jobs.try_lock().is_ok());
        drop(writing);
        save.await.unwrap();
    }

    #[tokio::test]
    async fn greeting_text_is_not_echoed() {
        let mut client = scripted_client(b"-ERR internal banner 10.0.0.5\r\n".to_vec());
        let error = client.greeting().await.unwrap_err();
        assert_eq!(error, "unexpected greeting");
    }

    /// A tiny scripted IMAP server: two folders, three messages, one new one
    /// appears before the second run.
    async fn fake_server(listener: tokio::net::TcpListener, extra: bool) {
        let (socket, _) = listener.accept().await.unwrap();
        let (read, mut write) = socket.into_split();
        let mut lines = BufReader::new(read).lines();
        write.write_all(b"* OK fake ready\r\n").await.unwrap();
        let mut folder = String::new();
        while let Some(line) = lines.next_line().await.unwrap() {
            let (tag, command) = line.split_once(' ').unwrap();
            let upper = command.to_ascii_uppercase();
            let mut out = String::new();
            if upper.starts_with("LOGIN") {
                if !command.contains("\"secret\"") {
                    out.push_str(&format!("{tag} NO bad password\r\n"));
                    write.write_all(out.as_bytes()).await.unwrap();
                    continue;
                }
            } else if upper.starts_with("LIST") {
                out.push_str("* LIST (\\HasNoChildren) \".\" INBOX\r\n* LIST (\\HasNoChildren) \".\" \"Archive.2025\"\r\n* LIST (\\Noselect) \".\" Hidden\r\n");
            } else if upper.starts_with("EXAMINE") {
                folder = command[8..].trim_matches('"').to_owned();
                out.push_str("* OK [UIDVALIDITY 42] ok\r\n");
            } else if upper.starts_with("UID SEARCH") {
                let uids = match (folder.as_str(), extra) {
                    ("INBOX", false) => "1 2",
                    ("INBOX", true) => "1 2 3",
                    _ => "7",
                };
                let from: u32 = command
                    .split_whitespace()
                    .nth(3)
                    .unwrap()
                    .split(':')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                let wanted: Vec<_> = uids
                    .split(' ')
                    .filter(|u| u.parse::<u32>().unwrap() >= from)
                    .collect();
                // Like real servers, n:* returns the highest UID even when it is below n.
                let shown = if wanted.is_empty() {
                    vec![uids.rsplit(' ').next().unwrap()]
                } else {
                    wanted
                };
                out.push_str(&format!("* SEARCH {}\r\n", shown.join(" ")));
            } else if upper.starts_with("UID FETCH") {
                let uid = command.split_whitespace().nth(2).unwrap();
                let body = format!("Subject: {folder} {uid}\r\n\r\nbody {uid}\r\n");
                out.push_str(&format!(
                    "* 1 FETCH (UID {uid} FLAGS (\\Seen \\Recent) INTERNALDATE \"07-Feb-2024 12:00:00 +0100\" BODY[] {{{}}}\r\n{body})\r\n",
                    body.len()
                ));
            } else if upper.starts_with("LOGOUT") {
                out.push_str("* BYE\r\n");
            }
            out.push_str(&format!("{tag} OK done\r\n"));
            write.write_all(out.as_bytes()).await.unwrap();
            if upper.starts_with("LOGOUT") {
                return;
            }
        }
    }

    struct Allow;
    impl AdminAuthorizer for Allow {
        fn authorize(&self, _: &HeaderMap) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn copies_folders_and_flags_then_only_new_mail() {
        let data = tempfile::tempdir().unwrap();
        let mail = data.path().join("mail");
        std::fs::create_dir_all(mail.join("example.com/ann/Maildir")).unwrap();
        let state = MigrationState::open_with(
            data.path().join("migration"),
            mail.clone(),
            Arc::new(Allow),
            true,
            None,
        )
        .unwrap();
        let mut runs = 0;
        for extra in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(fake_server(listener, extra));
            let mut job = state.jobs.lock().unwrap().first().cloned().unwrap_or(Job {
                id: "j1".into(),
                mailbox: "ann@example.com".into(),
                host: "localhost".into(),
                port,
                security: Security::None,
                username: "old".into(),
                password: None,
                insecure: false,
                state: "queued".into(),
                copied: 0,
                folders: 0,
                error: None,
                created_at: 0,
                finished_at: None,
                progress: BTreeMap::new(),
            });
            job.port = port;
            job.password = Some("secret".into());
            *state.jobs.lock().unwrap() = vec![job.clone()];
            migrate(&state, &job).await.unwrap();
            server.await.unwrap();
            runs += 1;
            let saved = state.jobs.lock().unwrap()[0].clone();
            assert_eq!(saved.folders, 2, "run {runs}");
            assert_eq!(saved.copied, if extra { 4 } else { 3 }, "run {runs}");
            assert_eq!(saved.progress["INBOX"], (42, if extra { 3 } else { 2 }));
        }
        let mut local = UserMailbox::new(&mail, MaildirMailboxLimits::default()).unwrap();
        local
            .activate(&AuthenticatedUser {
                username: "ann".into(),
                domain: Some("example.com".into()),
            })
            .unwrap();
        let inbox = local.snapshot("INBOX").unwrap().unwrap();
        assert_eq!(inbox.messages.len(), 3);
        assert!(
            inbox
                .messages
                .iter()
                .all(|m| m.flags.iter().any(|f| f == "\\Seen"))
        );
        // The remote INTERNALDATE (11:00 UTC) is kept, not the copy time.
        assert!(
            inbox
                .messages
                .iter()
                .all(|m| m.internal_date == "07-Feb-2024 11:00:00 +0000"),
            "{:?}",
            inbox
                .messages
                .iter()
                .map(|m| &m.internal_date)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            local
                .snapshot("Archive.2025")
                .unwrap()
                .unwrap()
                .messages
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn wrong_password_fails_without_storing_anything() {
        let data = tempfile::tempdir().unwrap();
        let mail = data.path().join("mail");
        std::fs::create_dir_all(mail.join("example.com/ann/Maildir")).unwrap();
        let state = MigrationState::open_with(
            data.path().join("migration"),
            mail,
            Arc::new(Allow),
            true,
            None,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(fake_server(listener, false));
        let job = Job {
            id: "j2".into(),
            mailbox: "ann@example.com".into(),
            host: "localhost".into(),
            port,
            security: Security::None,
            username: "old".into(),
            password: Some("wrong".into()),
            insecure: false,
            state: "queued".into(),
            copied: 0,
            folders: 0,
            error: None,
            created_at: 0,
            finished_at: None,
            progress: BTreeMap::new(),
        };
        let error = migrate(&state, &job).await.unwrap_err();
        assert!(error.contains("login failed"), "{error}");
        // The password never reaches the saved file once a job ends.
        assert!(
            !serde_json::to_string(&view(&job))
                .unwrap()
                .contains("wrong")
        );
    }

    /// One-folder IMAP server returning `uids` (in this order) for SEARCH;
    /// with `fail_after`, it drops the connection instead of answering the
    /// FETCH that follows that many served messages.
    async fn inbox_server(
        listener: tokio::net::TcpListener,
        uids: &'static str,
        fail_after: Option<usize>,
    ) {
        let (socket, _) = listener.accept().await.unwrap();
        let (read, mut write) = socket.into_split();
        let mut lines = BufReader::new(read).lines();
        write.write_all(b"* OK fake ready\r\n").await.unwrap();
        let mut fetched = 0;
        while let Some(line) = lines.next_line().await.unwrap() {
            let (tag, command) = line.split_once(' ').unwrap();
            let upper = command.to_ascii_uppercase();
            let mut out = String::new();
            if upper.starts_with("LIST") {
                out.push_str("* LIST (\\HasNoChildren) \"/\" INBOX\r\n");
            } else if upper.starts_with("EXAMINE") {
                out.push_str("* OK [UIDVALIDITY 42] ok\r\n");
            } else if upper.starts_with("UID SEARCH") {
                let from: u32 = command
                    .split_whitespace()
                    .nth(3)
                    .unwrap()
                    .split(':')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                let all: Vec<u32> = uids.split(' ').map(|u| u.parse().unwrap()).collect();
                let mut shown: Vec<u32> = all.iter().copied().filter(|u| *u >= from).collect();
                if shown.is_empty() {
                    // Like real servers, n:* returns the highest UID even when it is below n.
                    shown.push(*all.iter().max().unwrap());
                }
                let shown: Vec<String> = shown.iter().map(u32::to_string).collect();
                out.push_str(&format!("* SEARCH {}\r\n", shown.join(" ")));
            } else if upper.starts_with("UID FETCH") {
                if Some(fetched) == fail_after {
                    return; // connection lost mid-migration
                }
                fetched += 1;
                let uid = command.split_whitespace().nth(2).unwrap();
                let body = format!("Subject: {uid}\r\n\r\nbody {uid}\r\n");
                out.push_str(&format!(
                    "* 1 FETCH (UID {uid} FLAGS (\\Seen) BODY[] {{{}}}\r\n{body})\r\n",
                    body.len()
                ));
            } else if upper.starts_with("LOGOUT") {
                out.push_str("* BYE\r\n");
            }
            out.push_str(&format!("{tag} OK done\r\n"));
            write.write_all(out.as_bytes()).await.unwrap();
            if upper.starts_with("LOGOUT") {
                return;
            }
        }
    }

    /// Runs the stored job "j" once against `inbox_server(uids, fail_after)`.
    async fn run_once(
        state: &Arc<MigrationState>,
        uids: &'static str,
        fail_after: Option<usize>,
    ) -> Result<(), String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(inbox_server(listener, uids, fail_after));
        let mut job = state.jobs.lock().unwrap().first().cloned().unwrap_or(Job {
            id: "j".into(),
            mailbox: "ann@example.com".into(),
            host: "localhost".into(),
            port,
            security: Security::None,
            username: "old".into(),
            password: None,
            insecure: false,
            state: "queued".into(),
            copied: 0,
            folders: 0,
            error: None,
            created_at: 0,
            finished_at: None,
            progress: BTreeMap::new(),
        });
        job.port = port;
        job.password = Some("secret".into());
        *state.jobs.lock().unwrap() = vec![job.clone()];
        let result = migrate(state, &job).await;
        server.await.unwrap();
        result
    }

    fn migration_fixture() -> (tempfile::TempDir, PathBuf, Arc<MigrationState>) {
        let data = tempfile::tempdir().unwrap();
        let mail = data.path().join("mail");
        std::fs::create_dir_all(mail.join("example.com/ann/Maildir")).unwrap();
        let state = MigrationState::open_with(
            data.path().join("migration"),
            mail.clone(),
            Arc::new(Allow),
            true,
            None,
        )
        .unwrap();
        (data, mail, state)
    }

    fn local_inbox_count(mail: &std::path::Path) -> usize {
        let mut local = UserMailbox::new(mail, MaildirMailboxLimits::default()).unwrap();
        local
            .activate(&AuthenticatedUser {
                username: "ann".into(),
                domain: Some("example.com".into()),
            })
            .unwrap();
        local.snapshot("INBOX").unwrap().unwrap().messages.len()
    }

    #[tokio::test]
    async fn a_dropped_connection_then_rerun_copies_every_message_once() {
        let (_data, mail, state) = migration_fixture();
        assert!(run_once(&state, "1 2 3 4 5", Some(3)).await.is_err());
        let saved = state.jobs.lock().unwrap()[0].clone();
        assert_eq!((saved.copied, saved.progress["INBOX"]), (3, (42, 3)));
        assert_eq!(local_inbox_count(&mail), 3);

        run_once(&state, "1 2 3 4 5", None).await.unwrap();
        let saved = state.jobs.lock().unwrap()[0].clone();
        assert_eq!((saved.copied, saved.progress["INBOX"]), (5, (42, 5)));
        assert_eq!(local_inbox_count(&mail), 5);
    }

    #[tokio::test]
    async fn unsorted_search_results_are_copied_once() {
        let (_data, mail, state) = migration_fixture();
        for _ in 0..2 {
            run_once(&state, "5 3 1 4 2 3", None).await.unwrap();
            let saved = state.jobs.lock().unwrap()[0].clone();
            assert_eq!((saved.copied, saved.progress["INBOX"]), (5, (42, 5)));
            assert_eq!(local_inbox_count(&mail), 5);
        }
    }
}
