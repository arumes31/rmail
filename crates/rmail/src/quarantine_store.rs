//! Quarantine for inbound spam held instead of delivered.
//!
//! Held messages reuse the durable queue job format in their own spool
//! (`/data/quarantine/held`): sender, recipients and payload are written
//! atomically, so a release can hand the message (or one recipient's share)
//! back to the delivery queue. Entries expire after the retention period.
//!
//! ```text
//! GET    /api/v1/admin/quarantine[?recipient=&sender=&reason=&min_score=&max_score=&since=&until=]
//!                                                     newest first
//! GET    /api/v1/admin/quarantine/{id}                + why held, text preview
//! POST   /api/v1/admin/quarantine/{id}/release[?recipient=]
//! POST   /api/v1/admin/quarantine/bulk  {"action":"release"|"delete"|"release_allow","ids":[..]}
//! DELETE /api/v1/admin/quarantine/{id}[?recipient=]
//! ```

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::admin_audit::{Client, client_ip, record_global};
use crate::admin_auth::AdminAuthorizer;
use crate::admin_scope::{address_allowed, domain_scope, outside};
use crate::alias_forward::AliasForwarder;
use crate::queue_spool::{QueueJob, QueuePolicy, QueueSpool, RecipientState};

/// Header line in front of mail a mail rule held (admin policy). The mail
/// paths strip inbound `X-Rmail-*` fields, so a sender cannot forge it.
pub const POLICY_HOLD: &str = "X-Rmail-Hold: policy\r\n";
/// Header line in front of mail the spam filter held: the positive
/// provenance a digest release link needs (imported and older entries lack it).
pub const SPAM_HOLD: &str = "X-Rmail-Hold: spam\r\n";

/// Held messages are kept for 30 days unless released or deleted.
pub const RETENTION_SECS: u64 = 30 * 24 * 60 * 60;
/// Cap on held quarantine entries and total disk bytes (DocDR-A).
pub const MAX_HELD_ITEMS: usize = 10_000;
pub const MAX_HELD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
// Small under test so the newest-first bound can be exercised quickly.
const MAX_LIST: usize = if cfg!(test) { 20 } else { 10_000 };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineError {
    NotFound,
    Invalid,
    /// Not this caller's to release (a policy or phishing hold).
    Forbidden,
    Unavailable,
    /// Released (queued for delivery), but the held copy could not be
    /// updated; it may show up again until it expires.
    Published,
}

/// What an admin or user sees: never the full message.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HeldMessage {
    pub id: String,
    pub sender: String,
    pub recipients: Vec<String>,
    pub subject: String,
    pub score: Option<f64>,
    /// `phishing` (our classifier's verdict), else `policy` (a mail rule
    /// held it), else `score` when rspamd scored it, else `other` (an
    /// imported entry).
    pub reason: String,
    pub held_at: u64,
    pub expires_at: u64,
    /// The spam filter held it ([`SPAM_HOLD`]) and nothing else did: only
    /// such `score` entries may be released from a digest link.
    #[serde(skip)]
    pub spam_hold: bool,
}

/// A held message with its envelope; `sender` is `None` for a bounce.
pub struct HeldMail {
    pub sender: Option<String>,
    pub recipients: Vec<String>,
    pub message: Vec<u8>,
}

pub struct QuarantineStore {
    spool: QueueSpool,
    queue: Arc<dyn AliasForwarder + Send + Sync>,
    policy: QueuePolicy,
    /// Release/delete read, change and rewrite one job; serialize them.
    lock: Mutex<()>,
    learner: std::sync::OnceLock<crate::spam_learn::Learner>,
}

impl QuarantineStore {
    pub fn open(
        root: &Path,
        queue: Arc<dyn AliasForwarder + Send + Sync>,
    ) -> Result<Self, QuarantineError> {
        let spool =
            QueueSpool::create(root.join("held")).map_err(|_| QuarantineError::Unavailable)?;
        Ok(Self {
            spool,
            queue,
            policy: QueuePolicy {
                expiry_secs: RETENTION_SECS,
                ..QueuePolicy::default()
            },
            lock: Mutex::new(()),
            learner: std::sync::OnceLock::new(),
        })
    }

    pub fn hold(
        &self,
        sender: Option<&str>,
        recipients: &[String],
        message: &[u8],
    ) -> Result<String, QuarantineError> {
        self.hold_with_limits(sender, recipients, message, MAX_HELD_ITEMS, MAX_HELD_BYTES)
    }

    fn hold_with_limits(
        &self,
        sender: Option<&str>,
        recipients: &[String],
        message: &[u8],
        max_items: usize,
        max_bytes: u64,
    ) -> Result<String, QuarantineError> {
        let recipients = recipients
            .iter()
            .map(|r| RecipientState::new(r.as_str()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| QuarantineError::Invalid)?;
        let _guard = self.lock_all()?;
        let now = crate::util::unix_now();
        let (mut items, mut bytes) = self.spool_usage()?;
        let incoming = message.len() as u64;
        if items >= max_items || bytes.saturating_add(incoming) > max_bytes {
            let _ = self.expire_locked(now);
            (items, bytes) = self.spool_usage()?;
            if items >= max_items || bytes.saturating_add(incoming) > max_bytes {
                return Err(QuarantineError::Unavailable);
            }
        }
        let id = crate::queue_publish::generate_job_id(SystemTime::now());
        let job = QueueJob::new(
            &id,
            sender.filter(|s| !s.is_empty()).unwrap_or("<>"),
            recipients,
            message.to_vec(),
            now,
            self.policy,
        )
        .map_err(|_| QuarantineError::Invalid)?;
        self.spool
            .publish(&job)
            .map_err(|_| QuarantineError::Unavailable)?;
        Ok(id)
    }

    fn lock_all(&self) -> Result<(std::sync::MutexGuard<'_, ()>, std::fs::File), QuarantineError> {
        let guard = self.lock.lock().map_err(|_| QuarantineError::Unavailable)?;
        let file = crate::util::lock_file(&self.spool.root().join(".quarantine.lock"))
            .map_err(|_| QuarantineError::Unavailable)?;
        Ok((guard, file))
    }

    fn spool_usage(&self) -> Result<(usize, u64), QuarantineError> {
        let mut items = 0usize;
        let mut bytes = 0u64;
        let entries = std::fs::read_dir(self.spool.root().join("jobs"))
            .map_err(|_| QuarantineError::Unavailable)?;
        for entry in entries {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            if name.to_str().is_none_or(|n| !n.ends_with(".job")) {
                continue;
            }
            if let Ok(meta) = entry.metadata()
                && meta.is_file()
            {
                items = items.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
            }
        }
        Ok((items, bytes))
    }

    /// Newest first, at most `MAX_LIST`; `recipient` limits to messages held
    /// for that address.
    pub fn list(&self, recipient: Option<&str>) -> Result<Vec<HeldMessage>, QuarantineError> {
        self.list_matching(recipient, |_| true)
    }

    /// [`Self::list`] of the entries `keep` accepts, filtered before the bound.
    pub fn list_matching(
        &self,
        recipient: Option<&str>,
        keep: impl Fn(&HeldMessage) -> bool,
    ) -> Result<Vec<HeldMessage>, QuarantineError> {
        let newest_first = |a: &HeldMessage, b: &HeldMessage| {
            b.held_at.cmp(&a.held_at).then_with(|| b.id.cmp(&a.id))
        };
        // Summarise each job's head while scanning and keep no job, so
        // payloads are never read whole; sort before the bound so the newest
        // entries win, not the lowest ids.
        let held = std::cell::RefCell::new(Vec::new());
        self.spool
            .list_heads(MAX_LIST, |job| {
                let entry = summary(job);
                if recipient.is_none_or(|wanted| holds_for(job, wanted)) && keep(&entry) {
                    let mut held = held.borrow_mut();
                    held.push(entry);
                    if held.len() >= 2 * MAX_LIST {
                        held.sort_by(newest_first);
                        held.truncate(MAX_LIST);
                    }
                }
                false
            })
            .map_err(|_| QuarantineError::Unavailable)?;
        let mut held = held.into_inner();
        held.sort_by(newest_first);
        held.truncate(MAX_LIST);
        Ok(held)
    }

    pub fn get(&self, id: &str) -> Result<HeldMessage, QuarantineError> {
        self.load(id).map(|job| summary(&job))
    }

    /// Deliver to all recipients, or only `recipient`; the delivered share
    /// leaves the quarantine. A person's release trains it as ham.
    pub fn release(&self, id: &str, recipient: Option<&str>) -> Result<(), QuarantineError> {
        // An administrator's release: not counted against an account's cap.
        let learn = self.learner.get().map(|learner| (learner, ""));
        self.take(id, recipient, Some(b""), learn)
    }

    /// [`Self::release`] by the recipient `address` themself: the ham
    /// training counts toward their daily learning cap.
    pub fn release_own(&self, id: &str, address: &str) -> Result<(), QuarantineError> {
        let learn = self.learner.get().map(|learner| (learner, address));
        self.take(id, Some(address), Some(b""), learn)
    }

    /// Deliver to every recipient with `prefix` (header lines) in front.
    pub fn release_prefixed(&self, id: &str, prefix: &[u8]) -> Result<(), QuarantineError> {
        self.take(id, None, Some(prefix), None)
    }

    pub fn delete(&self, id: &str, recipient: Option<&str>) -> Result<(), QuarantineError> {
        self.take(id, recipient, None, None)
    }

    /// rspamd training for [`Self::release`]; set once at startup.
    pub fn set_learner(&self, learner: Option<crate::spam_learn::Learner>) {
        if let Some(learner) = learner {
            let _ = self.learner.set(learner);
        }
    }

    /// The full held message with its envelope.
    pub fn message(&self, id: &str) -> Result<HeldMail, QuarantineError> {
        let job = self.load(id)?;
        Ok(HeldMail {
            sender: Some(job.sender.clone()).filter(|s| s != "<>"),
            recipients: job.recipients.iter().map(|r| r.address.clone()).collect(),
            message: job.payload,
        })
    }

    /// Remove expired entries; returns how many were dropped.
    pub fn expire(&self, at: u64) -> Result<usize, QuarantineError> {
        let _guard = self.lock_all()?;
        self.expire_locked(at)
    }

    fn expire_locked(&self, at: u64) -> Result<usize, QuarantineError> {
        let listing = self
            .spool
            .list_heads(MAX_LIST, |job| job.expires_at <= at)
            .map_err(|_| QuarantineError::Unavailable)?;
        for (_, job) in &listing.jobs {
            self.spool
                .remove(&job.id)
                .map_err(|_| QuarantineError::Unavailable)?;
        }
        Ok(listing.jobs.len())
    }

    fn load(&self, id: &str) -> Result<QueueJob, QuarantineError> {
        if !self.spool.contains(id) {
            return Err(QuarantineError::NotFound);
        }
        self.spool.load(id).map_err(|_| QuarantineError::NotFound)
    }

    /// `deliver`: `Some(prefix)` publishes `prefix` + message, `None` drops
    /// it; a delivered message is offered to `learn` as ham, counted for
    /// its account (empty: not counted).
    fn take(
        &self,
        id: &str,
        recipient: Option<&str>,
        deliver: Option<&[u8]>,
        learn: Option<(&crate::spam_learn::Learner, &str)>,
    ) -> Result<(), QuarantineError> {
        let _guard = self.lock_all()?;
        let mut job = self.load(id)?;
        let (taken, kept): (Vec<RecipientState>, Vec<RecipientState>) = job
            .recipients
            .drain(..)
            .partition(|r| recipient.is_none_or(|wanted| r.address.eq_ignore_ascii_case(wanted)));
        if taken.is_empty() {
            return Err(QuarantineError::NotFound);
        }
        if let Some(prefix) = deliver {
            let targets: Vec<String> = taken.iter().map(|r| r.address.clone()).collect();
            let sender = Some(job.sender.as_str()).filter(|s| *s != "<>");
            let message = [prefix, job.payload.as_slice()].concat();
            self.queue
                .publish(sender, &targets, &message)
                .map_err(|_| QuarantineError::Unavailable)?;
            if let Some((learner, account)) = learn {
                learner.offer(account, false, &job.payload);
            }
        }
        // After a release the message is already queued: say so, not "unavailable".
        let failed = if deliver.is_some() {
            QuarantineError::Published
        } else {
            QuarantineError::Unavailable
        };
        if kept.is_empty() {
            self.spool.remove(id).map_err(|_| failed)
        } else {
            job.recipients = kept;
            self.spool.save(&job).map_err(|_| failed)
        }
    }
}

/// Copy the legacy server's quarantine (`<legacy>/<YYYYMMDD>/<id>.1` holds the raw
/// message, `<id>.1.meta` the JSON envelope) into rmail's held spool under
/// `rmail_root`. The hold time is the file's modification time, so the
/// 30-day retention continues; entries already past it are skipped. Imported
/// ids are listed in `<rmail_root>/legacy-imported`, so a rerun skips them even
/// after they were released or deleted. Each message gets our
/// `Authentication-Results: <authserv_id>; none` (forged ones dropped), as
/// MX mail does, so a release is never taken for submitted mail.
/// Returns (imported, skipped).
pub fn import_legacy(
    legacy: &Path,
    rmail_root: &Path,
    authserv_id: &str,
    now: u64,
) -> Result<(usize, usize), String> {
    if authserv_id.is_empty() {
        return Err("MAIL_HOSTNAME is needed to import the quarantine".into());
    }
    #[derive(Deserialize)]
    struct Meta {
        from: Option<String>,
        #[serde(default)]
        to: Vec<String>,
    }
    let spool = QueueSpool::create(rmail_root.join("held"))
        .map_err(|_| format!("cannot open {}/held", rmail_root.display()))?;
    let policy = QueuePolicy {
        expiry_secs: RETENTION_SECS,
        ..QueuePolicy::default()
    };
    let ledger_path = rmail_root.join("legacy-imported");
    let mut done: std::collections::HashSet<String> = std::fs::read_to_string(&ledger_path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut ledger = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&ledger_path)
        .map_err(|e| format!("cannot write {}: {e}", ledger_path.display()))?;
    let (mut imported, mut skipped) = (0, 0);
    for day in std::fs::read_dir(legacy)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let name = day.file_name().to_string_lossy().into_owned();
        if name.len() != 8 || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue; // tmp/, held/ and anything else
        }
        for entry in std::fs::read_dir(day.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let path = entry.path();
            let Some(meta_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(txn) = meta_name.strip_suffix(".meta") else {
                continue;
            };
            let id = format!("legacy-{}", txn.to_ascii_lowercase());
            if done.contains(&id) {
                skipped += 1;
                continue;
            }
            let read = || -> Option<(Meta, Vec<u8>, u64)> {
                let meta: Meta = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
                let message_path = path.with_file_name(txn);
                let held_at = std::fs::metadata(&message_path)
                    .ok()?
                    .modified()
                    .ok()?
                    .duration_since(UNIX_EPOCH)
                    .ok()?
                    .as_secs();
                Some((meta, std::fs::read(&message_path).ok()?, held_at))
            };
            let Some((meta, message, held_at)) = read() else {
                skipped += 1;
                continue;
            };
            if spool.contains(&id) || held_at.saturating_add(RETENTION_SECS) <= now {
                skipped += 1;
                continue;
            }
            let job = meta
                .to
                .iter()
                .map(|r| RecipientState::new(r.as_str()))
                .collect::<Result<Vec<_>, _>>()
                .ok()
                .and_then(|recipients| {
                    QueueJob::new(
                        &id,
                        meta.from
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("<>"),
                        recipients,
                        [
                            format!("Authentication-Results: {authserv_id}; none\r\n").as_bytes(),
                            // No imported entry claims our hold provenance.
                            &crate::spam_policy::strip_headers(
                                &crate::mx::strip_own_authentication_results(
                                    &crate::maildir_mailbox::bare_lf_to_crlf(message),
                                    authserv_id,
                                ),
                                |name, _| name.trim().eq_ignore_ascii_case("x-rmail-hold"),
                            ),
                        ]
                        .concat(),
                        held_at,
                        policy,
                    )
                    .ok()
                });
            match job.map(|job| spool.publish(&job)) {
                Some(Ok(_)) => {
                    use std::io::Write as _;
                    writeln!(ledger, "{id}").map_err(|e| e.to_string())?;
                    done.insert(id);
                    imported += 1;
                }
                _ => skipped += 1,
            }
        }
    }
    Ok((imported, skipped))
}

fn holds_for(job: &QueueJob, recipient: &str) -> bool {
    job.recipients
        .iter()
        .any(|r| r.address.eq_ignore_ascii_case(recipient))
}

/// Works on a full job or a head-only one from `list_heads`.
fn summary(job: &QueueJob) -> HeldMessage {
    let fields = crate::mime::header_fields(crate::mime::split(&job.payload).0);
    let header = |name: &str| crate::mime::header(&fields, name).unwrap_or_default();
    let subject: String = crate::mime::decode_words(header("subject"))
        .chars()
        .take(200)
        .collect();
    let score = header("x-spam-score")
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok());
    // The MX strips inbound X-Spam*/X-Rmail-* fields, so these are our own.
    // Only a phishing verdict holds by itself (spam/suspect only tag or Junk).
    // A mail-rule hold carries [`POLICY_HOLD`] (holds from before it read as `score`).
    let phishing = header("x-rmail-antispam")
        .trim()
        .eq_ignore_ascii_case("phishing")
        && header("x-rmail-antispam-mode").trim() != "observe";
    let hold = |kind: &str| {
        fields.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("x-rmail-hold") && value.trim().eq_ignore_ascii_case(kind)
        })
    };
    let policy = hold("policy");
    let reason = match (phishing, policy, score) {
        (true, _, _) => "phishing",
        (false, true, _) => "policy",
        (false, false, Some(_)) => "score",
        (false, false, None) => "other",
    };
    HeldMessage {
        id: job.id.clone(),
        sender: job.sender.clone(),
        recipients: job.recipients.iter().map(|r| r.address.clone()).collect(),
        subject,
        score,
        reason: reason.to_owned(),
        held_at: job.created_at,
        expires_at: job.expires_at,
        spam_hold: reason == "score" && hold("spam"),
    }
}

/// Characters of body text a preview shows at most.
const PREVIEW_CHARS: usize = 20_000;

/// Why a message was held, from the verdict headers the MX wrote before
/// holding it: score, classifier label and SPF/DKIM/DMARC results. Rspamd
/// symbols are not stored, and infected mail is rejected, never held.
fn why_held(fields: &[(String, String)]) -> serde_json::Value {
    let header = |name: &str| crate::mime::header(fields, name).map(str::trim);
    // shortcut: our own Authentication-Results is the first one (the MX
    // prepends it after dropping planted copies); imported legacy entries
    // carry `none`.
    let auth = header("authentication-results");
    let method = |name: &str| {
        auth?.split(';').skip(1).find_map(|part| {
            let (key, value) = part.trim().split_once('=')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.split_whitespace().next().unwrap_or("").to_owned())
        })
    };
    json!({
        "spam_score": header("x-spam-score"),
        "spam_flag": header("x-spam-flag"),
        "antispam": header("x-rmail-antispam"),
        "antispam_mode": header("x-rmail-antispam-mode"),
        "antispam_scores": header("x-rmail-antispam-score"),
        "spf": method("spf"),
        "dkim": method("dkim"),
        "dmarc": method("dmarc"),
        "authentication_results": auth,
    })
}

/// A safe preview: selected headers, the first text part as plain text
/// (HTML reduced to its visible text; nothing is rendered or fetched) and
/// attachment names and sizes only.
fn preview(message: &[u8], fields: &[(String, String)]) -> serde_json::Value {
    let headers: Vec<(&str, String)> = [
        "From",
        "To",
        "Cc",
        "Reply-To",
        "Date",
        "Subject",
        "Message-ID",
    ]
    .into_iter()
    .filter_map(|name| {
        crate::mime::header(fields, &name.to_ascii_lowercase()).map(|value| {
            (
                name,
                crate::mime::decode_words(value)
                    .chars()
                    .take(1000)
                    .collect(),
            )
        })
    })
    .collect();
    let parts = crate::mime::parts(message);
    let body = |media: &str| {
        parts
            .iter()
            .find(|part| !part.attachment && part.media_type == media)
    };
    let text = match (body("text/plain"), body("text/html")) {
        (Some(plain), _) => plain.text(),
        (None, Some(html)) => crate::sieve_exec::html_text(&html.text()),
        (None, None) => String::new(),
    };
    let truncated = text.chars().count() > PREVIEW_CHARS;
    let attachments: Vec<serde_json::Value> = parts
        .iter()
        .filter(|part| part.attachment || part.filename.is_some())
        .map(|part| {
            json!({
                "name": part.filename.as_deref().unwrap_or(&part.media_type),
                "type": part.media_type,
                "size": part.body.len(),
            })
        })
        .collect();
    json!({
        "headers": headers,
        "text": text.chars().take(PREVIEW_CHARS).collect::<String>(),
        "truncated": truncated,
        "attachments": attachments,
    })
}

/// Hourly retention sweep until `stop` fires.
pub async fn expire_loop(
    store: Arc<QuarantineStore>,
    mut lock: Option<crate::instance_lock::InstanceLock>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        if crate::instance_lock::try_acquire(&mut lock).await {
            let sweep = store.clone();
            if let Ok(Err(_)) =
                tokio::task::spawn_blocking(move || sweep.expire(crate::util::unix_now())).await
            {
                eprintln!("quarantine expiry sweep failed");
            }
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(3600)) => {}
        }
    }
}

/// Ids one bulk request may name.
pub const MAX_BULK: usize = 100;

pub struct QuarantineAdminState {
    store: Arc<QuarantineStore>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    /// Allow list for "release and allow sender"; `None` refuses that action.
    lists: Option<Arc<crate::sender_lists::SenderLists>>,
}

impl QuarantineAdminState {
    pub fn new(
        store: Arc<QuarantineStore>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self {
            store,
            authorizer,
            lists: None,
        }
    }

    pub fn with_lists(mut self, lists: Option<Arc<crate::sender_lists::SenderLists>>) -> Self {
        self.lists = lists;
        self
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/quarantine", get(list))
            .route("/api/v1/admin/quarantine/bulk", post(bulk))
            .route("/api/v1/admin/quarantine/{id}", get(show).delete(remove))
            .route("/api/v1/admin/quarantine/{id}/release", post(release))
            .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
            .with_state(self)
    }
}

#[derive(Deserialize)]
struct RecipientQuery {
    recipient: Option<String>,
}

/// List filters besides `recipient`, all optional and combined.
#[derive(Deserialize)]
struct ListQuery {
    recipient: Option<String>,
    /// Case-insensitive substring of the envelope sender.
    sender: Option<String>,
    /// Exact [`HeldMessage::reason`].
    reason: Option<String>,
    min_score: Option<f64>,
    max_score: Option<f64>,
    /// Held at or after / before these Unix times.
    since: Option<u64>,
    until: Option<u64>,
}

impl ListQuery {
    fn keeps(&self, held: &HeldMessage) -> bool {
        let sender = self
            .sender
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        sender.is_none_or(|s| held.sender.to_ascii_lowercase().contains(&s))
            && self
                .reason
                .as_deref()
                .filter(|r| !r.is_empty())
                .is_none_or(|r| held.reason.eq_ignore_ascii_case(r))
            && self
                .min_score
                .is_none_or(|min| held.score.is_some_and(|s| s >= min))
            && self
                .max_score
                .is_none_or(|max| held.score.is_some_and(|s| s <= max))
            && self.since.is_none_or(|t| held.held_at >= t)
            && self.until.is_none_or(|t| held.held_at < t)
    }
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response()
}

fn error_response(error: QuarantineError) -> Response {
    let (status, message) = match error {
        QuarantineError::NotFound => (StatusCode::NOT_FOUND, "no such held message"),
        QuarantineError::Invalid => (StatusCode::BAD_REQUEST, "invalid request"),
        QuarantineError::Forbidden => (StatusCode::FORBIDDEN, "not allowed"),
        QuarantineError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "quarantine unavailable"),
        QuarantineError::Published => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "released, but the held copy could not be removed",
        ),
    };
    (status, Json(json!({ "error": message }))).into_response()
}

async fn run<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, QuarantineError> + Send + 'static,
) -> Result<T, QuarantineError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or(Err(QuarantineError::Unavailable))
}

macro_rules! authorize {
    ($state:expr, $headers:expr) => {
        if !$state.authorizer.authorize(&$headers) {
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized"}))).into_response();
        }
    };
}

async fn list(
    State(state): State<Arc<QuarantineAdminState>>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    authorize!(state, headers);
    let scope = domain_scope(&headers);
    if let (Some(scope), Some(recipient)) = (&scope, &query.recipient)
        && !address_allowed(scope, recipient)
    {
        return outside();
    }
    let store = state.store.clone();
    let in_scope = scope.clone();
    match run(move || {
        store.list_matching(query.recipient.as_deref(), |held| {
            query.keeps(held)
                && in_scope
                    .as_ref()
                    .is_none_or(|scope| held.recipients.iter().any(|r| address_allowed(scope, r)))
        })
    })
    .await
    {
        Ok(held) => {
            let held: Vec<HeldMessage> = match &scope {
                Some(scope) => held
                    .into_iter()
                    .filter_map(|message| scoped(message, scope))
                    .collect(),
                None => held,
            };
            Json(json!({ "messages": held })).into_response()
        }
        Err(error) => error_response(error),
    }
}

/// A domain admin sees a held message only through its own recipients.
fn scoped(mut message: HeldMessage, scope: &[String]) -> Option<HeldMessage> {
    message
        .recipients
        .retain(|recipient| address_allowed(scope, recipient));
    (!message.recipients.is_empty()).then_some(message)
}

/// For a domain admin: refuse unless the message is held for its domains and
/// the action touches only them (`recipient` in scope, or every recipient
/// in scope when none is named).
async fn scope_check(
    state: &QuarantineAdminState,
    headers: &HeaderMap,
    id: &str,
    recipient: Option<&str>,
) -> Option<Response> {
    let scope = domain_scope(headers)?;
    if recipient.is_some_and(|recipient| !address_allowed(&scope, recipient)) {
        return Some(outside());
    }
    let store = state.store.clone();
    let id = id.to_owned();
    match run(move || store.get(&id)).await {
        Ok(held) => {
            let mine = held
                .recipients
                .iter()
                .filter(|r| address_allowed(&scope, r))
                .count();
            if mine == 0 {
                Some(error_response(QuarantineError::NotFound))
            } else if recipient.is_none() && mine != held.recipients.len() {
                Some(outside())
            } else {
                None
            }
        }
        Err(error) => Some(error_response(error)),
    }
}

async fn show(
    State(state): State<Arc<QuarantineAdminState>>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    authorize!(state, headers);
    let scope = domain_scope(&headers);
    let store = state.store.clone();
    let loaded = run(move || {
        let job = store.load(&id)?;
        let fields = crate::mime::header_fields(crate::mime::split(&job.payload).0);
        Ok((
            summary(&job),
            why_held(&fields),
            preview(&job.payload, &fields),
        ))
    })
    .await;
    match loaded {
        Ok((held, why, preview)) => {
            let held = match scope {
                Some(scope) => match scoped(held, &scope) {
                    Some(held) => held,
                    None => return error_response(QuarantineError::NotFound),
                },
                None => held,
            };
            let mut body = json!(held);
            body["why"] = why;
            body["preview"] = preview;
            Json(body).into_response()
        }
        Err(error) => error_response(error),
    }
}

async fn release(
    State(state): State<Arc<QuarantineAdminState>>,
    headers: HeaderMap,
    client: Client,
    UrlPath(id): UrlPath<String>,
    Query(query): Query<RecipientQuery>,
) -> Response {
    authorize!(state, headers);
    if let Some(refused) = scope_check(&state, &headers, &id, query.recipient.as_deref()).await {
        return refused;
    }
    let store = state.store.clone();
    let (target, recipient) = (id.clone(), query.recipient.clone());
    match run(move || store.release(&id, query.recipient.as_deref())).await {
        Ok(()) => {
            let detail = json!({ "recipient": recipient });
            record_global(
                &headers,
                client_ip(client),
                "quarantine.release",
                &target,
                detail,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(error) => error_response(error),
    }
}

async fn remove(
    State(state): State<Arc<QuarantineAdminState>>,
    headers: HeaderMap,
    client: Client,
    UrlPath(id): UrlPath<String>,
    Query(query): Query<RecipientQuery>,
) -> Response {
    authorize!(state, headers);
    if let Some(refused) = scope_check(&state, &headers, &id, query.recipient.as_deref()).await {
        return refused;
    }
    let store = state.store.clone();
    let (target, recipient) = (id.clone(), query.recipient.clone());
    match run(move || store.delete(&id, query.recipient.as_deref())).await {
        Ok(()) => {
            let detail = json!({ "recipient": recipient });
            record_global(
                &headers,
                client_ip(client),
                "quarantine.delete",
                &target,
                detail,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(error) => error_response(error),
    }
}

#[derive(Deserialize)]
struct BulkRequest {
    action: String,
    ids: Vec<String>,
}

/// Release or delete up to [`MAX_BULK`] held messages, each on its own; a
/// domain admin acts only on its recipients' share. `release_allow` also
/// adds an admin-wide allow entry per sender, so domain admins cannot use it.
async fn bulk(
    State(state): State<Arc<QuarantineAdminState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<BulkRequest>,
) -> Response {
    authorize!(state, headers);
    let (deliver, allow) = match request.action.as_str() {
        "release" => (true, false),
        "delete" => (false, false),
        "release_allow" => (true, true),
        _ => return bad_request("action must be release, delete or release_allow"),
    };
    let scope = domain_scope(&headers);
    if allow && scope.is_some() {
        return outside();
    }
    let lists = match (allow, &state.lists) {
        (false, _) => None,
        (true, Some(lists)) => Some(lists.clone()),
        (true, None) => return error_response(QuarantineError::Unavailable),
    };
    let mut ids = request.ids;
    ids.sort();
    ids.dedup();
    if ids.is_empty() || ids.len() > MAX_BULK {
        return bad_request("ids must name 1 to 100 messages");
    }
    let store = state.store.clone();
    let work = ids.clone();
    let outcome = run(move || {
        let (mut failed, mut senders) = (Vec::new(), Vec::new());
        for id in &work {
            let one = || -> Result<String, QuarantineError> {
                let held = store.get(id)?;
                let targets: Vec<Option<&str>> = match &scope {
                    Some(scope) => {
                        let mine: Vec<Option<&str>> = held
                            .recipients
                            .iter()
                            .filter(|r| address_allowed(scope, r))
                            .map(|r| Some(r.as_str()))
                            .collect();
                        if mine.is_empty() {
                            return Err(QuarantineError::NotFound);
                        }
                        if mine.len() == held.recipients.len() {
                            vec![None]
                        } else {
                            mine
                        }
                    }
                    None => vec![None],
                };
                for target in targets {
                    if deliver {
                        store.release(id, target)?;
                    } else {
                        store.delete(id, target)?;
                    }
                }
                Ok(held.sender.clone())
            };
            match one() {
                Ok(sender) => senders.push(sender),
                Err(_) => failed.push(id.clone()),
            }
        }
        Ok((failed, senders))
    })
    .await;
    let Ok((failed, mut senders)) = outcome else {
        return error_response(QuarantineError::Unavailable);
    };
    let done = ids.len() - failed.len();
    let ip = client_ip(client);
    let action = if deliver {
        "quarantine.release"
    } else {
        "quarantine.delete"
    };
    let detail = json!({ "ids": ids, "failed": failed });
    record_global(&headers, ip, action, &format!("{done} messages"), detail).await;
    let mut allowed = Vec::new();
    if let Some(lists) = lists {
        senders.retain(|s| s != "<>" && !s.is_empty());
        senders.sort_by_key(|s| s.to_ascii_lowercase());
        senders.dedup_by_key(|s| s.to_ascii_lowercase());
        for sender in senders {
            if lists.allow_sender(&sender).await {
                allowed.push(sender);
            }
        }
        let detail = json!({ "senders": allowed });
        let target = format!("{} senders", allowed.len());
        record_global(&headers, ip, "quarantine.allow", &target, detail).await;
    }
    Json(json!({ "done": done, "failed": failed, "allowed": allowed })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Queue(
        Mutex<Vec<(Option<String>, Vec<String>)>>,
        Mutex<Vec<Vec<u8>>>,
    );
    impl AliasForwarder for Queue {
        fn publish(
            &self,
            sender: Option<&str>,
            recipients: &[String],
            message: &[u8],
        ) -> Result<(), crate::alias_forward::ForwardError> {
            self.0
                .lock()
                .unwrap()
                .push((sender.map(str::to_owned), recipients.to_vec()));
            self.1.lock().unwrap().push(message.to_vec());
            Ok(())
        }
    }

    #[test]
    fn a_mail_rule_hold_is_policy_even_with_a_spam_score() {
        let root = tempfile::tempdir().unwrap();
        let store = QuarantineStore::open(root.path(), Arc::new(Queue::default())).unwrap();
        let held = |message: &[u8]| {
            let id = store
                .hold(Some("a@x.test"), &["b@example.test".into()], message)
                .unwrap();
            store.get(&id).unwrap().reason
        };
        let scored = b"X-Spam-Score: 9.0 / 15\r\nSubject: s\r\n\r\nb\r\n".to_vec();
        assert_eq!(held(&scored), "score");
        assert_eq!(held(&[POLICY_HOLD.as_bytes(), &scored].concat()), "policy");
        let phishing = b"X-Rmail-Antispam: phishing\r\n";
        assert_eq!(
            held(&[POLICY_HOLD.as_bytes(), phishing, &scored].concat()),
            "phishing"
        );
        // Only the spam filter's own marker, with nothing overriding it,
        // makes an entry releasable from a digest link.
        let spam_hold = |message: &[u8]| {
            let id = store
                .hold(Some("a@x.test"), &["b@example.test".into()], message)
                .unwrap();
            store.get(&id).unwrap().spam_hold
        };
        let marked = [SPAM_HOLD.as_bytes(), &scored].concat();
        assert!(spam_hold(&marked));
        assert!(!spam_hold(&scored), "no marker: no provenance");
        assert!(!spam_hold(&[POLICY_HOLD.as_bytes(), &marked].concat()));
        assert!(!spam_hold(&[phishing.as_slice(), &marked].concat()));
    }

    #[test]
    fn a_users_own_releases_count_toward_the_learning_cap() {
        let root = tempfile::tempdir().unwrap();
        let store = QuarantineStore::open(root.path(), Arc::new(Queue::default())).unwrap();
        let (learner, _worker) =
            crate::spam_learn::from_lookup(|key| (key == "RSPAMD_HOST").then(|| "rspamd".into()))
                .unwrap()
                .unwrap();
        store.set_learner(Some(learner.clone()));
        let hold = || {
            store
                .hold(None, &["ann@a.test".into()], b"Subject: y\r\n\r\nham\r\n")
                .unwrap()
        };
        let cap = crate::spam_learn::DAILY_PER_ACCOUNT as usize;
        for _ in 0..cap + 5 {
            store.release_own(&hold(), "ann@a.test").unwrap();
        }
        assert_eq!(learner.queued(), cap);
        // An administrator's release is not counted against anyone.
        store.release(&hold(), Some("ann@a.test")).unwrap();
        assert_eq!(learner.queued(), cap + 1);
    }

    #[test]
    fn prefixed_release_puts_headers_in_front_and_empties_the_hold() {
        let root = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let store = QuarantineStore::open(root.path(), queue.clone()).unwrap();
        let id = store
            .hold(
                Some("a@example.test"),
                &["b@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .unwrap();
        let HeldMail {
            sender,
            recipients,
            message: payload,
        } = store.message(&id).unwrap();
        assert_eq!(sender.as_deref(), Some("a@example.test"));
        assert_eq!(recipients, ["b@example.test"]);
        assert_eq!(payload, b"Subject: x\r\n\r\nbody\r\n");
        let (learner, _worker) =
            crate::spam_learn::from_lookup(|key| (key == "RSPAMD_HOST").then(|| "rspamd".into()))
                .unwrap()
                .unwrap();
        store.set_learner(Some(learner.clone()));
        // The automatic scan release does not train; a person's release does.
        store.release_prefixed(&id, b"X-Test: 1\r\n").unwrap();
        assert_eq!(learner.queued(), 0);
        let again = store
            .hold(
                None,
                &["b@example.test".into()],
                b"Subject: y\r\n\r\nham\r\n",
            )
            .unwrap();
        store.release(&again, None).unwrap();
        assert_eq!(learner.queued(), 1);
        assert_eq!(
            queue.1.lock().unwrap()[0],
            b"X-Test: 1\r\nSubject: x\r\n\r\nbody\r\n"
        );
        assert_eq!(store.get(&id), Err(QuarantineError::NotFound));
    }

    #[test]
    fn imports_legacy_quarantine_keeping_hold_time_and_skipping_reruns() {
        let legacy = tempfile::tempdir().unwrap();
        let rmail = tempfile::tempdir().unwrap();
        let day = legacy.path().join("20261110");
        std::fs::create_dir_all(&day).unwrap();
        std::fs::create_dir_all(legacy.path().join("tmp")).unwrap();
        std::fs::write(
            day.join("35AA-C836.1"),
            "Authentication-Results:\n mx.example.com; dmarc=pass\nSubject: =?UTF-8?Q?Cheap_pills?=\nX-Spam-Score: 12.1\n\nbody\n",
        )
        .unwrap();
        std::fs::write(
            day.join("35AA-C836.1.meta"),
            r#"{"transaction":"35AA-C836.1","from":"spam@bad.example","to":["ann@example.com"],"ip":"192.0.2.9"}"#,
        )
        .unwrap();
        std::fs::write(day.join("broken.1.meta"), "not json").unwrap();
        let held_at = std::fs::metadata(day.join("35AA-C836.1"))
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let now = held_at + 60;
        assert!(import_legacy(legacy.path(), rmail.path(), "", now).is_err());
        assert_eq!(
            import_legacy(legacy.path(), rmail.path(), "mx.example.com", now).unwrap(),
            (1, 1)
        );
        let store = QuarantineStore::open(rmail.path(), Arc::new(Queue::default())).unwrap();
        // Stamped as MX mail, the planted verdict gone: never taken for submission.
        let raw = store.message("legacy-35aa-c836.1").unwrap().message;
        assert!(raw.starts_with(b"Authentication-Results: mx.example.com; none\r\nSubject:"));
        let held = store.list(Some("ann@example.com")).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].id, "legacy-35aa-c836.1");
        assert_eq!(held[0].subject, "Cheap pills");
        assert_eq!(held[0].sender, "spam@bad.example");
        assert_eq!(held[0].score, Some(12.1));
        assert_eq!(held[0].held_at, held_at);
        // A rerun imports nothing new, even after a release removed the entry.
        store.release("legacy-35aa-c836.1", None).unwrap();
        assert_eq!(
            import_legacy(legacy.path(), rmail.path(), "mx.example.com", now).unwrap(),
            (0, 2)
        );
        assert!(store.list(None).unwrap().is_empty());
        // Entries past retention are skipped.
        let later = tempfile::tempdir().unwrap();
        let expired = held_at + RETENTION_SECS;
        assert_eq!(
            import_legacy(legacy.path(), later.path(), "mx.example.com", expired).unwrap(),
            (0, 2)
        );
    }

    #[tokio::test]
    async fn domain_admins_see_and_act_only_on_their_recipients() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(QuarantineStore::open(dir.path(), Arc::new(Queue::default())).unwrap());
        let shared = store
            .hold(
                None,
                &["a@own.test".into(), "b@other.test".into()],
                b"Subject: x\r\n\r\nx\r\n",
            )
            .unwrap();
        let foreign = store
            .hold(None, &["c@other.test".into()], b"Subject: y\r\n\r\ny\r\n")
            .unwrap();
        let token = "rmail-admin-token-0123456789";
        let app = Arc::new(QuarantineAdminState::new(
            store,
            Arc::new(crate::admin_auth::StaticToken::new(token).unwrap()),
        ))
        .router();
        // As set by `with_auth_scoped` for a domain admin of own.test.
        let call = |method: &str, uri: String| {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .header(crate::admin_scope::DOMAIN_MARKER, "own.test")
                .body(axum::body::Body::empty())
                .unwrap();
            let app = app.clone();
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
                )
            }
        };
        let (status, list) = call("GET", "/api/v1/admin/quarantine".into()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["messages"].as_array().unwrap().len(), 1);
        assert_eq!(list["messages"][0]["recipients"], json!(["a@own.test"]));
        let (status, _) = call(
            "GET",
            "/api/v1/admin/quarantine?recipient=c@other.test".into(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call("GET", format!("/api/v1/admin/quarantine/{foreign}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call("DELETE", format!("/api/v1/admin/quarantine/{foreign}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Releasing for everyone would reach another domain's recipient.
        let release = format!("/api/v1/admin/quarantine/{shared}/release");
        let (status, _) = call("POST", release.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call("POST", format!("{release}?recipient=b@other.test")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call("POST", format!("{release}?recipient=a@own.test")).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn bulk_filters_and_why_held_preview() {
        use serde_json::Value;
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let store = Arc::new(QuarantineStore::open(dir.path(), queue.clone()).unwrap());
        let phish = store
            .hold(
                Some("phish@bad.example"),
                &["a@own.test".into(), "b@other.test".into()],
                b"Authentication-Results: mx.own.test;\r\n\tspf=fail;\r\n\tdkim=none;\r\n\tdmarc=fail\r\n\
                  Authentication-Results: relay.example; spf=pass\r\n\
                  X-Rmail-Antispam: phishing\r\nX-Spam-Score: 7.20 / 15.00\r\n\
                  From: Bank <phish@bad.example>\r\nSubject: =?UTF-8?Q?Verify_now?=\r\n\
                  Content-Type: multipart/mixed; boundary=b\r\n\r\n\
                  --b\r\nContent-Type: text/html\r\n\r\n<p>Click <a href=\"http://x\">here</a><img src=\"http://track/x.png\"><script>alert(1)</script></p>\r\n\
                  --b\r\nContent-Type: application/pdf; name=\"invoice.pdf\"\r\nContent-Disposition: attachment; filename=\"invoice.pdf\"\r\n\r\nPDFDATA\r\n\
                  --b--\r\n",
            )
            .unwrap();
        let scored = store
            .hold(
                Some("ads@spam.example"),
                &["a@own.test".into()],
                b"X-Spam-Score: 11.00 / 15.00\r\nSubject: ads\r\n\r\nbuy\r\n",
            )
            .unwrap();
        let token = "rmail-admin-token-0123456789";
        let app = Arc::new(QuarantineAdminState::new(
            store.clone(),
            Arc::new(crate::admin_auth::StaticToken::new(token).unwrap()),
        ))
        .router();
        let call = |method: &str, uri: &str, domain: Option<&str>, body: Option<Value>| {
            let mut request = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json");
            if let Some(domain) = domain {
                request = request.header(crate::admin_scope::DOMAIN_MARKER, domain);
            }
            let request = request
                .body(axum::body::Body::from(
                    body.map(|b| b.to_string()).unwrap_or_default(),
                ))
                .unwrap();
            let app = app.clone();
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice::<Value>(&bytes).unwrap_or_default(),
                )
            }
        };
        let ids = |list: &Value| -> Vec<String> {
            list["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["id"].as_str().unwrap().to_owned())
                .collect()
        };
        // Filters.
        for (query, expected) in [
            ("reason=phishing", vec![phish.clone()]),
            ("reason=score", vec![scored.clone()]),
            ("sender=SPAM.example", vec![scored.clone()]),
            ("min_score=10", vec![scored.clone()]),
            ("max_score=10", vec![phish.clone()]),
            ("since=1", vec![scored.clone(), phish.clone()]),
            ("until=1", vec![]),
        ] {
            let (status, list) = call(
                "GET",
                &format!("/api/v1/admin/quarantine?{query}"),
                None,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{query}");
            let mut got = ids(&list);
            let mut want = expected.clone();
            got.sort();
            want.sort();
            assert_eq!(got, want, "{query}");
        }
        // Why held and a safe preview: text only, attachment name and size.
        let (status, shown) = call(
            "GET",
            &format!("/api/v1/admin/quarantine/{phish}"),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(shown["reason"], "phishing");
        assert_eq!(shown["why"]["antispam"], "phishing");
        assert_eq!(shown["why"]["spam_score"], "7.20 / 15.00");
        assert_eq!(shown["why"]["spf"], "fail");
        assert_eq!(shown["why"]["dmarc"], "fail");
        assert_eq!(shown["why"]["dkim"], "none");
        let preview = &shown["preview"];
        assert_eq!(preview["headers"][1], json!(["Subject", "Verify now"]));
        let text = preview["text"].as_str().unwrap();
        assert!(text.contains("Click") && text.contains("here"), "{text}");
        assert!(!text.contains('<') && !text.contains("track"), "{text}");
        assert_eq!(
            preview["attachments"],
            json!([{"name": "invoice.pdf", "type": "application/pdf", "size": 7}])
        );
        // A domain admin may not add admin-wide allow entries.
        let bulk = "/api/v1/admin/quarantine/bulk";
        let allow = json!({"action": "release_allow", "ids": [scored]});
        let (status, _) = call("POST", bulk, Some("own.test"), Some(allow.clone())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Without the allow list the action is unavailable, and nothing moved.
        let (status, _) = call("POST", bulk, None, Some(allow)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(queue.0.lock().unwrap().is_empty());
        let too_many: Vec<String> = (0..=MAX_BULK).map(|i| format!("id{i}")).collect();
        let (status, _) = call(
            "POST",
            bulk,
            None,
            Some(json!({"action": "delete", "ids": too_many})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // A domain admin releases only its own recipient's share.
        let (status, done) = call(
            "POST",
            bulk,
            Some("own.test"),
            Some(json!({"action": "release", "ids": [phish, "missing"]})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(done["done"], 1);
        assert_eq!(done["failed"], json!(["missing"]));
        assert_eq!(queue.0.lock().unwrap()[0].1, vec!["a@own.test".to_owned()]);
        assert_eq!(store.get(&phish).unwrap().recipients, ["b@other.test"]);
        // Now held only for another domain: not this admin's to delete.
        let (_, done) = call(
            "POST",
            bulk,
            Some("own.test"),
            Some(json!({"action": "delete", "ids": [phish, scored]})),
        )
        .await;
        assert_eq!(done["done"], 1);
        assert_eq!(done["failed"], json!([phish]));
        assert!(store.get(&phish).is_ok());
        assert_eq!(store.get(&scored), Err(QuarantineError::NotFound));
    }

    #[test]
    fn hold_list_release_per_recipient_delete_and_expire() {
        let dir = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let store = QuarantineStore::open(dir.path(), queue.clone()).unwrap();
        let message = b"X-Spam-Score: 9.50 / 15.00\r\nSubject: Win now\r\n\r\nbody\r\n";
        let id = store
            .hold(
                Some("spam@bad.example"),
                &["a@example.test".into(), "b@example.test".into()],
                message,
            )
            .unwrap();
        let held = store.list(Some("A@example.test")).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].subject, "Win now");
        assert_eq!(held[0].score, Some(9.5));
        assert!(store.list(Some("c@example.test")).unwrap().is_empty());

        // One recipient releases their copy; the other copy stays held.
        store.release(&id, Some("a@example.test")).unwrap();
        assert_eq!(
            queue.0.lock().unwrap()[0],
            (
                Some("spam@bad.example".to_owned()),
                vec!["a@example.test".to_owned()]
            )
        );
        assert_eq!(store.get(&id).unwrap().recipients, ["b@example.test"]);
        assert_eq!(
            store.release(&id, Some("a@example.test")),
            Err(QuarantineError::NotFound)
        );
        store.delete(&id, None).unwrap();
        assert_eq!(store.get(&id), Err(QuarantineError::NotFound));

        let old = store
            .hold(None, &["a@example.test".into()], message)
            .unwrap();
        assert_eq!(store.expire(crate::util::unix_now()).unwrap(), 0);
        assert_eq!(
            store
                .expire(crate::util::unix_now() + RETENTION_SECS + 1)
                .unwrap(),
            1
        );
        assert_eq!(store.get(&old), Err(QuarantineError::NotFound));
    }

    #[test]
    fn list_returns_the_newest_entries_when_over_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::open(dir.path(), Arc::new(Queue::default())).unwrap();
        // Ids sort opposite to hold time, so an id-order bound would keep the oldest.
        for i in 0..=MAX_LIST as u64 {
            let job = QueueJob::new(
                format!("job-{:05}", 99_999 - i),
                "<>",
                vec![RecipientState::new("a@example.test").unwrap()],
                format!("Subject: n{i}\r\n\r\nbody\r\n").into_bytes(),
                1_000 + i,
                store.policy,
            )
            .unwrap();
            store.spool.publish(&job).unwrap();
        }
        let held = store.list(None).unwrap();
        assert_eq!(held.len(), MAX_LIST);
        assert_eq!(held[0].held_at, 1_000 + MAX_LIST as u64);
        assert_eq!(held[0].subject, format!("n{MAX_LIST}"));
        assert_eq!(held[MAX_LIST - 1].held_at, 1_001);
    }

    #[test]
    fn hold_enforces_item_and_byte_caps_after_expiring() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::open(dir.path(), Arc::new(Queue::default())).unwrap();
        let msg = b"Subject: s\r\n\r\nbody\r\n";
        let now = crate::util::unix_now();
        let expired = QueueJob::new(
            "expired-0",
            "<>",
            vec![RecipientState::new("a@example.test").unwrap()],
            msg.to_vec(),
            now.saturating_sub(RETENTION_SECS + 10),
            store.policy,
        )
        .unwrap();
        store.spool.publish(&expired).unwrap();
        // Item cap triggers expire once and frees room for the new message.
        let id = store
            .hold_with_limits(None, &["a@example.test".into()], msg, 1, 1024 * 1024)
            .unwrap();
        assert!(store.get(&id).is_ok());
        assert_eq!(store.get("expired-0"), Err(QuarantineError::NotFound));
        // Still full with live mail -> Unavailable.
        assert_eq!(
            store.hold_with_limits(None, &["a@example.test".into()], msg, 1, 1024 * 1024),
            Err(QuarantineError::Unavailable)
        );
        // Byte cap triggers Unavailable too.
        assert_eq!(
            store.hold_with_limits(None, &["a@example.test".into()], msg, 10, 10),
            Err(QuarantineError::Unavailable)
        );
    }
}
