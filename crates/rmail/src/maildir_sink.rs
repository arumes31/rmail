//! Maildir-backed LMTP recipient sink.
//!
//! This is the real local-delivery seam promised by [`RecipientSink`]:
//! recipients are validated and resolved to `<mail-root>/<domain>/<user>/Maildir`,
//! an optional per-user quota is checked before any write, and the message is
//! published atomically through [`Maildir::deliver`]. Failures are per
//! recipient and never retain a partial message.
//!
//! Sieve, LMTP socket transport and durable queueing are not part of this
//! module.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::alias_delivery::{DeliveryPlan, Forwarding, PlanError, PlanLimits, plan};
use crate::alias_forward::AliasForwarder;
use crate::alias_resolver::AliasResolver;
use crate::imap::AuthenticatedUser;
use crate::lmtp::{DeliveryResult, Failure, RcptResult, RecipientSink};
use crate::maildir::{Maildir, MaildirError, MaildirLimits};
use crate::ops_checks::{OpsError, UsageLimits, UsageSummary, directory_usage};
use crate::sieve_exec::{self, Action as SieveAction, MessageView};
use crate::sieve_store::SieveScripts;
use sha2::{Digest, Sha256};

/// Distinct Sieve `redirect` targets published per delivery (Dovecot default).
const MAX_SIEVE_REDIRECTS: usize = 4;
/// Vacation auto-replies one mailbox sends per day at most.
const MAX_VACATION_REPLIES_PER_DAY: usize = 100;
/// Carries a Sieve `reject` reason on the copy filed in Junk instead of a DSN.
const SIEVE_REJECT_HEADER: &str = "X-Rmail-Sieve-Reject";

/// Below the mail root; flat marker files are skipped by domain/user scans.
const DELIVERED_MARKERS: &str = ".lmtp-delivered";
/// A marker older than this no longer suppresses a copy (beyond sender retry).
const DELIVERED_MARKER_TTL: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);

/// Per-envelope-recipient idempotency state for one `deliver` call.
///
/// Each written copy (alias target x Sieve mailbox/redirect) leaves a marker
/// keyed by SHA-256(message, envelope recipient, copy). When a later copy
/// fails temporarily the recipient still gets 4xx, but the sender's retry of
/// the same bytes skips the copies already written instead of duplicating
/// them. Markers are removed once the recipient fully succeeds.
/// Markers of retries the sender abandons are removed by a bounded sweep at
/// most once per hour (see [`sweep_stale_markers`]).
struct DeliveryMarks {
    envelope: Vec<u8>,
    recorded: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaildirSinkError {
    InvalidRoot,
    InvalidLimits,
    InvalidAddress,
    InvalidHome,
    InvalidDomain,
    InvalidQuotaConfig,
    TooManyQuotas,
}

impl fmt::Display for MaildirSinkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRoot => "invalid maildir sink root",
            Self::InvalidLimits => "invalid maildir sink limits",
            Self::InvalidAddress => "invalid maildir quota address",
            Self::InvalidHome => "invalid maildir home override",
            Self::InvalidDomain => "invalid maildir domain quota",
            Self::InvalidQuotaConfig => "invalid maildir quota configuration",
            Self::TooManyQuotas => "too many maildir quotas",
        })
    }
}

impl std::error::Error for MaildirSinkError {}

pub struct MaildirSink {
    mail_root: PathBuf,
    limits: MaildirLimits,
    quotas: Vec<(String, u64)>,
    domain_quotas: Vec<(String, u64)>,
    domain_usage: Option<Arc<dyn DomainUsageView + Send + Sync>>,
    /// Read the installed operator quotas per delivery instead of `quotas`.
    live_quotas: bool,
    aliases: Option<AliasResolver>,
    alias_forwarder: Option<Arc<dyn AliasForwarder + Send + Sync>>,
    sieve: Option<Arc<SieveScripts>>,
    sender: Option<String>,
    usage_limits: UsageLimits,
    overrides: crate::mail_home::HomeOverrides,
    allowed_home_roots: Vec<PathBuf>,
    marks: Option<DeliveryMarks>,
    lists: Option<Arc<crate::sender_lists::SenderLists>>,
    /// Sieve redirects to external targets get the SRS sender (as MX forwards).
    srs: Option<crate::mx::SrsRewriter>,
    /// CalDAV data root: attendee answers (iTIP REPLY) update the events.
    dav_root: Option<PathBuf>,
    /// authserv-id of the MX's own `Authentication-Results`: a REPLY from
    /// outside must carry `dmarc=pass` there.
    reply_authserv: Option<String>,
    /// Addresses a mailbox may send as count as its identities for iTIP.
    directory: Option<Arc<dyn crate::mx::RecipientDirectory>>,
}

/// Current used bytes for one recipient domain, supplied by the caller.
///
/// Implementations must be bounded and report failure (rather than a guessed
/// value) when they cannot produce a complete view; delivery then defers.
pub trait DomainUsageView {
    fn used_bytes(&self, domain: &str) -> Result<u64, DomainUsageError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainUsageError;

impl fmt::Display for DomainUsageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("domain usage is unavailable")
    }
}

impl std::error::Error for DomainUsageError {}

/// Bounded scan of `<mail-root>/<domain>` used when a domain quota is applied
/// from a configuration.
pub struct MaildirDomainUsage {
    mail_root: PathBuf,
    limits: UsageLimits,
}

impl MaildirDomainUsage {
    pub fn new(
        mail_root: impl Into<PathBuf>,
        limits: UsageLimits,
    ) -> Result<Self, MaildirSinkError> {
        limits
            .validate()
            .map_err(|_| MaildirSinkError::InvalidLimits)?;
        Ok(Self {
            mail_root: mail_root.into(),
            limits,
        })
    }
}

impl DomainUsageView for MaildirDomainUsage {
    fn used_bytes(&self, domain: &str) -> Result<u64, DomainUsageError> {
        let path = self.mail_root.join(domain);
        match USAGE_CACHE.usage(&path, self.limits, DOMAIN_USAGE_TTL, Instant::now()) {
            Ok(summary) => Ok(summary.bytes),
            Err(_) if !path.exists() => Ok(0),
            Err(_) => Err(DomainUsageError),
        }
    }
}

/// Entry cap of a quota scan on delivery: large mailboxes and domains must
/// not defer every message as "usage unavailable".
const DELIVERY_SCAN_ENTRIES: u64 = 1_000_000;
const USAGE_CACHE_TTL: Duration = Duration::from_secs(60);
/// Domain trees are large and [`UsageCache::charge`] keeps their total
/// current; the rescan only corrects drift from expunges and other writers.
const DOMAIN_USAGE_TTL: Duration = Duration::from_secs(15 * 60);
const USAGE_CACHE_MAX: usize = 4096;

/// Recent usage totals per scanned root (mailbox or domain), so a quota check
/// does not walk the whole tree for every message. Deliveries through this
/// process add their size to a cached total; other changes (IMAP expunge,
/// other writers) show up within the root's TTL.
static USAGE_CACHE: LazyLock<UsageCache> = LazyLock::new(UsageCache::default);

#[derive(Default)]
struct UsageCache {
    /// Root -> (expiry, total).
    entries: Mutex<HashMap<PathBuf, (Instant, UsageSummary)>>,
}

impl UsageCache {
    fn usage(
        &self,
        root: &Path,
        limits: UsageLimits,
        ttl: Duration,
        now: Instant,
    ) -> Result<UsageSummary, OpsError> {
        if let Some((expires, summary)) = self.lock().get(root)
            && now < *expires
        {
            return Ok(*summary);
        }
        // Scan without the lock held; parallel scans of one root are harmless.
        let summary = directory_usage(root, limits)?;
        if summary.truncated {
            // Fail open on the partial (lower-bound) total: deferring every
            // delivery to a huge tree would bounce its mail after days. The
            // cache TTL limits this line to one per root per TTL.
            eprintln!(
                "quota: usage scan of {} stopped at {} entries; enforcing on a partial total",
                root.display(),
                summary.entries
            );
        }
        let mut entries = self.lock();
        if entries.len() >= USAGE_CACHE_MAX {
            entries.retain(|_, (expires, _)| now < *expires);
            if entries.len() >= USAGE_CACHE_MAX {
                let mut oldest: Vec<(Instant, PathBuf)> = entries
                    .iter()
                    .map(|(path, (expires, _))| (*expires, path.clone()))
                    .collect();
                oldest.sort_unstable_by_key(|(expires, _)| *expires);
                for (_, path) in oldest.into_iter().take(USAGE_CACHE_MAX / 4) {
                    entries.remove(&path);
                }
            }
        }
        entries.insert(root.to_path_buf(), (now + ttl, summary));
        Ok(summary)
    }

    /// Add a delivered message to a cached total (no-op when not cached).
    fn charge(&self, root: &Path, bytes: u64) {
        if let Some((_, summary)) = self.lock().get_mut(root) {
            summary.bytes = summary.bytes.saturating_add(bytes);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, (Instant, UsageSummary)>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Refusal of a write of `bytes` that would exceed the user's or domain's
/// quota, judged on the cached usage totals delivery also uses.
fn quota_failure(
    user_limit: Option<u64>,
    domain_limit: Option<(&str, u64)>,
    domain_usage: Option<&dyn DomainUsageView>,
    usage_root: &Path,
    usage_limits: UsageLimits,
    bytes: u64,
) -> Option<Failure> {
    if let Some(limit) = user_limit {
        let used =
            match USAGE_CACHE.usage(usage_root, usage_limits, USAGE_CACHE_TTL, Instant::now()) {
                Ok(summary) => summary.bytes,
                Err(_) if !usage_root.exists() => 0,
                Err(_) => {
                    return Some(Failure::temporary(
                        "4.2.0",
                        "Mailbox is temporarily unavailable",
                    ));
                }
            };
        if used.saturating_add(bytes) > limit {
            return Some(Failure::new(452, "4.2.2", "Mailbox full"));
        }
    }
    if let Some((domain, limit)) = domain_limit {
        let Some(view) = domain_usage else {
            return Some(Failure::temporary("4.2.0", "Domain usage is unavailable"));
        };
        let Ok(used) = view.used_bytes(domain) else {
            return Some(Failure::temporary(
                "4.2.0",
                "Domain usage is temporarily unavailable",
            ));
        };
        if used.saturating_add(bytes) > limit {
            return Some(Failure::new(452, "4.2.2", "Domain full"));
        }
    }
    None
}

/// Add written bytes to the cached mailbox and domain totals.
fn charge_usage(mail_root: &Path, domain: Option<&str>, usage_root: &Path, bytes: u64) {
    USAGE_CACHE.charge(usage_root, bytes);
    if let Some(domain) = domain {
        USAGE_CACHE.charge(&mail_root.join(domain), bytes);
    }
}

type QuotaConfigs = HashMap<PathBuf, Arc<crate::quota_report::QuotaConfig>>;

/// Operator quotas per mail root for writes outside delivery (IMAP
/// APPEND/COPY, webmail and submission Sent/Drafts copies).
static STORE_QUOTAS: LazyLock<Mutex<QuotaConfigs>> = LazyLock::new(Mutex::default);

/// Make `config` the live quotas of local delivery and user writes below
/// `mail_root`. Entries are normalised once here ([`quota_address`],
/// [`quota_domain`]), so lookups only normalise what they look for.
pub fn install_store_quota(mail_root: &Path, config: Arc<crate::quota_report::QuotaConfig>) {
    let mut config = Arc::unwrap_or_clone(config);
    for (address, _) in &mut config.users {
        *address = quota_address(address);
    }
    for (domain, _) in &mut config.domains {
        *domain = quota_domain(domain);
    }
    let config = Arc::new(config);
    STORE_QUOTAS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(mail_root.to_path_buf(), config);
}

static QUOTA_EDIT: Mutex<()> = Mutex::new(());

pub(crate) struct QuotaEditGuard {
    _mem: std::sync::MutexGuard<'static, ()>,
    _file: Option<std::fs::File>,
}

/// Held around each quota config read-modify-write and install (API edits,
/// refreshes), across both threads and instances sharing `dir`.
/// Never hold it across an `.await`.
pub(crate) fn quota_edit_lock(dir: &Path) -> QuotaEditGuard {
    let _mem = QUOTA_EDIT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _file = crate::util::lock_file(&dir.join(".quota-edit.lock")).ok();
    QuotaEditGuard { _mem, _file }
}

/// The operator quotas installed for `mail_root` (local delivery reads these
/// per session, so an admin edit applies without a restart).
pub(crate) fn store_quotas(mail_root: &Path) -> Option<Arc<crate::quota_report::QuotaConfig>> {
    STORE_QUOTAS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(mail_root)
        .cloned()
}

/// The form delivery resolves a quota address to: trimmed, lowercase, the
/// domain without a trailing dot. Every quota lookup and edit compares this.
pub(crate) fn quota_address(address: &str) -> String {
    let address = address.trim();
    match address.rsplit_once('@') {
        Some((user, domain)) => format!(
            "{}@{}",
            user.to_ascii_lowercase(),
            domain.trim_end_matches('.').to_ascii_lowercase()
        ),
        None => address.to_ascii_lowercase(),
    }
}

/// The form every domain quota is stored and looked up in: trimmed,
/// lowercase, without a trailing dot.
pub(crate) fn quota_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The limit of `domain` among normalised domain quota entries.
fn domain_quota_of(domains: &[(String, u64)], domain: &str) -> Option<u64> {
    let domain = quota_domain(domain);
    domains
        .iter()
        .find(|(known, _)| *known == domain)
        .map(|(_, limit)| *limit)
}

/// The limit of `address` among normalised per-user quota entries.
fn user_quota(users: &[(String, u64)], address: &str) -> Option<u64> {
    let address = quota_address(address);
    users
        .iter()
        .find(|(known, _)| *known == address)
        .map(|(_, limit)| *limit)
}

/// Admit a user write into `maildir_root` (the Maildir of `address`) under
/// the same quotas and usage totals as delivery. `bytes` is only computed
/// when a limit applies. Call [`charge_store_quota`] once the write succeeded.
pub fn check_store_quota(
    mail_root: &Path,
    address: &str,
    maildir_root: &Path,
    bytes: impl FnOnce() -> Result<u64, crate::imap::MailboxError>,
) -> Result<(), crate::imap::MailboxError> {
    check_store_quota_with(mail_root, address, maildir_root, false, bytes)
}

/// [`check_store_quota`] for a copy into Trash: allowed up to the limits
/// plus a tenth, so an account at its quota can still delete by COPY to
/// Trash, while COPY-to-Trash then MOVE-out cannot grow it without bound.
pub fn check_trash_quota(
    mail_root: &Path,
    address: &str,
    maildir_root: &Path,
    bytes: impl FnOnce() -> Result<u64, crate::imap::MailboxError>,
) -> Result<(), crate::imap::MailboxError> {
    check_store_quota_with(mail_root, address, maildir_root, true, bytes)
}

fn check_store_quota_with(
    mail_root: &Path,
    address: &str,
    maildir_root: &Path,
    grace: bool,
    bytes: impl FnOnce() -> Result<u64, crate::imap::MailboxError>,
) -> Result<(), crate::imap::MailboxError> {
    let graced = |limit: u64| {
        if grace {
            limit.saturating_add(limit / 10)
        } else {
            limit
        }
    };
    let Some(config) = store_quotas(mail_root) else {
        return Ok(());
    };
    let domain = store_domain(address).ok_or(crate::imap::MailboxError::Unavailable)?;
    let user_limit = user_quota(&config.users, address).map(graced);
    let domain_limit =
        domain_quota_of(&config.domains, &domain).map(|limit| (domain.as_str(), graced(limit)));
    if user_limit.is_none() && domain_limit.is_none() {
        return Ok(());
    }
    let usage_limits = UsageLimits {
        max_entries: DELIVERY_SCAN_ENTRIES,
        ..UsageLimits::default()
    };
    let view = MaildirDomainUsage {
        mail_root: mail_root.to_path_buf(),
        limits: usage_limits,
    };
    match quota_failure(
        user_limit,
        domain_limit,
        Some(&view),
        maildir_root,
        usage_limits,
        bytes()?,
    ) {
        Some(failure) if failure.code == 452 => Err(crate::imap::MailboxError::OverQuota),
        Some(_) => Err(crate::imap::MailboxError::Unavailable),
        None => Ok(()),
    }
}

/// The limits [`check_store_quota`] enforces for `address`, with current
/// usage, for IMAP QUOTA (RFC 9208): `(root name, used bytes, limit bytes)`.
pub fn store_quota_usage(
    mail_root: &Path,
    address: &str,
    maildir_root: &Path,
) -> Result<Vec<(String, u64, u64)>, crate::imap::MailboxError> {
    let Some(config) = store_quotas(mail_root) else {
        return Ok(Vec::new());
    };
    let domain = store_domain(address).ok_or(crate::imap::MailboxError::Unavailable)?;
    let usage_limits = UsageLimits {
        max_entries: DELIVERY_SCAN_ENTRIES,
        ..UsageLimits::default()
    };
    let mut roots = Vec::new();
    if let Some(limit) = user_quota(&config.users, address) {
        let used =
            match USAGE_CACHE.usage(maildir_root, usage_limits, USAGE_CACHE_TTL, Instant::now()) {
                Ok(summary) => summary.bytes,
                Err(_) if !maildir_root.exists() => 0,
                Err(_) => return Err(crate::imap::MailboxError::Unavailable),
            };
        roots.push(("User quota".to_owned(), used, limit));
    }
    if let Some(limit) = domain_quota_of(&config.domains, &domain) {
        let view = MaildirDomainUsage {
            mail_root: mail_root.to_path_buf(),
            limits: usage_limits,
        };
        let used = view
            .used_bytes(&domain)
            .map_err(|_| crate::imap::MailboxError::Unavailable)?;
        roots.push(("Domain quota".to_owned(), used, limit));
    }
    Ok(roots)
}

/// Add a successful user write to the cached usage totals.
pub fn charge_store_quota(mail_root: &Path, address: &str, maildir_root: &Path, bytes: u64) {
    charge_usage(
        mail_root,
        store_domain(address).as_deref(),
        maildir_root,
        bytes,
    );
}

fn store_domain(address: &str) -> Option<String> {
    let (_, domain) = address.rsplit_once('@')?;
    Some(domain.trim().trim_end_matches('.').to_ascii_lowercase())
}

impl MaildirSink {
    pub fn new(
        mail_root: impl Into<PathBuf>,
        limits: MaildirLimits,
    ) -> Result<Self, MaildirSinkError> {
        limits
            .validate()
            .map_err(|_| MaildirSinkError::InvalidLimits)?;
        let mail_root = mail_root.into();
        if !mail_root.is_dir() {
            return Err(MaildirSinkError::InvalidRoot);
        }
        Ok(Self {
            mail_root: mail_root.clone(),
            limits,
            quotas: Vec::new(),
            domain_quotas: Vec::new(),
            domain_usage: None,
            live_quotas: false,
            aliases: None,
            alias_forwarder: None,
            sieve: None,
            sender: None,
            usage_limits: UsageLimits {
                max_entries: DELIVERY_SCAN_ENTRIES,
                ..UsageLimits::default()
            },
            overrides: crate::mail_home::HomeOverrides::new(),
            allowed_home_roots: vec![mail_root],
            marks: None,
            lists: None,
            srs: None,
            dav_root: None,
            reply_authserv: None,
            directory: None,
        })
    }

    /// Apply incoming iTIP REPLY mails to the organiser's events ([`crate::itip`]).
    pub fn with_dav_root(mut self, dav_root: Option<PathBuf>) -> Self {
        self.dav_root = dav_root;
        self
    }

    /// Addresses the recipient may send as count as its own for iTIP updates.
    pub fn with_directory(mut self, directory: Arc<dyn crate::mx::RecipientDirectory>) -> Self {
        self.directory = Some(directory);
        self
    }

    /// Rewrite the envelope sender of Sieve redirects to external targets.
    pub fn with_srs(mut self, srs: Option<crate::mx::SrsRewriter>) -> Self {
        self.srs = srs;
        self
    }

    /// Envelope sender for a forward to `target`: SRS-rewritten when
    /// the target is not hosted here, so SPF passes at the receiver. A sender
    /// SRS cannot carry becomes the null sender, as in the MX.
    fn redirect_sender(&self, target: &str) -> Result<Option<String>, ()> {
        let (Some(srs), Some(sender)) = (self.srs.as_ref(), self.sender.as_deref()) else {
            return Ok(self.sender.clone());
        };
        let domain = target.rsplit_once('@').map_or("", |(_, domain)| domain);
        let hosted = match &self.directory {
            Some(directory) => directory.is_local_domain(domain).map_err(|_| ())?,
            None => self.hosted(domain),
        };
        if hosted {
            return Ok(Some(sender.to_owned()));
        }
        Ok(srs.forward(sender).ok())
    }

    // shortcut: "hosted here" means a domain directory under the mail root; pass the directory's is_local_domain if homes move elsewhere.
    fn hosted(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        !domain.is_empty()
            && !domain.starts_with('.')
            && !domain.contains(['/', '\\'])
            && self.mail_root.join(&domain).is_dir()
    }

    /// The MX's authserv-id: REPLY mail needs DMARC passed under it, or a
    /// hosted From without our results (submission); None trusts no REPLY.
    pub fn with_reply_authserv(mut self, authserv_id: Option<String>) -> Self {
        self.reply_authserv = authserv_id;
        self
    }

    /// Apply caller-supplied `identity_userdb.home` overrides.
    pub fn with_home_overrides(mut self, overrides: crate::mail_home::HomeOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    /// Additional roots an override may point into. The mail root is always
    /// allowed.
    pub fn with_allowed_home_roots(mut self, roots: Vec<PathBuf>) -> Self {
        for root in roots {
            if !self.allowed_home_roots.contains(&root) {
                self.allowed_home_roots.push(root);
            }
        }
        self
    }

    /// Add or replace a per-user quota (`user@domain` → bytes).
    #[cfg(test)]
    pub fn with_quota(mut self, address: &str, limit_bytes: u64) -> Result<Self, MaildirSinkError> {
        if limit_bytes == 0 || self.quotas.len() >= 10_000 {
            return Err(if limit_bytes == 0 {
                MaildirSinkError::InvalidAddress
            } else {
                MaildirSinkError::TooManyQuotas
            });
        }
        let (address, _) = self.resolve(address).map_err(|error| match error {
            ResolveError::Address => MaildirSinkError::InvalidAddress,
            ResolveError::Home => MaildirSinkError::InvalidHome,
        })?;
        self.quotas
            .retain(|(known, _)| !known.eq_ignore_ascii_case(&address));
        self.quotas.push((address, limit_bytes));
        Ok(self)
    }

    /// Add or replace a domain quota. Delivery requires a [`DomainUsageView`]
    /// to be installed (for example by [`Self::with_quota_config`]); without
    /// one, delivery for that domain defers instead of guessing usage.
    #[cfg(test)]
    pub fn with_domain_quota(
        mut self,
        domain: &str,
        limit_bytes: u64,
    ) -> Result<Self, MaildirSinkError> {
        let domain = normalize_domain(domain)?;
        if limit_bytes == 0 {
            return Err(MaildirSinkError::InvalidDomain);
        }
        if self.domain_quotas.len() >= 10_000 {
            return Err(MaildirSinkError::TooManyQuotas);
        }
        self.domain_quotas
            .retain(|(known, _)| !known.eq_ignore_ascii_case(&domain));
        self.domain_quotas.push((domain, limit_bytes));
        Ok(self)
    }

    /// Install the bounded domain-usage source used by domain quotas.
    #[cfg(test)]
    pub fn with_domain_usage(mut self, usage: Arc<dyn DomainUsageView + Send + Sync>) -> Self {
        self.domain_usage = Some(usage);
        self
    }

    /// Expand local aliases/catch-all targets at RCPT and delivery. External
    /// forwarding is rejected because no queue publisher is wired here.
    pub fn with_alias_resolver(mut self, resolver: AliasResolver) -> Self {
        self.aliases = Some(resolver);
        self
    }

    /// Allow resolved forward targets to be published through this seam.
    pub fn with_alias_forwarder(
        mut self,
        forwarder: Arc<dyn AliasForwarder + Send + Sync>,
    ) -> Self {
        self.alias_forwarder = Some(forwarder);
        self
    }

    /// Apply per-recipient Sieve scripts on top of the normal delivery.
    /// Per-mailbox safe/blocked senders adjust the Junk decision.
    pub fn with_sender_lists(mut self, lists: Arc<crate::sender_lists::SenderLists>) -> Self {
        self.lists = Some(lists);
        self
    }

    pub fn with_sieve(mut self, scripts: Arc<SieveScripts>) -> Self {
        self.sieve = Some(scripts);
        self
    }

    /// Apply every per-user and per-domain quota from an operator
    /// configuration (for example one loaded from
    /// [`crate::quota_store::QuotaStore`]). Domain quotas install a bounded
    /// [`MaildirDomainUsage`] scan unless a view is already present.
    #[cfg(test)]
    pub fn with_quota_config(
        mut self,
        config: &crate::quota_report::QuotaConfig,
    ) -> Result<Self, MaildirSinkError> {
        config
            .validate()
            .map_err(|_| MaildirSinkError::InvalidQuotaConfig)?;
        for (address, limit) in &config.users {
            // One entry no mailbox can match must not stop the server.
            if !crate::quota_store::deliverable(address) {
                eprintln!("rmail: quota for {address:?} skipped: not a mailbox address");
                continue;
            }
            self = self
                .with_quota(address, *limit)
                .map_err(|_| MaildirSinkError::InvalidQuotaConfig)?;
        }
        for (domain, limit) in &config.domains {
            self = self
                .with_domain_quota(domain, *limit)
                .map_err(|_| MaildirSinkError::InvalidQuotaConfig)?;
        }
        if !self.domain_quotas.is_empty() && self.domain_usage.is_none() {
            self.domain_usage = Some(Arc::new(MaildirDomainUsage::new(
                self.mail_root.clone(),
                self.usage_limits,
            )?));
        }
        Ok(self)
    }

    /// Enforce the quotas installed for the mail root
    /// ([`install_store_quota`]) as they are at each delivery, so an admin
    /// edit reaches long-lived LMTP connections too.
    pub fn with_live_quotas(mut self) -> Self {
        self.live_quotas = true;
        if self.domain_usage.is_none() {
            self.domain_usage = Some(Arc::new(MaildirDomainUsage {
                mail_root: self.mail_root.clone(),
                limits: self.usage_limits,
            }));
        }
        self
    }

    fn quota(&self, address: &str) -> Option<u64> {
        if self.live_quotas {
            return store_quotas(&self.mail_root)
                .and_then(|config| user_quota(&config.users, address));
        }
        user_quota(&self.quotas, address)
    }

    fn domain_quota(&self, domain: &str) -> Option<u64> {
        if self.live_quotas {
            return store_quotas(&self.mail_root)
                .and_then(|config| domain_quota_of(&config.domains, domain));
        }
        domain_quota_of(&self.domain_quotas, domain)
    }

    fn resolve(&self, address: &str) -> Result<(String, PathBuf), ResolveError> {
        let address = address.trim();
        let (user, domain) = address.split_once('@').ok_or(ResolveError::Address)?;
        if user.is_empty() || domain.is_empty() {
            return Err(ResolveError::Address);
        }
        let user = AuthenticatedUser {
            username: user.to_ascii_lowercase(),
            domain: Some(domain.to_ascii_lowercase()),
        };
        let path = crate::mail_home::resolve_user_maildir(
            &self.mail_root,
            &user,
            self.overrides.get_for(&user),
            &self.allowed_home_roots,
        )
        .map_err(|error| match error {
            crate::mail_home::HomePathError::InvalidAddress => ResolveError::Address,
            _ => ResolveError::Home,
        })?;
        Ok((quota_address(address), path))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResolveError {
    Address,
    Home,
}

/// Maildir++ folder path for `mailbox` below one user's Maildir root.
fn folder_path(maildir_root: &Path, mailbox: &str) -> Option<PathBuf> {
    let mailbox = mailbox.trim();
    if mailbox.eq_ignore_ascii_case("INBOX") {
        return None;
    }
    crate::maildir_mailbox::folder_dir_name(mailbox).map(|directory| maildir_root.join(directory))
}

/// One outcome for several copies: a failure over success, the first
/// temporary failure over a permanent one (so the retry happens).
fn merged(outcome: DeliveryResult, result: DeliveryResult) -> DeliveryResult {
    let temporary =
        |result: &DeliveryResult| matches!(result, DeliveryResult::Failed(f) if f.code / 100 == 4);
    if matches!(outcome, DeliveryResult::Delivered) || (temporary(&result) && !temporary(&outcome))
    {
        result
    } else {
        outcome
    }
}

/// Where a `fileinto` of `mailbox` lands, or `None` for INBOX: the name is
/// unusable, or it would create a folder past the mailbox's folder limit (so
/// a script cannot create folders without bound). The server's own Junk is
/// exempt: spam must not land in INBOX because the user has many folders.
fn fileinto_folder(maildir_root: &Path, mailbox: &str) -> Option<PathBuf> {
    // Any case of Junk is the server's Junk (as special-use and retention
    // match it), so `fileinto "junk"` neither escapes nor bypasses the cap;
    // a folder the user already has in that exact case is kept.
    let mailbox = if mailbox.trim().eq_ignore_ascii_case("Junk")
        && !folder_path(maildir_root, mailbox).is_some_and(|folder| folder.is_dir())
    {
        "Junk"
    } else {
        mailbox
    };
    let folder = folder_path(maildir_root, mailbox)?;
    let capped = mailbox != "Junk"
        && !folder.is_dir()
        && crate::maildir_mailbox::folder_count(maildir_root)
            >= crate::maildir_mailbox::MaildirMailboxLimits::default().max_mailboxes;
    (!capped).then_some(folder)
}

#[cfg(test)]
fn normalize_domain(domain: &str) -> Result<String, MaildirSinkError> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || domain.len() > 253
        || domain.contains(['/', '\\', '@'])
        || domain
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(MaildirSinkError::InvalidDomain);
    }
    Ok(domain)
}

/// Upper bound on directory entries inspected per sweep.
const MARKER_SWEEP_ENTRIES: usize = 4096;

/// Remove markers older than the TTL, at most once per hour per process.
fn sweep_stale_markers(mail_root: &Path) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST_SWEEP: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now();
    let secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let last = LAST_SWEEP.load(Ordering::Relaxed);
    if secs.saturating_sub(last) < 3600
        || LAST_SWEEP
            .compare_exchange(last, secs, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    sweep_markers(
        &mail_root.join(DELIVERED_MARKERS),
        now,
        DELIVERED_MARKER_TTL,
    );
}

/// Per-day vacation reply counter (`<UTC day> <count>`) in the marker
/// directory; its dot name keeps it out of the marker sweep.
const VACATION_DAY_COUNTER: &str = ".day";

/// Vacation replies counted in `counter` on `day` (0 for another day).
fn vacation_replies_on(counter: &Path, day: u64) -> usize {
    std::fs::read_to_string(counter)
        .ok()
        .and_then(|text| {
            let (counted, sent) = text.trim().split_once(' ')?;
            (counted.parse::<u64>().ok()? == day).then(|| sent.parse().ok())?
        })
        .unwrap_or(0)
}

/// Remove markers in `dir` at least `ttl` old (dot files are no markers);
/// returns (removed, kept markers written within the last day).
fn sweep_markers(dir: &Path, now: std::time::SystemTime, ttl: Duration) -> (usize, usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let (mut removed, mut last_day) = (0, 0);
    for entry in entries.take(MARKER_SWEEP_ENTRIES).flatten() {
        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let age = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok());
        match age {
            Some(age) if age >= ttl => {
                if std::fs::remove_file(entry.path()).is_ok() {
                    removed += 1;
                }
            }
            Some(age) if age < Duration::from_secs(86_400) => last_day += 1,
            _ => {}
        }
    }
    (removed, last_day)
}

impl MaildirSink {
    /// Write one copy at most once per envelope recipient across retries.
    fn once(
        &mut self,
        copy: &str,
        write: impl FnOnce(&mut Self) -> DeliveryResult,
    ) -> DeliveryResult {
        let marker = self.marks.as_ref().map(|marks| {
            let digest = Sha256::new()
                .chain_update(&marks.envelope)
                .chain_update(copy.trim().to_ascii_lowercase().as_bytes())
                .finalize();
            let name: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            self.mail_root.join(DELIVERED_MARKERS).join(name)
        });
        if let Some(marker) = &marker
            && std::fs::metadata(marker)
                .and_then(|metadata| metadata.modified())
                .ok()
                .and_then(|modified| modified.elapsed().ok())
                .is_some_and(|age| age < DELIVERED_MARKER_TTL)
        {
            // Track it so full success clears it; otherwise a later new
            // delivery of the same bytes would be silently skipped.
            if let Some(marks) = self.marks.as_mut() {
                marks.recorded.push(marker.clone());
            }
            return DeliveryResult::Delivered;
        }
        let result = write(self);
        if let (DeliveryResult::Delivered, Some(marker), Some(marks)) =
            (&result, marker, self.marks.as_mut())
        {
            // Best effort: without a marker a retry duplicates, as before.
            let written = marker
                .parent()
                .is_some_and(|dir| std::fs::create_dir_all(dir).is_ok())
                && std::fs::File::create(&marker).is_ok();
            if written {
                marks.recorded.push(marker);
            }
        }
        result
    }

    /// A resource's calendar changes only through bookings submitted here
    /// ([`crate::resources`]), never through delivered mail; a failed lookup
    /// counts as a resource.
    fn resource(&self, owner: &str) -> bool {
        self.directory
            .as_ref()
            .is_some_and(|d| !matches!(d.is_resource(owner), Ok(false)))
    }

    fn deliver_direct(&mut self, address: &str, message: &[u8]) -> DeliveryResult {
        let (address, maildir_path) = match self.resolve(address) {
            Ok(resolved) => resolved,
            Err(ResolveError::Address) => {
                return DeliveryResult::Failed(Failure::permanent("5.1.1", "No such user here"));
            }
            Err(ResolveError::Home) => {
                return DeliveryResult::Failed(Failure::permanent("5.3.0", "Mailbox is invalid"));
            }
        };
        self.deliver_checked(&address, &maildir_path, None, message)
    }

    /// Run the recipient's Sieve script (when present) and apply its actions.
    fn deliver_recipient(&mut self, address: &str, message: &[u8]) -> DeliveryResult {
        let junk = crate::spam_policy::is_junk(message);
        // The answer is still delivered as mail; spam never touches a calendar.
        if !junk
            && let Some(root) = self.dav_root.clone()
            && let Ok((owner, _)) = self.resolve(address)
            && !self.resource(&owner)
        {
            // The recipient address (maybe an alias) and the mailbox count as
            // the recipient's identities.
            let identities = [owner.as_str(), address];
            let authserv = self.reply_authserv.as_deref();
            let hosted = |domain: &str| self.hosted(domain);
            crate::itip::apply_reply(&root, &owner, &identities, authserv, hosted, message);
            let owns = |a: &str| {
                identities.iter().any(|i| i.eq_ignore_ascii_case(a))
                    || self
                        .directory
                        .as_ref()
                        .is_some_and(|d| matches!(d.may_send_as(a, &owner), Ok(true)))
            };
            // A hosted organiser with a mailbox here: its own calendar decides.
            let organiser_home = |from: &str| {
                let (_, domain) = from.rsplit_once('@')?;
                self.hosted(domain)
                    .then(|| self.resolve(from).ok())
                    .flatten()
                    .filter(|(_, maildir)| maildir.is_dir())
                    .map(|(home, _)| home)
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            crate::itip::apply_update(&root, &owner, owns, organiser_home, authserv, message, now);
        }
        // Without a filter script, "Move mail marked as spam to Junk" is the
        // default: mail the filter tagged (X-Spam: Yes) goes to Junk too.
        let Some(scripts) = self.sieve.clone() else {
            return self.keep(address, junk || spam_tagged(message), message);
        };
        let Ok((resolved, maildir_path)) = self.resolve(address) else {
            return DeliveryResult::Failed(Failure::permanent("5.1.1", "No such user here"));
        };
        let address = resolved;
        let Some(script) = scripts.get(&address) else {
            return self.keep(&address, junk || spam_tagged(message), message);
        };
        // The script cannot run: the default delivery, spam tag included.
        let Ok(view) = MessageView::new(message, self.sender.as_deref(), &address) else {
            return self.keep(&address, junk || spam_tagged(message), message);
        };
        let outcome = match sieve_exec::execute(script, &view) {
            Ok(outcome) => outcome,
            Err(_) => {
                return DeliveryResult::Failed(Failure::temporary(
                    "4.3.0",
                    "Message filter is unavailable",
                ));
            }
        };
        // RFC 5228 §2.10.3: one copy per mailbox / redirect target; "INBOX" is keep.
        let mut filed: Vec<String> = Vec::new();
        let mut redirected: Vec<String> = Vec::new();
        // A forward the remote-domain policy refuses keeps the mail here.
        let mut forward_refused = false;
        let delivered_to = passed_through(message);
        for action in &outcome.actions {
            let mailbox = match action {
                SieveAction::Keep => Some("INBOX"),
                SieveAction::FileInto { mailbox, .. } => Some(mailbox.trim()),
                // Spam is never forwarded: it would cost our sending IP its
                // reputation. File the copy in Junk instead.
                SieveAction::Redirect { .. } if junk => Some("Junk"),
                // A redirect to the recipient itself, to an address already in
                // Delivered-To, in a second pass through this mailbox or beyond
                // the cap would loop or amplify; keep the message locally instead.
                SieveAction::Redirect {
                    address: target, ..
                } if target.trim().eq_ignore_ascii_case(&address)
                    || delivered_to.iter().any(|seen| {
                        seen.eq_ignore_ascii_case(target.trim())
                            || seen.eq_ignore_ascii_case(&address)
                    })
                    || (redirected.len() >= MAX_SIEVE_REDIRECTS
                        && !redirected
                            .iter()
                            .any(|known| known.eq_ignore_ascii_case(target.trim()))) =>
                {
                    Some("INBOX")
                }
                _ => None,
            };
            if let Some(mailbox) = mailbox {
                // A fileinto that falls back to INBOX is INBOX, so a later
                // keep in the same script stores no second copy.
                let key = if mailbox.eq_ignore_ascii_case("INBOX")
                    || fileinto_folder(&maildir_path, mailbox).is_none()
                {
                    "INBOX"
                } else {
                    mailbox
                };
                if filed.iter().any(|known| known == key) {
                    continue;
                }
                filed.push(key.to_owned());
                let result = self.once(&format!("{address}\0{key}"), |sink| {
                    if key == "INBOX" {
                        sink.deliver_checked(&address, &maildir_path, None, message)
                    } else {
                        sink.deliver_fileinto(&address, &maildir_path, key, message)
                    }
                });
                if !matches!(result, DeliveryResult::Delivered) {
                    return result;
                }
                continue;
            }
            match action {
                SieveAction::Keep | SieveAction::FileInto { .. } | SieveAction::Discard => {}
                SieveAction::Redirect {
                    address: target, ..
                } => {
                    let target = target.trim();
                    if redirected
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(target))
                    {
                        continue;
                    }
                    redirected.push(target.to_owned());
                    if !crate::remote_domains::allows(
                        crate::remote_domains::Automatic::Forward,
                        target,
                    ) {
                        forward_refused = true;
                        continue;
                    }
                    let target = &target.to_owned();
                    let Some(forwarder) = self.alias_forwarder.clone() else {
                        return DeliveryResult::Failed(Failure::permanent(
                            "5.7.1",
                            "Filter forwarding is not configured",
                        ));
                    };
                    let Ok(sender) = self.redirect_sender(target) else {
                        return DeliveryResult::Failed(Failure::temporary(
                            "4.3.0",
                            "Recipient directory unavailable",
                        ));
                    };
                    let copy = format!("{address}\0redirect\0{target}");
                    let hop = with_delivered_to(&address, message);
                    let result = self.once(&copy, |_| {
                        match forwarder.publish(
                            sender.as_deref(),
                            std::slice::from_ref(target),
                            &hop,
                        ) {
                            Ok(()) => DeliveryResult::Delivered,
                            Err(_) => DeliveryResult::Failed(Failure::temporary(
                                "4.3.0",
                                "Filter forwarding is temporarily unavailable",
                            )),
                        }
                    });
                    if !matches!(result, DeliveryResult::Delivered) {
                        return result;
                    }
                }
                SieveAction::Reject { reason, .. } => {
                    // The null sender gets no DSN anyway: keep the plain refusal.
                    if self.sender.is_none() {
                        return DeliveryResult::Failed(Failure::permanent(
                            "5.7.1",
                            "Message rejected by filter",
                        ));
                    }
                    // The mail is already accepted: a DSN would go to a
                    // possibly forged sender (backscatter). File it in Junk
                    // with the reason; discard when Junk cannot take it.
                    let reason: String = reason
                        .chars()
                        .map(|c| if c.is_control() { ' ' } else { c })
                        .take(200)
                        .collect();
                    let mut held =
                        format!("{SIEVE_REJECT_HEADER}: {}\r\n", reason.trim()).into_bytes();
                    held.extend_from_slice(message);
                    let result = self.once(&format!("{address}\0reject"), |sink| {
                        sink.deliver_fileinto(&address, &maildir_path, "Junk", &held)
                    });
                    if !matches!(result, DeliveryResult::Delivered) {
                        eprintln!("sieve reject: Junk unavailable for {address}, discarded");
                    }
                    return DeliveryResult::Delivered;
                }
                SieveAction::Vacation {
                    reason,
                    subject,
                    days,
                    handle,
                    addresses,
                    ..
                } => {
                    // Best effort: an auto-reply never fails the delivery.
                    if !junk {
                        self.vacation(
                            &address,
                            &maildir_path,
                            message,
                            &Reply {
                                reason,
                                subject: subject.as_deref(),
                                days: *days,
                                handle: handle.as_deref(),
                                addresses,
                            },
                        );
                    }
                }
            }
        }
        if (outcome.implicit_keep || forward_refused) && !filed.iter().any(|known| known == "INBOX")
        {
            // A script that ran out of budget decided nothing about spam.
            let junk = junk || (outcome.unfinished && spam_tagged(message));
            return self.keep(&address, junk, message);
        }
        DeliveryResult::Delivered
    }

    /// RFC 5230 auto-reply: at most once per sender per `days`, never to
    /// lists, bulk or automatic mail, the null sender, or mail not addressed
    /// to this mailbox.
    fn vacation(&mut self, address: &str, maildir_path: &Path, message: &[u8], reply: &Reply<'_>) {
        let Some(forwarder) = self.alias_forwarder.clone() else {
            return;
        };
        let Some(sender) = self.sender.clone().map(|s| s.to_ascii_lowercase()) else {
            return;
        };
        if !crate::remote_domains::allows(crate::remote_domains::Automatic::Reply, &sender) {
            return;
        }
        let local = sender.split('@').next().unwrap_or("");
        if sender.eq_ignore_ascii_case(address)
            || local.eq_ignore_ascii_case("mailer-daemon")
            || local.starts_with("owner-")
            || local.ends_with("-request")
            || local.eq_ignore_ascii_case("postmaster")
        {
            return;
        }
        let (head, _) = crate::mime::split(message);
        let fields = crate::mime::header_fields(head);
        let header = |name: &str| {
            crate::mime::header(&fields, name)
                .unwrap_or("")
                .to_ascii_lowercase()
        };
        if (!header("auto-submitted").is_empty() && header("auto-submitted") != "no")
            || matches!(header("precedence").as_str(), "bulk" | "list" | "junk")
            || !header("list-id").is_empty()
            || !header("list-unsubscribe").is_empty()
        {
            return;
        }
        let mine: Vec<String> = std::iter::once(address)
            .chain(reply.addresses.iter().map(String::as_str))
            .map(quota_address)
            .collect();
        // Whole addresses (RFC 5230 §4.5): bob@ must not match jimbob@.
        // Every such field: a message may repeat To/Cc or carry Resent-* blocks.
        let visible: Vec<String> = fields
            .iter()
            .filter(|(name, _)| matches!(name.as_str(), "to" | "cc" | "resent-to" | "resent-cc"))
            .flat_map(|(_, value)| crate::activesync::addresses(value))
            .collect();
        if !mine.iter().any(|own| visible.contains(own)) {
            return;
        }
        // Our own MX says the sender is forged: no reply (backscatter).
        if let Some(authserv) = self.reply_authserv.as_deref()
            && crate::itip::own_results(message, authserv, |part| {
                part.starts_with("spf=fail") || part.starts_with("dmarc=fail")
            })
        {
            return;
        }
        // One marker per correspondent (and handle/reason) in the Maildir.
        let marker_dir = maildir_path.join(".rmail-vacation");
        let key = {
            use sha2::Digest as _;
            let digest = sha2::Sha256::digest(
                format!("{sender}\0{}", reply.handle.unwrap_or(reply.reason)).as_bytes(),
            );
            digest
                .iter()
                .take(16)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let marker = marker_dir.join(key);
        let window = Duration::from_secs(reply.days.saturating_mul(86_400));
        let recent = std::fs::metadata(&marker)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < window);
        if recent {
            return;
        }
        // Expired markers go (they count toward quota). The daily cap uses a
        // counter file, not the (bounded) marker scan.
        let keep = window.max(Duration::from_secs(86_400));
        sweep_markers(&marker_dir, std::time::SystemTime::now(), keep);
        let counter = marker_dir.join(VACATION_DAY_COUNTER);
        let day = crate::util::unix_now() / 86_400;
        let sent = vacation_replies_on(&counter, day);
        if sent >= MAX_VACATION_REPLIES_PER_DAY || std::fs::create_dir_all(&marker_dir).is_err() {
            return;
        }
        // An expired marker still sits at `marker` when `sweep_markers` is bounded.
        let _ = std::fs::remove_file(&marker);
        if std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
            .is_err()
        {
            return;
        }
        let original_subject = crate::mime::header(&fields, "subject")
            .map(crate::mime::decode_words)
            .unwrap_or_default();
        let subject = reply
            .subject
            .map(str::to_owned)
            .unwrap_or_else(|| format!("Auto: {original_subject}"));
        let message_id = crate::mime::header(&fields, "message-id")
            .unwrap_or("")
            .trim()
            .to_owned();
        let response = vacation_message(address, &sender, &subject, &message_id, reply.reason);
        // Sent with the null sender, so it can never cause another auto-reply loop.
        if forwarder
            .publish(None, std::slice::from_ref(&sender), &response)
            .is_err()
        {
            let _ = std::fs::remove_file(&marker);
            return;
        }
        let _ =
            crate::util::write_atomic(&counter, format!("{day} {}", sent + 1).as_bytes(), 0o600);
    }

    /// The default delivery (no Sieve decision): INBOX, or Junk when MX
    /// marked the message as spam. Explicit Sieve keep/fileinto still win.
    fn keep(&mut self, address: &str, junk: bool, message: &[u8]) -> DeliveryResult {
        // A mailbox's safe senders never go to Junk; its blocked senders do.
        let junk = match self.lists.as_ref() {
            Some(lists) => {
                let senders: Vec<String> = self
                    .sender
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .chain(crate::dkim::from_address(message))
                    .collect();
                // The From header is the sender's claim: a safe sender whose
                // mail our own MX found forged (dmarc=fail) is not exempt.
                let forged = self.reply_authserv.as_deref().is_some_and(|authserv| {
                    crate::itip::own_results(message, authserv, |part| {
                        part.starts_with("dmarc=fail")
                    })
                });
                let claimed = crate::dkim::from_addresses(message);
                match lists.for_mailbox(address, &senders, &claimed) {
                    Some(crate::sender_lists::ListKind::Allow) if forged => junk,
                    Some(crate::sender_lists::ListKind::Allow) => false,
                    Some(crate::sender_lists::ListKind::Block) => true,
                    None => junk,
                }
            }
            None => junk,
        };
        if !junk {
            return self.once(&format!("{address}\0INBOX"), |sink| {
                sink.deliver_direct(address, message)
            });
        }
        let Ok((address, maildir_path)) = self.resolve(address) else {
            return DeliveryResult::Failed(Failure::permanent("5.1.1", "No such user here"));
        };
        self.once(&format!("{address}\0Junk"), |sink| {
            sink.deliver_fileinto(&address, &maildir_path, "Junk", message)
        })
    }

    /// Deliver into one Maildir++ folder below the user's Maildir root.
    fn deliver_fileinto(
        &mut self,
        address: &str,
        maildir_path: &Path,
        mailbox: &str,
        message: &[u8],
    ) -> DeliveryResult {
        // RFC 5228 2.10.5: a fileinto that cannot be done falls back to the
        // implicit keep. Bouncing would lose the mail for the sender (and
        // backscatter forged ones) over a folder name the script allowed.
        let Some(folder) = fileinto_folder(maildir_path, mailbox) else {
            eprintln!("sieve: fileinto folder {mailbox:?} is not usable; kept in INBOX");
            return self.deliver_checked(address, maildir_path, Some(maildir_path), message);
        };
        self.deliver_checked(address, &folder, Some(maildir_path), message)
    }

    fn deliver_checked(
        &mut self,
        address: &str,
        maildir_path: &Path,
        usage_root: Option<&Path>,
        message: &[u8],
    ) -> DeliveryResult {
        if message.len() as u64 > self.limits.max_message_bytes {
            return DeliveryResult::Failed(Failure::permanent("5.2.3", "Message too large"));
        }
        let usage_root = usage_root.unwrap_or(maildir_path);
        let domain_limit = address
            .rsplit_once('@')
            .and_then(|(_, domain)| Some((domain, self.domain_quota(domain)?)));
        if let Some(failure) = quota_failure(
            self.quota(address),
            domain_limit,
            self.domain_usage
                .as_deref()
                .map(|view| view as &dyn DomainUsageView),
            usage_root,
            self.usage_limits,
            message.len() as u64,
        ) {
            return DeliveryResult::Failed(failure);
        }
        let maildir = if maildir_path.is_dir() {
            Maildir::open(maildir_path).or_else(|_| Maildir::create(maildir_path))
        } else {
            Maildir::create(maildir_path)
        };
        let Ok(maildir) = maildir else {
            return DeliveryResult::Failed(Failure::temporary(
                "4.2.0",
                "Mailbox is temporarily unavailable",
            ));
        };
        match maildir.deliver(message, self.limits) {
            Ok(_) => {
                let domain = address.rsplit_once('@').map(|(_, domain)| domain);
                charge_usage(&self.mail_root, domain, usage_root, message.len() as u64);
                DeliveryResult::Delivered
            }
            Err(MaildirError::TooLarge) => {
                DeliveryResult::Failed(Failure::permanent("5.2.3", "Message too large"))
            }
            Err(MaildirError::InvalidRoot) => {
                DeliveryResult::Failed(Failure::permanent("5.3.0", "Mailbox is invalid"))
            }
            Err(_) => DeliveryResult::Failed(Failure::temporary(
                "4.2.0",
                "Mailbox is temporarily unavailable",
            )),
        }
    }

    /// Whether the configured alias store expands `address`.
    pub fn is_alias(&self, address: &str) -> bool {
        matches!(self.alias_plan(address), Some(Ok(_)))
    }

    fn alias_plan(&self, address: &str) -> Option<Result<DeliveryPlan, PlanError>> {
        let forwarding = if self.alias_forwarder.is_some() {
            Forwarding::Allowed
        } else {
            Forwarding::Unsupported
        };
        self.aliases
            .as_ref()
            .map(|resolver| plan(resolver, address, PlanLimits::default(), forwarding))
    }
}

impl RecipientSink for MaildirSink {
    fn rcpt(&mut self, address: &str) -> RcptResult {
        match self.alias_plan(address) {
            Some(Ok(_)) => return RcptResult::Accepted,
            Some(Err(PlanError::ForwardingUnavailable)) => {
                return RcptResult::Rejected(Failure::permanent(
                    "5.7.1",
                    "Alias forwarding is not configured",
                ));
            }
            Some(Err(PlanError::InvalidAlias | PlanError::TooManyTargets)) => {
                return RcptResult::Rejected(Failure::permanent("5.1.1", "No such user here"));
            }
            Some(Err(PlanError::InvalidLimits | PlanError::UnknownRecipient)) | None => {}
        }
        match self.resolve(address) {
            Ok(_) => RcptResult::Accepted,
            Err(ResolveError::Address) => {
                RcptResult::Rejected(Failure::permanent("5.1.1", "No such user here"))
            }
            Err(ResolveError::Home) => {
                RcptResult::Rejected(Failure::permanent("5.3.0", "Mailbox is invalid"))
            }
        }
    }

    fn deliver(&mut self, address: &str, message: &[u8]) -> DeliveryResult {
        self.marked(address, message, |sink| {
            sink.deliver_planned(address, message)
        })
    }

    fn set_sender(&mut self, sender: Option<&str>) {
        self.sender = sender.map(str::to_owned);
    }
}

impl MaildirSink {
    /// Run `deliver` with markers, so a retry skips the copies already written.
    fn marked(
        &mut self,
        address: &str,
        message: &[u8],
        deliver: impl FnOnce(&mut Self) -> DeliveryResult,
    ) -> DeliveryResult {
        let envelope = Sha256::new()
            .chain_update(message)
            .chain_update([0])
            .chain_update(address.trim().to_ascii_lowercase().as_bytes())
            .chain_update([0])
            .finalize()
            .to_vec();
        self.marks = Some(DeliveryMarks {
            envelope,
            recorded: Vec::new(),
        });
        let result = deliver(self);
        if let Some(marks) = self.marks.take()
            && matches!(result, DeliveryResult::Delivered)
        {
            for marker in marks.recorded {
                let _ = std::fs::remove_file(marker);
            }
        }
        sweep_stale_markers(&self.mail_root);
        result
    }

    /// Deliver to every local member of an alias. One member that cannot take
    /// the mail (over quota, a broken filter) must not keep it from the
    /// others: all are tried, and one failure is reported at the end: the
    /// first temporary one if any (so that member is retried), else the first.
    /// The retry skips the members that already have it (delivery markers).
    fn deliver_members(&mut self, targets: &[String], message: &[u8]) -> DeliveryResult {
        let mut outcome = DeliveryResult::Delivered;
        for target in targets {
            let result = self.deliver_recipient(target, message);
            outcome = merged(outcome, result);
        }
        outcome
    }

    /// Queue `message` for the `targets` that `address` forwards to.
    fn publish(
        &mut self,
        forwarder: &dyn AliasForwarder,
        address: &str,
        targets: Vec<String>,
        message: &[u8],
    ) -> DeliveryResult {
        let hop = with_delivered_to(address, message);
        // Like Sieve redirects: targets not hosted here get the SRS
        // sender, so SPF passes at the receiver.
        let mut groups: Vec<(Option<String>, Vec<String>)> = Vec::new();
        for target in targets {
            let Ok(sender) = self.redirect_sender(&target) else {
                return DeliveryResult::Failed(Failure::temporary(
                    "4.3.0",
                    "Recipient directory unavailable",
                ));
            };
            match groups.iter_mut().find(|(s, _)| *s == sender) {
                Some((_, targets)) => targets.push(target),
                None => groups.push((sender, vec![target])),
            }
        }
        // Each job once per envelope: a retry (for a failed local
        // member or a failed second job) does not forward twice.
        for (sender, targets) in &groups {
            let copy = format!("{address}\0forward\0{}", targets.join("\0"));
            let published = self.once(&copy, |_| {
                match forwarder.publish(sender.as_deref(), targets, &hop) {
                    Ok(()) => DeliveryResult::Delivered,
                    Err(_) => DeliveryResult::Failed(Failure::temporary(
                        "4.3.0",
                        "Alias forwarding is temporarily unavailable",
                    )),
                }
            });
            if !matches!(published, DeliveryResult::Delivered) {
                return published;
            }
        }
        DeliveryResult::Delivered
    }

    /// Store `message` without running the mailbox's filter.
    pub fn deliver_unfiltered(&mut self, address: &str, message: &[u8]) -> DeliveryResult {
        let junk = crate::spam_policy::is_junk(message) || spam_tagged(message);
        self.marked(address, message, |sink| sink.keep(address, junk, message))
    }

    /// Send mail for the forward-only `address` on to its directory `targets`.
    pub fn forward(
        &mut self,
        address: &str,
        targets: Vec<String>,
        message: &[u8],
    ) -> DeliveryResult {
        if passed_through(message)
            .iter()
            .any(|seen| seen.eq_ignore_ascii_case(address))
        {
            return DeliveryResult::Failed(Failure::permanent("5.4.6", "Forwarding loop"));
        }
        let Some(forwarder) = self.alias_forwarder.clone() else {
            return forwarding_unavailable();
        };
        self.marked(address, message, |sink| {
            sink.publish(&*forwarder, address, targets, message)
        })
    }

    fn deliver_planned(&mut self, address: &str, message: &[u8]) -> DeliveryResult {
        match (self.alias_plan(address), self.alias_forwarder.clone()) {
            (Some(Ok(DeliveryPlan::Local(targets))), _) => {
                return self.deliver_members(&targets, message);
            }
            (Some(Ok(DeliveryPlan::Forward { local, forward })), Some(forwarder)) => {
                // A local member that fails must not hold back the outside
                // ones: forward anyway, and report both outcomes at the end.
                let result = self.deliver_members(&local, message);
                return merged(self.publish(&*forwarder, address, forward, message), result);
            }
            // alias_plan only plans forwards when a forwarder is installed.
            (Some(Err(PlanError::ForwardingUnavailable)), _)
            | (Some(Ok(DeliveryPlan::Forward { .. })), None) => {
                return forwarding_unavailable();
            }
            (Some(Err(PlanError::InvalidAlias | PlanError::TooManyTargets)), _) => {
                return DeliveryResult::Failed(Failure::permanent("5.1.1", "No such user here"));
            }
            (Some(Err(PlanError::InvalidLimits | PlanError::UnknownRecipient)) | None, _) => {}
        }
        self.deliver_recipient(address, message)
    }
}

fn forwarding_unavailable() -> DeliveryResult {
    DeliveryResult::Failed(Failure::permanent(
        "5.7.1",
        "Alias forwarding is not configured",
    ))
}

/// Addresses `message` already passed through: sending it there again loops.
fn passed_through(message: &[u8]) -> Vec<String> {
    crate::mime::header_fields(crate::mime::split(message).0)
        .into_iter()
        .filter(|(name, _)| name == "delivered-to")
        .map(|(_, value)| value.trim_matches(['<', '>', ' ']).to_owned())
        .collect()
}

/// Mark a locally redirected copy: each redirect adds one `Delivered-To:` line,
/// which the queue counts as a hop, so a redirect loop between two mailboxes
/// ends with 5.4.6 instead of running forever.
fn with_delivered_to(address: &str, message: &[u8]) -> Vec<u8> {
    let mut out = format!("Delivered-To: {address}\r\n").into_bytes();
    out.extend_from_slice(message);
    out
}

/// The parts of a Sieve `vacation` action delivery needs.
struct Reply<'a> {
    reason: &'a str,
    subject: Option<&'a str>,
    days: u64,
    handle: Option<&'a str>,
    addresses: &'a [String],
}

fn vacation_message(
    from: &str,
    to: &str,
    subject: &str,
    in_reply_to: &str,
    reason: &str,
) -> Vec<u8> {
    use base64::Engine as _;
    let clean = |value: &str| {
        value
            .chars()
            .filter(|c| !c.is_control())
            .take(900)
            .collect::<String>()
    };
    let subject = clean(subject);
    let subject = if subject.is_ascii() {
        subject
    } else {
        format!(
            "=?UTF-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(subject.as_bytes())
        )
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let domain = from.rsplit_once('@').map_or("localhost", |(_, d)| d);
    let nonce = crate::util::random_hex(6).unwrap_or_default();
    let mut head = format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {}\r\n\
Message-ID: <vacation.{now}.{nonce}@{domain}>\r\nAuto-Submitted: auto-replied (vacation)\r\n",
        crate::queue_dsn::rfc5322_date(now),
    );
    let in_reply_to = clean(in_reply_to);
    if !in_reply_to.is_empty() {
        head.push_str(&format!(
            "In-Reply-To: {in_reply_to}\r\nReferences: {in_reply_to}\r\n"
        ));
    }
    let normalized = reason.replace("\r\n", "\n").replace('\n', "\r\n");
    let body = base64::engine::general_purpose::STANDARD.encode(normalized.as_bytes());
    let mut wrapped = String::new();
    for line in body.as_bytes().chunks(76) {
        wrapped.push_str(std::str::from_utf8(line).unwrap_or(""));
        wrapped.push_str("\r\n");
    }
    format!(
        "{head}MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{wrapped}"
    )
    .into_bytes()
}

/// The spam filter tagged the message (`X-Spam: Yes` / `X-Spam-Flag: YES`).
fn spam_tagged(message: &[u8]) -> bool {
    crate::mime::header_fields(crate::mime::split(message).0)
        .iter()
        .any(|(name, value)| {
            (name == "x-spam" || name == "x-spam-flag") && value.trim().eq_ignore_ascii_case("yes")
        })
}

#[cfg(test)]
mod spam_tag_tests {
    #[test]
    fn spam_tags_are_recognised() {
        assert!(super::spam_tagged(b"X-Spam: Yes\r\nSubject: x\r\n\r\nbody"));
        assert!(super::spam_tagged(
            b"Subject: x\r\nX-Spam-Flag: YES\r\n\r\nbody"
        ));
        assert!(!super::spam_tagged(
            b"Subject: X-Spam: Yes\r\n\r\nX-Spam: Yes"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lmtp::{DeliveryResult, RcptResult, Session};
    use crate::maildir::MaildirLimits;
    use std::path::Path;

    #[test]
    fn usage_cache_serves_the_cached_total_within_the_ttl() {
        let (_root, mail_root) = root();
        let cache = UsageCache::default();
        let limits = UsageLimits::default();
        let start = Instant::now();
        std::fs::write(mail_root.join("a"), [0u8; 10]).unwrap();
        assert_eq!(
            cache
                .usage(&mail_root, limits, USAGE_CACHE_TTL, start)
                .unwrap()
                .bytes,
            10
        );
        std::fs::write(mail_root.join("b"), [0u8; 5]).unwrap();
        // Within the TTL: no rescan, only charged deliveries count.
        let soon = start + USAGE_CACHE_TTL - Duration::from_secs(1);
        assert_eq!(
            cache
                .usage(&mail_root, limits, USAGE_CACHE_TTL, soon)
                .unwrap()
                .bytes,
            10
        );
        cache.charge(&mail_root, 3);
        assert_eq!(
            cache
                .usage(&mail_root, limits, USAGE_CACHE_TTL, soon)
                .unwrap()
                .bytes,
            13
        );
        // Expired: rescanned.
        let later = start + USAGE_CACHE_TTL;
        assert_eq!(
            cache
                .usage(&mail_root, limits, USAGE_CACHE_TTL, later)
                .unwrap()
                .bytes,
            15
        );
        // A domain root keeps its charged total past the mailbox TTL.
        let domain = mail_root.join("example.test");
        std::fs::create_dir(&domain).unwrap();
        assert_eq!(
            cache
                .usage(&domain, limits, DOMAIN_USAGE_TTL, start)
                .unwrap()
                .bytes,
            0
        );
        std::fs::write(domain.join("c"), [0u8; 4]).unwrap();
        assert_eq!(
            cache
                .usage(&domain, limits, DOMAIN_USAGE_TTL, later)
                .unwrap()
                .bytes,
            0
        );
        let expired = start + DOMAIN_USAGE_TTL;
        assert_eq!(
            cache
                .usage(&domain, limits, DOMAIN_USAGE_TTL, expired)
                .unwrap()
                .bytes,
            4
        );
        // Charging an unknown root does not create an entry.
        cache.charge(&mail_root.join("other"), 7);
        assert!(cache.lock().get(&mail_root.join("other")).is_none());
    }

    #[test]
    fn user_writes_match_quota_entries_as_delivery_does() {
        let (_root, mail_root) = root();
        let maildir = mail_root.join("example.test/alice/Maildir");
        install_store_quota(
            &mail_root,
            Arc::new(crate::quota_report::QuotaConfig {
                users: vec![("Alice@Example.TEST.".into(), 10)],
                ..Default::default()
            }),
        );
        assert_eq!(
            check_store_quota(&mail_root, "alice@example.test", &maildir, || Ok(50)),
            Err(crate::imap::MailboxError::OverQuota)
        );
        let usage = store_quota_usage(&mail_root, "alice@example.test.", &maildir).unwrap();
        assert_eq!(usage, vec![("User quota".to_owned(), 0, 10)]);
    }

    #[test]
    fn truncated_usage_scan_enforces_the_partial_total_instead_of_deferring() {
        let (_root, mail_root) = root();
        std::fs::write(mail_root.join("a"), [0u8; 10]).unwrap();
        std::fs::write(mail_root.join("b"), [0u8; 10]).unwrap();
        let limits = UsageLimits {
            max_entries: 1,
            ..UsageLimits::default()
        };
        assert_eq!(
            quota_failure(Some(100), None, None, &mail_root, limits, 5),
            None
        );
        // The partial total is a lower bound: provably over quota is still full.
        assert_eq!(
            quota_failure(Some(12), None, None, &mail_root, limits, 5),
            Some(Failure::new(452, "4.2.2", "Mailbox full"))
        );
    }

    fn root() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let mail = directory.path().join("mail");
        std::fs::create_dir(&mail).unwrap();
        (directory, mail)
    }

    fn files(maildir: &Path) -> usize {
        Maildir::open(maildir)
            .map(|maildir| {
                maildir
                    .list(MaildirLimits::default())
                    .unwrap()
                    .entries
                    .len()
            })
            .unwrap_or(0)
    }

    #[test]
    fn calendar_reply_updates_the_organizers_event_but_not_from_spam() {
        let (root, mail_root) = root();
        let dav = root.path().join("dav");
        let event = dav.join("bob@example.test/calendars/default/m1.ics");
        std::fs::create_dir_all(event.parent().unwrap()).unwrap();
        std::fs::write(
            &event,
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m1\r\nORGANIZER:mailto:bob@example.test\r\n\
ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:eve@else.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        )
        .unwrap();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_dav_root(Some(dav))
            .with_reply_authserv(Some("mx.example.test".into()));
        let reply = |partstat: &str| {
            format!(
                "Authentication-Results: mx.example.test; dmarc=pass\r\n\
From: eve@else.test\r\nContent-Type: text/calendar; method=REPLY\r\n\r\n\
BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:m1\r\n\
ATTENDEE;PARTSTAT={partstat}:mailto:eve@else.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            )
        };
        let spam = format!("X-Rmail-Spam: junk\r\n{}", reply("DECLINED"));
        assert_eq!(
            sink.deliver("bob@example.test", spam.as_bytes()),
            DeliveryResult::Delivered
        );
        assert!(
            std::fs::read_to_string(&event)
                .unwrap()
                .contains("NEEDS-ACTION")
        );
        assert_eq!(
            sink.deliver("bob@example.test", reply("ACCEPTED").as_bytes()),
            DeliveryResult::Delivered
        );
        assert!(
            std::fs::read_to_string(&event)
                .unwrap()
                .contains("ATTENDEE;PARTSTAT=ACCEPTED:mailto:eve@else.test")
        );
        // The answer is still delivered as mail.
        let maildir = mail_root.join("example.test").join("bob").join("Maildir");
        assert_eq!(files(&maildir), 1);
    }

    #[test]
    fn delivered_mail_never_changes_a_resource_calendar() {
        struct Rooms;
        impl crate::mx::RecipientDirectory for Rooms {
            fn route(&self, address: &str) -> Result<crate::mx::Route, crate::mx::LookupError> {
                Ok(crate::mx::Route::Deliver(vec![address.to_owned()]))
            }
            fn is_local_domain(&self, _: &str) -> Result<bool, crate::mx::LookupError> {
                Ok(true)
            }
            fn is_resource(&self, address: &str) -> Result<bool, crate::mx::LookupError> {
                Ok(address == "room@example.test")
            }
        }
        let (root, mail_root) = root();
        let dav = root.path().join("dav");
        let event = dav.join("room@example.test/calendars/default/m1.ics");
        std::fs::create_dir_all(event.parent().unwrap()).unwrap();
        let booked = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m1\r\nSEQUENCE:0\r\n\
DTSTART:20261102T090000Z\r\nDTEND:20261102T100000Z\r\nORGANIZER:mailto:ann@example.test\r\n\
ATTENDEE;PARTSTAT=ACCEPTED:mailto:room@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        std::fs::write(&event, booked).unwrap();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_dav_root(Some(dav))
            .with_directory(Arc::new(Rooms))
            .with_reply_authserv(Some("mx.example.test".into()));
        // The organiser's own calendar here has the update, which would
        // prove it for anyone else's copy (see `itip::apply_update`).
        let update = "BEGIN:VEVENT\r\nUID:m1\r\nSEQUENCE:5\r\n\
DTSTART:20261102T150000Z\r\nDTEND:20261102T160000Z\r\nORGANIZER:mailto:ann@example.test\r\n\
ATTENDEE:mailto:room@example.test\r\nEND:VEVENT\r\n";
        let ann = root.path().join("dav/ann@example.test/calendars/default");
        std::fs::create_dir_all(&ann).unwrap();
        std::fs::write(
            ann.join("m1.ics"),
            format!("BEGIN:VCALENDAR\r\n{update}END:VCALENDAR\r\n"),
        )
        .unwrap();
        std::fs::create_dir_all(mail_root.join("example.test/ann/Maildir")).unwrap();
        // Delivered updates and cancels leave the booking alone.
        for method in ["REQUEST", "CANCEL"] {
            let mail = format!(
                "From: ann@example.test\r\nContent-Type: text/calendar; method={method}\r\n\r\n\
BEGIN:VCALENDAR\r\nMETHOD:{method}\r\n{update}END:VCALENDAR\r\n"
            );
            assert_eq!(
                sink.deliver("room@example.test", mail.as_bytes()),
                DeliveryResult::Delivered
            );
            assert_eq!(std::fs::read_to_string(&event).unwrap(), booked);
        }
    }

    #[test]
    fn spam_marked_mail_goes_to_the_junk_folder() {
        let (_root, mail_root) = root();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default()).unwrap();
        let maildir = mail_root.join("example.test").join("bob").join("Maildir");
        assert_eq!(
            sink.deliver(
                "bob@example.test",
                b"X-Rmail-Spam: junk\r\nSubject: buy\r\n\r\nx\r\n"
            ),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&maildir.join(".Junk")), 1);
        assert_eq!(files(&maildir), 0);
        assert_eq!(
            sink.deliver("bob@example.test", b"Subject: hi\r\n\r\nx\r\n"),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&maildir), 1);
    }

    #[test]
    fn sink_accepts_valid_recipients_and_delivers_to_maildir() {
        let (_root, mail_root) = root();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default()).unwrap();
        assert_eq!(sink.rcpt("alice@example.test"), RcptResult::Accepted);
        assert_eq!(
            sink.rcpt("../escape@example.test"),
            RcptResult::Rejected(Failure::permanent("5.1.1", "No such user here"))
        );
        assert_eq!(
            sink.rcpt("no-at"),
            RcptResult::Rejected(Failure::permanent("5.1.1", "No such user here"))
        );
        assert_eq!(
            sink.deliver("alice@example.test", b"Subject: one\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        let path = mail_root.join("example.test").join("alice").join("Maildir");
        assert_eq!(files(&path), 1);
        assert_eq!(
            sink.deliver("Alice@Example.TEST", b"Subject: two\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&path), 2);
    }

    struct FixedUsage(u64);

    impl DomainUsageView for FixedUsage {
        fn used_bytes(&self, _domain: &str) -> Result<u64, DomainUsageError> {
            Ok(self.0)
        }
    }

    struct FailingUsage;

    impl DomainUsageView for FailingUsage {
        fn used_bytes(&self, _domain: &str) -> Result<u64, DomainUsageError> {
            Err(DomainUsageError)
        }
    }

    #[test]
    fn domain_quota_without_a_usage_view_defers() {
        let (_root, mail_root) = root();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_domain_quota("example.test", 100)
            .unwrap();
        assert_eq!(
            sink.deliver("alice@example.test", b"x"),
            DeliveryResult::Failed(Failure::temporary("4.2.0", "Domain usage is unavailable"))
        );
    }

    #[test]
    fn domain_quota_uses_the_injected_bounded_view() {
        let (_root, mail_root) = root();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_domain_quota("example.test", 20)
            .unwrap()
            .with_domain_usage(Arc::new(FixedUsage(15)));
        assert_eq!(
            sink.deliver("alice@example.test", b"x"),
            DeliveryResult::Delivered
        );
        assert_eq!(
            sink.deliver("bob@example.test", &[b'x'; 6]),
            DeliveryResult::Failed(Failure::new(452, "4.2.2", "Domain full"))
        );
        // A domain without a configured quota is unaffected.
        assert_eq!(
            sink.deliver("carol@other.test", &[b'x'; 6]),
            DeliveryResult::Delivered
        );

        let mut failing = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_domain_quota("example.test", 20)
            .unwrap()
            .with_domain_usage(Arc::new(FailingUsage));
        assert_eq!(
            failing.deliver("alice@example.test", b"x"),
            DeliveryResult::Failed(Failure::temporary(
                "4.2.0",
                "Domain usage is temporarily unavailable"
            ))
        );
    }

    #[test]
    fn persisted_domain_quota_is_scanned_and_enforced() {
        let (directory, mail_root) = root();
        let store = crate::quota_store::QuotaStore::create(directory.path().join("quota")).unwrap();
        let config = crate::quota_report::QuotaConfig {
            domains: vec![("example.test".into(), 1_000)],
            ..crate::quota_report::QuotaConfig::default()
        };
        store.save_config(&config).unwrap();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_quota_config(&store.load_config().unwrap())
            .unwrap();
        assert_eq!(
            sink.deliver("alice@example.test", b"x"),
            DeliveryResult::Delivered
        );
        assert_eq!(
            sink.deliver("bob@example.test", &[b'x'; 2_000]),
            DeliveryResult::Failed(Failure::new(452, "4.2.2", "Domain full"))
        );

        for (domain, limit, expected) in [
            ("", 10, MaildirSinkError::InvalidDomain),
            ("bad domain", 10, MaildirSinkError::InvalidDomain),
            ("example.test", 0, MaildirSinkError::InvalidDomain),
        ] {
            assert_eq!(
                MaildirSink::new(&mail_root, MaildirLimits::default())
                    .unwrap()
                    .with_domain_quota(domain, limit)
                    .err(),
                Some(expected),
                "{domain:?}"
            );
        }
    }

    #[test]
    fn persisted_quota_config_is_enforced_on_delivery() {
        let (directory, mail_root) = root();
        let store = crate::quota_store::QuotaStore::create(directory.path().join("quota")).unwrap();
        let config = crate::quota_report::QuotaConfig {
            users: vec![("alice@example.test".into(), 20)],
            domains: vec![("example.test".into(), 10_000)],
            warn_percent: 90,
        };
        store.save_config(&config).unwrap();
        let loaded = store.load_config().unwrap();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_quota_config(&loaded)
            .unwrap();
        assert_eq!(
            sink.deliver("alice@example.test", b"x"),
            DeliveryResult::Delivered
        );
        assert_eq!(
            sink.deliver("alice@example.test", &[b'x'; 64]),
            DeliveryResult::Failed(Failure::new(452, "4.2.2", "Mailbox full"))
        );
        let invalid = crate::quota_report::QuotaConfig {
            users: vec![("no-at".into(), 10)],
            ..crate::quota_report::QuotaConfig::default()
        };
        assert!(matches!(
            MaildirSink::new(&mail_root, MaildirLimits::default())
                .unwrap()
                .with_quota_config(&invalid),
            Err(MaildirSinkError::InvalidQuotaConfig)
        ));
    }

    #[test]
    fn quota_is_checked_before_writing() {
        let (_root, mail_root) = root();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_quota("alice@example.test", 10)
            .unwrap();
        assert_eq!(
            sink.deliver("alice@example.test", b"0123456789abcdef"),
            DeliveryResult::Failed(Failure::new(452, "4.2.2", "Mailbox full"))
        );
        let path = mail_root.join("example.test").join("alice").join("Maildir");
        assert_eq!(files(&path), 0);
        assert_eq!(
            sink.deliver("alice@example.test", b"short"),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&path), 1);
        assert_eq!(
            sink.deliver("alice@example.test", b"longer"),
            DeliveryResult::Failed(Failure::new(452, "4.2.2", "Mailbox full"))
        );
    }

    #[test]
    fn oversized_and_invalid_construction_fail_closed() {
        let (_root, mail_root) = root();
        let limits = MaildirLimits {
            max_message_bytes: 4,
            ..MaildirLimits::default()
        };
        let mut sink = MaildirSink::new(&mail_root, limits).unwrap();
        assert_eq!(
            sink.deliver("alice@example.test", b"12345"),
            DeliveryResult::Failed(Failure::permanent("5.2.3", "Message too large"))
        );
        assert!(MaildirSink::new(mail_root.join("missing"), MaildirLimits::default()).is_err());
        assert_eq!(
            MaildirSink::new(&mail_root, MaildirLimits::default())
                .unwrap()
                .with_quota("no-at", 10)
                .err(),
            Some(MaildirSinkError::InvalidAddress)
        );
    }

    #[test]
    fn lmtp_session_delivers_and_reports_quota_per_recipient() {
        let (_root, mail_root) = root();
        let sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_quota("full@example.test", 5)
            .unwrap();
        let config = crate::lmtp::Config::new("mail.example.test");
        let mut session = Session::new(config, sink).unwrap();

        let reply = String::from_utf8(session.feed(b"LHLO client.example\r\n")).unwrap();
        assert!(reply.contains("250"), "{reply}");
        let reply = String::from_utf8(session.feed(b"MAIL FROM:<sender@example.org>\r\n")).unwrap();
        assert!(reply.contains("250"), "{reply}");
        let reply = String::from_utf8(session.feed(b"RCPT TO:<alice@example.test>\r\n")).unwrap();
        assert!(reply.contains("250"), "{reply}");
        let reply = String::from_utf8(session.feed(b"RCPT TO:<full@example.test>\r\n")).unwrap();
        assert!(reply.contains("250"), "{reply}");
        let reply = String::from_utf8(session.feed(b"DATA\r\n")).unwrap();
        assert!(reply.contains("354"), "{reply}");
        let reply =
            String::from_utf8(session.feed(b"Subject: test\r\n\r\nhello\r\n.\r\n")).unwrap();
        assert!(reply.contains("250"), "{reply}");
        assert!(reply.contains("452"), "{reply}");
        assert_eq!(
            files(&mail_root.join("example.test").join("alice").join("Maildir")),
            1
        );
        assert_eq!(
            files(&mail_root.join("example.test").join("full").join("Maildir")),
            0
        );
    }

    #[test]
    fn home_overrides_target_the_configured_maildir_and_reject_escapes() {
        let (_root, mail_root) = root();
        let parent = mail_root.parent().unwrap().to_path_buf();
        let legacy = parent.join("legacy");
        std::fs::create_dir_all(legacy.join("alice")).unwrap();
        let mut overrides = crate::mail_home::HomeOverrides::default();
        overrides
            .insert("alice@example.test", &legacy.join("alice"))
            .unwrap();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_home_overrides(overrides)
            .with_allowed_home_roots(vec![legacy.clone()]);
        assert_eq!(sink.rcpt("alice@example.test"), RcptResult::Accepted);
        assert_eq!(
            sink.deliver("alice@example.test", b"Subject: legacy\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&legacy.join("alice").join("Maildir")), 1);
        assert!(!mail_root.join("example.test").join("alice").exists());

        let outside = parent.join("outside");
        std::fs::create_dir_all(outside.join("bob")).unwrap();
        let mut escaped = crate::mail_home::HomeOverrides::default();
        escaped
            .insert("bob@example.test", &outside.join("bob"))
            .unwrap();
        let mut rejected = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_home_overrides(escaped);
        assert_eq!(
            rejected.rcpt("bob@example.test"),
            RcptResult::Rejected(Failure::permanent("5.3.0", "Mailbox is invalid"))
        );
        assert_eq!(
            rejected.deliver("bob@example.test", b"x"),
            DeliveryResult::Failed(Failure::permanent("5.3.0", "Mailbox is invalid"))
        );
        assert!(!outside.join("bob").join("Maildir").exists());
    }

    fn aliases() -> AliasResolver {
        let mut resolver =
            AliasResolver::new(crate::alias_resolver::ResolverLimits::default()).unwrap();
        resolver.add_mailbox("alice@example.test").unwrap();
        resolver.add_mailbox("bob@example.test").unwrap();
        resolver
            .add_alias(
                "team@example.test",
                &["alice@example.test".into(), "bob@example.test".into()],
            )
            .unwrap();
        resolver
            .add_catch_all("example.test", &["alice@example.test".into()])
            .unwrap();
        resolver
            .add_alias("ext@example.test", &["outside@example.org".into()])
            .unwrap();
        resolver
            .add_alias("loop-a@example.test", &["loop-b@example.test".into()])
            .unwrap();
        resolver
            .add_alias("loop-b@example.test", &["loop-a@example.test".into()])
            .unwrap();
        resolver
    }

    #[test]
    fn aliases_expand_locally_and_forwarding_fails_before_writing() {
        let (_root, mail_root) = root();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_alias_resolver(aliases());

        assert_eq!(sink.rcpt("team@example.test"), RcptResult::Accepted);
        assert_eq!(
            sink.deliver("team@example.test", b"Subject: team\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        let alice = mail_root.join("example.test").join("alice").join("Maildir");
        let bob = mail_root.join("example.test").join("bob").join("Maildir");
        assert_eq!(files(&alice), 1);
        assert_eq!(files(&bob), 1);

        assert_eq!(sink.rcpt("anyone@example.test"), RcptResult::Accepted);
        assert_eq!(
            sink.deliver("anyone@example.test", b"Subject: catch\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&alice), 2);

        assert_eq!(
            sink.rcpt("ext@example.test"),
            RcptResult::Rejected(Failure::permanent(
                "5.7.1",
                "Alias forwarding is not configured"
            ))
        );
        assert_eq!(
            sink.deliver("ext@example.test", b"x"),
            DeliveryResult::Failed(Failure::permanent(
                "5.7.1",
                "Alias forwarding is not configured"
            ))
        );
        assert!(!mail_root.join("example.test").join("outside").exists());

        assert_eq!(
            sink.rcpt("loop-a@example.test"),
            RcptResult::Rejected(Failure::permanent("5.1.1", "No such user here"))
        );
    }

    #[test]
    fn retry_after_partial_alias_failure_does_not_duplicate_written_copies() {
        let (_root, mail_root) = root();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_alias_resolver(aliases());
        let alice = mail_root.join("example.test").join("alice").join("Maildir");
        let bob = mail_root.join("example.test").join("bob").join("Maildir");
        // A regular file where bob's Maildir belongs makes his copy fail 4xx.
        std::fs::create_dir_all(bob.parent().unwrap()).unwrap();
        std::fs::write(&bob, b"").unwrap();
        let message = b"Subject: team\r\n\r\nbody\r\n";

        assert!(matches!(
            sink.deliver("team@example.test", message),
            DeliveryResult::Failed(failure) if failure.code / 100 == 4
        ));
        assert_eq!(files(&alice), 1);

        std::fs::remove_file(&bob).unwrap();
        assert_eq!(
            sink.deliver("team@example.test", message),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&alice), 1, "retry must not duplicate alice's copy");
        assert_eq!(files(&bob), 1);
        // Markers are cleared after full success, so a later new delivery of
        // the same bytes is stored again.
        assert_eq!(
            std::fs::read_dir(mail_root.join(DELIVERED_MARKERS))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            sink.deliver("team@example.test", message),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&alice), 2);
    }

    #[test]
    fn stale_markers_are_swept_and_fresh_ones_kept() {
        let dir = tempfile::tempdir().unwrap();
        let stale = dir.path().join("stale");
        let fresh = dir.path().join("fresh");
        std::fs::File::create(&stale).unwrap();
        std::fs::File::create(&fresh).unwrap();
        let now = std::time::SystemTime::now();
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(now - DELIVERED_MARKER_TTL - std::time::Duration::from_secs(60))
            .unwrap();
        assert_eq!(sweep_markers(dir.path(), now, DELIVERED_MARKER_TTL), (1, 1));
        assert!(!stale.exists());
        assert!(fresh.exists());
        assert_eq!(
            sweep_markers(&dir.path().join("missing"), now, DELIVERED_MARKER_TTL),
            (0, 0)
        );
    }

    #[test]
    fn alias_forwarding_publishes_queue_jobs() {
        let (_root, mail_root) = root();
        let spool_root = tempfile::tempdir().unwrap();
        let spool =
            crate::queue_spool::QueueSpool::create(spool_root.path().join("queue")).unwrap();
        let forwarder = Arc::new(
            crate::alias_forward::QueueForwarder::new(
                spool.clone(),
                crate::queue_spool::QueuePolicy::default(),
            )
            .unwrap(),
        );
        let mut resolver = aliases();
        resolver
            .forward_domain("forwarded.test", &["outside@example.org".into()])
            .unwrap();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_alias_resolver(resolver)
            .with_alias_forwarder(forwarder);
        sink.set_sender(Some("sender@example.test"));
        assert_eq!(
            sink.deliver("ext@example.test", b"Subject: f\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        assert_eq!(
            sink.deliver("anyone@forwarded.test", b"Subject: d\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        let jobs = spool.list(10).unwrap().jobs;
        assert_eq!(jobs.len(), 2);
        assert!(
            jobs.iter()
                .all(|(_, job)| job.sender == "sender@example.test")
        );
        assert!(jobs.iter().all(|(_, job)| {
            job.recipients
                .iter()
                .any(|recipient| recipient.address == "outside@example.org")
        }));
    }

    #[test]
    fn alias_forwards_to_external_targets_use_srs() {
        let (_root, mail_root) = root();
        std::fs::create_dir(mail_root.join("local.test")).unwrap();
        let spool_root = tempfile::tempdir().unwrap();
        let spool =
            crate::queue_spool::QueueSpool::create(spool_root.path().join("queue")).unwrap();
        let forwarder = Arc::new(
            crate::alias_forward::QueueForwarder::new(
                spool.clone(),
                crate::queue_spool::QueuePolicy::default(),
            )
            .unwrap(),
        );
        let mut resolver = aliases();
        resolver
            .forward_domain(
                "forwarded.test",
                &["outside@example.org".into(), "bob@local.test".into()],
            )
            .unwrap();
        let srs = crate::mx::SrsRewriter::new(
            crate::srs::Srs::new("secret-one-for-tests").unwrap(),
            "mx.test",
        );
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_alias_resolver(resolver)
            .with_alias_forwarder(forwarder)
            .with_srs(Some(srs));
        sink.set_sender(Some("sender@example.net"));
        assert_eq!(
            sink.deliver("anyone@forwarded.test", b"Subject: d\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        let jobs = spool.list(10).unwrap().jobs;
        assert_eq!(jobs.len(), 2);
        let sender_of = |target: &str| {
            jobs.iter()
                .find(|job| job.1.recipients.iter().any(|r| r.address == target))
                .map(|job| job.1.sender.clone())
                .unwrap()
        };
        assert!(sender_of("outside@example.org").starts_with("SRS0="));
        assert_eq!(sender_of("bob@local.test"), "sender@example.net");
    }

    fn scripts(directory: &Path, name: &str, source: &str) -> Arc<SieveScripts> {
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(directory.join(format!("{name}.sieve")), source).unwrap();
        Arc::new(SieveScripts::load(directory).unwrap())
    }

    #[test]
    fn sieve_fileinto_and_discard_replace_the_inbox_copy() {
        let (root, mail_root) = root();
        let sieve = scripts(
            &root.path().join("sieve"),
            "alice@example.test",
            "require [\"fileinto\"];\nif header :contains \"subject\" \"invoice\" { fileinto \"Invoices\"; }\n",
        );
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(sieve);
        assert_eq!(
            sink.deliver("alice@example.test", b"Subject: Invoice 7\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        let inbox = mail_root.join("example.test").join("alice").join("Maildir");
        assert_eq!(files(&inbox), 0);
        assert_eq!(files(&inbox.join(".Invoices")), 1);

        assert_eq!(
            sink.deliver("alice@example.test", b"Subject: hello\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&inbox), 1);

        let sieve = scripts(
            &root.path().join("sieve-discard"),
            "alice@example.test",
            "discard;\n",
        );
        let mut discarding = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(sieve);
        assert_eq!(
            discarding.deliver("alice@example.test", b"Subject: x\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&inbox), 1);
    }

    #[test]
    fn sieve_filters_messages_with_raw_bytes_and_stray_header_lines() {
        let (root, mail_root) = root();
        let sieve = scripts(
            &root.path().join("sieve"),
            "alice@example.test",
            "require [\"fileinto\"];\nif header :contains \"subject\" \"invoice\" { fileinto \"Invoices\"; }\n",
        );
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(sieve);
        assert_eq!(
            sink.deliver(
                "alice@example.test",
                b" folded first\r\nSubject: Invoice caf\xe9\r\nnot a header\r\n\r\nbody\r\n"
            ),
            DeliveryResult::Delivered
        );
        let inbox = mail_root.join("example.test").join("alice").join("Maildir");
        assert_eq!(files(&inbox.join(".Invoices")), 1);

        // Headers past the filter's bounds are cut: the script still decides.
        let mut giant = b"Subject: Invoice\r\nX: ".to_vec();
        giant.resize(crate::sieve_exec::MAX_HEADER_BYTES + 64, b'x');
        giant.extend_from_slice(b"\r\n\r\nbody\r\n");
        assert_eq!(
            sink.deliver("alice@example.test", &giant),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&inbox.join(".Invoices")), 2);
    }

    #[test]
    fn sieve_reject_and_redirect_are_fail_closed() {
        let (root, mail_root) = root();
        let sieve = scripts(
            &root.path().join("sieve-reject"),
            "alice@example.test",
            "require [\"reject\"];\nreject \"not here\";\n",
        );
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(sieve);
        assert_eq!(
            sink.deliver("alice@example.test", b"Subject: x\r\n\r\nbody\r\n"),
            DeliveryResult::Failed(Failure::permanent("5.7.1", "Message rejected by filter"))
        );
        assert_eq!(
            files(&mail_root.join("example.test").join("alice").join("Maildir")),
            0
        );

        let sieve = scripts(
            &root.path().join("sieve-redirect"),
            "alice@example.test",
            "redirect \"outside@example.org\";\n",
        );
        let spool_root = tempfile::tempdir().unwrap();
        let spool =
            crate::queue_spool::QueueSpool::create(spool_root.path().join("queue")).unwrap();
        let forwarder = Arc::new(
            crate::alias_forward::QueueForwarder::new(
                spool.clone(),
                crate::queue_spool::QueuePolicy::default(),
            )
            .unwrap(),
        );
        let mut redirecting = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(sieve)
            .with_alias_forwarder(forwarder);
        redirecting.set_sender(Some("sender@example.test"));
        assert_eq!(
            redirecting.deliver("alice@example.test", b"Subject: r\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        let jobs = spool.list(10).unwrap().jobs;
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].1.recipients[0].address, "outside@example.org");
        assert_eq!(jobs[0].1.sender, "sender@example.test");
        // Each local redirect adds a hop marker the queue counts.
        assert!(
            jobs[0]
                .1
                .payload
                .starts_with(b"Delivered-To: alice@example.test\r\n")
        );
        // Spam is filed in Junk, never forwarded.
        assert_eq!(
            redirecting.deliver(
                "alice@example.test",
                b"X-Rmail-Spam: junk\r\nSubject: s\r\n\r\nbuy\r\n"
            ),
            DeliveryResult::Delivered
        );
        assert_eq!(spool.list(10).unwrap().jobs.len(), 1);
        assert_eq!(
            files(
                &mail_root
                    .join("example.test")
                    .join("alice")
                    .join("Maildir")
                    .join(".Junk")
            ),
            1
        );
        // The target or this mailbox already in Delivered-To is a loop: kept
        // here, not redirected.
        for (kept, seen) in [(1, "<Outside@example.org>"), (2, "Alice@example.test")] {
            let message = format!("Delivered-To: {seen}\r\nSubject: l\r\n\r\nloop\r\n");
            assert_eq!(
                redirecting.deliver("alice@example.test", message.as_bytes()),
                DeliveryResult::Delivered
            );
            assert_eq!(spool.list(10).unwrap().jobs.len(), 1);
            assert_eq!(
                files(&mail_root.join("example.test").join("alice").join("Maildir")),
                kept
            );
        }

        let mut missing_forwarder = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(scripts(
                &root.path().join("sieve-redirect-2"),
                "alice@example.test",
                "redirect \"outside@example.org\";\n",
            ));
        assert_eq!(
            missing_forwarder.deliver("alice@example.test", b"Subject: x\r\n\r\nbody\r\n"),
            DeliveryResult::Failed(Failure::permanent(
                "5.7.1",
                "Filter forwarding is not configured"
            ))
        );
    }

    #[test]
    fn sieve_vacation_replies_once_and_never_to_lists() {
        let (root, mail_root) = root();
        let sieve = scripts(
            &root.path().join("sieve-vacation"),
            "alice@example.test",
            "require [\"vacation\"];\nvacation :days 3 :subject \"Away\" \"I am away until Monday.\";\n",
        );
        let spool_root = tempfile::tempdir().unwrap();
        let spool =
            crate::queue_spool::QueueSpool::create(spool_root.path().join("queue")).unwrap();
        let forwarder = Arc::new(
            crate::alias_forward::QueueForwarder::new(
                spool.clone(),
                crate::queue_spool::QueuePolicy::default(),
            )
            .unwrap(),
        );
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(sieve)
            .with_alias_forwarder(forwarder)
            .with_reply_authserv(Some("mx.example.test".into()));
        sink.set_sender(Some("bob@example.org"));
        let mail = b"From: bob@example.org\r\nTo: alice@example.test\r\nSubject: Hi\r\nMessage-ID: <m1@example.org>\r\n\r\nhello\r\n";
        assert_eq!(
            sink.deliver("alice@example.test", mail),
            DeliveryResult::Delivered
        );
        assert_eq!(
            sink.deliver("alice@example.test", mail),
            DeliveryResult::Delivered
        );
        let jobs = spool.list(10).unwrap().jobs;
        assert_eq!(jobs.len(), 1, "one reply per sender within :days");
        let reply = String::from_utf8(jobs[0].1.payload.clone()).unwrap();
        assert_eq!(jobs[0].1.sender, "<>");
        assert_eq!(jobs[0].1.recipients[0].address, "bob@example.org");
        assert!(reply.contains("Subject: Away\r\n"));
        assert!(reply.contains("Auto-Submitted: auto-replied"));
        assert!(reply.contains("In-Reply-To: <m1@example.org>"));
        // The mail itself is kept.
        assert_eq!(
            files(&mail_root.join("example.test").join("alice").join("Maildir")),
            2
        );

        sink.set_sender(Some("news@lists.example.org"));
        let list = b"From: news@lists.example.org\r\nTo: alice@example.test\r\nList-Id: <n.lists.example.org>\r\nSubject: News\r\n\r\nx\r\n";
        assert_eq!(
            sink.deliver("alice@example.test", list),
            DeliveryResult::Delivered
        );
        sink.set_sender(Some("carol@example.org"));
        let bcc =
            b"From: carol@example.org\r\nTo: someone@example.org\r\nSubject: Bcc\r\n\r\nx\r\n";
        assert_eq!(
            sink.deliver("alice@example.test", bcc),
            DeliveryResult::Delivered
        );
        // Only a whole address counts: malice@ is not alice@ (RFC 5230 §4.5).
        let other =
            b"From: carol@example.org\r\nTo: Mal <malice@example.test>\r\nSubject: M\r\n\r\nx\r\n";
        assert_eq!(
            sink.deliver("alice@example.test", other),
            DeliveryResult::Delivered
        );
        assert_eq!(
            spool.list(10).unwrap().jobs.len(),
            1,
            "no reply to lists or Bcc copies"
        );
        // A group that lists alice is addressed to her.
        sink.set_sender(Some("erin@example.org"));
        let group = b"From: erin@example.org\r\nTo: team: alice@example.test, bob@x.example;\r\nSubject: G\r\n\r\nx\r\n";
        assert_eq!(
            sink.deliver("alice@example.test", group),
            DeliveryResult::Delivered
        );
        assert_eq!(
            spool.list(10).unwrap().jobs.len(),
            2,
            "reply to a group member"
        );
        // A later Resent-Cc block names alice too.
        sink.set_sender(Some("frank@example.org"));
        let resent = b"From: frank@example.org\r\nTo: x@x.example\r\nTo: y@x.example\r\nResent-Cc: alice@example.test\r\nSubject: R\r\n\r\nx\r\n";
        assert_eq!(
            sink.deliver("alice@example.test", resent),
            DeliveryResult::Delivered
        );
        assert_eq!(spool.list(10).unwrap().jobs.len(), 3, "reply to Resent-Cc");

        // Our own Authentication-Results says the sender is forged.
        sink.set_sender(Some("forged@example.org"));
        let forged = b"Authentication-Results: mx.example.test; spf=fail smtp.mailfrom=example.org\r\nFrom: forged@example.org\r\nTo: alice@example.test\r\nSubject: F\r\n\r\nx\r\n";
        assert_eq!(
            sink.deliver("alice@example.test", forged),
            DeliveryResult::Delivered
        );
        assert_eq!(spool.list(10).unwrap().jobs.len(), 3, "no reply to forged");

        // Markers past :days are pruned; 100 replies today stop further ones.
        let markers = mail_root
            .join("example.test")
            .join("alice")
            .join("Maildir")
            .join(".rmail-vacation");
        let old = markers.join("old");
        std::fs::write(&old, b"").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(4 * 86_400))
            .unwrap();
        // Replies so far were counted (bob's), without scanning markers.
        let counter = markers.join(VACATION_DAY_COUNTER);
        let day = crate::util::unix_now() / 86_400;
        assert!(vacation_replies_on(&counter, day) >= 1);
        assert_eq!(vacation_replies_on(&counter, day + 1), 0);
        std::fs::write(&counter, format!("{day} {MAX_VACATION_REPLIES_PER_DAY}")).unwrap();
        sink.set_sender(Some("dave@example.org"));
        let dave = b"From: dave@example.org\r\nTo: alice@example.test\r\nSubject: D\r\n\r\nx\r\n";
        assert_eq!(
            sink.deliver("alice@example.test", dave),
            DeliveryResult::Delivered
        );
        assert_eq!(spool.list(10).unwrap().jobs.len(), 3, "daily cap reached");
        assert!(!old.exists());
    }

    #[test]
    fn sieve_duplicate_actions_inbox_fileinto_and_self_redirect_store_one_copy() {
        let (root, mail_root) = root();
        let sieve = scripts(
            &root.path().join("sieve-dup"),
            "alice@example.test",
            "require [\"fileinto\", \"copy\"];\nkeep;\nkeep;\nfileinto \"INBOX\";\nfileinto \"A\";\nfileinto \"A\";\nredirect :copy \"Alice@Example.test\";\n",
        );
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(sieve);
        assert_eq!(
            sink.deliver("alice@example.test", b"Subject: x\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        let inbox = mail_root.join("example.test").join("alice").join("Maildir");
        assert_eq!(files(&inbox), 1);
        assert_eq!(files(&inbox.join(".A")), 1);
    }

    #[test]
    fn sieve_unusable_folder_names_fall_back_to_the_inbox() {
        for (n, folder) in ["../escape", "Entw\u{fc}rfe", "A..B"]
            .into_iter()
            .enumerate()
        {
            let (root, mail_root) = root();
            let sieve = scripts(
                &root.path().join(format!("sieve-folder-{n}")),
                "alice@example.test",
                &format!("require [\"fileinto\"];\nfileinto \"{folder}\";\n"),
            );
            let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
                .unwrap()
                .with_sieve(sieve);
            assert_eq!(
                sink.deliver("alice@example.test", b"Subject: x\r\n\r\nbody\r\n"),
                DeliveryResult::Delivered,
                "{folder}"
            );
            let inbox = mail_root.join("example.test/alice/Maildir");
            assert_eq!(folder_messages(&inbox).len(), 1, "{folder}");
            assert!(!mail_root.join("escape").exists());
        }
    }

    /// Every message file below `folder` (new and cur).
    fn folder_messages(folder: &Path) -> Vec<Vec<u8>> {
        ["new", "cur"]
            .iter()
            .filter_map(|sub| std::fs::read_dir(folder.join(sub)).ok())
            .flatten()
            .flatten()
            .map(|entry| std::fs::read(entry.path()).unwrap())
            .collect()
    }

    #[test]
    fn sieve_reject_after_acceptance_files_in_junk_instead_of_a_dsn() {
        let (root, mail_root) = root();
        let sieve = scripts(
            &root.path().join("sieve-reject-junk"),
            "alice@example.test",
            "require [\"reject\"];\nreject \"go away\r\nBcc: x\";\n",
        );
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(sieve);
        sink.set_sender(Some("maybe-forged@example.org"));
        assert_eq!(
            sink.deliver("alice@example.test", b"Subject: x\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        let maildir = mail_root.join("example.test").join("alice").join("Maildir");
        assert_eq!(files(&maildir), 0, "never in the inbox");
        let junk = folder_messages(&maildir.join(".Junk"));
        assert_eq!(junk.len(), 1);
        let text = String::from_utf8(junk[0].clone()).unwrap();
        assert!(
            text.starts_with("X-Rmail-Sieve-Reject: go away  Bcc: x\r\n"),
            "{text}"
        );
        assert!(text.ends_with("Subject: x\r\n\r\nbody\r\n"));
    }

    #[test]
    fn sieve_redirect_uses_srs_for_external_targets_only() {
        let (root, mail_root) = root();
        std::fs::create_dir(mail_root.join("local.test")).unwrap();
        let sieve = scripts(
            &root.path().join("sieve-srs"),
            "alice@example.test",
            "redirect \"outside@example.org\";\nredirect \"bob@local.test\";\n",
        );
        let spool_root = tempfile::tempdir().unwrap();
        let spool =
            crate::queue_spool::QueueSpool::create(spool_root.path().join("queue")).unwrap();
        let forwarder = Arc::new(
            crate::alias_forward::QueueForwarder::new(
                spool.clone(),
                crate::queue_spool::QueuePolicy::default(),
            )
            .unwrap(),
        );
        let srs = crate::mx::SrsRewriter::new(
            crate::srs::Srs::new("secret-one-for-tests").unwrap(),
            "mx.test",
        );
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(sieve)
            .with_alias_forwarder(forwarder)
            .with_srs(Some(srs));
        sink.set_sender(Some("sender@example.net"));
        assert_eq!(
            sink.deliver("alice@example.test", b"Subject: r\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        let jobs = spool.list(10).unwrap().jobs;
        assert_eq!(jobs.len(), 2);
        let sender_of = |target: &str| {
            jobs.iter()
                .find(|job| job.1.recipients[0].address == target)
                .map(|job| job.1.sender.clone())
                .unwrap()
        };
        let external = sender_of("outside@example.org");
        assert!(
            external.starts_with("SRS0=") && external.ends_with("@mx.test"),
            "{external}"
        );
        assert_eq!(sender_of("bob@local.test"), "sender@example.net");

        // A sender too long for SRS still goes out, with the null sender.
        sink.set_sender(Some(&format!("{}@example.net", "v".repeat(65))));
        assert_eq!(
            sink.deliver("alice@example.test", b"Subject: long\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        let jobs = spool.list(10).unwrap().jobs;
        assert!(jobs.iter().any(
            |(_, job)| job.sender == "<>" && job.recipients[0].address == "outside@example.org"
        ));
    }

    #[test]
    fn one_alias_member_that_cannot_take_mail_does_not_block_the_others() {
        let (_root, mail_root) = root();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_alias_resolver(aliases());
        let alice = mail_root.join("example.test").join("alice").join("Maildir");
        let bob = mail_root.join("example.test").join("bob").join("Maildir");
        // alice is the first member: a file where her Maildir belongs fails her copy.
        std::fs::create_dir_all(alice.parent().unwrap()).unwrap();
        std::fs::write(&alice, b"").unwrap();
        assert!(matches!(
            sink.deliver("team@example.test", b"Subject: team\r\n\r\nbody\r\n"),
            DeliveryResult::Failed(failure) if failure.code / 100 == 4
        ));
        assert_eq!(files(&bob), 1);
        // The retry reaches alice and leaves bob's copy alone.
        std::fs::remove_file(&alice).unwrap();
        assert_eq!(
            sink.deliver("team@example.test", b"Subject: team\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        assert_eq!((files(&alice), files(&bob)), (1, 1));
    }

    #[test]
    fn a_temporary_alias_member_failure_is_reported_over_a_permanent_one() {
        let (root, mail_root) = root();
        // alice rejects permanently (her filter); bob fails temporarily.
        let sieve = scripts(
            &root.path().join("sieve"),
            "alice@example.test",
            "require [\"reject\"];\nreject \"no\";\n",
        );
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_alias_resolver(aliases())
            .with_sieve(sieve);
        let bob = mail_root.join("example.test").join("bob").join("Maildir");
        std::fs::create_dir_all(bob.parent().unwrap()).unwrap();
        std::fs::write(&bob, b"").unwrap();
        assert!(matches!(
            sink.deliver("team@example.test", b"Subject: team\r\n\r\nbody\r\n"),
            DeliveryResult::Failed(failure) if failure.code / 100 == 4
        ));
    }

    #[test]
    fn a_quota_entry_no_mailbox_can_match_is_skipped_not_fatal() {
        let (_root, mail_root) = root();
        for address in ["..@example.test", "a!b@example.test", "no-at"] {
            assert!(!crate::quota_store::deliverable(address), "{address}");
        }
        assert!(crate::quota_store::deliverable("Alice.B+x@example.test"));
        let config = crate::quota_report::QuotaConfig {
            users: vec![
                ("..@example.test".into(), 1),
                ("alice@example.test".into(), 20),
            ],
            ..crate::quota_report::QuotaConfig::default()
        };
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_quota_config(&config)
            .unwrap();
        assert_eq!(
            sink.deliver("alice@example.test", &[b'x'; 64]),
            DeliveryResult::Failed(Failure::new(452, "4.2.2", "Mailbox full"))
        );
    }

    #[test]
    fn sieve_runs_on_oversized_headers_and_fileinto_respects_the_folder_limit() {
        let (root, mail_root) = root();
        let sieve = scripts(
            &root.path().join("sieve"),
            "alice@example.test",
            "require [\"fileinto\"];\nif header :contains \"subject\" \"spam\" { discard; } else { fileinto \"New\"; keep; }\n",
        );
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_sieve(sieve);
        let inbox = mail_root.join("example.test").join("alice").join("Maildir");
        let mut long = b"Subject: spam\r\n".to_vec();
        long.extend(b"X-A: b\r\n".repeat(sieve_exec::MAX_HEADERS + 1));
        long.extend_from_slice(b"\r\nbody\r\n");
        assert_eq!(
            sink.deliver("alice@example.test", &long),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&inbox), 0, "the discard rule still applied");

        let limit = crate::maildir_mailbox::MaildirMailboxLimits::default().max_mailboxes;
        for index in 0..limit {
            std::fs::create_dir_all(inbox.join(format!(".f{index}")).join("cur")).unwrap();
        }
        assert_eq!(
            sink.deliver("alice@example.test", b"Subject: hello\r\n\r\nbody\r\n"),
            DeliveryResult::Delivered
        );
        assert!(!inbox.join(".New").exists());
        // The fallback counts as INBOX: the `keep` after it adds no copy.
        assert_eq!(files(&inbox), 1);

        // The server's own Junk is not capped: spam still goes there.
        let mut plain = MaildirSink::new(&mail_root, MaildirLimits::default()).unwrap();
        assert_eq!(
            plain.deliver(
                "alice@example.test",
                b"X-Rmail-Spam: junk\r\nSubject: buy\r\n\r\nx\r\n"
            ),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&inbox.join(".Junk")), 1);
        assert_eq!(files(&inbox), 1);
        // A script's `fileinto "junk"` at the cap is that same Junk.
        assert_eq!(fileinto_folder(&inbox, "junk"), Some(inbox.join(".Junk")));
        assert_eq!(fileinto_folder(&inbox, "New"), None);
        // A user's own `junk` folder in that exact case stays the target.
        std::fs::create_dir_all(inbox.join(".junk").join("cur")).unwrap();
        assert_eq!(fileinto_folder(&inbox, "junk"), Some(inbox.join(".junk")));
    }

    #[test]
    fn a_failing_local_alias_member_does_not_hold_back_the_forwards() {
        let (_root, mail_root) = root();
        let spool_root = tempfile::tempdir().unwrap();
        let spool =
            crate::queue_spool::QueueSpool::create(spool_root.path().join("queue")).unwrap();
        let forwarder = Arc::new(
            crate::alias_forward::QueueForwarder::new(
                spool.clone(),
                crate::queue_spool::QueuePolicy::default(),
            )
            .unwrap(),
        );
        let mut resolver = aliases();
        resolver
            .add_alias(
                "mixed@example.test",
                &["alice@example.test".into(), "outside@example.org".into()],
            )
            .unwrap();
        let mut sink = MaildirSink::new(&mail_root, MaildirLimits::default())
            .unwrap()
            .with_alias_resolver(resolver)
            .with_alias_forwarder(forwarder);
        sink.set_sender(Some("sender@example.test"));
        let alice = mail_root.join("example.test").join("alice").join("Maildir");
        std::fs::create_dir_all(alice.parent().unwrap()).unwrap();
        std::fs::write(&alice, b"").unwrap();
        let message = b"Subject: m\r\n\r\nbody\r\n";
        assert!(matches!(
            sink.deliver("mixed@example.test", message),
            DeliveryResult::Failed(failure) if failure.code / 100 == 4
        ));
        assert_eq!(spool.list(10).unwrap().jobs.len(), 1);
        // The retry for alice does not forward a second time.
        std::fs::remove_file(&alice).unwrap();
        assert_eq!(
            sink.deliver("mixed@example.test", message),
            DeliveryResult::Delivered
        );
        assert_eq!(files(&alice), 1);
        assert_eq!(spool.list(10).unwrap().jobs.len(), 1);
    }

    #[test]
    fn vacation_message_normalizes_crlf_without_double_cr() {
        use base64::Engine as _;
        let raw = vacation_message(
            "alice@example.test",
            "bob@example.org",
            "Away",
            "",
            "line1\r\nline2\nline3",
        );
        let text = String::from_utf8(raw).unwrap();
        let body = text.split_once("\r\n\r\n").unwrap().1.replace("\r\n", "");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap();
        assert_eq!(decoded, b"line1\r\nline2\r\nline3");
    }
}
