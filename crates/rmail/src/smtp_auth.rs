//! SMTP password proof is distinct from permission to relay or send as an address.
mod submission_limits;
mod submission_limits_service;
use crate::password_verify::{PasswordError, prepare_sha512};
use crate::redirect_membership::MatchProfile;
use sqlx::{ConnectOptions, Row, postgres::PgConnectOptions};
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
pub(crate) use submission_limits::SubmissionLimitError;
pub(crate) use submission_limits_service::{NoticeFlags, SubmissionLimitDecision};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct SmtpAuthPolicy {
    pub default_domain: Option<String>,
    pub max_inflight: usize,
    pub max_candidates: usize,
    pub max_password_bytes: usize,
    pub max_rounds_total: u32,
    pub total_timeout: Duration,
}
impl Default for SmtpAuthPolicy {
    fn default() -> Self {
        Self {
            default_domain: None,
            max_inflight: 4,
            max_candidates: 32,
            // Every password an admin may set (`admin_users::MAX_PASSWORD_BYTES`).
            max_password_bytes: crate::admin_users::MAX_PASSWORD_BYTES,
            max_rounds_total: 1_000_000,
            total_timeout: Duration::from_secs(5),
        }
    }
}

/// A current SMTP authentication proof for one concrete credential source.
/// This is not permission to relay or send as an address. Fields and issuer are
/// private; proofs cannot be constructed, cloned or serialized by callers.
pub struct SmtpAuthGrant {
    address: String,
    identity: GrantIdentity,
    origin: CredentialOrigin,
    issuer: Arc<()>,
}

/// Current account metadata read in the same snapshot as a concrete grant check.
/// This is neither an authentication proof nor permission to send or enqueue.
/// Reading a getter does not revalidate the snapshot. Preserve this exact address
/// separately from any normalized sender-comparison address.
pub struct SenderContext {
    address: String,
    disabled: Option<bool>,
    strict_from_disabled: Option<bool>,
    domain_name: Option<String>,
    user_revision: i64,
}

impl SenderContext {
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn disabled(&self) -> Option<bool> {
        self.disabled
    }

    pub fn strict_from_disabled(&self) -> Option<bool> {
        self.strict_from_disabled
    }

    pub fn domain_name(&self) -> Option<&str> {
        self.domain_name.as_deref()
    }

    pub fn user_revision(&self) -> i64 {
        self.user_revision
    }
}

/// Explicit imported policy metadata from the same snapshot as a grant check.
/// This does not implement the named address-normalization profile or grant
/// permission to send. Missing configuration is represented by absent settings,
/// never by an implicitly selected enabled value or comparison profile.
pub struct SenderPolicySettings {
    enabled: bool,
    alias_profile: MatchProfile,
    address_profile: String,
    source_key: String,
    version: i64,
}

impl SenderPolicySettings {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn alias_profile(&self) -> MatchProfile {
        self.alias_profile
    }

    pub fn address_profile(&self) -> &str {
        &self.address_profile
    }

    pub fn source_key(&self) -> &str {
        &self.source_key
    }

    pub fn version(&self) -> i64 {
        self.version
    }
}

/// Current account, optional explicit policy, and one exact alias candidate.
/// Private fields prevent caller construction, but this remains a read snapshot,
/// not an authentication proof, normalized sender input, or queue authorization.
/// Alias status, membership and the sender-policy decision are not evaluated here.
pub struct SenderPolicyContext {
    account: SenderContext,
    settings: Option<SenderPolicySettings>,
    alias_address: Option<String>,
    alias_redirect: Option<String>,
}

impl SenderPolicyContext {
    pub fn account(&self) -> &SenderContext {
        &self.account
    }

    pub fn settings(&self) -> Option<&SenderPolicySettings> {
        self.settings.as_ref()
    }

    pub fn alias_address(&self) -> Option<&str> {
        self.alias_address.as_deref()
    }

    pub fn alias_redirect(&self) -> Option<&str> {
        self.alias_redirect.as_deref()
    }
}

impl SmtpAuthGrant {
    /// The credential this proof binds, as text to store and check later with
    /// [`SmtpAuthenticator::binding_current`]: row ids, auth versions and the
    /// exact stored address, never a secret. It cannot be turned back into a
    /// proof. Two proofs of the same credential state give the same text.
    pub fn binding(&self) -> String {
        let (kind, id) = self.origin.source.kind_id();
        let GrantIdentity {
            generation_id,
            account_version,
            generation_version,
            activation_version,
        } = self.identity;
        format!(
            "v1 {kind} {} {} {generation_id} {account_version} {generation_version} \
             {activation_version} {}",
            id.unwrap_or(0),
            self.origin.version,
            self.address
        )
    }
}

/// [`SmtpAuthGrant::binding`] read back.
fn parse_binding(binding: &str) -> Option<(String, GrantIdentity, CredentialOrigin)> {
    let mut parts = binding.splitn(9, ' ');
    if parts.next()? != "v1" {
        return None;
    }
    let kind = parts.next()?;
    let mut number = || parts.next()?.parse::<i64>().ok().filter(|n| *n >= 0);
    let id = number()?;
    let version = number()?;
    let identity = GrantIdentity {
        generation_id: number()?,
        account_version: number()?,
        generation_version: number()?,
        activation_version: number()?,
    };
    let source = match (kind, id) {
        ("main", 0) => CredentialSource::Main,
        ("session", id) if id > 0 => CredentialSource::Session(id),
        ("app", id) if id > 0 => CredentialSource::App(id),
        _ => return None,
    };
    let address = parts.next()?;
    (!address.is_empty() && address.len() <= 320 && !address.bytes().any(|b| b.is_ascii_control()))
        .then(|| {
            (
                address.to_owned(),
                identity,
                CredentialOrigin { source, version },
            )
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct GrantIdentity {
    generation_id: i64,
    account_version: i64,
    generation_version: i64,
    activation_version: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CredentialSource {
    Main,
    Session(i64),
    /// A mailbox app password (migration 50); only mail-client protocols
    /// accept it ([`SmtpAuthenticator::authenticate_mail_client`]).
    App(i64),
}

impl CredentialSource {
    /// `credential_kind` and `credential_id` in `identity_smtp_credentials`.
    fn kind_id(self) -> (&'static str, Option<i64>) {
        match self {
            Self::Main => ("main", None),
            Self::Session(id) => ("session", Some(id)),
            Self::App(id) => ("app", Some(id)),
        }
    }
}

#[derive(Clone, Copy)]
struct CredentialOrigin {
    source: CredentialSource,
    version: i64,
}

struct GrantCandidate {
    password: Option<Zeroizing<String>>,
    disabled: Option<bool>,
    identity: GrantIdentity,
    origin: CredentialOrigin,
}

struct HashGroup {
    hash: Zeroizing<String>,
    origins: Vec<CredentialOrigin>,
}

struct VerifiedOrigins {
    origins: Vec<CredentialOrigin>,
    unsupported: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpAuthError {
    InvalidInput,
    InvalidConfiguration,
    Unavailable,
    Timeout,
    Busy,
    LimitExceeded,
    UnsupportedCredential,
}

/// How long a verified HTTP Basic password is remembered
/// ([`SmtpAuthenticator::recall_verified`]) before it is hashed again.
const VERIFIED_TTL: Duration = Duration::from_secs(300);
const VERIFIED_MAX: usize = 4096;
/// Concurrent re-checks of remembered passwords (a query each, no hashing).
const RECHECK_PERMITS: usize = 32;
/// Concurrent dedicated writer connections for submission limit charges.
const LIMIT_PERMITS: usize = 8;

/// Key (SHA-256 of login and password) -> credential binding, when stored.
type VerifiedCache = std::collections::HashMap<[u8; 32], (String, std::time::Instant)>;

#[derive(Clone)]
pub struct SmtpAuthenticator {
    options: PgConnectOptions,
    pool: Arc<std::sync::OnceLock<sqlx::PgPool>>,
    policy: SmtpAuthPolicy,
    permits: Arc<Semaphore>,
    issuer: Arc<()>,
    /// Shared by clones, like the permits.
    verified: Arc<std::sync::Mutex<VerifiedCache>>,
    recheck_permits: Arc<Semaphore>,
    limit_permits: Arc<Semaphore>,
}
impl SmtpAuthenticator {
    /// Clone one configured backend for the service. New instances have
    /// independent limits and must not be created per incoming request.
    pub fn new(database_url: &str, policy: SmtpAuthPolicy) -> Result<Self, SmtpAuthError> {
        if !(1..=64).contains(&policy.max_inflight)
            || !(1..=256).contains(&policy.max_candidates)
            || !(1..=1024).contains(&policy.max_password_bytes)
            || !(1000..=1_000_000).contains(&policy.max_rounds_total)
            || policy.total_timeout.is_zero()
            || policy.total_timeout > Duration::from_secs(30)
            || policy.default_domain.as_ref().is_some_and(|d| {
                d.is_empty()
                    || d.len() > 253
                    || d.chars()
                        .any(|c| c.is_control() || c.is_whitespace() || c == '@')
            })
        {
            return Err(SmtpAuthError::InvalidConfiguration);
        }
        let options = database_url
            .parse::<PgConnectOptions>()
            .map_err(|_| SmtpAuthError::InvalidConfiguration)?
            .options([(
                "statement_timeout",
                policy.total_timeout.as_millis().max(1).to_string(),
            )])
            .disable_statement_logging();
        let permits = Arc::new(Semaphore::new(policy.max_inflight));
        Ok(Self {
            options,
            pool: Arc::new(std::sync::OnceLock::new()),
            policy,
            permits,
            issuer: Arc::new(()),
            verified: Arc::default(),
            recheck_permits: Arc::new(Semaphore::new(RECHECK_PERMITS)),
            limit_permits: Arc::new(Semaphore::new(LIMIT_PERMITS)),
        })
    }

    /// Lazily create the bounded pool inside a Tokio runtime context.
    fn pool(&self) -> &sqlx::PgPool {
        self.pool.get_or_init(|| {
            sqlx::postgres::PgPoolOptions::new()
                .max_connections(8)
                .acquire_timeout(self.policy.total_timeout)
                .connect_lazy_with(self.options.clone())
        })
    }

    /// Remember that the password behind `key` (a hash of login and
    /// password, never the password) proved `grant`, for [`VERIFIED_TTL`].
    pub(crate) fn remember_verified(&self, key: [u8; 32], grant: &SmtpAuthGrant) {
        let Ok(mut verified) = self.verified.lock() else {
            return;
        };
        let now = std::time::Instant::now();
        if verified.len() >= VERIFIED_MAX {
            verified.retain(|_, (_, at)| now.duration_since(*at) < VERIFIED_TTL);
        }
        if verified.len() < VERIFIED_MAX {
            verified.insert(key, (grant.binding(), now));
        }
    }

    fn forget_verified(&self, key: &[u8; 32]) {
        if let Ok(mut verified) = self.verified.lock() {
            verified.remove(key);
        }
    }

    /// The grant and account of a password remembered by
    /// [`Self::remember_verified`], re-checked now with one query and no
    /// hashing: a changed password, a revoked app password or a disabled
    /// mailbox forget it. `Ok(None)`: nothing (valid) remembered, verify the
    /// password; `Err` when the store cannot tell.
    pub(crate) async fn recall_verified(
        &self,
        key: &[u8; 32],
    ) -> Result<Option<(SmtpAuthGrant, SenderContext)>, SmtpAuthError> {
        let remembered = self.verified.lock().ok().and_then(|verified| {
            verified
                .get(key)
                .filter(|(_, at)| at.elapsed() < VERIFIED_TTL)
                .map(|(binding, _)| binding.clone())
        });
        let Some((address, identity, origin)) = remembered.as_deref().and_then(parse_binding)
        else {
            self.forget_verified(key);
            return Ok(None);
        };
        // Only checked below, never handed out unchecked.
        let grant = SmtpAuthGrant {
            address,
            identity,
            origin,
            issuer: self.issuer.clone(),
        };
        let _permit = self
            .recheck_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SmtpAuthError::Busy)?;
        match self.sender_context_unpermitted(&grant).await? {
            Some(context) if context.disabled() == Some(false) => Ok(Some((grant, context))),
            _ => {
                self.forget_verified(key);
                Ok(None)
            }
        }
    }

    /// Verify all bounded credential sources, then freshly validate their auth
    /// versions. A proof binds one surviving source: main first, then signed
    /// session ID. Revalidation never switches an issued proof to another one.
    pub async fn authenticate_grant(
        &self,
        login: &str,
        password: &[u8],
    ) -> Result<Option<SmtpAuthGrant>, SmtpAuthError> {
        let started = std::time::Instant::now();
        let result = self
            .authenticate_grant_inner(login, password, async {})
            .await;
        // Every check answers after the same time (no account/hash oracle);
        // the CPU permit is already released here.
        crate::admin_session::pad_verification(started).await;
        result
    }

    /// [`Self::authenticate_grant`] that also accepts the mailbox's app
    /// passwords. Only for mail clients (SMTP submission, CalDAV/CardDAV,
    /// ActiveSync), never for the webmail or any password confirmation.
    pub async fn authenticate_mail_client(
        &self,
        login: &str,
        password: &[u8],
    ) -> Result<Option<SmtpAuthGrant>, SmtpAuthError> {
        let started = std::time::Instant::now();
        let result = self.grant_inner(login, password, true, async {}).await;
        crate::admin_session::pad_verification(started).await;
        if let Ok(Some(grant)) = &result
            && let CredentialSource::App(id) = grant.origin.source
        {
            // Last use for the admin list; throttled in SQL, off the reply path.
            let pool = self.pool().clone();
            tokio::spawn(async move {
                let _ = sqlx::query("SELECT rmail.mailbox_app_password_used($1)")
                    .bind(id)
                    .execute(&pool)
                    .await;
            });
        }
        result
    }

    async fn authenticate_grant_inner<F: Future<Output = ()> + Send>(
        &self,
        login: &str,
        password: &[u8],
        after_hash: F,
    ) -> Result<Option<SmtpAuthGrant>, SmtpAuthError> {
        self.grant_inner(login, password, false, after_hash).await
    }

    // The private future also provides an exact post-hash barrier to unit tests.
    // It has no public hook, feature flag or ability to construct a proof.
    async fn grant_inner<F: Future<Output = ()> + Send>(
        &self,
        login: &str,
        password: &[u8],
        app_passwords: bool,
        after_hash: F,
    ) -> Result<Option<SmtpAuthGrant>, SmtpAuthError> {
        let deadline = Instant::now() + self.policy.total_timeout;
        if login.is_empty() || login.len() > 320 || login.bytes().any(|b| b.is_ascii_control()) {
            return Err(SmtpAuthError::InvalidInput);
        }
        if password.len() > self.policy.max_password_bytes {
            return Err(SmtpAuthError::LimitExceeded);
        }
        let address = if !login.contains('@') {
            match &self.policy.default_domain {
                Some(domain) => format!("{login}@{domain}"),
                None => login.to_owned(),
            }
        } else {
            login.to_owned()
        };
        if address.len() > 320 {
            return Err(SmtpAuthError::InvalidInput);
        }
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SmtpAuthError::Busy)?;
        let candidates = timeout_at(
            deadline,
            self.lookup_grant_candidates(&address, app_passwords),
        )
        .await
        .map_err(|_| SmtpAuthError::Timeout)??;
        if Instant::now() >= deadline {
            return Err(SmtpAuthError::Timeout);
        }
        let Some(first) = candidates.first() else {
            dummy_verify(permit, deadline, password).await?;
            return Ok(None);
        };
        let identity = first.identity;
        let disabled = first.disabled;
        let mut groups: Vec<HashGroup> = Vec::new();
        let mut total_rounds = 0u32;
        let mut unsupported = false;
        for candidate in candidates {
            if candidate.identity != identity || candidate.disabled != disabled {
                return Err(SmtpAuthError::Unavailable);
            }
            let Some(hash) = candidate.password.filter(|h| !h.is_empty()) else {
                continue;
            };
            if let Some(group) = groups.iter_mut().find(|group| *group.hash == *hash) {
                group.origins.push(candidate.origin);
                continue;
            }
            let prepared = match prepare_sha512(&hash, self.policy.max_rounds_total) {
                Ok(prepared) => prepared,
                Err(PasswordError::CostExceeded) => return Err(SmtpAuthError::LimitExceeded),
                Err(_) => {
                    unsupported = true;
                    continue;
                }
            };
            total_rounds = total_rounds
                .checked_add(prepared.rounds())
                .filter(|n| *n <= self.policy.max_rounds_total)
                .ok_or(SmtpAuthError::LimitExceeded)?;
            groups.push(HashGroup {
                hash,
                origins: vec![candidate.origin],
            });
        }
        if disabled != Some(false) {
            dummy_verify(permit, deadline, password).await?;
            return Ok(None);
        }
        let password = Zeroizing::new(password.to_vec());
        let max_rounds = self.policy.max_rounds_total;
        let (verified, _permit) = run_worker_retaining_permit(permit, deadline, move |cancelled| {
            let mut origins = Vec::new();
            if groups.is_empty() {
                burn_dummy_hash(&password);
            }
            for group in groups {
                if cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
                    return Err(SmtpAuthError::Timeout);
                }
                let prepared = prepare_sha512(&group.hash, max_rounds).map_err(password_error)?;
                match prepared.verify(&password) {
                    Ok(true) => origins.extend(group.origins),
                    Ok(false) => {}
                    Err(PasswordError::CostExceeded) => return Err(SmtpAuthError::LimitExceeded),
                    Err(_) => unsupported = true,
                }
            }
            Ok(VerifiedOrigins {
                origins,
                unsupported,
            })
        })
        .await?;
        if verified.origins.is_empty() {
            return if verified.unsupported {
                Err(SmtpAuthError::UnsupportedCredential)
            } else {
                Ok(None)
            };
        }
        timeout_at(deadline, after_hash)
            .await
            .map_err(|_| SmtpAuthError::Timeout)?;
        let selected = timeout_at(
            deadline,
            self.recheck_origins(&address, identity, &verified.origins),
        )
        .await
        .map_err(|_| SmtpAuthError::Timeout)??;
        if Instant::now() >= deadline {
            return Err(SmtpAuthError::Timeout);
        }
        match selected {
            Some(origin) => Ok(Some(SmtpAuthGrant {
                address,
                identity,
                origin,
                issuer: self.issuer.clone(),
            })),
            // A known source only wins if its freshly checked origin survives.
            None if verified.unsupported => Err(SmtpAuthError::UnsupportedCredential),
            None => Ok(None),
        }
    }

    /// Freshly check this proof's concrete source. Independent authenticators
    /// cannot consume one another's proofs, even against coincident database IDs.
    pub async fn revalidate(&self, grant: &SmtpAuthGrant) -> Result<bool, SmtpAuthError> {
        if !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Ok(false);
        }
        let deadline = Instant::now() + self.policy.total_timeout;
        let _permit = self
            .recheck_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SmtpAuthError::Busy)?;
        let result = timeout_at(
            deadline,
            self.recheck_origins(
                &grant.address,
                grant.identity,
                std::slice::from_ref(&grant.origin),
            ),
        )
        .await
        .map_err(|_| SmtpAuthError::Timeout)??;
        if Instant::now() >= deadline {
            return Err(SmtpAuthError::Timeout);
        }
        Ok(result.is_some())
    }

    /// Whether a stored [`SmtpAuthGrant::binding`] still names a current
    /// credential of an enabled mailbox: the same check as [`Self::revalidate`].
    /// `Ok(false)` for a changed, revoked or deleted credential or a disabled
    /// mailbox (and for text that is not a binding); `Err` when it cannot tell.
    pub async fn binding_current(&self, binding: &str) -> Result<bool, SmtpAuthError> {
        let Some((address, identity, origin)) = parse_binding(binding) else {
            return Ok(false);
        };
        let deadline = Instant::now() + self.policy.total_timeout;
        let _permit = self
            .recheck_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SmtpAuthError::Busy)?;
        let result = timeout_at(
            deadline,
            self.recheck_origins(&address, identity, std::slice::from_ref(&origin)),
        )
        .await
        .map_err(|_| SmtpAuthError::Timeout)??;
        Ok(result.is_some())
    }

    /// A grant for `address` (exact stored spelling) after the caller proved
    /// the mailbox by other means (a verified passkey). It binds the main
    /// credential's current version like a password grant, so a later
    /// password change or disabling the mailbox ends sessions built on it.
    /// `None` for a missing or disabled mailbox.
    pub(crate) async fn grant_for_passkey(
        &self,
        address: &str,
    ) -> Result<Option<SmtpAuthGrant>, SmtpAuthError> {
        if address.is_empty()
            || address.len() > 320
            || address.bytes().any(|b| b.is_ascii_control())
        {
            return Err(SmtpAuthError::InvalidInput);
        }
        let deadline = Instant::now() + self.policy.total_timeout;
        let _permit = self
            .recheck_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SmtpAuthError::Busy)?;
        let candidates = timeout_at(deadline, self.lookup_grant_candidates(address, false))
            .await
            .map_err(|_| SmtpAuthError::Timeout)??;
        let Some(main) = candidates
            .iter()
            .find(|candidate| candidate.origin.source == CredentialSource::Main)
        else {
            return Ok(None);
        };
        if candidates
            .iter()
            .any(|c| c.identity != main.identity || c.disabled != main.disabled)
        {
            return Err(SmtpAuthError::Unavailable);
        }
        if main.disabled != Some(false) {
            return Ok(None);
        }
        Ok(Some(SmtpAuthGrant {
            address: address.to_owned(),
            identity: main.identity,
            origin: main.origin,
            issuer: self.issuer.clone(),
        }))
    }

    /// A grant for an admin's "sign in as this user" (crate::mailbox_admin):
    /// the same credential binding as [`Self::grant_for_passkey`], so a
    /// password change or disabling the mailbox ends the session. Call only
    /// for a full admin session that passed step-up; the caller audits it.
    pub(crate) async fn grant_for_impersonation(
        &self,
        address: &str,
    ) -> Result<Option<SmtpAuthGrant>, SmtpAuthError> {
        self.grant_for_passkey(address).await
    }

    /// Read current account policy metadata only while this issuer's exact
    /// credential grant is valid in the same fresh statement snapshot. Policy
    /// changes need not invalidate AUTH; subsequent calls observe their new
    /// values. This does not hold policy/mutation locks for queue acceptance.
    pub async fn read_sender_context(
        &self,
        grant: &SmtpAuthGrant,
    ) -> Result<Option<SenderContext>, SmtpAuthError> {
        if !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Ok(None);
        }
        let _permit = self
            .recheck_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SmtpAuthError::Busy)?;
        self.sender_context_unpermitted(grant).await
    }

    /// [`Self::read_sender_context`] without its permit (the caller's).
    async fn sender_context_unpermitted(
        &self,
        grant: &SmtpAuthGrant,
    ) -> Result<Option<SenderContext>, SmtpAuthError> {
        let deadline = Instant::now() + self.policy.total_timeout;
        let (kind, id) = grant.origin.source.kind_id();
        let result = timeout_at(deadline, async {
            // The credential view supplies current activation and session
            // expiry. No password column is selected. The domain cap applies
            // before transmission; oversize values are errors, not truncation.
            let row = sqlx::query("SELECT a.address,a.disabled,a.strict_from_disabled,a.user_revision,CASE WHEN octet_length(a.domain_name)<=1024 THEN a.domain_name ELSE NULL END AS domain_name,coalesce(octet_length(a.domain_name)>1024,false) AS oversized FROM rmail.identity_smtp_credentials_for($1) c JOIN rmail.identity_sender_accounts a ON a.address=c.address AND a.generation_id=c.generation_id AND a.account_auth_version=c.account_auth_version AND a.generation_auth_version=c.generation_auth_version AND a.activation_auth_version=c.activation_auth_version WHERE c.address=$1 AND c.generation_id=$2 AND c.account_auth_version=$3 AND c.generation_auth_version=$4 AND c.activation_auth_version=$5 AND c.credential_kind=$6 AND c.credential_id IS NOT DISTINCT FROM $7 AND c.credential_auth_version=$8 AND c.disabled IS FALSE AND a.disabled IS FALSE LIMIT 1")
                .bind(&grant.address)
                .bind(grant.identity.generation_id)
                .bind(grant.identity.account_version)
                .bind(grant.identity.generation_version)
                .bind(grant.identity.activation_version)
                .bind(kind)
                .bind(id)
                .bind(grant.origin.version)
                .fetch_optional(self.pool())
                .await
                .map_err(|_| SmtpAuthError::Unavailable)?;
            let Some(row) = row else {
                return Ok(None);
            };
            if row
                .try_get::<bool, _>("oversized")
                .map_err(|_| SmtpAuthError::Unavailable)?
            {
                return Err(SmtpAuthError::LimitExceeded);
            }
            Ok(Some(SenderContext {
                address: row
                    .try_get("address")
                    .map_err(|_| SmtpAuthError::Unavailable)?,
                disabled: row
                    .try_get("disabled")
                    .map_err(|_| SmtpAuthError::Unavailable)?,
                strict_from_disabled: row
                    .try_get("strict_from_disabled")
                    .map_err(|_| SmtpAuthError::Unavailable)?,
                domain_name: row
                    .try_get("domain_name")
                    .map_err(|_| SmtpAuthError::Unavailable)?,
                user_revision: row
                    .try_get("user_revision")
                    .map_err(|_| SmtpAuthError::Unavailable)?,
            }))
        })
        .await
        .map_err(|_| SmtpAuthError::Timeout)??;
        if Instant::now() >= deadline {
            return Err(SmtpAuthError::Timeout);
        }
        Ok(result)
    }

    /// Read grant-bound account, global policy and an exact direct-alias
    /// candidate in one fresh SQL snapshot. A missing policy is not a default;
    /// callers must not interpret the context as an effective sender decision.
    /// No normalization, recursive routing or policy/queue commit locks occur.
    pub async fn read_sender_policy_context(
        &self,
        grant: &SmtpAuthGrant,
        candidate: Option<&str>,
    ) -> Result<Option<SenderPolicyContext>, SmtpAuthError> {
        if !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Ok(None);
        }
        if candidate.is_some_and(|address| {
            address.is_empty()
                || address.len() > 320
                || address.bytes().any(|byte| byte.is_ascii_control())
        }) {
            return Err(SmtpAuthError::InvalidInput);
        }
        let deadline = Instant::now() + self.policy.total_timeout;
        let _permit = self
            .recheck_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SmtpAuthError::Busy)?;
        let (kind, id) = grant.origin.source.kind_id();
        let result = timeout_at(deadline, async {
            // Both optional joins preserve a valid grant when no policy or alias
            // exists. Password material is not selected. Field caps are applied
            // before transfer so oversized data cannot become a truncated match.
            let row = sqlx::query("SELECT a.address,a.disabled,a.strict_from_disabled,a.user_revision,CASE WHEN octet_length(a.domain_name)<=1024 THEN a.domain_name ELSE NULL END AS domain_name,coalesce(octet_length(a.domain_name)>1024,false) AS domain_oversized,p.enabled AS policy_enabled,p.alias_profile AS policy_alias_profile,p.address_profile AS policy_address_profile,p.source_key AS policy_source_key,p.policy_version,r.address AS alias_address,CASE WHEN octet_length(r.redirect_to_legacy)<=65536 THEN r.redirect_to_legacy ELSE NULL END AS alias_redirect,coalesce(octet_length(r.redirect_to_legacy)>65536,false) AS redirect_oversized FROM rmail.identity_smtp_credentials_for($1) c JOIN rmail.identity_sender_accounts a ON a.address=c.address AND a.generation_id=c.generation_id AND a.account_auth_version=c.account_auth_version AND a.generation_auth_version=c.generation_auth_version AND a.activation_auth_version=c.activation_auth_version LEFT JOIN rmail.smtp_sender_policy_settings p ON true LEFT JOIN rmail.identity_sender_aliases r ON r.generation_id=c.generation_id AND r.address=$9 WHERE c.address=$1 AND c.generation_id=$2 AND c.account_auth_version=$3 AND c.generation_auth_version=$4 AND c.activation_auth_version=$5 AND c.credential_kind=$6 AND c.credential_id IS NOT DISTINCT FROM $7 AND c.credential_auth_version=$8 AND c.disabled IS FALSE AND a.disabled IS FALSE LIMIT 1")
                .bind(&grant.address)
                .bind(grant.identity.generation_id)
                .bind(grant.identity.account_version)
                .bind(grant.identity.generation_version)
                .bind(grant.identity.activation_version)
                .bind(kind)
                .bind(id)
                .bind(grant.origin.version)
                .bind(candidate)
                .fetch_optional(self.pool())
                .await
                .map_err(|_| SmtpAuthError::Unavailable)?;
            let Some(row) = row else {
                return Ok(None);
            };
            let domain_oversized: bool = row
                .try_get("domain_oversized")
                .map_err(|_| SmtpAuthError::Unavailable)?;
            let redirect_oversized: bool = row
                .try_get("redirect_oversized")
                .map_err(|_| SmtpAuthError::Unavailable)?;
            if domain_oversized || redirect_oversized {
                return Err(SmtpAuthError::LimitExceeded);
            }
            let enabled: Option<bool> = row
                .try_get("policy_enabled")
                .map_err(|_| SmtpAuthError::Unavailable)?;
            let alias_profile: Option<String> = row
                .try_get("policy_alias_profile")
                .map_err(|_| SmtpAuthError::Unavailable)?;
            let address_profile: Option<String> = row
                .try_get("policy_address_profile")
                .map_err(|_| SmtpAuthError::Unavailable)?;
            let source_key: Option<String> = row
                .try_get("policy_source_key")
                .map_err(|_| SmtpAuthError::Unavailable)?;
            let version: Option<i64> = row
                .try_get("policy_version")
                .map_err(|_| SmtpAuthError::Unavailable)?;
            let settings = match (enabled, alias_profile, address_profile, source_key, version) {
                (None, None, None, None, None) => None,
                (Some(enabled), Some(alias), Some(address), Some(source), Some(version))
                    if version > 0
                        && address == "HarakaJavascriptV1"
                        && !source.is_empty()
                        && source.len() <= 256 =>
                {
                    let alias_profile = match alias.as_str() {
                        "LegacySqliteLikeV1" => MatchProfile::LegacySqliteLike,
                        "LiteralListV1" => MatchProfile::Literal,
                        _ => return Err(SmtpAuthError::Unavailable),
                    };
                    Some(SenderPolicySettings {
                        enabled,
                        alias_profile,
                        address_profile: address,
                        source_key: source,
                        version,
                    })
                }
                _ => return Err(SmtpAuthError::Unavailable),
            };
            Ok(Some(SenderPolicyContext {
                account: SenderContext {
                    address: row
                        .try_get("address")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                    disabled: row
                        .try_get("disabled")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                    strict_from_disabled: row
                        .try_get("strict_from_disabled")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                    domain_name: row
                        .try_get("domain_name")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                    user_revision: row
                        .try_get("user_revision")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                },
                settings,
                alias_address: row
                    .try_get("alias_address")
                    .map_err(|_| SmtpAuthError::Unavailable)?,
                alias_redirect: row
                    .try_get("alias_redirect")
                    .map_err(|_| SmtpAuthError::Unavailable)?,
            }))
        })
        .await
        .map_err(|_| SmtpAuthError::Timeout)??;
        if Instant::now() >= deadline {
            return Err(SmtpAuthError::Timeout);
        }
        Ok(result)
    }

    /// Credential rows of `address`; app passwords only with `app_passwords`.
    async fn lookup_grant_candidates(
        &self,
        address: &str,
        app_passwords: bool,
    ) -> Result<Vec<GrantCandidate>, SmtpAuthError> {
        let rows = sqlx::query("SELECT generation_id,account_auth_version,generation_auth_version,activation_auth_version,credential_kind,credential_id,credential_auth_version,disabled,CASE WHEN octet_length(password)<=1024 THEN password ELSE NULL END AS password,coalesce(octet_length(password)>1024,false) AS oversized FROM rmail.identity_smtp_credentials_for($1) WHERE address=$1 AND (credential_kind<>'app' OR $3) LIMIT $2")
            .bind(address).bind((self.policy.max_candidates + 1) as i64).bind(app_passwords)
            .fetch_all(self.pool()).await.map_err(|_| SmtpAuthError::Unavailable)?;
        if rows.len() > self.policy.max_candidates {
            return Err(SmtpAuthError::LimitExceeded);
        }
        rows.into_iter()
            .map(|row| {
                if row
                    .try_get::<bool, _>("oversized")
                    .map_err(|_| SmtpAuthError::Unavailable)?
                {
                    return Err(SmtpAuthError::LimitExceeded);
                }
                let identity = GrantIdentity {
                    generation_id: row
                        .try_get("generation_id")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                    account_version: row
                        .try_get("account_auth_version")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                    generation_version: row
                        .try_get("generation_auth_version")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                    activation_version: row
                        .try_get("activation_auth_version")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                };
                if identity.generation_id <= 0
                    || identity.account_version <= 0
                    || identity.generation_version <= 0
                    || identity.activation_version <= 0
                {
                    return Err(SmtpAuthError::Unavailable);
                }
                Ok(GrantCandidate {
                    password: row
                        .try_get::<Option<String>, _>("password")
                        .map_err(|_| SmtpAuthError::Unavailable)?
                        .map(Zeroizing::new),
                    disabled: row
                        .try_get("disabled")
                        .map_err(|_| SmtpAuthError::Unavailable)?,
                    identity,
                    origin: origin_from_row(&row)?,
                })
            })
            .collect()
    }

    async fn recheck_origins(
        &self,
        address: &str,
        identity: GrantIdentity,
        origins: &[CredentialOrigin],
    ) -> Result<Option<CredentialOrigin>, SmtpAuthError> {
        let kinds: Vec<&str> = origins
            .iter()
            .map(|origin| origin.source.kind_id().0)
            .collect();
        let ids: Vec<Option<i64>> = origins
            .iter()
            .map(|origin| origin.source.kind_id().1)
            .collect();
        let versions: Vec<i64> = origins.iter().map(|origin| origin.version).collect();
        let row = sqlx::query("SELECT c.credential_kind,c.credential_id,c.credential_auth_version FROM rmail.identity_smtp_credentials_for($1) c JOIN unnest($6::text[],$7::bigint[],$8::bigint[]) AS proof(kind,id,version) ON c.credential_kind=proof.kind AND c.credential_id IS NOT DISTINCT FROM proof.id AND c.credential_auth_version=proof.version WHERE c.address=$1 AND c.generation_id=$2 AND c.account_auth_version=$3 AND c.generation_auth_version=$4 AND c.activation_auth_version=$5 AND c.disabled IS FALSE ORDER BY CASE c.credential_kind WHEN 'main' THEN 0 ELSE 1 END,c.credential_id ASC NULLS FIRST LIMIT 1")
            .bind(address).bind(identity.generation_id).bind(identity.account_version)
            .bind(identity.generation_version).bind(identity.activation_version)
            .bind(kinds).bind(ids).bind(versions)
            .fetch_optional(self.pool()).await.map_err(|_| SmtpAuthError::Unavailable)?;
        row.as_ref().map(origin_from_row).transpose()
    }
}

fn origin_from_row(row: &sqlx::postgres::PgRow) -> Result<CredentialOrigin, SmtpAuthError> {
    let kind: String = row
        .try_get("credential_kind")
        .map_err(|_| SmtpAuthError::Unavailable)?;
    let id: Option<i64> = row
        .try_get("credential_id")
        .map_err(|_| SmtpAuthError::Unavailable)?;
    let source = match (kind.as_str(), id) {
        ("main", None) => CredentialSource::Main,
        ("session", Some(id)) => CredentialSource::Session(id),
        ("app", Some(id)) => CredentialSource::App(id),
        _ => return Err(SmtpAuthError::Unavailable),
    };
    let version = row
        .try_get("credential_auth_version")
        .map_err(|_| SmtpAuthError::Unavailable)?;
    if version <= 0 {
        return Err(SmtpAuthError::Unavailable);
    }
    Ok(CredentialOrigin { source, version })
}
fn password_error(error: PasswordError) -> SmtpAuthError {
    match error {
        PasswordError::CostExceeded => SmtpAuthError::LimitExceeded,
        _ => SmtpAuthError::UnsupportedCredential,
    }
}
// Misses cost one verify at the rounds of newly created hashes (100 000).
fn burn_dummy_hash(password: &[u8]) {
    crate::admin_session::verify_dummy(password);
}

/// Unknown or disabled logins pay the same CPU cost and permit as a real verify.
async fn dummy_verify(
    permit: OwnedSemaphorePermit,
    deadline: Instant,
    password: &[u8],
) -> Result<(), SmtpAuthError> {
    let password = Zeroizing::new(password.to_vec());
    run_worker(permit, deadline, move |_| {
        burn_dummy_hash(&password);
        Ok(())
    })
    .await
}

struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

async fn run_worker<T: Send + 'static>(
    permit: OwnedSemaphorePermit,
    deadline: Instant,
    task: impl FnOnce(Arc<AtomicBool>) -> Result<T, SmtpAuthError> + Send + 'static,
) -> Result<T, SmtpAuthError> {
    let (value, _permit) = run_worker_retaining_permit(permit, deadline, task).await?;
    Ok(value)
}

async fn run_worker_retaining_permit<T: Send + 'static>(
    permit: OwnedSemaphorePermit,
    deadline: Instant,
    task: impl FnOnce(Arc<AtomicBool>) -> Result<T, SmtpAuthError> + Send + 'static,
) -> Result<(T, OwnedSemaphorePermit), SmtpAuthError> {
    if Instant::now() >= deadline {
        return Err(SmtpAuthError::Timeout);
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(cancelled.clone());
    let job = tokio::task::spawn_blocking(move || {
        if cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Err(SmtpAuthError::Timeout);
        }
        let value = task(cancelled)?;
        Ok((value, permit))
    });
    let result = timeout_at(deadline, job)
        .await
        .map_err(|_| SmtpAuthError::Timeout)?
        .map_err(|_| SmtpAuthError::Unavailable)?;
    if Instant::now() >= deadline {
        return Err(SmtpAuthError::Timeout);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::{Connection, PgConnection};

    #[test]
    fn bindings_round_trip_and_reject_junk() {
        let issuer = Arc::new(());
        for (source, text) in [
            (
                CredentialSource::Main,
                "v1 main 0 5 1 2 3 4 Mixed@Example.invalid",
            ),
            (
                CredentialSource::App(9),
                "v1 app 9 5 1 2 3 4 Mixed@Example.invalid",
            ),
        ] {
            let grant = SmtpAuthGrant {
                address: "Mixed@Example.invalid".into(),
                identity: GrantIdentity {
                    generation_id: 1,
                    account_version: 2,
                    generation_version: 3,
                    activation_version: 4,
                },
                origin: CredentialOrigin { source, version: 5 },
                issuer: issuer.clone(),
            };
            assert_eq!(grant.binding(), text);
            let (address, identity, origin) = parse_binding(text).unwrap();
            assert_eq!(address, grant.address);
            assert!(identity == grant.identity && origin.source == source);
            assert_eq!(origin.version, 5);
        }
        for junk in [
            "",
            "v2 main 0 5 1 2 3 4 a@b",
            "v1 main 3 5 1 2 3 4 a@b",
            "v1 app 0 5 1 2 3 4 a@b",
            "v1 other 1 5 1 2 3 4 a@b",
            "v1 main 0 x 1 2 3 4 a@b",
            "v1 main 0 5 1 2 3 4",
            "v1 main 0 5 1 2 3 -4 a@b",
        ] {
            assert!(parse_binding(junk).is_none(), "{junk}");
        }
    }

    #[tokio::test]
    async fn remembered_passwords_skip_hashing_but_are_rechecked() {
        let url = "postgres://user:password@127.0.0.1:1/rmail";
        let auth = SmtpAuthenticator::new(url, SmtpAuthPolicy::default()).unwrap();
        let grant = SmtpAuthGrant {
            address: "synthetic@example.invalid".into(),
            identity: GrantIdentity {
                generation_id: 1,
                account_version: 2,
                generation_version: 3,
                activation_version: 4,
            },
            origin: CredentialOrigin {
                source: CredentialSource::Main,
                version: 5,
            },
            issuer: auth.issuer.clone(),
        };
        assert!(matches!(auth.recall_verified(&[1; 32]).await, Ok(None)));
        auth.clone().remember_verified([1; 32], &grant);
        // Every hashing permit is taken (a burst of sign-ins): a remembered
        // password still reaches its re-check, which here cannot tell.
        let _held = auth.permits.clone().acquire_many_owned(4).await.unwrap();
        assert!(matches!(
            auth.recall_verified(&[1; 32]).await,
            Err(SmtpAuthError::Unavailable | SmtpAuthError::Timeout)
        ));
        assert!(matches!(auth.recall_verified(&[2; 32]).await, Ok(None)));
        // Bounded: a full cache takes nothing new until entries expire.
        for n in 0..VERIFIED_MAX + 10 {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&(n as u64).to_le_bytes());
            auth.remember_verified(key, &grant);
        }
        assert_eq!(auth.verified.lock().unwrap().len(), VERIFIED_MAX);
    }

    #[tokio::test]
    async fn grants_are_bound_to_the_issuing_authenticator_clones() {
        let url = "postgres://user:password@127.0.0.1:1/rmail";
        let issuer = SmtpAuthenticator::new(url, SmtpAuthPolicy::default()).unwrap();
        let other = SmtpAuthenticator::new(url, SmtpAuthPolicy::default()).unwrap();
        let grant = SmtpAuthGrant {
            address: "synthetic@example.invalid".into(),
            identity: GrantIdentity {
                generation_id: 1,
                account_version: 2,
                generation_version: 3,
                activation_version: 4,
            },
            origin: CredentialOrigin {
                source: CredentialSource::Main,
                version: 5,
            },
            issuer: issuer.issuer.clone(),
        };
        assert!(Arc::ptr_eq(&issuer.clone().issuer, &grant.issuer));
        assert_eq!(other.revalidate(&grant).await, Ok(false));
        assert!(matches!(other.read_sender_context(&grant).await, Ok(None)));
        assert!(matches!(
            other.read_sender_policy_context(&grant, None).await,
            Ok(None)
        ));
        // DB rechecks use recheck_permits, not the CPU hashing permits.
        let _held = issuer
            .recheck_permits
            .clone()
            .acquire_many_owned(RECHECK_PERMITS as u32)
            .await
            .unwrap();
        assert_eq!(
            issuer.clone().revalidate(&grant).await,
            Err(SmtpAuthError::Busy)
        );
        assert!(matches!(
            issuer.clone().read_sender_context(&grant).await,
            Err(SmtpAuthError::Busy)
        ));
        assert!(matches!(
            issuer
                .clone()
                .read_sender_policy_context(&grant, None)
                .await,
            Err(SmtpAuthError::Busy)
        ));
    }

    const RACE_HASH: &str = "$6$RmailTest$A0HFsx5HTY7xieXJ0p3aMY31hsWNK5ERSne/qOtV49iqc6XNG/omJ1r85z8gh/S5wltC15YoffoBdMMv3Ne5N.";
    const RACE_PASSWORD: &[u8] = b"Rmail-synthetic-login-42";

    async fn race_sql(owner: &mut PgConnection, sql: &'static str) {
        sqlx::raw_sql(sql)
            .execute(owner)
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "synthetic grant race SQL failed, SQLSTATE {:?}",
                    error.as_database_error().and_then(|error| error.code())
                )
            });
    }

    async fn race_main(owner: &mut PgConnection) {
        sqlx::query(
            "UPDATE rmail.identity_users SET password=$1 WHERE address='race@example.invalid'",
        )
        .bind(RACE_HASH)
        .execute(owner)
        .await
        .expect("synthetic race password restore");
    }

    async fn paused_grant(
        auth: &SmtpAuthenticator,
    ) -> (
        tokio::task::JoinHandle<Result<Option<SmtpAuthGrant>, SmtpAuthError>>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let auth = auth.clone();
        let request = tokio::spawn(async move {
            auth.authenticate_grant_inner("race@example.invalid", RACE_PASSWORD, async move {
                let _ = entered_tx.send(());
                let _ = release_rx.await;
            })
            .await
        });
        timeout_at(Instant::now() + Duration::from_secs(3), entered_rx)
            .await
            .expect("synthetic posthash barrier timeout")
            .expect("synthetic posthash barrier closed");
        (request, release_tx)
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL (RMAIL_TEST_*_URL)"]
    async fn grant_post_hash_postgres_contract() {
        let url =
            std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("isolated grant migrator required");
        crate::migration::run(&url)
            .await
            .expect("isolated grant migrations");
        let options = url
            .parse::<PgConnectOptions>()
            .expect("isolated grant URL")
            .options([("statement_timeout", "5000")])
            .disable_statement_logging();
        let mut owner = PgConnection::connect_with(&options)
            .await
            .expect("isolated grant owner connection");
        // The race below flips the main password while sessions stay live; the
        // 0029 revoke trigger (tested in mailbox_admin_pg) would wipe them first.
        race_sql(&mut owner, "ALTER TABLE rmail.identity_users DISABLE TRIGGER identity_users_password_revokes_sessions").await;
        race_sql(&mut owner, "INSERT INTO rmail.identity_imports(source_key,codec_version,descriptor,fingerprint,table_count,row_count) VALUES('smtp-grant-race',1,decode('00','hex'),decode(repeat('00',32),'hex'),1,3); INSERT INTO rmail.identity_import_rows(import_id,table_ordinal,ordinal,payload) SELECT i.id,0,n,decode('00','hex') FROM rmail.identity_imports i CROSS JOIN generate_series(0,2) n WHERE i.source_key='smtp-grant-race'; INSERT INTO rmail.identity_generations(import_id,mapping,projection_version,domain_count,user_count,status) SELECT id,decode('00','hex'),1,0,1,'active' FROM rmail.identity_imports WHERE source_key='smtp-grant-race'; INSERT INTO rmail.identity_users(generation_id,import_id,source_table_ordinal,source_row_ordinal,address,username,password,home,uid,disabled) SELECT id,import_id,0,0,'race@example.invalid','race','pending','/synthetic',10001,false FROM rmail.identity_generations; INSERT INTO rmail.identity_webauthn_projections(generation_id,mapping,credential_count) SELECT id,decode('00','hex'),2 FROM rmail.identity_generations; INSERT INTO rmail.identity_webauthn(generation_id,import_id,source_table_ordinal,source_row_ordinal,id,box_address,credential_id,public_key,sign_count,session_password_expires_legacy,created_legacy) SELECT g.id,g.import_id,0,n,n+10,'race@example.invalid','synthetic-'||n,'synthetic-key',0,'2099-01-01 00:00:00','2000-01-01 00:00:00' FROM rmail.identity_generations g CROSS JOIN generate_series(1,2) n; UPDATE rmail.identity_activation SET generation_id=(SELECT id FROM rmail.identity_generations)").await;
        race_main(&mut owner).await;
        sqlx::query("UPDATE rmail.identity_webauthn SET session_password=$1")
            .bind(RACE_HASH)
            .execute(&mut owner)
            .await
            .expect("synthetic duplicate session hashes");
        let app_url = std::env::var("RMAIL_TEST_APP_URL").expect("isolated grant app required");
        let auth = SmtpAuthenticator::new(
            &app_url,
            SmtpAuthPolicy {
                max_inflight: 1,
                // Main and two sessions have one identical 5000-round hash. They
                // must share CPU cost without losing any of their source handles.
                max_rounds_total: 5000,
                ..Default::default()
            },
        )
        .unwrap();
        let existing = auth
            .authenticate_grant("race@example.invalid", RACE_PASSWORD)
            .await
            .unwrap()
            .expect("synthetic baseline grant");
        let (request, release) = paused_grant(&auth).await;
        assert!(matches!(
            auth.authenticate_grant("race@example.invalid", RACE_PASSWORD)
                .await,
            Err(SmtpAuthError::Busy)
        ));
        assert_eq!(auth.clone().revalidate(&existing).await, Ok(true));
        race_sql(&mut owner, "UPDATE rmail.identity_users SET password='revoked' WHERE address='race@example.invalid'").await;
        release.send(()).unwrap();
        let selected = request
            .await
            .unwrap()
            .unwrap()
            .expect("verified surviving session required");
        assert_eq!(auth.revalidate(&selected).await, Ok(true));
        race_sql(
            &mut owner,
            "UPDATE rmail.identity_webauthn SET session_password=NULL WHERE id=11",
        )
        .await;
        assert_eq!(
            auth.revalidate(&selected).await,
            Ok(false),
            "issued proof must bind ID11, not silently switch to ID12"
        );

        // A source added only after hashing must not inherit an old verification.
        race_main(&mut owner).await;
        race_sql(
            &mut owner,
            "UPDATE rmail.identity_webauthn SET session_password=NULL",
        )
        .await;
        let (request, release) = paused_grant(&auth).await;
        race_sql(&mut owner, "UPDATE rmail.identity_users SET password='revoked' WHERE address='race@example.invalid'").await;
        sqlx::query("UPDATE rmail.identity_webauthn SET session_password=$1 WHERE id=12")
            .bind(RACE_HASH)
            .execute(&mut owner)
            .await
            .expect("synthetic newly added credential");
        release.send(()).unwrap();
        assert!(
            request.await.unwrap().unwrap().is_none(),
            "unverified new source inherited a grant"
        );

        // The query after the worker must actually execute and fail closed.
        race_main(&mut owner).await;
        race_sql(
            &mut owner,
            "UPDATE rmail.identity_webauthn SET session_password=NULL",
        )
        .await;
        let (request, release) = paused_grant(&auth).await;
        race_sql(
            &mut owner,
            "REVOKE EXECUTE ON FUNCTION rmail.identity_smtp_credentials_for(text) FROM rmail_app",
        )
        .await;
        release.send(()).unwrap();
        let result = request.await.unwrap();
        race_sql(
            &mut owner,
            "GRANT EXECUTE ON FUNCTION rmail.identity_smtp_credentials_for(text) TO rmail_app",
        )
        .await;
        assert!(
            matches!(result, Err(SmtpAuthError::Unavailable)),
            "failed fresh recheck produced an authentication result"
        );

        // Unsupported alternatives remain errors when every known proof is
        // invalidated, even if that known password matched before the barrier.
        race_sql(
            &mut owner,
            "UPDATE rmail.identity_webauthn SET session_password='unsupported' WHERE id=12",
        )
        .await;
        let (request, release) = paused_grant(&auth).await;
        race_sql(&mut owner, "UPDATE rmail.identity_users SET password='revoked' WHERE address='race@example.invalid'").await;
        release.send(()).unwrap();
        assert!(matches!(
            request.await.unwrap(),
            Err(SmtpAuthError::UnsupportedCredential)
        ));

        race_main(&mut owner).await;
        race_sql(
            &mut owner,
            "UPDATE rmail.identity_webauthn SET session_password=NULL",
        )
        .await;
        let (request, _release) = paused_grant(&auth).await;
        request.abort();
        assert!(matches!(request.await, Err(error) if error.is_cancelled()));
        let _released = auth
            .permits
            .clone()
            .try_acquire_owned()
            .expect("cancelled posthash request leaked capacity");
        drop(_released);

        // Raw-origin limits apply before hash deduplication: three identical
        // hashes still describe three independently revocable credentials.
        sqlx::query("UPDATE rmail.identity_webauthn SET session_password=$1")
            .bind(RACE_HASH)
            .execute(&mut owner)
            .await
            .expect("synthetic raw-origin limit fixture");
        let limited = SmtpAuthenticator::new(
            &app_url,
            SmtpAuthPolicy {
                max_candidates: 2,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(
            limited
                .authenticate_grant("race@example.invalid", RACE_PASSWORD)
                .await,
            Err(SmtpAuthError::LimitExceeded)
        ));

        race_sql(&mut owner, "UPDATE rmail.identity_users SET password=repeat('x',1025) WHERE address='race@example.invalid'").await;
        assert!(matches!(
            auth.authenticate_grant("race@example.invalid", RACE_PASSWORD)
                .await,
            Err(SmtpAuthError::LimitExceeded)
        ));
        race_main(&mut owner).await;

        // The original authentication deadline also bounds the post-hash
        // phase. The flag distinguishes this from timeout during DB lookup or
        // hashing, and capacity must be released after the timed-out phase.
        let deadline_auth = SmtpAuthenticator::new(
            &app_url,
            SmtpAuthPolicy {
                max_inflight: 1,
                total_timeout: Duration::from_secs(1),
                ..Default::default()
            },
        )
        .unwrap();
        let entered = Arc::new(AtomicBool::new(false));
        let observed = entered.clone();
        let result = deadline_auth
            .authenticate_grant_inner("race@example.invalid", RACE_PASSWORD, async move {
                observed.store(true, Ordering::Release);
                tokio::time::sleep(Duration::from_millis(1050)).await;
            })
            .await;
        assert!(
            entered.load(Ordering::Acquire),
            "deadline test did not reach post-hash phase"
        );
        assert!(matches!(result, Err(SmtpAuthError::Timeout)));
        let _released_after_timeout = deadline_auth
            .permits
            .clone()
            .try_acquire_owned()
            .expect("posthash timeout leaked capacity");
    }

    #[tokio::test]
    async fn dummy_verify_holds_the_cpu_permit_until_done() {
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        // A debug-build SHA512-crypt on a busy CI host can take well over 10 s.
        let deadline = Instant::now() + Duration::from_secs(60);
        dummy_verify(permit, deadline, RACE_PASSWORD).await.unwrap();
        assert_eq!(semaphore.available_permits(), 1);
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        assert_eq!(
            dummy_verify(permit, Instant::now(), RACE_PASSWORD).await,
            Err(SmtpAuthError::Timeout)
        );
    }

    #[tokio::test]
    async fn clones_share_busy_budget_before_any_database_connection() {
        let auth = SmtpAuthenticator::new(
            "postgres://user:password@127.0.0.1:1/rmail",
            SmtpAuthPolicy {
                max_inflight: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let _held = auth.permits.clone().acquire_owned().await.unwrap();
        assert!(matches!(
            auth.clone().authenticate_grant("a@b", b"pass").await,
            Err(SmtpAuthError::Busy)
        ));
    }

    #[tokio::test]
    async fn disconnect_retains_cpu_permit_until_worker_really_finishes() {
        worker_cancellation_contract(false).await;
    }
    #[tokio::test]
    async fn response_timeout_retains_cpu_permit_until_worker_really_finishes() {
        worker_cancellation_contract(true).await;
    }
    async fn worker_cancellation_contract(expire: bool) {
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let request = tokio::spawn(run_worker(
            permit,
            Instant::now() + Duration::from_secs(2),
            move |cancelled| {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
                let _ = observed_tx.send(cancelled.load(Ordering::Acquire));
                Ok(())
            },
        ));
        tokio::time::timeout(Duration::from_secs(1), entered_rx)
            .await
            .unwrap()
            .unwrap();
        if expire {
            assert_eq!(request.await.unwrap(), Err(SmtpAuthError::Timeout));
        } else {
            request.abort();
            assert!(matches!(request.await, Err(error) if error.is_cancelled()));
        }
        assert!(
            semaphore.clone().try_acquire_owned().is_err(),
            "aborted hash work released capacity early"
        );
        release_tx.send(()).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), observed_rx)
                .await
                .unwrap()
                .unwrap(),
            "worker did not observe cancellation"
        );
        let _released = tokio::time::timeout(Duration::from_secs(1), semaphore.acquire_owned())
            .await
            .unwrap()
            .unwrap();
    }
    #[test]
    fn rejects_invalid_configuration_without_connecting() {
        assert!(matches!(
            SmtpAuthenticator::new("not-a-url", SmtpAuthPolicy::default()),
            Err(SmtpAuthError::InvalidConfiguration)
        ));
        let url = "postgres://user:password@127.0.0.1/rmail";
        for policy in [
            SmtpAuthPolicy {
                max_inflight: 0,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_inflight: 65,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_candidates: 0,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_candidates: 257,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_password_bytes: 0,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_password_bytes: 1025,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_rounds_total: 999,
                ..Default::default()
            },
            SmtpAuthPolicy {
                max_rounds_total: 1_000_001,
                ..Default::default()
            },
            SmtpAuthPolicy {
                total_timeout: Duration::ZERO,
                ..Default::default()
            },
            SmtpAuthPolicy {
                total_timeout: Duration::from_secs(31),
                ..Default::default()
            },
            SmtpAuthPolicy {
                default_domain: Some("bad\ndomain".into()),
                ..Default::default()
            },
            SmtpAuthPolicy {
                default_domain: Some("".into()),
                ..Default::default()
            },
        ] {
            assert!(matches!(
                SmtpAuthenticator::new(url, policy),
                Err(SmtpAuthError::InvalidConfiguration)
            ));
        }
    }
    #[tokio::test]
    async fn rejects_invalid_login_and_password_before_connecting() {
        let auth = SmtpAuthenticator::new(
            "postgres://user:password@127.0.0.1:1/rmail",
            SmtpAuthPolicy::default(),
        )
        .unwrap();
        for login in ["", "a\0@b", "a\r\n@b"] {
            assert!(matches!(
                auth.authenticate_grant(login, b"pass").await,
                Err(SmtpAuthError::InvalidInput)
            ));
        }
        assert!(matches!(
            auth.authenticate_grant(&"a".repeat(321), b"pass").await,
            Err(SmtpAuthError::InvalidInput)
        ));
        assert!(matches!(
            auth.authenticate_grant(
                "a@b",
                &vec![b'x'; crate::admin_users::MAX_PASSWORD_BYTES + 1]
            )
            .await,
            Err(SmtpAuthError::LimitExceeded)
        ));
    }
}
