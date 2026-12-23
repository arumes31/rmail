//! Bounded admin sessions for dedicated admin accounts.
//!
//! Admin accounts live in `rmail.admin_users` (managed with `rmail admin ...`,
//! see [`crate::admin_users`]) and are separate from mailboxes: mailbox
//! (passdb) credentials never open the admin API, and admin usernames can never
//! contain '@'. Login goes through the injected [`AdminUserLookup`] (in
//! production the `rmail_app`-only `admin_user_lookup` SQL function) and the
//! SHA512-CRYPT verifier. Sessions are opaque 32-byte bearer tokens; only their
//! SHA-256 is stored. A bounded in-memory store enforces TTL, capacity and a
//! keyed fixed-slot failure window. There are no cookies, so no CSRF surface:
//! clients send `Authorization: Bearer <token>`.
//!
//! Each session is bound to the account id and a fingerprint of its password
//! hash. `whoami` re-checks the account immediately and a background sweep
//! ([`revalidate_periodically`]) re-checks every session at most every
//! [`REVALIDATE_INTERVAL`], so deleting, disabling or changing the password of
//! an account from the CLI revokes its live sessions within that interval.
//!
//! ```text
//! POST   /api/v1/admin/session   {"username":"ops","password":"..."}
//! GET    /api/v1/admin/session
//! DELETE /api/v1/admin/session
//! ```

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
#[cfg(test)]
use axum::http::header;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::admin_auth::AdminAuthorizer;
use crate::admin_users::{HASH_ROUNDS, MAX_PASSWORD_BYTES, normalize_username};

pub const TOKEN_BYTES: usize = 32;
pub const MAX_SESSIONS: usize = 1024;
pub const MIN_TTL: Duration = Duration::from_secs(300);
pub const MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);
pub const REVALIDATE_INTERVAL: Duration = Duration::from_secs(60);
/// A session unused this long ends, independent of its absolute TTL.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Destructive admin requests need the password (and code) proven this recently.
pub const STEP_UP_WINDOW: Duration = Duration::from_secs(5 * 60);

/// One admin account as returned by `rmail.admin_user_lookup`.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminRecord {
    pub id: i64,
    pub password_hash: String,
    pub disabled: bool,
    pub role: Role,
    /// The domains a [`Role::Domain`] account manages (empty otherwise).
    pub domains: Vec<String>,
}

impl std::fmt::Debug for AdminRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdminRecord")
            .field("id", &self.id)
            .field("disabled", &self.disabled)
            .finish_non_exhaustive()
    }
}

pub type LookupFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<AdminRecord>, ()>> + Send + 'a>>;
pub type RecordFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
/// The account's TOTP secret (base32), `None` when two-factor is off.
pub type TotpFuture<'a> = Pin<Box<dyn Future<Output = Result<Option<String>, ()>> + Send + 'a>>;
pub type SetTotpFuture<'a> = Pin<Box<dyn Future<Output = Result<bool, ()>> + Send + 'a>>;

/// Admin account seam. `username` is already validated and lower-cased.
pub trait AdminUserLookup: Send + Sync {
    fn lookup(&self, username: &str) -> LookupFuture<'_>;
    fn record_login(&self, id: i64) -> RecordFuture<'_>;
    /// Two-factor secret of `username` (default: two-factor unsupported).
    fn totp(&self, _username: &str) -> TotpFuture<'_> {
        Box::pin(async { Ok(None) })
    }
    /// Store (`Some`, only while none is set: `Ok(false)` otherwise) or
    /// clear (`None`) the two-factor secret.
    fn set_totp(&self, _username: &str, _secret: Option<String>) -> SetTotpFuture<'_> {
        Box::pin(async { Err(()) })
    }
    /// Atomically record `step` as the last accepted TOTP time step;
    /// `Ok(false)` when it is not newer than the last one (a replayed code).
    fn totp_accept(&self, _username: &str, _step: u64) -> SetTotpFuture<'_> {
        Box::pin(async { Err(()) })
    }
    /// Whether `username` has at least one registered passkey.
    fn has_passkey(&self, _username: &str) -> SetTotpFuture<'_> {
        Box::pin(async { Ok(false) })
    }
}

/// The verified account a session is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminIdentity {
    pub id: i64,
    pub username: String,
    pub role: Role,
    pub domains: Vec<String>,
    fingerprint: [u8; 32],
}

/// Ordered by reach: a `minimum` of `Admin` refuses viewers and domain admins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Viewer,
    /// Manages mailboxes and aliases of its domains only (see [`crate::admin_scope`]).
    Domain,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Domain => "domain",
            Self::Admin => "admin",
        }
    }

    /// A stored role; anything unknown is the least privilege.
    pub fn from_stored(value: &str) -> Self {
        match value {
            "admin" => Self::Admin,
            "domain" => Self::Domain,
            _ => Self::Viewer,
        }
    }
}

/// Set by the admin API layer ([`crate::admin_api::with_auth_scoped`]) on GET/HEAD
/// requests only, after removing any client-supplied copy. A viewer session
/// is accepted only on requests that carry it.
pub const READ_ONLY_MARKER: &str = "x-rmail-read-only";

/// Set by the same layer on GET/HEAD only (unlike [`READ_ONLY_MARKER`], never
/// on the own-passkey writes viewers may make); read-only API tokens need it.
pub const SAFE_METHOD_MARKER: &str = "x-rmail-safe-method";

pub(crate) fn safe_method_request(headers: &HeaderMap) -> bool {
    headers
        .get(SAFE_METHOD_MARKER)
        .is_some_and(|value| value.as_bytes() == b"1")
}

fn read_only_request(headers: &HeaderMap) -> bool {
    headers
        .get(READ_ONLY_MARKER)
        .is_some_and(|value| value.as_bytes() == b"1")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLimits {
    pub max_sessions: usize,
    pub ttl: Duration,
    pub max_failures: u32,
    pub failure_window: Duration,
    /// `ADMIN_REQUIRE_MFA`: a password-only login (no TOTP on the account)
    /// gets a session that can only enrol TOTP or a passkey. Off here so
    /// library callers keep the old behavior; `serve` turns it on by default.
    pub require_mfa: bool,
    /// `ADMIN_REQUIRE_MFA=true`: the admin settings cannot turn it off.
    pub mfa_forced: bool,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_sessions: 128,
            ttl: Duration::from_secs(8 * 60 * 60),
            max_failures: 5,
            failure_window: Duration::from_secs(15 * 60),
            require_mfa: false,
            mfa_forced: false,
        }
    }
}

impl SessionLimits {
    pub fn validate(self) -> Result<(), SessionError> {
        if !(1..=MAX_SESSIONS).contains(&self.max_sessions)
            || !(MIN_TTL..=MAX_TTL).contains(&self.ttl)
            || !(1..=50).contains(&self.max_failures)
            || self.failure_window.is_zero()
            || self.failure_window > Duration::from_secs(24 * 60 * 60)
        {
            return Err(SessionError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    InvalidLimits,
    InvalidUsername,
    InvalidPassword,
    InvalidCredentials,
    Throttled,
    StoreFull,
    Unauthorized,
    Verifier,
    /// Password right; the account needs its authenticator code too.
    CodeRequired,
    /// Password right; two-factor is required and the account's second
    /// factor is a passkey, so it must sign in with that passkey.
    PasskeyRequired,
    /// Password right; the code was right but its time step already signed
    /// in once, so the next code is needed.
    CodeReused,
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid admin session limits",
            Self::InvalidUsername => "invalid admin username",
            Self::InvalidPassword => "invalid admin password",
            Self::InvalidCredentials => "invalid admin credentials",
            Self::Throttled => "too many failed admin logins",
            Self::StoreFull => "admin session store is full",
            Self::Unauthorized => "admin session is missing or expired",
            Self::Verifier => "admin login verifier is unavailable",
            Self::CodeRequired => "enter the code from your authenticator app",
            Self::PasskeyRequired => "sign in with your passkey",
            Self::CodeReused => "this code was already used; wait for the next code",
        })
    }
}

impl std::error::Error for SessionError {}

/// Sessions per admin account (all accountless sessions count as one).
const MAX_SESSIONS_PER_ACCOUNT: usize = 10;

struct Session {
    role: Role,
    expires_at: u64,
    user: Option<AdminIdentity>,
    checked_at: u64,
    /// Last authorized request; [`IDLE_TIMEOUT`] after it the session ends.
    last_seen: u64,
    /// Signed in with a password alone while MFA is required: only
    /// [`SessionStore::recheck`] (whoami, TOTP and passkey enrolment) accepts it.
    enroll_only: bool,
    /// Last sign-in or re-authentication (see [`STEP_UP_WINDOW`]).
    verified_at: u64,
}

impl Session {
    fn live(&self, now_ms: u64) -> bool {
        self.expires_at > now_ms
            && now_ms.saturating_sub(self.last_seen) < IDLE_TIMEOUT.as_millis() as u64
    }
}

/// shortcut: admin sessions live in memory per instance (requires sticky
/// routing and gives up to REVALIDATE_INTERVAL cross-instance revocation lag).
struct StoreState {
    sessions: BTreeMap<[u8; 32], Session>,
}

pub struct SessionStore {
    limits: SessionLimits,
    failures: crate::failure_throttle::FailureThrottle,
    state: Mutex<StoreState>,
    /// Starts as `limits.require_mfa`; the admin security settings change it.
    require_mfa: std::sync::atomic::AtomicBool,
}

impl SessionStore {
    pub fn new(limits: SessionLimits) -> Result<Self, SessionError> {
        limits.validate()?;
        let failures = crate::failure_throttle::FailureThrottle::new(
            limits.max_failures,
            limits.failure_window,
        )
        .map_err(|_| SessionError::Verifier)?;
        Ok(Self {
            limits,
            failures,
            state: Mutex::new(StoreState {
                sessions: BTreeMap::new(),
            }),
            require_mfa: std::sync::atomic::AtomicBool::new(limits.require_mfa),
        })
    }

    /// Count sign-in failures in the database too, so the limits hold
    /// across instances ([`crate::failure_throttle::FailureThrottle::share`]).
    pub fn share_failures(&self, pool: sqlx::PgPool) {
        self.failures.share(pool, "admin");
    }

    /// Whether password-only sign-ins are limited to enrolling a second factor.
    pub fn require_mfa(&self) -> bool {
        self.limits.mfa_forced || self.require_mfa.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// `ADMIN_REQUIRE_MFA=true` keeps two-factor sign-in required.
    pub fn mfa_forced(&self) -> bool {
        self.limits.mfa_forced
    }

    /// The admin setting (ignored while [`Self::mfa_forced`]). Sessions
    /// already granted keep their rights until they end.
    pub fn set_require_mfa(&self, on: bool) {
        self.require_mfa
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Verify credentials (plus the authenticator code for accounts with
    /// two-factor sign-in) and create a session token (returned exactly once).
    pub async fn login_with_code(
        &self,
        lookup: &dyn AdminUserLookup,
        username: &str,
        password: &[u8],
        code: Option<&str>,
        now_ms: u64,
        client: Option<std::net::IpAddr>,
    ) -> Result<(String, Role, u64), SessionError> {
        let username = normalize_username(username).ok_or(SessionError::InvalidUsername)?;
        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
            return Err(SessionError::InvalidPassword);
        }
        // An empty code field is no code: ask for one, count nothing.
        let code = code.map(str::trim).filter(|code| !code.is_empty());
        // Failures count per client and username (a stranger cannot lock the
        // real admin out), per client (guessing across usernames burns
        // hashing CPU) and per username at a higher cap (guessing spread over
        // many clients stays bounded). Check and count under one lock before
        // the await, so concurrent guesses cannot all pass.
        let keys = crate::failure_throttle::LoginKeys::new(client, &username);
        self.failures
            .reserve_login_shared(&keys, now_ms)
            .await
            .map_err(throttle_error)?;
        let release = || self.failures.release_login(&keys);
        let totp_key = format!("totp:{username}");
        match verify_admin(lookup, &username, password).await {
            Ok(Some(identity)) => {
                let totp = lookup.totp(&username).await;
                let password_only = matches!(totp, Ok(None));
                let enroll_only = match totp {
                    // An enrol-only session could add the caller's own factor:
                    // an account that already has a passkey signs in with it.
                    Ok(None) if self.require_mfa() => match lookup.has_passkey(&username).await {
                        Ok(false) => true,
                        Ok(true) => {
                            release();
                            return Err(SessionError::PasskeyRequired);
                        }
                        Err(()) => {
                            release();
                            return Err(SessionError::Verifier);
                        }
                    },
                    Ok(None) => false,
                    Ok(Some(secret)) => {
                        let now = now_ms / 1000;
                        // The password was right: asking for the code is
                        // not a failed attempt.
                        let Some(code) = code else {
                            release();
                            return Err(SessionError::CodeRequired);
                        };
                        // Code guesses count per account from any client
                        // and instance: only someone with the password gets
                        // here, so a stranger cannot lock it.
                        let totp_recorded =
                            match self.failures.reserve_shared(&totp_key, now_ms).await {
                                Ok(recorded) => recorded,
                                Err(error) => {
                                    release();
                                    return Err(throttle_error(error));
                                }
                            };
                        let Some(step) = crate::totp::verify_step(&secret, code, now) else {
                            code_failed(&identity, client).await;
                            return Err(SessionError::InvalidCredentials);
                        };
                        // Each time step signs in at most once: a code seen
                        // on the wire cannot be replayed.
                        match lookup.totp_accept(&username, step).await {
                            Ok(true) => self.failures.clear_shared(&totp_key),
                            // A right but used code is no guess: kept out of
                            // the code budget, but the password attempt still
                            // counts, and it is logged at a lower severity.
                            Ok(false) => {
                                self.failures.release_shared(&totp_key, totp_recorded);
                                code_reused(&identity, client).await;
                                return Err(SessionError::CodeReused);
                            }
                            Err(()) => {
                                self.failures.release_shared(&totp_key, totp_recorded);
                                release();
                                return Err(SessionError::Verifier);
                            }
                        }
                        false
                    }
                    Err(()) => {
                        release();
                        return Err(SessionError::Verifier);
                    }
                };
                // Enforcement may have been switched on during the awaits above.
                let enroll_only = if enroll_only {
                    true
                } else if password_only && self.require_mfa() {
                    match lookup.has_passkey(&username).await {
                        Ok(false) => true,
                        Ok(true) => {
                            release();
                            return Err(SessionError::PasskeyRequired);
                        }
                        Err(()) => {
                            release();
                            return Err(SessionError::Verifier);
                        }
                    }
                } else {
                    false
                };
                // Only settle counters and record last_login_at once the sign-in
                // is actually allowed, never before the MFA re-check.
                self.failures.succeed_login(&keys);
                lookup.record_login(identity.id).await;
                let role = identity.role;
                self.grant_session(role, Some(identity), now_ms, enroll_only)
            }
            Ok(None) => Err(SessionError::InvalidCredentials),
            Err(error) => {
                release();
                Err(error)
            }
        }
    }

    /// Create a session for an already verified identity.
    pub fn grant(
        &self,
        role: Role,
        user: Option<AdminIdentity>,
        now_ms: u64,
    ) -> Result<(String, Role, u64), SessionError> {
        self.grant_session(role, user, now_ms, false)
    }

    fn grant_session(
        &self,
        role: Role,
        user: Option<AdminIdentity>,
        now_ms: u64,
        enroll_only: bool,
    ) -> Result<(String, Role, u64), SessionError> {
        let mut state = self.state.lock().map_err(|_| SessionError::Verifier)?;
        state.sessions.retain(|_, session| session.live(now_ms));
        // One account cannot fill the store: its oldest session makes room.
        let account = user.as_ref().map(|identity| identity.id);
        let own: Vec<_> = state
            .sessions
            .iter()
            .filter(|(_, session)| session.user.as_ref().map(|identity| identity.id) == account)
            .map(|(key, session)| (session.expires_at, *key))
            .collect();
        if own.len() >= MAX_SESSIONS_PER_ACCOUNT
            && let Some((_, oldest)) = own.into_iter().min()
        {
            state.sessions.remove(&oldest);
        }
        if state.sessions.len() >= self.limits.max_sessions {
            return Err(SessionError::StoreFull);
        }
        let encoded = crate::util::random_hex(TOKEN_BYTES).ok_or(SessionError::Verifier)?;
        let expires_at = now_ms.saturating_add(self.limits.ttl.as_millis() as u64);
        state.sessions.insert(
            hash(&encoded),
            Session {
                role,
                expires_at,
                user,
                checked_at: now_ms,
                last_seen: now_ms,
                enroll_only,
                verified_at: now_ms,
            },
        );
        Ok((encoded, role, expires_at))
    }

    /// Session for an account already proven by a passkey: missing and
    /// disabled accounts are refused like a wrong password, the session gets
    /// the stored role and the login is recorded. A passkey (possession plus
    /// user verification) counts as both factors, so no TOTP code is asked.
    pub async fn grant_passkey(
        &self,
        lookup: &dyn AdminUserLookup,
        username: &str,
        now_ms: u64,
    ) -> Result<(String, Role, u64), SessionError> {
        let username = normalize_username(username).ok_or(SessionError::InvalidCredentials)?;
        let record = lookup
            .lookup(&username)
            .await
            .map_err(|()| SessionError::Verifier)?
            .filter(|record| !record.disabled)
            .ok_or(SessionError::InvalidCredentials)?;
        // The session keeps the account's domains, so a domain admin signed
        // in with a passkey is scoped exactly like after a password login.
        let identity = AdminIdentity {
            id: record.id,
            username,
            role: record.role,
            domains: record.domains.clone(),
            fingerprint: fingerprint(&record.password_hash),
        };
        lookup.record_login(identity.id).await;
        self.grant(identity.role, Some(identity), now_ms)
    }

    /// Re-prove the signed-in account's password and, when two-factor sign-in
    /// is on, a fresh authenticator code (a stolen session alone must not add
    /// a sign-in method). Failures are throttled per username. `Ok(true)` when
    /// a two-factor code was checked, `Ok(false)` when the account had none.
    pub async fn confirm_factors_with_code(
        &self,
        lookup: &dyn AdminUserLookup,
        username: &str,
        password: Option<&[u8]>,
        code: Option<&str>,
        now_ms: u64,
        client: Option<std::net::IpAddr>,
    ) -> Result<bool, SessionError> {
        let password = password
            .filter(|password| !password.is_empty() && password.len() <= MAX_PASSWORD_BYTES)
            .ok_or(SessionError::InvalidPassword)?;
        let key = format!("confirm:{username}");
        let recorded = self
            .failures
            .reserve_shared(&key, now_ms)
            .await
            .map_err(throttle_error)?;
        let release = |error| {
            self.failures.release_shared(&key, recorded);
            Err(error)
        };
        let identity = match verify_admin(lookup, username, password).await {
            Ok(Some(identity)) => identity,
            Ok(None) => return Err(SessionError::InvalidCredentials),
            Err(error) => return release(error),
        };
        let checked_code = match lookup.totp(username).await {
            Ok(None) => false,
            Ok(Some(secret)) => {
                // The password was right: asking for the code is no failure.
                let Some(code) = code.map(str::trim).filter(|code| !code.is_empty()) else {
                    return release(SessionError::CodeRequired);
                };
                // The same per-account code budget as sign-in.
                let totp_key = format!("totp:{username}");
                let recorded = match self.failures.reserve_shared(&totp_key, now_ms).await {
                    Ok(recorded) => recorded,
                    Err(error) => return release(throttle_error(error)),
                };
                let Some(step) = crate::totp::verify_step(&secret, code, now_ms / 1000) else {
                    code_failed(&identity, client).await;
                    return Err(SessionError::InvalidCredentials);
                };
                match lookup.totp_accept(username, step).await {
                    Ok(true) => {
                        self.failures.clear_shared(&totp_key);
                        true
                    }
                    // A right but used code is no guess: kept out of the code
                    // budget; the password attempt still counts.
                    Ok(false) => {
                        self.failures.release_shared(&totp_key, recorded);
                        code_reused(&identity, client).await;
                        return Err(SessionError::CodeReused);
                    }
                    Err(()) => {
                        self.failures.release_shared(&totp_key, recorded);
                        return release(SessionError::Verifier);
                    }
                }
            }
            Err(()) => return release(SessionError::Verifier),
        };
        self.failures.clear_shared(&key);
        Ok(checked_code)
    }

    /// Count a passkey sign-in attempt per client against the login
    /// throttle until [`Self::passkey_release`] settles it. Returns whether
    /// the shared counters recorded it.
    pub async fn passkey_reserve(
        &self,
        client: Option<std::net::IpAddr>,
        now_ms: u64,
    ) -> Result<bool, SessionError> {
        self.failures
            .reserve_shared(&passkey_key(client), now_ms)
            .await
            .map_err(throttle_error)
    }

    /// Settle [`Self::passkey_reserve`]: success clears the client's
    /// failures, `false` withdraws an attempt that was no guess (expired
    /// request, store outage). A rejected passkey is not settled: it counts.
    pub fn passkey_release(&self, client: Option<std::net::IpAddr>, success: bool, recorded: bool) {
        if success {
            self.failures.clear_shared(&passkey_key(client));
        } else {
            self.failures.release_shared(&passkey_key(client), recorded);
        }
    }

    /// Check the bearer session; an authorized request refreshes its idle
    /// timer, an expired or idle session is dropped.
    pub fn authorize(
        &self,
        headers: &HeaderMap,
        minimum: Role,
        now_ms: u64,
    ) -> Result<Role, SessionError> {
        self.authorize_session(headers, minimum, now_ms, false)
    }

    fn authorize_session(
        &self,
        headers: &HeaderMap,
        minimum: Role,
        now_ms: u64,
        allow_enroll_only: bool,
    ) -> Result<Role, SessionError> {
        let token = bearer(headers).ok_or(SessionError::Unauthorized)?;
        let mut state = self.state.lock().map_err(|_| SessionError::Verifier)?;
        let key = hash(token);
        let Some(session) = state.sessions.get_mut(&key) else {
            return Err(SessionError::Unauthorized);
        };
        if !session.live(now_ms) {
            state.sessions.remove(&key);
            return Err(SessionError::Unauthorized);
        }
        if session.role < minimum || (session.enroll_only && !allow_enroll_only) {
            return Err(SessionError::Unauthorized);
        }
        session.last_seen = session.last_seen.max(now_ms);
        Ok(session.role)
    }

    /// `Some(true)` when the request's session proved its factors within
    /// [`STEP_UP_WINDOW`], `Some(false)` when it did not, `None` when the
    /// bearer is no session (a machine API token: no one to ask).
    pub fn recently_verified(&self, headers: &HeaderMap, now_ms: u64) -> Option<bool> {
        let token = bearer(headers)?;
        let state = self.state.lock().ok()?;
        let session = state.sessions.get(&hash(token))?;
        Some(now_ms.saturating_sub(session.verified_at) < STEP_UP_WINDOW.as_millis() as u64)
    }

    /// Mark the request's session as just re-authenticated.
    fn mark_verified(&self, headers: &HeaderMap, now_ms: u64) -> Result<(), SessionError> {
        let token = bearer(headers).ok_or(SessionError::Unauthorized)?;
        let mut state = self.state.lock().map_err(|_| SessionError::Verifier)?;
        let session = state
            .sessions
            .get_mut(&hash(token))
            .filter(|session| session.live(now_ms))
            .ok_or(SessionError::Unauthorized)?;
        session.verified_at = now_ms;
        Ok(())
    }

    /// True for a live session restricted to enrolling a second factor.
    pub fn enroll_only(&self, headers: &HeaderMap, now_ms: u64) -> bool {
        bearer(headers).is_some_and(|token| self.token_enroll_only(token, now_ms))
    }

    fn token_enroll_only(&self, token: &str, now_ms: u64) -> bool {
        self.state.lock().is_ok_and(|state| {
            state
                .sessions
                .get(&hash(token))
                .is_some_and(|session| session.enroll_only && session.live(now_ms))
        })
    }

    /// The account of a live session for the audit log only, enrol-only
    /// sessions included (they may add a second factor). Grants nothing.
    pub fn audit_account(&self, headers: &HeaderMap, now_ms: u64) -> Option<(String, Role)> {
        let key = hash(bearer(headers)?);
        let state = self.state.lock().ok()?;
        let session = state.sessions.get(&key).filter(|s| s.live(now_ms))?;
        let user = session.user.as_ref()?;
        Some((user.username.clone(), session.role))
    }

    /// The account username of a live admin *session* (never a machine
    /// token): required to create or delete admins and API tokens.
    pub fn session_admin(&self, headers: &HeaderMap, now_ms: u64) -> Option<String> {
        self.authorize(headers, Role::Admin, now_ms).ok()?;
        let key = hash(bearer(headers)?);
        let state = self.state.lock().ok()?;
        state
            .sessions
            .get(&key)
            .and_then(|session| session.user.as_ref())
            .map(|user| user.username.clone())
    }

    /// Username and role of any live account session (for audit entries).
    pub fn session_account(&self, headers: &HeaderMap, now_ms: u64) -> Option<(String, Role)> {
        let role = self.authorize(headers, Role::Viewer, now_ms).ok()?;
        let key = hash(bearer(headers)?);
        let state = self.state.lock().ok()?;
        let user = state.sessions.get(&key)?.user.as_ref()?;
        Some((user.username.clone(), role))
    }

    /// The domains of a live domain-admin session; `None` for any other
    /// bearer (admin, viewer, machine token, unknown or expired).
    pub fn domain_scope(&self, headers: &HeaderMap, now_ms: u64) -> Option<Vec<String>> {
        self.token_domains(bearer(headers)?, now_ms)
    }

    fn token_domains(&self, token: &str, now_ms: u64) -> Option<Vec<String>> {
        let state = self.state.lock().ok()?;
        let session = state.sessions.get(&hash(token))?;
        (session.role == Role::Domain && session.live(now_ms) && !session.enroll_only).then(|| {
            session
                .user
                .as_ref()
                .map(|user| user.domains.clone())
                .unwrap_or_default()
        })
    }

    /// Authorize and look the session's account up again right now. Returns
    /// the role and username; a deleted, disabled or re-keyed account drops
    /// the session. A lookup error keeps it (it still expires at its TTL).
    pub async fn recheck(
        &self,
        lookup: &dyn AdminUserLookup,
        headers: &HeaderMap,
        now_ms: u64,
    ) -> Result<(Role, Option<String>), SessionError> {
        let role = self.authorize_session(headers, Role::Viewer, now_ms, true)?;
        let key = hash(bearer(headers).ok_or(SessionError::Unauthorized)?);
        let user = {
            let state = self.state.lock().map_err(|_| SessionError::Verifier)?;
            state
                .sessions
                .get(&key)
                .and_then(|session| session.user.clone())
        };
        let Some(user) = user else {
            return Ok((role, None));
        };
        if let Some(valid) = still_valid(lookup, &user).await {
            self.settle(&user, valid, now_ms);
            if !valid {
                return Err(SessionError::Unauthorized);
            }
        }
        Ok((role, Some(user.username)))
    }

    /// Re-check every account whose sessions were last checked at least
    /// [`REVALIDATE_INTERVAL`] ago, one lookup per account.
    pub async fn revalidate(&self, lookup: &dyn AdminUserLookup, now_ms: u64) {
        let interval = REVALIDATE_INTERVAL.as_millis() as u64;
        let mut due: Vec<AdminIdentity> = match self.state.lock() {
            Ok(mut state) => {
                state.sessions.retain(|_, session| session.live(now_ms));
                state
                    .sessions
                    .values()
                    .filter(|session| now_ms.saturating_sub(session.checked_at) >= interval)
                    .filter_map(|session| session.user.clone())
                    .collect()
            }
            Err(_) => return,
        };
        due.sort_by(|a, b| (a.id, &a.username).cmp(&(b.id, &b.username)));
        due.dedup();
        for user in due {
            if let Some(valid) = still_valid(lookup, &user).await {
                self.settle(&user, valid, now_ms);
            }
        }
    }

    fn settle(&self, user: &AdminIdentity, valid: bool, now_ms: u64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if valid {
            for session in state.sessions.values_mut() {
                if session.user.as_ref() == Some(user) {
                    session.checked_at = now_ms;
                }
            }
        } else {
            state
                .sessions
                .retain(|_, session| session.user.as_ref() != Some(user));
        }
    }

    /// End every session of `username` now (deleted, disabled, demoted or
    /// re-keyed from the admin API) instead of at the next sweep. With
    /// `keep_caller` (the account's new password hash) the session making the
    /// request stays (an admin changing their own password) and is re-keyed to
    /// that hash, so its next revalidation keeps it too. Other instances
    /// follow at their sweep.
    pub fn drop_account(&self, username: &str, headers: &HeaderMap, keep_caller: Option<&str>) {
        let keep = bearer(headers).map(hash).filter(|_| keep_caller.is_some());
        let renewed = keep_caller.map(fingerprint);
        if let Ok(mut state) = self.state.lock() {
            state.sessions.retain(|key, session| {
                let Some(user) = session.user.as_mut().filter(|u| u.username == username) else {
                    return true;
                };
                if Some(*key) != keep {
                    return false;
                }
                if let Some(renewed) = renewed {
                    user.fingerprint = renewed;
                }
                true
            });
        }
    }

    pub fn revoke(&self, headers: &HeaderMap, now_ms: u64) -> Result<(), SessionError> {
        let token = bearer(headers).ok_or(SessionError::Unauthorized)?;
        let mut state = self.state.lock().map_err(|_| SessionError::Verifier)?;
        let key = hash(token);
        let Some(session) = state.sessions.get(&key) else {
            return Err(SessionError::Unauthorized);
        };
        if session.expires_at <= now_ms {
            state.sessions.remove(&key);
            return Err(SessionError::Unauthorized);
        }
        state.sessions.remove(&key);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.sessions.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Refuse when throttled, otherwise count this attempt as a failure until
    /// it is proven successful.
    #[cfg(test)]
    fn reserve_attempt(&self, username: &str, now_ms: u64) -> Result<(), SessionError> {
        self.failures
            .reserve(username, now_ms)
            .map_err(throttle_error)
    }

    #[cfg(test)]
    fn clear_failures(&self, username: &str) {
        self.failures.clear(username);
    }
}

/// A wrong authenticator code after a right password: a security alert,
/// since only someone with the password gets this far.
async fn code_failed(identity: &AdminIdentity, client: Option<std::net::IpAddr>) {
    let username = &identity.username;
    crate::admin_audit::record_as_global(
        &format!("{}:{username}", identity.role.as_str()),
        client,
        "session.login.failed",
        username,
        json!({ "reason": "code" }),
    )
    .await;
}

/// A right but already used authenticator code after a right password:
/// someone has the password and saw a code. An audit record, not an alert.
async fn code_reused(identity: &AdminIdentity, client: Option<std::net::IpAddr>) {
    let username = &identity.username;
    crate::admin_audit::record_as_global(
        &format!("{}:{username}", identity.role.as_str()),
        client,
        "session.login.code_reused",
        username,
        json!({ "reason": "code_reused" }),
    )
    .await;
}

fn passkey_key(client: Option<std::net::IpAddr>) -> String {
    let bucket = client.map(crate::failure_throttle::client_bucket);
    format!("passkey:{}", bucket.as_deref().unwrap_or("-"))
}

fn throttle_error(error: crate::failure_throttle::ThrottleError) -> SessionError {
    match error {
        crate::failure_throttle::ThrottleError::Throttled => SessionError::Throttled,
        crate::failure_throttle::ThrottleError::Unavailable => SessionError::Verifier,
    }
}

impl std::fmt::Debug for SessionStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionStore")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Verify `password` for an already normalized `username`. Missing and
/// disabled accounts verify against [`DUMMY_HASH`] (same scheme and rounds as
/// newly created hashes), so they cost the same work and give the same
/// `Ok(None)` as a wrong password. Hashing runs off the async workers.
pub async fn verify_admin(
    lookup: &dyn AdminUserLookup,
    username: &str,
    password: &[u8],
) -> Result<Option<AdminIdentity>, SessionError> {
    let started = std::time::Instant::now();
    let record = lookup
        .lookup(username)
        .await
        .map_err(|()| SessionError::Verifier)?;
    let active = record.as_ref().filter(|record| !record.disabled);
    let hash = active
        .map_or(DUMMY_HASH, |record| record.password_hash.as_str())
        .to_owned();
    let password = zeroize::Zeroizing::new(password.to_vec());
    let verified = tokio::task::spawn_blocking(move || {
        crate::password_verify::prepare_sha512(&hash, HASH_ROUNDS)
            .and_then(|prepared| prepared.verify(&password))
            .unwrap_or(false)
    })
    .await
    .map_err(|_| SessionError::Verifier)?;
    pad_verification(started).await;
    Ok(active.filter(|_| verified).map(|record| AdminIdentity {
        id: record.id,
        username: username.to_owned(),
        role: record.role,
        domains: record.domains.clone(),
        fingerprint: fingerprint(&record.password_hash),
    }))
}

/// `None` when the lookup failed; otherwise whether `user` is unchanged.
async fn still_valid(lookup: &dyn AdminUserLookup, user: &AdminIdentity) -> Option<bool> {
    match lookup.lookup(&user.username).await {
        // A changed role or domain list ends the session too: a demoted
        // admin signs in again.
        Ok(Some(record)) => Some(
            !record.disabled
                && record.id == user.id
                && record.role == user.role
                && record.domains == user.domains
                && fingerprint(&record.password_hash) == user.fingerprint,
        ),
        Ok(None) => Some(false),
        Err(()) => None,
    }
}

/// Background sweep: re-check sessions every [`REVALIDATE_INTERVAL`] until stopped.
pub async fn revalidate_periodically(
    store: Arc<SessionStore>,
    lookup: Arc<dyn AdminUserLookup>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let mut interval = tokio::time::interval(REVALIDATE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            // The watch guard is not Send; drop it inside the branch future.
            () = async { let _ = stop.wait_for(|stop| *stop).await; } => return Ok(()),
            _ = interval.tick() => store.revalidate(lookup.as_ref(), unix_ms()).await,
        }
    }
}

/// `AdminAuthorizer` over a session store, requiring at least `minimum`.
pub struct SessionAuthorizer {
    store: Arc<SessionStore>,
    minimum: Role,
}

impl SessionAuthorizer {
    pub fn new(store: Arc<SessionStore>, minimum: Role) -> Self {
        Self { store, minimum }
    }

    pub fn role(&self, headers: &HeaderMap, now_ms: u64) -> Option<Role> {
        self.store.authorize(headers, self.minimum, now_ms).ok()
    }
}

impl AdminAuthorizer for SessionAuthorizer {
    fn authorize(&self, headers: &HeaderMap) -> bool {
        self.authorize_at(headers, unix_ms())
    }
}

impl SessionAuthorizer {
    fn authorize_at(&self, headers: &HeaderMap, now_ms: u64) -> bool {
        match self.store.authorize(headers, Role::Viewer, now_ms) {
            Ok(Role::Admin) => true,
            // Read-only: only where the API layer marked the request as a read.
            Ok(Role::Viewer) => self.minimum == Role::Viewer || read_only_request(headers),
            // Only where the API layer allowlisted the route for domain admins.
            Ok(Role::Domain) => headers.contains_key(crate::admin_scope::DOMAIN_MARKER),
            Err(_) => false,
        }
    }
}

pub struct SessionWebState {
    store: Arc<SessionStore>,
    lookup: Arc<dyn AdminUserLookup>,
}

impl SessionWebState {
    pub fn new(store: Arc<SessionStore>, lookup: Arc<dyn AdminUserLookup>) -> Self {
        Self { store, lookup }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/session", post(login))
            .route("/api/v1/admin/session", get(whoami))
            .route("/api/v1/admin/session", delete(logout))
            .route("/api/v1/admin/session/reauth", post(reauth))
            .route(
                "/api/v1/admin/session/totp",
                get(totp_status).post(totp_enable).delete(totp_disable),
            )
            .layer(DefaultBodyLimit::max(16 * 1024))
            .with_state(self)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    username: String,
    password: String,
    /// Authenticator code, for accounts with two-factor sign-in.
    #[serde(default)]
    code: Option<String>,
}

async fn login(
    State(state): State<Arc<SessionWebState>>,
    client: Option<axum::extract::Extension<crate::http_guard::ClientAddr>>,
    Json(request): Json<LoginRequest>,
) -> Response {
    let now = unix_ms();
    let password = zeroize::Zeroizing::new(request.password);
    let client = client.map(|axum::extract::Extension(addr)| addr.0);
    let result = state
        .store
        .login_with_code(
            state.lookup.as_ref(),
            &request.username,
            password.as_bytes(),
            request.code.as_deref(),
            now,
            client,
        )
        .await;
    if let (Ok((_, role, _)), Some(username)) = (&result, normalize_username(&request.username)) {
        // Feeds the "sign-in from a new address" security alert.
        crate::admin_audit::spawn_record_as_global(
            format!("{}:{username}", role.as_str()),
            client,
            "session.login",
            &username,
            json!({}),
        );
    }
    match result {
        Ok((token, role, expires_at)) => Json(json!({
            "mfa_enrollment_required": state.store.token_enroll_only(&token, now),
            "domains": state.store.token_domains(&token, now).unwrap_or_default(),
            "token": token,
            "role": role.as_str(),
            "username": normalize_username(&request.username),
            "expires_at": expires_at / 1000,
        }))
        .into_response(),
        Err(error) => error_response(error),
    }
}

async fn whoami(State(state): State<Arc<SessionWebState>>, headers: HeaderMap) -> Response {
    match state
        .store
        .recheck(state.lookup.as_ref(), &headers, unix_ms())
        .await
    {
        Ok((role, username)) => Json(json!({
            "mfa_enrollment_required": state.store.enroll_only(&headers, unix_ms()),
            "role": role.as_str(),
            "username": username,
            "domains": state.store.domain_scope(&headers, unix_ms()).unwrap_or_default(),
        }))
        .into_response(),
        Err(error) => error_response(error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReauthRequest {
    password: String,
    #[serde(default)]
    code: Option<String>,
}

/// Step-up: re-prove password (and code) before destructive requests.
async fn reauth(
    State(state): State<Arc<SessionWebState>>,
    headers: HeaderMap,
    client: crate::admin_audit::Client,
    Json(request): Json<ReauthRequest>,
) -> Response {
    let (_, username) = match session_user(&state, &headers).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    let password = zeroize::Zeroizing::new(request.password);
    let now = unix_ms();
    let confirmed = state
        .store
        .confirm_factors_with_code(
            state.lookup.as_ref(),
            &username,
            Some(password.as_bytes()),
            request.code.as_deref(),
            now,
            crate::admin_audit::client_ip(client),
        )
        .await
        .and_then(|_| state.store.mark_verified(&headers, now));
    match confirmed {
        Ok(()) => Json(json!({"verified": true})).into_response(),
        Err(error) => error_response(error),
    }
}

/// Requests that destroy data or lock users out: DELETE (except signing
/// out), emptying a mailbox, wiping a device and flushing Redis; also
/// signing in as a user, and what would outlive a stolen session or weaken
/// sign-in: creating or changing admins, creating API tokens, replacing the
/// TLS certificate and saving the security settings.
pub fn needs_step_up(method: &axum::http::Method, path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/v1/admin/") else {
        return false;
    };
    match *method {
        axum::http::Method::DELETE => rest != "session",
        axum::http::Method::POST => {
            rest.ends_with("/empty")
                || rest.ends_with("/impersonate")
                || rest.ends_with("/app-passwords")
                || rest.ends_with("/device-setup")
                || rest == "mailboxes/import"
                || rest.ends_with("/shares")
                || rest == "mobile/devices/wipe"
                || rest == "redis/flush"
                || rest == "admins"
                || rest == "tokens"
                || rest == "tls"
        }
        axum::http::Method::PUT => rest == "security",
        _ => false,
    }
}

async fn logout(State(state): State<Arc<SessionWebState>>, headers: HeaderMap) -> Response {
    match state.store.revoke(&headers, unix_ms()) {
        Ok(()) => Json(json!({"revoked": true})).into_response(),
        Err(error) => error_response(error),
    }
}

/// The signed-in admin account's username (sessions only, not machine tokens).
async fn session_user(
    state: &SessionWebState,
    headers: &HeaderMap,
) -> Result<(Role, String), SessionError> {
    match state
        .store
        .recheck(state.lookup.as_ref(), headers, unix_ms())
        .await
    {
        Ok((role, Some(username))) => Ok((role, username)),
        Ok((_, None)) => Err(SessionError::Unauthorized),
        Err(error) => Err(error),
    }
}

async fn totp_status(State(state): State<Arc<SessionWebState>>, headers: HeaderMap) -> Response {
    let (_, username) = match session_user(&state, &headers).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    match state.lookup.totp(&username).await {
        Ok(secret) => Json(json!({ "enabled": secret.is_some() })).into_response(),
        Err(()) => error_response(SessionError::Verifier),
    }
}

#[derive(Deserialize)]
struct TotpRequest {
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    code: Option<String>,
    /// The account's password; needed to turn two-factor on or off.
    #[serde(default)]
    password: Option<String>,
}

/// Re-prove the signed-in account's password (a stolen session alone must
/// not change two-factor sign-in). Failures are throttled per username.
async fn confirm_password(
    state: &SessionWebState,
    username: &str,
    password: Option<&[u8]>,
) -> Result<(), SessionError> {
    let password = password
        .filter(|password| !password.is_empty() && password.len() <= MAX_PASSWORD_BYTES)
        .ok_or(SessionError::InvalidPassword)?;
    let key = format!("confirm:{username}");
    let recorded = state
        .store
        .failures
        .reserve_shared(&key, unix_ms())
        .await
        .map_err(throttle_error)?;
    match verify_admin(state.lookup.as_ref(), username, password).await {
        Ok(Some(_)) => {
            state.store.failures.clear_shared(&key);
            Ok(())
        }
        Ok(None) => Err(SessionError::InvalidCredentials),
        Err(error) => {
            state.store.failures.release_shared(&key, recorded);
            Err(error)
        }
    }
}

/// Without a body secret: a new secret to scan. With secret + code: turn
/// two-factor sign-in on once the authenticator app produces a valid code.
async fn totp_enable(
    State(state): State<Arc<SessionWebState>>,
    headers: HeaderMap,
    client: Option<axum::extract::Extension<crate::http_guard::ClientAddr>>,
    Json(request): Json<TotpRequest>,
) -> Response {
    let (role, username) = match session_user(&state, &headers).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    let Some(secret) = request.secret else {
        let Some(secret) = crate::totp::generate_secret() else {
            return error_response(SessionError::Verifier);
        };
        let uri = crate::totp::otpauth_uri("Rmail", &username, &secret);
        return Json(json!({ "secret": secret, "uri": uri })).into_response();
    };
    if !crate::totp::valid_secret(&secret) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid two-factor secret" })),
        )
            .into_response();
    }
    // Replacing an enrolled factor must cost the current one: turn it off
    // first, which needs a code from the stored secret.
    match state.lookup.totp(&username).await {
        Ok(None) => {}
        Ok(Some(_)) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "two-factor sign-in is already on; turn it off first" })),
            )
                .into_response();
        }
        Err(()) => return error_response(SessionError::Verifier),
    }
    let password = request.password.map(zeroize::Zeroizing::new);
    if let Err(error) =
        confirm_password(&state, &username, password.as_ref().map(|p| p.as_bytes())).await
    {
        return error_response(error);
    }
    let code = request.code.unwrap_or_default();
    let Some(step) = crate::totp::verify_step(&secret, &code, unix_ms() / 1000) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "the code does not match; check the time on your phone" })),
        )
            .into_response();
    };
    // Recorded first, so the enrolment code can never sign in afterwards
    // (replay); unrecorded or reused, no factor is stored.
    match state.lookup.totp_accept(&username, step).await {
        Ok(true) => {}
        Ok(false) => return error_response(SessionError::CodeReused),
        Err(()) => return error_response(SessionError::Verifier),
    }
    match state.lookup.set_totp(&username, Some(secret)).await {
        Ok(true) => {
            // Named explicitly: an enrol-only session has no audit actor.
            crate::admin_audit::spawn_record_as_global(
                format!("{}:{username}", role.as_str()),
                client.map(|axum::extract::Extension(addr)| addr.0),
                "session.totp.enable",
                &username,
                json!({}),
            );
            StatusCode::NO_CONTENT.into_response()
        }
        // Another request enrolled a factor since the check above.
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "two-factor sign-in is already on; turn it off first" })),
        )
            .into_response(),
        Err(()) => error_response(SessionError::Verifier),
    }
}

/// Turn two-factor sign-in off; needs the password and a current code.
async fn totp_disable(
    State(state): State<Arc<SessionWebState>>,
    headers: HeaderMap,
    client: Option<axum::extract::Extension<crate::http_guard::ClientAddr>>,
    Json(request): Json<TotpRequest>,
) -> Response {
    let (role, username) = match session_user(&state, &headers).await {
        Ok(pair) => pair,
        Err(error) => return error_response(error),
    };
    let password = request.password.map(zeroize::Zeroizing::new);
    // Both factors under one throttle reservation: a right password must not
    // reset the counter that limits code guesses.
    match state
        .store
        .confirm_factors_with_code(
            state.lookup.as_ref(),
            &username,
            password.as_ref().map(|p| p.as_bytes()),
            request.code.as_deref(),
            unix_ms(),
            client.as_ref().map(|axum::extract::Extension(addr)| addr.0),
        )
        .await
    {
        Ok(true) => {}
        // No factor when the password was checked: never clear one enrolled since.
        Ok(false) => return StatusCode::NO_CONTENT.into_response(),
        Err(error) => return error_response(error),
    }
    match state.lookup.set_totp(&username, None).await {
        Ok(true) => {
            crate::admin_audit::spawn_record_as_global(
                format!("{}:{username}", role.as_str()),
                client.map(|axum::extract::Extension(addr)| addr.0),
                "session.totp.disable",
                &username,
                json!({}),
            );
            StatusCode::NO_CONTENT.into_response()
        }
        _ => error_response(SessionError::Verifier),
    }
}

pub(crate) fn error_response(error: SessionError) -> Response {
    let status = match error {
        SessionError::InvalidLimits
        | SessionError::InvalidUsername
        | SessionError::InvalidPassword => StatusCode::BAD_REQUEST,
        SessionError::InvalidCredentials => StatusCode::UNAUTHORIZED,
        SessionError::Throttled => StatusCode::TOO_MANY_REQUESTS,
        SessionError::StoreFull => StatusCode::SERVICE_UNAVAILABLE,
        SessionError::Unauthorized => StatusCode::UNAUTHORIZED,
        SessionError::Verifier => StatusCode::SERVICE_UNAVAILABLE,
        SessionError::CodeRequired | SessionError::PasskeyRequired | SessionError::CodeReused => {
            StatusCode::UNAUTHORIZED
        }
    };
    let message = error.to_string();
    let code_required = error == SessionError::CodeRequired;
    let code_reused = error == SessionError::CodeReused;
    (
        status,
        Json(json!({"error": message, "code_required": code_required, "code_reused": code_reused})),
    )
        .into_response()
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    crate::util::bearer_token(headers).filter(|token| {
        token.len() == TOKEN_BYTES * 2 && token.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// SHA512-CRYPT at [`HASH_ROUNDS`], the same cost as newly created admin
/// hashes. Its password is `rmail-admin-dummy`; it never matches a login
/// because missing/disabled accounts are refused regardless of the result.
const DUMMY_HASH: &str = "$6$rounds=100000$RmailAdminDummy$d/yD5V2FtT.qbXjSBViCJQrDUmNB3oxGQRCbzbnviVkGNqtUkpRCmM9.TRQUliOmAfqsRDPpgrDZlCEbOrwk21";

static VERIFICATION_FLOOR: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();

/// How long one full-cost verification (100 000 rounds) takes on this host,
/// measured once (blocking: it runs one verification).
fn verification_floor() -> std::time::Duration {
    *VERIFICATION_FLOOR.get_or_init(|| {
        let started = std::time::Instant::now();
        verify_dummy(b"timing calibration");
        started.elapsed()
    })
}

/// Wait until a password check started at `started` has taken as long as a
/// full-cost verification, so hits, misses and cheaper imported hashes (e.g.
/// 5 000-round SHA512-CRYPT hashes) all answer after the same time. Async and
/// called after the CPU permit is released, so waiting never holds hashing
/// capacity.
pub async fn pad_verification(started: std::time::Instant) {
    let floor = match VERIFICATION_FLOOR.get() {
        Some(floor) => *floor,
        None => tokio::task::spawn_blocking(verification_floor)
            .await
            .unwrap_or_default(),
    };
    tokio::time::sleep_until((started + floor).into()).await;
}

/// Spend one verification at [`HASH_ROUNDS`] (the cost of a newly created
/// hash) on a login that has no usable hash, so a miss (unknown, disabled,
/// hashless account) takes as long as a wrong password. Blocking: call from
/// a blocking worker.
pub(crate) fn verify_dummy(password: &[u8]) {
    if let Ok(prepared) = crate::password_verify::prepare_sha512(DUMMY_HASH, HASH_ROUNDS) {
        let _ = std::hint::black_box(prepared.verify(password));
    }
}

fn fingerprint(password_hash: &str) -> [u8; 32] {
    Sha256::digest(password_hash.as_bytes()).into()
}

fn hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn padded_checks_take_at_least_a_full_verification() {
        let floor = tokio::task::spawn_blocking(super::verification_floor)
            .await
            .unwrap();
        let started = std::time::Instant::now();
        super::pad_verification(started).await; // an instant "check" still waits for the floor
        assert!(started.elapsed() >= floor);
        let late = std::time::Instant::now() - floor * 2;
        let before = std::time::Instant::now();
        super::pad_verification(late).await; // already slower than the floor: no extra wait
        assert!(before.elapsed() < floor / 2 + std::time::Duration::from_millis(20));
    }

    #[tokio::test]
    async fn failures_from_one_client_do_not_lock_out_another() {
        let (store, lookup) = store(SessionLimits::default());
        let stranger: std::net::IpAddr = "198.51.100.66".parse().unwrap();
        let admin: std::net::IpAddr = "192.0.2.10".parse().unwrap();
        for attempt in 0..10 {
            let _ = store
                .login_with_code(
                    lookup.as_ref(),
                    ADMIN,
                    b"wrong",
                    None,
                    attempt,
                    Some(stranger),
                )
                .await;
        }
        assert_eq!(
            store
                .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 20, Some(stranger))
                .await
                .err(),
            Some(SessionError::Throttled)
        );
        assert!(
            store
                .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 20, Some(admin))
                .await
                .is_ok()
        );
    }

    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    const ADMIN: &str = "ops";
    const PASSWORD: &[u8] = b"correct horse battery";

    /// In-memory stand-in for `admin_user_lookup`; cheap 1000-round hashes.
    struct Fake {
        users: Mutex<BTreeMap<String, AdminRecord>>,
        lookups: AtomicUsize,
        logins: Mutex<Vec<i64>>,
        fail: std::sync::atomic::AtomicBool,
        totp: Mutex<Option<String>>,
        totp_step: Mutex<Option<u64>>,
        passkey: std::sync::atomic::AtomicBool,
    }

    impl Fake {
        fn new() -> Arc<Self> {
            let fake = Arc::new(Self {
                users: Mutex::new(BTreeMap::new()),
                lookups: AtomicUsize::new(0),
                logins: Mutex::new(Vec::new()),
                fail: std::sync::atomic::AtomicBool::new(false),
                totp: Mutex::new(None),
                totp_step: Mutex::new(None),
                passkey: std::sync::atomic::AtomicBool::new(false),
            });
            fake.put(ADMIN, 1, PASSWORD, false);
            fake
        }

        fn put(&self, username: &str, id: i64, password: &[u8], disabled: bool) {
            let password_hash = crate::admin_users::hash_with_rounds(password, 1_000).unwrap();
            self.users.lock().unwrap().insert(
                username.to_owned(),
                AdminRecord {
                    id,
                    password_hash,
                    disabled,
                    role: Role::Admin,
                    domains: Vec::new(),
                },
            );
        }
    }

    #[tokio::test]
    async fn domain_sessions_need_the_marker_and_end_when_domains_change() {
        let (store, lookup) = store(SessionLimits::default());
        {
            let mut users = lookup.users.lock().unwrap();
            let record = users.get_mut(ADMIN).unwrap();
            record.role = Role::Domain;
            record.domains = vec!["example.test".into()];
        }
        let (token, role, _) = store
            .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 0, None)
            .await
            .unwrap();
        assert_eq!(role, Role::Domain);
        let headers = bearer_headers(&token);
        assert_eq!(
            store.domain_scope(&headers, 1),
            Some(vec!["example.test".to_owned()])
        );
        // Never an admin session: cannot manage admins or tokens.
        assert_eq!(store.session_admin(&headers, 1), None);
        let authorizer = SessionAuthorizer::new(store.clone(), Role::Admin);
        assert!(!authorizer.authorize_at(&headers, 1));
        let mut read = headers.clone();
        read.insert(READ_ONLY_MARKER, "1".parse().unwrap());
        assert!(
            !authorizer.authorize_at(&read, 1),
            "reads need the scope too"
        );
        let mut scoped = headers.clone();
        scoped.insert(
            crate::admin_scope::DOMAIN_MARKER,
            "example.test".parse().unwrap(),
        );
        assert!(authorizer.authorize_at(&scoped, 1));
        // Another account's admin session has no domain scope.
        lookup.put("root", 2, PASSWORD, false);
        let (admin, _, _) = store
            .login_with_code(lookup.as_ref(), "root", PASSWORD, None, 0, None)
            .await
            .unwrap();
        assert_eq!(store.domain_scope(&bearer_headers(&admin), 1), None);
        // A changed domain list ends the open session.
        lookup.users.lock().unwrap().get_mut(ADMIN).unwrap().domains =
            vec!["example.test".into(), "other.test".into()];
        assert_eq!(
            store
                .recheck(lookup.as_ref(), &headers, 2)
                .await
                .unwrap_err(),
            SessionError::Unauthorized
        );
        assert_eq!(Role::from_stored("domain"), Role::Domain);
        assert_eq!(Role::Domain.as_str(), "domain");
    }

    impl AdminUserLookup for Fake {
        fn lookup(&self, username: &str) -> LookupFuture<'_> {
            self.lookups.fetch_add(1, Ordering::Relaxed);
            let result = if self.fail.load(Ordering::Relaxed) {
                Err(())
            } else {
                Ok(self.users.lock().unwrap().get(username).cloned())
            };
            Box::pin(async move { result })
        }

        fn record_login(&self, id: i64) -> RecordFuture<'_> {
            self.logins.lock().unwrap().push(id);
            Box::pin(async {})
        }

        fn has_passkey(&self, _username: &str) -> SetTotpFuture<'_> {
            let has = self.passkey.load(Ordering::Relaxed);
            Box::pin(async move { Ok(has) })
        }

        fn totp(&self, _username: &str) -> TotpFuture<'_> {
            let secret = self.totp.lock().unwrap().clone();
            Box::pin(async move { Ok(secret) })
        }

        fn set_totp(&self, _username: &str, secret: Option<String>) -> SetTotpFuture<'_> {
            *self.totp.lock().unwrap() = secret;
            Box::pin(async { Ok(true) })
        }

        fn totp_accept(&self, _username: &str, step: u64) -> SetTotpFuture<'_> {
            let mut last = self.totp_step.lock().unwrap();
            let fresh = last.is_none_or(|last| step > last);
            if fresh {
                *last = Some(step);
            }
            Box::pin(async move { Ok(fresh) })
        }
    }

    #[tokio::test]
    async fn confirming_factors_needs_the_password_and_a_fresh_code() {
        let (store, lookup) = store(SessionLimits::default());
        let confirm = |password: Option<&'static [u8]>, code: Option<&'static str>| {
            let (store, lookup) = (store.clone(), lookup.clone());
            async move {
                store
                    .confirm_factors_with_code(lookup.as_ref(), ADMIN, password, code, 59_000, None)
                    .await
                    .map(|_| ())
            }
        };
        assert_eq!(
            confirm(None, None).await,
            Err(SessionError::InvalidPassword)
        );
        assert_eq!(
            confirm(Some(b"wrong"), None).await,
            Err(SessionError::InvalidCredentials)
        );
        assert_eq!(confirm(Some(PASSWORD), None).await, Ok(()));
        // RFC 6238 test secret; at t=59 s the code is 287082.
        *lookup.totp.lock().unwrap() = Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into());
        assert_eq!(
            confirm(Some(PASSWORD), None).await,
            Err(SessionError::CodeRequired)
        );
        assert_eq!(
            confirm(Some(PASSWORD), Some("000000")).await,
            Err(SessionError::InvalidCredentials)
        );
        assert_eq!(
            confirm(Some(b"wrong"), Some("287082")).await,
            Err(SessionError::InvalidCredentials)
        );
        assert_eq!(confirm(Some(PASSWORD), Some("287082")).await, Ok(()));
        // The same code cannot be used twice; a replay is told apart.
        assert_eq!(
            confirm(Some(PASSWORD), Some("287082")).await,
            Err(SessionError::CodeReused)
        );
    }

    #[tokio::test]
    async fn a_replayed_code_is_told_apart_and_kept_out_of_the_code_budget() {
        let (store, lookup) = store(SessionLimits::default());
        *lookup.totp.lock().unwrap() = Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into());
        let login = |code, client: u8| {
            let client = Some(std::net::IpAddr::from([10, client, 0, 1]));
            store.login_with_code(lookup.as_ref(), ADMIN, PASSWORD, Some(code), 59_000, client)
        };
        assert!(login("287082", 1).await.is_ok());
        // As many replays as the five-guess code budget: none counts against it.
        for client in 2..=6 {
            assert_eq!(
                login("287082", client).await.unwrap_err(),
                SessionError::CodeReused
            );
        }
        assert_eq!(
            login("000000", 7).await.unwrap_err(),
            SessionError::InvalidCredentials
        );
        // Each replay still counts as a password attempt of its client.
        for _ in 0..5 {
            assert_eq!(
                login("287082", 8).await.unwrap_err(),
                SessionError::CodeReused
            );
        }
        assert_eq!(
            login("287082", 8).await.unwrap_err(),
            SessionError::Throttled
        );
        let reply = error_response(SessionError::CodeReused);
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn wrong_codes_are_capped_per_account_across_clients() {
        let (store, lookup) = store(SessionLimits::default());
        *lookup.totp.lock().unwrap() = Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into());
        let login = |code: &'static str, client: u8| {
            let (store, lookup) = (store.clone(), lookup.clone());
            let client = Some(std::net::IpAddr::from([192, 0, 2, client]));
            async move {
                store
                    .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, Some(code), 59_000, client)
                    .await
            }
        };
        // Asking for the code is no guess.
        assert_eq!(
            store
                .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 59_000, None)
                .await
                .unwrap_err(),
            SessionError::CodeRequired
        );
        // Nor is an empty code field.
        for empty in ["", "  "] {
            assert_eq!(
                login(empty, 9).await.unwrap_err(),
                SessionError::CodeRequired
            );
        }
        for client in 1..=4 {
            assert_eq!(
                login("000000", client).await.unwrap_err(),
                SessionError::InvalidCredentials
            );
        }
        // A step-up confirmation draws on the same code budget.
        assert_eq!(
            store
                .confirm_factors_with_code(
                    lookup.as_ref(),
                    ADMIN,
                    Some(PASSWORD),
                    Some("000000"),
                    59_000,
                    None
                )
                .await
                .unwrap_err(),
            SessionError::InvalidCredentials
        );
        // A sixth client is refused even with the right code (287082 at 59 s).
        assert_eq!(
            login("287082", 6).await.unwrap_err(),
            SessionError::Throttled
        );
    }

    #[tokio::test]
    async fn dropping_an_account_ends_its_other_sessions_at_once() {
        let (store, lookup) = store(SessionLimits::default());
        let login = || async {
            let (token, _, _) = store
                .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 1_000, None)
                .await
                .unwrap();
            bearer_headers(&token)
        };
        let (mine, other) = (login().await, login().await);
        store.drop_account("someone-else", &mine, None);
        assert_eq!(store.len(), 2);
        // Own password change: the caller's session stays, past the next
        // revalidation against the new hash too.
        let renewed = "$6$rounds=5000$new$hash".to_owned();
        lookup
            .users
            .lock()
            .unwrap()
            .get_mut(ADMIN)
            .unwrap()
            .password_hash = renewed.clone();
        store.drop_account(ADMIN, &mine, Some(&renewed));
        assert!(store.authorize(&mine, Role::Viewer, 1_000).is_ok());
        assert_eq!(
            store.authorize(&other, Role::Viewer, 1_000).unwrap_err(),
            SessionError::Unauthorized
        );
        let later = 1_000 + REVALIDATE_INTERVAL.as_millis() as u64;
        store.revalidate(lookup.as_ref(), later).await;
        assert!(store.authorize(&mine, Role::Viewer, later).is_ok());
        // Own disable or delete: no session stays.
        store.drop_account(ADMIN, &mine, None);
        assert!(store.is_empty());
    }

    #[tokio::test]
    async fn required_mfa_limits_password_only_logins_to_enrolment() {
        let limits = SessionLimits {
            require_mfa: true,
            ..SessionLimits::default()
        };
        let (store, lookup) = store(limits);
        let (token, _, _) = store
            .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 1_000, None)
            .await
            .unwrap();
        let headers = bearer_headers(&token);
        assert!(store.enroll_only(&headers, 1_000));
        // Every admin route goes through `authorize`: refused.
        assert_eq!(
            store.authorize(&headers, Role::Viewer, 1_000).unwrap_err(),
            SessionError::Unauthorized
        );
        assert!(store.session_admin(&headers, 1_000).is_none());
        assert!(store.session_account(&headers, 1_000).is_none());
        // The audit log still names the account (enrolment is audited).
        assert_eq!(
            store.audit_account(&headers, 1_000),
            Some((ADMIN.to_owned(), Role::Admin))
        );
        assert!(!SessionAuthorizer::new(store.clone(), Role::Viewer).authorize_at(&headers, 1_000));
        // whoami and the TOTP/passkey enrolment handlers (`recheck`) accept it.
        assert_eq!(
            store
                .recheck(lookup.as_ref(), &headers, 1_000)
                .await
                .unwrap()
                .1,
            Some(ADMIN.to_owned())
        );

        // Password plus TOTP is a full session.
        *lookup.totp.lock().unwrap() = Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into());
        let (token, _, _) = store
            .login_with_code(
                lookup.as_ref(),
                ADMIN,
                PASSWORD,
                Some("287082"),
                59_000,
                None,
            )
            .await
            .unwrap();
        let headers = bearer_headers(&token);
        assert!(!store.enroll_only(&headers, 59_000));
        assert!(store.authorize(&headers, Role::Admin, 59_000).is_ok());

        // A passkey sign-in is a full session.
        *lookup.totp.lock().unwrap() = None;
        // With a passkey enrolled, the password alone gets no enrol-only
        // session (it could add the attacker's own factor).
        lookup.passkey.store(true, Ordering::Relaxed);
        assert_eq!(
            store
                .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 60_000, None)
                .await
                .unwrap_err(),
            SessionError::PasskeyRequired
        );
        let (token, _, _) = store
            .grant_passkey(lookup.as_ref(), ADMIN, 60_000)
            .await
            .unwrap();
        assert!(
            store
                .authorize(&bearer_headers(&token), Role::Admin, 60_000)
                .is_ok()
        );

        // Off: a password alone is a full session, as before.
        let (plain, lookup) = (
            SessionStore::new(SessionLimits::default()).unwrap(),
            Fake::new(),
        );
        let (token, _, _) = plain
            .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 1_000, None)
            .await
            .unwrap();
        assert!(
            plain
                .authorize(&bearer_headers(&token), Role::Admin, 1_000)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn two_factor_accounts_need_the_current_code() {
        let (store, lookup) = store(SessionLimits::default());
        // RFC 6238 test secret; at t=59 s the code is 287082.
        *lookup.totp.lock().unwrap() = Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into());
        assert_eq!(
            store
                .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 59_000, None)
                .await
                .unwrap_err(),
            SessionError::CodeRequired
        );
        assert_eq!(
            store
                .login_with_code(
                    lookup.as_ref(),
                    ADMIN,
                    PASSWORD,
                    Some("000000"),
                    59_000,
                    None
                )
                .await
                .unwrap_err(),
            SessionError::InvalidCredentials
        );
        assert!(
            store
                .login_with_code(
                    lookup.as_ref(),
                    ADMIN,
                    PASSWORD,
                    Some("287082"),
                    59_000,
                    None
                )
                .await
                .is_ok()
        );
        // A wrong password never reveals whether a code is needed.
        assert_eq!(
            store
                .login_with_code(lookup.as_ref(), ADMIN, b"wrong", None, 59_000, None)
                .await
                .unwrap_err(),
            SessionError::InvalidCredentials
        );
        // The same code (same time step) cannot sign in twice.
        assert_eq!(
            store
                .login_with_code(
                    lookup.as_ref(),
                    ADMIN,
                    PASSWORD,
                    Some("287082"),
                    60_000,
                    None
                )
                .await
                .unwrap_err(),
            SessionError::CodeReused
        );
    }

    #[tokio::test]
    async fn idle_sessions_end_and_requests_keep_them_alive() {
        let (store, lookup) = store(SessionLimits::default());
        let (token, _, _) = store
            .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 0, None)
            .await
            .unwrap();
        let headers = bearer_headers(&token);
        let idle = IDLE_TIMEOUT.as_millis() as u64;
        // Activity just before the idle limit refreshes the timer.
        assert!(store.authorize(&headers, Role::Admin, idle - 1).is_ok());
        assert!(store.authorize(&headers, Role::Admin, 2 * idle - 2).is_ok());
        assert_eq!(
            store.session_admin(&headers, 2 * idle - 1).as_deref(),
            Some(ADMIN)
        );
        // A full idle period without requests ends it.
        assert_eq!(
            store
                .authorize(&headers, Role::Admin, 3 * idle)
                .unwrap_err(),
            SessionError::Unauthorized
        );
        assert!(store.is_empty());
        // Sessions without an account (none in production) are no admin session.
        let (bare, _, _) = store.grant(Role::Admin, None, 0).unwrap();
        assert_eq!(store.session_admin(&bearer_headers(&bare), 1), None);
    }

    #[tokio::test]
    async fn guessing_one_username_from_many_clients_hits_the_username_cap() {
        let (store, lookup) = store(SessionLimits::default());
        // Default: 5 per client, 5 * 10 = 50 per username.
        for n in 0..50u8 {
            let client = std::net::IpAddr::from([203, 0, 113, n]);
            let _ = store
                .login_with_code(lookup.as_ref(), ADMIN, b"wrong", None, 10, Some(client))
                .await;
        }
        let fresh = std::net::IpAddr::from([198, 51, 100, 9]);
        assert_eq!(
            store
                .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 20, Some(fresh))
                .await
                .unwrap_err(),
            SessionError::Throttled
        );
        // Other usernames are unaffected.
        lookup.put("ops2", 2, PASSWORD, false);
        assert!(
            store
                .login_with_code(lookup.as_ref(), "ops2", PASSWORD, None, 20, Some(fresh))
                .await
                .is_ok()
        );
    }

    fn store(limits: SessionLimits) -> (Arc<SessionStore>, Arc<Fake>) {
        (Arc::new(SessionStore::new(limits).unwrap()), Fake::new())
    }

    #[tokio::test]
    async fn login_grants_a_hashed_bounded_session() {
        let (store, lookup) = store(SessionLimits::default());
        let (token, role, expires_at) = store
            .login_with_code(lookup.as_ref(), "OPS", PASSWORD, None, 1_000, None)
            .await
            .unwrap();
        assert_eq!(role, Role::Admin);
        assert_eq!(token.len(), TOKEN_BYTES * 2);
        assert_eq!(expires_at, 1_000 + 8 * 60 * 60 * 1000);
        assert_eq!(store.len(), 1);
        assert_eq!(*lookup.logins.lock().unwrap(), vec![1]);
        let headers = bearer_headers(&token);
        assert_eq!(
            store.authorize(&headers, Role::Admin, 1_001).unwrap(),
            Role::Admin
        );
        assert_eq!(
            store.authorize(&headers, Role::Viewer, 1_001).unwrap(),
            Role::Admin
        );
        assert_eq!(
            store
                .authorize(&headers, Role::Admin, expires_at)
                .unwrap_err(),
            SessionError::Unauthorized
        );
        assert_eq!(store.len(), 0);

        let text = format!("{store:?}");
        assert!(!text.contains(&token));
        assert!(!text.contains("correct horse"));
        let record = format!("{:?}", lookup.users.lock().unwrap()[ADMIN]);
        assert!(!record.contains("$6$"), "{record}");
    }

    #[tokio::test]
    async fn verifier_accepts_only_active_accounts_with_the_right_password() {
        let lookup = Fake::new();
        lookup.put("off", 2, PASSWORD, true);
        let ok = verify_admin(lookup.as_ref(), ADMIN, PASSWORD)
            .await
            .unwrap();
        assert_eq!(ok.as_ref().map(|identity| identity.id), Some(1));
        assert_eq!(ok.unwrap().username, ADMIN);
        for (username, password) in [
            (ADMIN, b"wrong password!".as_slice()),
            ("off", PASSWORD),
            ("missing", PASSWORD),
        ] {
            assert_eq!(
                verify_admin(lookup.as_ref(), username, password).await,
                Ok(None),
                "{username}"
            );
        }
        lookup.fail.store(true, Ordering::Relaxed);
        assert_eq!(
            verify_admin(lookup.as_ref(), ADMIN, PASSWORD).await,
            Err(SessionError::Verifier)
        );
    }

    #[tokio::test]
    async fn mailbox_style_names_are_rejected_before_any_lookup() {
        let (store, lookup) = store(SessionLimits::default());
        // Even an account whose stored name would equal the address.
        lookup.put("ops@example.test", 9, PASSWORD, false);
        for username in ["ops@example.test", "", "a b", &"a".repeat(65)] {
            assert_eq!(
                store
                    .login_with_code(lookup.as_ref(), username, PASSWORD, None, 0, None)
                    .await
                    .unwrap_err(),
                SessionError::InvalidUsername,
                "{username:?}"
            );
        }
        assert_eq!(lookup.lookups.load(Ordering::Relaxed), 0);
        assert_eq!(
            store
                .login_with_code(lookup.as_ref(), ADMIN, b"", None, 0, None)
                .await
                .unwrap_err(),
            SessionError::InvalidPassword
        );
    }

    #[tokio::test]
    async fn disabled_missing_and_wrong_password_look_identical() {
        let (store, lookup) = store(SessionLimits::default());
        lookup.put("off", 2, PASSWORD, true);
        for (username, password) in [
            (ADMIN, b"wrong".as_slice()),
            ("off", PASSWORD),
            ("nobody", PASSWORD),
        ] {
            assert_eq!(
                store
                    .login_with_code(lookup.as_ref(), username, password, None, 0, None)
                    .await
                    .unwrap_err(),
                SessionError::InvalidCredentials,
                "{username}"
            );
        }
        assert!(lookup.logins.lock().unwrap().is_empty());
        lookup.fail.store(true, Ordering::Relaxed);
        assert_eq!(
            store
                .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 0, None)
                .await
                .unwrap_err(),
            SessionError::Verifier
        );
    }

    #[tokio::test]
    async fn failures_are_throttled_within_the_window() {
        let (store, lookup) = store(SessionLimits::default());
        for attempt in 0..5 {
            assert_eq!(
                store
                    .login_with_code(lookup.as_ref(), ADMIN, b"wrong", None, 100 + attempt, None)
                    .await
                    .unwrap_err(),
                SessionError::InvalidCredentials
            );
        }
        assert_eq!(
            store
                .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 200, None)
                .await
                .unwrap_err(),
            SessionError::Throttled
        );
        // A later window allows a fresh attempt.
        let (token, _, _) = store
            .login_with_code(
                lookup.as_ref(),
                ADMIN,
                PASSWORD,
                None,
                100 + 15 * 60 * 1000 + 10,
                None,
            )
            .await
            .unwrap();
        assert!(!token.is_empty());
    }

    #[tokio::test]
    async fn dummy_hash_spends_a_real_verification_at_creation_cost() {
        // A malformed or cheaper dummy would fail fast and reintroduce the
        // timing difference between missing and existing accounts.
        let prepared = crate::password_verify::prepare_sha512(DUMMY_HASH, HASH_ROUNDS).unwrap();
        assert_eq!(prepared.rounds(), HASH_ROUNDS);
        assert_eq!(prepared.verify(b"rmail-admin-dummy"), Ok(true));
        let created = crate::admin_users::hash_password(b"x").unwrap();
        let created = crate::password_verify::prepare_sha512(&created, HASH_ROUNDS).unwrap();
        assert_eq!(created.rounds(), prepared.rounds());
    }

    #[test]
    fn unknown_usernames_share_the_throttle() {
        let (store, _) = store(SessionLimits::default());
        for username in [ADMIN, "nobody"] {
            for attempt in 0..5 {
                store.reserve_attempt(username, 100 + attempt).unwrap();
            }
            assert_eq!(
                store.reserve_attempt(username, 200).unwrap_err(),
                SessionError::Throttled,
                "429 must not distinguish {username}"
            );
        }
    }

    #[test]
    fn in_flight_attempts_count_against_the_throttle() {
        let (store, _) = store(SessionLimits::default());
        // Five attempts still awaiting verification consume the whole budget.
        for _ in 0..5 {
            store.reserve_attempt(ADMIN, 10).unwrap();
        }
        assert_eq!(
            store.reserve_attempt(ADMIN, 11).unwrap_err(),
            SessionError::Throttled
        );
        store.clear_failures(ADMIN);
        store.reserve_attempt(ADMIN, 12).unwrap();
    }

    #[tokio::test]
    async fn disabling_deleting_or_rekeying_an_account_revokes_its_sessions() {
        let (store, lookup) = store(SessionLimits::default());
        let (first, _, _) = store
            .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 0, None)
            .await
            .unwrap();
        let first = bearer_headers(&first);
        assert_eq!(
            store.recheck(lookup.as_ref(), &first, 1).await.unwrap(),
            (Role::Admin, Some(ADMIN.to_owned()))
        );

        // Disable: whoami re-checks at once.
        lookup
            .users
            .lock()
            .unwrap()
            .get_mut(ADMIN)
            .unwrap()
            .disabled = true;
        assert_eq!(
            store.recheck(lookup.as_ref(), &first, 2).await.unwrap_err(),
            SessionError::Unauthorized
        );
        assert_eq!(
            store.authorize(&first, Role::Admin, 3).unwrap_err(),
            SessionError::Unauthorized
        );

        // Password change: the sweep drops it once the interval has passed.
        lookup.put(ADMIN, 1, PASSWORD, false);
        let (second, _, _) = store
            .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, 10, None)
            .await
            .unwrap();
        let second = bearer_headers(&second);
        lookup.put(ADMIN, 1, b"another password", false);
        store.revalidate(lookup.as_ref(), 20).await;
        assert!(
            store.authorize(&second, Role::Admin, 21).is_ok(),
            "not yet due"
        );
        store.revalidate(lookup.as_ref(), 10 + 60_000).await;
        assert!(store.authorize(&second, Role::Admin, 60_011).is_err());

        // Delete and a lookup outage.
        let (third, _, _) = store
            .login_with_code(
                lookup.as_ref(),
                ADMIN,
                b"another password",
                None,
                70_000,
                None,
            )
            .await
            .unwrap();
        let third = bearer_headers(&third);
        lookup.fail.store(true, Ordering::Relaxed);
        store.revalidate(lookup.as_ref(), 200_000).await;
        assert!(
            store.authorize(&third, Role::Admin, 200_001).is_ok(),
            "outage keeps it"
        );
        lookup.fail.store(false, Ordering::Relaxed);
        lookup.users.lock().unwrap().remove(ADMIN);
        store.revalidate(lookup.as_ref(), 200_002).await;
        assert!(store.authorize(&third, Role::Admin, 200_003).is_err());
    }

    #[test]
    fn roles_capacity_and_revocation_are_enforced() {
        let store = SessionStore::new(SessionLimits {
            max_sessions: 1,
            ..SessionLimits::default()
        })
        .unwrap();
        let (token, _, _) = store.grant(Role::Admin, None, 0).unwrap();
        assert_eq!(
            store.grant(Role::Viewer, None, 0).unwrap_err(),
            SessionError::StoreFull
        );
        let headers = bearer_headers(&token);
        assert_eq!(
            store.authorize(&headers, Role::Admin, 1).unwrap(),
            Role::Admin
        );
        store.revoke(&headers, 1).unwrap();
        assert_eq!(
            store.authorize(&headers, Role::Viewer, 1).unwrap_err(),
            SessionError::Unauthorized
        );

        let viewer = SessionStore::new(SessionLimits::default()).unwrap();
        let (token, _, _) = viewer.grant(Role::Viewer, None, 0).unwrap();
        let headers = bearer_headers(&token);
        assert_eq!(
            viewer.authorize(&headers, Role::Viewer, 0).unwrap(),
            Role::Viewer
        );
        assert_eq!(
            viewer.authorize(&headers, Role::Admin, 0).unwrap_err(),
            SessionError::Unauthorized
        );
    }

    #[test]
    fn limits_and_tokens_are_validated() {
        for limits in [
            SessionLimits {
                max_sessions: 0,
                ..SessionLimits::default()
            },
            SessionLimits {
                ttl: Duration::from_secs(1),
                ..SessionLimits::default()
            },
            SessionLimits {
                max_failures: 0,
                ..SessionLimits::default()
            },
            SessionLimits {
                failure_window: Duration::ZERO,
                ..SessionLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(SessionError::InvalidLimits));
            assert!(SessionStore::new(limits).is_err());
        }
        assert!(bearer(&HeaderMap::new()).is_none());
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer 1234".parse().unwrap());
        assert!(bearer(&headers).is_none());
    }

    fn bearer_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers
    }

    #[test]
    fn viewer_sessions_pass_only_on_marked_reads() {
        let store = Arc::new(SessionStore::new(SessionLimits::default()).unwrap());
        let authorizer = SessionAuthorizer::new(store.clone(), Role::Admin);
        let (viewer, _, _) = store.grant(Role::Viewer, None, 0).unwrap();
        let (admin, _, _) = store.grant(Role::Admin, None, 0).unwrap();
        let mut read = bearer_headers(&viewer);
        read.insert(READ_ONLY_MARKER, "1".parse().unwrap());
        assert!(authorizer.authorize_at(&read, 1));
        assert!(!authorizer.authorize_at(&bearer_headers(&viewer), 1));
        assert!(authorizer.authorize_at(&bearer_headers(&admin), 1));
        assert_eq!(Role::from_stored("viewer"), Role::Viewer);
        assert_eq!(Role::from_stored("superuser"), Role::Viewer);
        assert_eq!(Role::from_stored("admin"), Role::Admin);
    }

    #[test]
    fn one_admin_account_cannot_fill_the_session_store() {
        let store = SessionStore::new(SessionLimits {
            max_sessions: MAX_SESSIONS_PER_ACCOUNT + 1,
            ..SessionLimits::default()
        })
        .unwrap();
        let (first, _, _) = store.grant(Role::Admin, None, 0).unwrap();
        for now in 1..=MAX_SESSIONS_PER_ACCOUNT as u64 {
            store.grant(Role::Admin, None, now).unwrap();
        }
        assert_eq!(store.len(), MAX_SESSIONS_PER_ACCOUNT, "the oldest ended");
        assert!(
            store
                .authorize(&bearer_headers(&first), Role::Viewer, 20)
                .is_err()
        );
        let other = AdminIdentity {
            id: 7,
            username: "other".into(),
            role: Role::Admin,
            domains: Vec::new(),
            fingerprint: [0; 32],
        };
        assert!(store.grant(Role::Admin, Some(other), 20).is_ok());
    }

    #[tokio::test]
    async fn totp_enable_refuses_to_replace_an_enrolled_secret() {
        let (store, lookup) = store(SessionLimits::default());
        let (token, _, _) = store
            .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, unix_ms(), None)
            .await
            .unwrap();
        const ENROLLED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        *lookup.totp.lock().unwrap() = Some(ENROLLED.into());
        let new_secret = crate::totp::generate_secret().unwrap();
        let body = json!({ "secret": new_secret, "code": "000000",
            "password": "correct horse battery" });
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/admin/session/totp")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = Arc::new(SessionWebState::new(store, lookup.clone()))
            .router()
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(lookup.totp.lock().unwrap().as_deref(), Some(ENROLLED));
    }

    #[tokio::test]
    async fn the_code_that_enrols_a_factor_is_recorded_as_used() {
        let (store, lookup) = store(SessionLimits::default());
        let (token, _, _) = store
            .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, unix_ms(), None)
            .await
            .unwrap();
        let step = unix_ms() / 1000 / 30;
        let code = format!("{:06}", crate::totp::code_at(b"12345678901234567890", step));
        let body = json!({ "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "code": code,
            "password": "correct horse battery" });
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/admin/session/totp")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = Arc::new(SessionWebState::new(store.clone(), lookup.clone()))
            .router()
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        // The same code no longer signs in.
        assert_eq!(
            store
                .login_with_code(
                    lookup.as_ref(),
                    ADMIN,
                    PASSWORD,
                    Some(code.as_str()),
                    unix_ms(),
                    None
                )
                .await
                .err(),
            Some(SessionError::CodeReused)
        );
    }

    #[tokio::test]
    async fn totp_disable_counts_wrong_codes_after_a_right_password() {
        let (store, lookup) = store(SessionLimits::default());
        let (token, _, _) = store
            .login_with_code(lookup.as_ref(), ADMIN, PASSWORD, None, unix_ms(), None)
            .await
            .unwrap();
        const ENROLLED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        *lookup.totp.lock().unwrap() = Some(ENROLLED.into());
        let app = Arc::new(SessionWebState::new(store, lookup.clone())).router();
        // Never a valid code, whatever the clock says.
        let body = json!({ "code": "wrong!", "password": "correct horse battery" });
        let mut last = StatusCode::OK;
        for _ in 0..=SessionLimits::default().max_failures {
            let request = Request::builder()
                .method("DELETE")
                .uri("/api/v1/admin/session/totp")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            last = app.clone().oneshot(request).await.unwrap().status();
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(lookup.totp.lock().unwrap().as_deref(), Some(ENROLLED));
    }

    #[tokio::test]
    async fn session_routes_issue_use_and_revoke_tokens() {
        let (store, lookup) = store(SessionLimits::default());
        let state = Arc::new(SessionWebState::new(store.clone(), lookup));
        let app = state.clone().router();
        let request = |method: &str, token: Option<&str>, body: Option<&str>| {
            let mut builder = Request::builder()
                .method(method)
                .uri("/api/v1/admin/session");
            if let Some(token) = token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let body = match body {
                Some(body) => {
                    builder = builder.header(header::CONTENT_TYPE, "application/json");
                    Body::from(body.to_owned())
                }
                None => Body::empty(),
            };
            builder.body(body).unwrap()
        };
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                None,
                Some(r#"{"username":"ops","password":"correct horse battery"}"#),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let token = value["token"].as_str().unwrap().to_owned();
        assert_eq!(value["role"], "admin");
        assert_eq!(value["username"], "ops");

        let response = app
            .clone()
            .oneshot(request("GET", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["username"], "ops");
        let response = app
            .clone()
            .oneshot(request("DELETE", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(request("GET", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        for (body, status) in [
            (
                r#"{"username":"ops","password":"wrong"}"#,
                StatusCode::UNAUTHORIZED,
            ),
            // The old mailbox-address login shape is gone.
            (
                r#"{"address":"ops@example.test","password":"correct horse battery"}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                r#"{"username":"ops@example.test","password":"correct horse battery"}"#,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(request("POST", None, Some(body)))
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{body}");
        }
    }

    #[test]
    fn destructive_requests_need_a_recent_step_up() {
        use axum::http::Method;
        assert!(needs_step_up(
            &Method::DELETE,
            "/api/v1/admin/mailboxes/a@b.test"
        ));
        assert!(needs_step_up(&Method::DELETE, "/api/v1/admin/session/totp"));
        assert!(!needs_step_up(&Method::DELETE, "/api/v1/admin/session"));
        assert!(needs_step_up(
            &Method::POST,
            "/api/v1/admin/mailboxes/a@b.test/empty"
        ));
        assert!(needs_step_up(
            &Method::POST,
            "/api/v1/admin/mobile/devices/wipe"
        ));
        assert!(needs_step_up(&Method::POST, "/api/v1/admin/redis/flush"));
        assert!(needs_step_up(
            &Method::POST,
            "/api/v1/admin/mailboxes/a@b.test/impersonate"
        ));
        for path in ["admins", "tokens", "tls"] {
            assert!(needs_step_up(
                &Method::POST,
                &format!("/api/v1/admin/{path}")
            ));
        }
        assert!(needs_step_up(&Method::PUT, "/api/v1/admin/security"));
        assert!(!needs_step_up(&Method::PUT, "/api/v1/admin/settings"));
        assert!(!needs_step_up(&Method::POST, "/api/v1/admin/mailboxes"));
        assert!(!needs_step_up(&Method::GET, "/api/v1/admin/mailboxes"));
        assert!(!needs_step_up(
            &Method::DELETE,
            "/api/v1/user/app-passwords/1"
        ));

        let store = SessionStore::new(SessionLimits::default()).unwrap();
        let (token, _, _) = store.grant(Role::Admin, None, 1_000).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        // Signing in counts as a check; it expires after the window.
        assert_eq!(store.recently_verified(&headers, 61_000), Some(true));
        let late = 1_000 + STEP_UP_WINDOW.as_millis() as u64;
        assert_eq!(store.recently_verified(&headers, late), Some(false));
        store.mark_verified(&headers, late).unwrap();
        assert_eq!(store.recently_verified(&headers, late + 1), Some(true));
        // Not a session (machine token): nothing to step up.
        let other = "0".repeat(64);
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {other}").parse().unwrap(),
        );
        assert_eq!(store.recently_verified(&headers, late), None);
    }
}
