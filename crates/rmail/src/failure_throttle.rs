//! Bounded login-failure throttle shared by admin login and SMTP AUTH.
//!
//! Counters live in fixed slots keyed by a per-process secret hash of the key
//! (username, address or client IP). Known and unknown accounts share slots,
//! so a refusal never reveals whether an account exists; memory stays bounded,
//! and an attacker cannot aim collisions at a chosen key without the secret.
//!
//! Logins use [`LoginKeys`] with [`FailureThrottle::reserve_login`]: failures
//! count per (client, login) and per client at the configured limit, and per
//! login at a much higher soft cap ([`ACCOUNT_CAP_FACTOR`] times the limit).
//! A stranger therefore cannot lock a user out from their own address, while
//! guessing spread over many addresses stays bounded per account.
//!
//! The per-account cap does not refuse a client (IP or IPv6 /64) that signed
//! in to that account successfully within [`KNOWN_CLIENT_MS`]: a distributed
//! guessing run that fills the account cap blocks only new clients, not the
//! owner's usual ones. Known clients sit in a fixed slot table as well, so
//! memory stays bounded; an evicted entry only makes that client "new" again.
//!
//! Instances sharing one database also count in PostgreSQL
//! ([`FailureThrottle::share`], `rmail.login_failures`): a login checks the
//! local slots first, then one shared counter call, so the limit holds
//! across instances. Known clients stay per instance.

use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};

const SLOTS: usize = 65_536;
const KNOWN_SLOTS: usize = 65_536;
/// How long a successful (client, login) pair stays exempt from the account cap.
pub const KNOWN_CLIENT_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// The per-account soft cap is this many times the per-client limit.
pub const ACCOUNT_CAP_FACTOR: u32 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThrottleError {
    /// Too many recent failures for this key.
    Throttled,
    /// The counter state is unusable (poisoned lock); callers fail closed.
    Unavailable,
}

pub struct FailureThrottle {
    key: [u8; 32],
    max_failures: AtomicU32,
    window_ms: AtomicU64,
    slots: Mutex<Vec<(u32, u64)>>,
    /// (fingerprint of the client-login key, last success ms); 0 = empty.
    known: Mutex<Vec<(u64, u64)>>,
    shared: std::sync::OnceLock<Shared>,
    /// Login bans and password-spraying detection ([`Self::set_auditor`]).
    auditor: std::sync::OnceLock<std::sync::Arc<crate::login_audit::LoginAuditor>>,
}

/// The counters shared by every instance on one database.
struct Shared {
    pool: sqlx::PgPool,
    /// Undo calls run here, also when the login ran outside the runtime.
    runtime: tokio::runtime::Handle,
    /// Keeps throttles with different limits (admin, mail) apart.
    namespace: &'static str,
}

impl Shared {
    /// Instance-independent key hash (the slots use a per-process secret).
    fn key(&self, key: &str) -> Vec<u8> {
        Sha256::new()
            .chain_update(self.namespace.as_bytes())
            .chain_update([0])
            .chain_update(key.as_bytes())
            .finalize()
            .to_vec()
    }
}

impl FailureThrottle {
    pub fn new(max_failures: u32, window: Duration) -> Result<Self, ThrottleError> {
        if !(1..=1_000).contains(&max_failures) || window.is_zero() {
            return Err(ThrottleError::Unavailable);
        }
        #[cfg_attr(test, allow(unused_mut))]
        let mut key = [0u8; 32];
        // Unit tests use a fixed key: a random one lets two test keys share a
        // slot now and then, and the shared counter fails the test.
        #[cfg(not(test))]
        rmail_tls::crypto_provider()
            .secure_random
            .fill(&mut key)
            .map_err(|_| ThrottleError::Unavailable)?;
        Ok(Self {
            key,
            max_failures: AtomicU32::new(max_failures),
            window_ms: AtomicU64::new(window.as_millis() as u64),
            slots: Mutex::new(vec![(0, 0); SLOTS]),
            known: Mutex::new(vec![(0, 0); KNOWN_SLOTS]),
            shared: std::sync::OnceLock::new(),
            auditor: std::sync::OnceLock::new(),
        })
    }

    /// Refuse logins from addresses `auditor` bans (on every protocol that
    /// uses this throttle), and report failures and successes to its
    /// password-spraying detection.
    pub fn set_auditor(&self, auditor: std::sync::Arc<crate::login_audit::LoginAuditor>) {
        let _ = self.auditor.set(auditor);
    }

    /// True when the login auditor has banned `client`.
    pub(crate) fn is_peer_blocked(&self, client: Option<IpAddr>) -> bool {
        matches!((self.auditor.get(), client), (Some(auditor), Some(peer)) if auditor.is_blocked(peer))
    }

    fn banned(&self, keys: &LoginKeys) -> bool {
        matches!((self.auditor.get(), keys.peer), (Some(auditor), Some(peer)) if auditor.is_blocked(peer))
    }

    /// A login that ended with a wrong password (or unknown account): the
    /// throttle already counted it; this feeds spraying detection.
    pub fn fail_login(&self, keys: &LoginKeys) {
        if let (Some(auditor), Some(peer)) = (self.auditor.get(), keys.peer) {
            auditor.login_failed(peer, &keys.account);
        }
    }

    /// Also count login attempts ([`Self::reserve_login_shared`]) in the
    /// database, under `namespace`, so the limits hold across instances.
    /// Call from within the Tokio runtime.
    pub fn share(&self, pool: sqlx::PgPool, namespace: &'static str) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let _ = self.shared.set(Shared {
                pool,
                runtime,
                namespace,
            });
        }
    }

    /// Whether [`Self::share`] took effect.
    pub fn is_shared(&self) -> bool {
        self.shared.get().is_some()
    }

    fn max_failures(&self) -> u32 {
        self.max_failures.load(Ordering::Relaxed)
    }

    /// The limits in force: (failures, window).
    pub fn limits(&self) -> (u32, Duration) {
        (
            self.max_failures(),
            Duration::from_millis(self.window_ms.load(Ordering::Relaxed)),
        )
    }

    /// Change the limits at runtime (admin lockout settings); the same bounds
    /// as [`Self::new`]. Counters already running keep their counts.
    pub fn set_limits(&self, max_failures: u32, window: Duration) -> Result<(), ThrottleError> {
        if !(1..=1_000).contains(&max_failures) || window.is_zero() {
            return Err(ThrottleError::Unavailable);
        }
        self.max_failures.store(max_failures, Ordering::Relaxed);
        self.window_ms
            .store(window.as_millis() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn slot(&self, key: &str) -> usize {
        self.fingerprint(key) as usize % SLOTS
    }

    /// Keyed 64-bit hash of `key`, never 0 (0 marks an empty known slot).
    fn fingerprint(&self, key: &str) -> u64 {
        let digest = Sha256::new()
            .chain_update(self.key)
            .chain_update(key.as_bytes())
            .finalize();
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        u64::from_le_bytes(bytes).max(1)
    }

    /// Whether this client signed in to this login within [`KNOWN_CLIENT_MS`].
    fn known_client(&self, keys: &LoginKeys, now_ms: u64) -> bool {
        if keys.client.is_none() {
            return false;
        }
        let fingerprint = self.fingerprint(&keys.client_login);
        self.known.lock().is_ok_and(|known| {
            let (stored, at) = known[fingerprint as usize % KNOWN_SLOTS];
            stored == fingerprint && now_ms.saturating_sub(at) < KNOWN_CLIENT_MS
        })
    }

    /// Refuse when throttled, otherwise count this attempt as a failure until
    /// [`Self::clear`] (success) or [`Self::release`] (no verdict) undoes it.
    /// Check and count happen under one lock, so concurrent guesses cannot
    /// all pass.
    pub fn reserve(&self, key: &str, now_ms: u64) -> Result<(), ThrottleError> {
        self.reserve_all(&[(key, self.max_failures())], now_ms)
    }

    /// Reserve `count` attempts for `key` at once: all of them, or none when
    /// they would exceed the limit.
    pub fn reserve_n(&self, key: &str, count: u32, now_ms: u64) -> Result<(), ThrottleError> {
        let limit = self.max_failures();
        if count == 0 || count > limit {
            return Err(ThrottleError::Throttled);
        }
        // Each step needs room for the ones after it, checked under one lock.
        let keys: Vec<(&str, u32)> = (0..count).map(|i| (key, limit - (count - 1 - i))).collect();
        self.reserve_all(&keys, now_ms)
    }

    /// [`Self::reserve`] for several keys with their own limits, all or
    /// nothing under one lock: nothing is counted when any key is throttled.
    pub fn reserve_all(&self, keys: &[(&str, u32)], now_ms: u64) -> Result<(), ThrottleError> {
        let wanted: Vec<(usize, u32)> = keys
            .iter()
            .map(|(key, limit)| (self.slot(key), *limit))
            .collect();
        let window_ms = self.window_ms.load(Ordering::Relaxed);
        let mut slots = self.slots.lock().map_err(|_| ThrottleError::Unavailable)?;
        for &(slot, limit) in &wanted {
            let entry = &mut slots[slot];
            if entry.0 == 0 || now_ms.saturating_sub(entry.1) >= window_ms {
                *entry = (0, now_ms);
            }
            if entry.0 >= limit {
                return Err(ThrottleError::Throttled);
            }
        }
        for &(slot, limit) in &wanted {
            let entry = &mut slots[slot];
            entry.0 = entry.0.saturating_add(1);
            if entry.0 >= limit {
                entry.1 = now_ms;
            }
        }
        Ok(())
    }

    /// Reserve one login attempt (see [`LoginKeys`]); undo it with
    /// [`Self::release_login`] (no verdict) or [`Self::succeed_login`].
    pub fn reserve_login(&self, keys: &LoginKeys, now_ms: u64) -> Result<(), ThrottleError> {
        if self.banned(keys) {
            return Err(ThrottleError::Throttled);
        }
        self.reserve_all(&self.login_limits(keys, now_ms), now_ms)
    }

    /// The keys of one login with their limits.
    fn login_limits<'a>(&self, keys: &'a LoginKeys, now_ms: u64) -> Vec<(&'a str, u32)> {
        self.login_limits_with_known(keys, self.known_client(keys, now_ms))
    }

    fn login_limits_with_known<'a>(&self, keys: &'a LoginKeys, known: bool) -> Vec<(&'a str, u32)> {
        // A known client still counts toward the account, but is not refused by it.
        let cap = if known {
            u32::MAX
        } else {
            self.max_failures().saturating_mul(ACCOUNT_CAP_FACTOR)
        };
        let mut all = vec![(keys.client_login.as_str(), self.max_failures())];
        if let Some(client) = &keys.client {
            all.push((client.as_str(), self.max_failures()));
        }
        all.push((keys.account.as_str(), cap));
        all
    }

    /// [`Self::reserve_login`], then the same reservation in the shared
    /// counters when [`Self::share`]d: one database call per login. An
    /// unreachable database leaves the local limit in force.
    pub async fn reserve_login_shared(
        &self,
        keys: &LoginKeys,
        now_ms: u64,
    ) -> Result<(), ThrottleError> {
        if self.banned(keys) {
            return Err(ThrottleError::Throttled);
        }
        let mut known = self.known_client(keys, now_ms);
        if !known && keys.client.is_some() && self.known_in_db(keys).await {
            known = true;
            let fingerprint = self.fingerprint(&keys.client_login);
            if let Ok(mut slots) = self.known.lock() {
                slots[fingerprint as usize % KNOWN_SLOTS] = (fingerprint, now_ms);
            }
        }
        let limits = self.login_limits_with_known(keys, known);
        self.reserve_all(&limits, now_ms)?;
        match self.reserve_in_db(&limits).await {
            Some(false) => {
                self.release_login_local(keys);
                Err(ThrottleError::Throttled)
            }
            Some(true) => {
                keys.recorded.store(true, Ordering::Relaxed);
                Ok(())
            }
            None => Ok(()),
        }
    }

    async fn known_in_db(&self, keys: &LoginKeys) -> bool {
        let Some(shared) = self.shared.get() else {
            return false;
        };
        let hash = shared.key(&keys.client_login);
        tokio::time::timeout(
            Duration::from_secs(2),
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM rmail.login_known_clients \
                 WHERE scope = $1 AND pair_hash = $2 AND expires_at > now())",
            )
            .bind(shared.namespace)
            .bind(hash)
            .fetch_one(&shared.pool),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(false)
    }

    /// [`Self::reserve`] for one key, then in the shared counters when
    /// [`Self::share`]d. Returns whether the shared counters hold it; pass
    /// that to [`Self::release_shared`].
    pub async fn reserve_shared(&self, key: &str, now_ms: u64) -> Result<bool, ThrottleError> {
        self.reserve(key, now_ms)?;
        match self.reserve_in_db(&[(key, self.max_failures())]).await {
            Some(false) => {
                self.release(key);
                Err(ThrottleError::Throttled)
            }
            Some(recorded) => Ok(recorded),
            None => Ok(false),
        }
    }

    /// Undo a [`Self::reserve_shared`] that produced no verdict.
    pub fn release_shared(&self, key: &str, recorded: bool) {
        self.release(key);
        if recorded {
            self.settle_shared(&[key], &[]);
        }
    }

    /// Reset a key here and in the shared counters (a success).
    pub fn clear_shared(&self, key: &str) {
        self.clear(key);
        self.settle_shared(&[], &[key]);
    }

    /// The shared half of a reservation: `Some(true)` counted, `Some(false)`
    /// over a limit, `None` not shared or the database is unreachable (the
    /// local counters still apply).
    async fn reserve_in_db(&self, limits: &[(&str, u32)]) -> Option<bool> {
        let shared = self.shared.get()?;
        let hashes: Vec<Vec<u8>> = limits.iter().map(|(key, _)| shared.key(key)).collect();
        let caps: Vec<i32> = limits
            .iter()
            .map(|(_, limit)| i32::try_from(*limit).unwrap_or(i32::MAX))
            .collect();
        let window_ms = i64::try_from(self.window_ms.load(Ordering::Relaxed)).unwrap_or(i64::MAX);
        let verdict = tokio::time::timeout(
            Duration::from_secs(2),
            sqlx::query_scalar::<_, bool>("SELECT rmail.login_failure_reserve($1,$2,$3)")
                .bind(hashes)
                .bind(caps)
                .bind(window_ms)
                .fetch_one(&shared.pool),
        )
        .await;
        verdict.ok()?.ok()
    }

    /// Undo shared reservations off the reply path: `release` loses one
    /// attempt each, `clear` starts over.
    fn settle_shared(&self, release: &[&str], clear: &[&str]) {
        let Some(shared) = self.shared.get() else {
            return;
        };
        let release: Vec<Vec<u8>> = release.iter().map(|key| shared.key(key)).collect();
        let clear: Vec<Vec<u8>> = clear.iter().map(|key| shared.key(key)).collect();
        let pool = shared.pool.clone();
        shared.runtime.spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                sqlx::query("SELECT rmail.login_failure_settle($1,$2)")
                    .bind(release)
                    .bind(clear)
                    .execute(&pool),
            )
            .await;
        });
    }

    /// Undo a login reservation that produced no verdict (backend unavailable).
    pub fn release_login(&self, keys: &LoginKeys) {
        self.release_login_local(keys);
        if keys.recorded.swap(false, Ordering::Relaxed) {
            let mut all = vec![keys.client_login.as_str(), keys.account.as_str()];
            all.extend(keys.client.as_deref());
            self.settle_shared(&all, &[]);
        }
    }

    fn release_login_local(&self, keys: &LoginKeys) {
        self.release(&keys.client_login);
        if let Some(client) = &keys.client {
            self.release(client);
        }
        self.release(&keys.account);
    }

    /// A successful login: the (client, login) counter resets; this attempt
    /// no longer counts against the client or the account, whose earlier
    /// failures stay (a success cannot launder a guessing run). The client
    /// becomes known for this login (exempt from the account cap).
    pub fn succeed_login(&self, keys: &LoginKeys) {
        self.succeed_login_at(keys, now_ms());
    }

    /// [`Self::succeed_login`] at an explicit time.
    pub fn succeed_login_at(&self, keys: &LoginKeys, now_ms: u64) {
        if let (Some(auditor), Some(peer)) = (self.auditor.get(), keys.peer) {
            auditor.login_succeeded(peer);
        }
        if keys.client.is_some() {
            let fingerprint = self.fingerprint(&keys.client_login);
            if let Ok(mut known) = self.known.lock() {
                known[fingerprint as usize % KNOWN_SLOTS] = (fingerprint, now_ms);
            }
            if let Some(shared) = self.shared.get() {
                let pool = shared.pool.clone();
                let scope = shared.namespace;
                let hash = shared.key(&keys.client_login);
                let ttl_secs = i64::try_from(KNOWN_CLIENT_MS / 1000).unwrap_or(2_592_000);
                shared.runtime.spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        sqlx::query(
                            "INSERT INTO rmail.login_known_clients(scope, pair_hash, expires_at) \
                             VALUES($1, $2, clock_timestamp() + make_interval(secs => $3)) \
                             ON CONFLICT (scope, pair_hash) DO UPDATE \
                             SET expires_at = EXCLUDED.expires_at",
                        )
                        .bind(scope)
                        .bind(hash)
                        .bind(ttl_secs)
                        .execute(&pool),
                    )
                    .await;
                });
            }
        }
        self.clear(&keys.client_login);
        if let Some(client) = &keys.client {
            self.release(client);
        }
        self.release(&keys.account);
        let mut release = Vec::new();
        if keys.recorded.swap(false, Ordering::Relaxed) {
            release.push(keys.account.as_str());
            release.extend(keys.client.as_deref());
        }
        self.settle_shared(&release, &[keys.client_login.as_str()]);
    }

    /// Undo one reservation that produced no verdict (backend unavailable).
    pub fn release(&self, key: &str) {
        let slot = self.slot(key);
        if let Ok(mut slots) = self.slots.lock() {
            slots[slot].0 = slots[slot].0.saturating_sub(1);
        }
    }

    /// A successful login resets the key's counter.
    pub fn clear(&self, key: &str) {
        let slot = self.slot(key);
        if let Ok(mut slots) = self.slots.lock() {
            slots[slot] = (0, 0);
        }
    }
}

/// The throttle keys of one login attempt. Every login path (SMTP AUTH, DAV,
/// ActiveSync, webmail, IMAP, ManageSieve, admin) builds them here, so the key
/// scheme lives in one place.
#[derive(Clone, Debug)]
pub struct LoginKeys {
    client_login: String,
    client: Option<String>,
    account: String,
    /// The real client address (bans and spraying detection key on it).
    peer: Option<IpAddr>,
    /// The shared counters hold this attempt: only then may an undo
    /// subtract it there (else it would take away another's failure).
    recorded: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl PartialEq for LoginKeys {
    fn eq(&self, other: &Self) -> bool {
        (&self.client_login, &self.client, &self.account)
            == (&other.client_login, &other.client, &other.account)
    }
}

impl Eq for LoginKeys {}

impl LoginKeys {
    /// `login` is trimmed and lower-cased; `client` is bucketed with
    /// [`client_bucket`]. Without a client only the login keys apply.
    pub fn new(client: Option<IpAddr>, login: &str) -> Self {
        let login = account_login(login, DEFAULT_DOMAIN.get().map(String::as_str));
        let bucket = client.map(client_bucket);
        Self {
            client_login: format!("login:{}|{login}", bucket.as_deref().unwrap_or("-")),
            client: bucket.map(|bucket| format!("ip:{bucket}")),
            account: format!("account:{login}"),
            peer: client.map(crate::login_audit::canonical),
            recorded: Default::default(),
        }
    }
}

/// `AUTH_DEFAULT_DOMAIN`, set once at startup: `alice` and `alice@<domain>`
/// are the same account, so they share one throttle bucket.
static DEFAULT_DOMAIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_default_domain(domain: &str) {
    let _ = DEFAULT_DOMAIN.set(domain.trim().trim_end_matches('.').to_ascii_lowercase());
}

/// Trimmed, lower-cased login; a bare login gets the default domain, as in
/// [`crate::login_passdb::normalized_login`].
fn account_login(login: &str, default_domain: Option<&str>) -> String {
    let login = login.trim().to_ascii_lowercase();
    match default_domain {
        Some(domain) if !login.contains('@') && !domain.is_empty() => format!("{login}@{domain}"),
        _ => login,
    }
}

/// One counter per IPv4 address and per IPv6 /64 (one subscriber's prefix);
/// IPv4-mapped IPv6 addresses count as their IPv4 address.
pub fn client_bucket(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

/// How one login attempt ended, for [`guarded_login`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Success,
    Failure,
    /// No verdict (backend unavailable): not held against the client.
    Unavailable,
}

/// Run one login (`check`) under an optional throttle. A throttled attempt
/// returns `refused` without awaiting `check`; otherwise `verdict` of the
/// result settles the reservation.
pub async fn guarded_login<T>(
    throttle: Option<&FailureThrottle>,
    keys: &LoginKeys,
    check: impl std::future::Future<Output = T>,
    refused: T,
    verdict: impl FnOnce(&T) -> Verdict,
) -> T {
    let Some(throttle) = throttle else {
        return check.await;
    };
    if throttle.reserve_login_shared(keys, now_ms()).await.is_err() {
        return refused;
    }
    let result = check.await;
    match verdict(&result) {
        Verdict::Success => throttle.succeed_login(keys),
        Verdict::Unavailable => throttle.release_login(keys),
        Verdict::Failure => throttle.fail_login(keys),
    }
    result
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserve_n_takes_all_attempts_or_none() {
        let throttle = FailureThrottle::new(5, Duration::from_secs(60)).unwrap();
        assert!(throttle.reserve_n("k", 2, 1).is_ok());
        assert!(throttle.reserve_n("k", 2, 1).is_ok());
        // One left: two at once are refused and charge nothing.
        assert!(throttle.reserve_n("k", 2, 1).is_err());
        assert!(throttle.reserve_n("k", 1, 1).is_ok());
        assert!(throttle.reserve_n("k", 1, 1).is_err());
        assert!(throttle.reserve_n("other", 6, 1).is_err());
        assert!(throttle.reserve_n("other", 0, 1).is_err());
        assert!(throttle.reserve("other", 1).is_ok());
    }

    #[tokio::test]
    async fn guarded_login_refuses_before_the_check_and_ignores_unavailable() {
        let throttle = FailureThrottle::new(2, Duration::from_secs(60)).unwrap();
        let keys = LoginKeys::new(Some("192.0.2.9".parse().unwrap()), "ann");
        let calls = &std::cell::Cell::new(0);
        let run = |verdict: Verdict| {
            guarded_login(
                Some(&throttle),
                &keys,
                async move {
                    calls.set(calls.get() + 1);
                    verdict
                },
                Verdict::Failure,
                |verdict| *verdict,
            )
        };
        // No verdict is not held against the client.
        for _ in 0..3 {
            assert_eq!(run(Verdict::Unavailable).await, Verdict::Unavailable);
        }
        assert_eq!(run(Verdict::Failure).await, Verdict::Failure);
        assert_eq!(run(Verdict::Failure).await, Verdict::Failure);
        assert_eq!(calls.get(), 5);
        // Throttled: refused without running the check, even with the right password.
        assert_eq!(run(Verdict::Success).await, Verdict::Failure);
        assert_eq!(calls.get(), 5);
        // Without a throttle the check always runs.
        let unguarded = guarded_login(
            None,
            &keys,
            async { Verdict::Success },
            Verdict::Failure,
            |v| *v,
        );
        assert_eq!(unguarded.await, Verdict::Success);
    }

    #[test]
    fn spraying_keys_on_the_real_client_and_a_ban_holds_on_every_login() {
        let throttle = FailureThrottle::new(100, Duration::from_secs(60)).unwrap();
        let auditor = std::sync::Arc::new(crate::login_audit::LoginAuditor::default());
        throttle.set_auditor(auditor.clone());
        let fail = |client: IpAddr, login: &str| {
            let keys = LoginKeys::new(Some(client), login);
            throttle.reserve_login(&keys, 0).unwrap();
            throttle.fail_login(&keys);
        };
        // Behind the web proxy each login carries its real client address
        // (ClientIpPolicy): five people mistyping five accounts are no spray,
        // and the proxy itself is never named.
        let proxy: IpAddr = "10.0.0.2".parse().unwrap();
        for n in 0..5u8 {
            fail(IpAddr::from([192, 0, 2, n]), &format!("user{n}"));
        }
        assert!(auditor.blocked().is_empty());
        assert!(!auditor.is_blocked(proxy));
        // One real client failing for five accounts is.
        let sprayer: IpAddr = "203.0.113.50".parse().unwrap();
        for n in 0..5 {
            fail(sprayer, &format!("victim{n}"));
        }
        assert!(auditor.is_blocked(sprayer));
        // Its next login on any protocol (all use this throttle) is refused
        // before the password is checked, also for an account it never tried.
        let next = LoginKeys::new(Some(sprayer), "someone-else");
        assert_eq!(
            throttle.reserve_login(&next, 1),
            Err(ThrottleError::Throttled)
        );
        // A client that signed in successfully before is exempt.
        let family: IpAddr = "203.0.113.60".parse().unwrap();
        let mum = LoginKeys::new(Some(family), "mum");
        throttle.reserve_login(&mum, 0).unwrap();
        throttle.succeed_login(&mum);
        for n in 0..6 {
            fail(family, &format!("kid{n}"));
        }
        assert!(!auditor.is_blocked(family));
        // guarded_login reports failures too (IMAP).
        let imap: IpAddr = "203.0.113.70".parse().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for n in 0..5 {
            let keys = LoginKeys::new(Some(imap), &format!("box{n}"));
            runtime.block_on(guarded_login(
                Some(&throttle),
                &keys,
                async { Verdict::Failure },
                Verdict::Failure,
                |v| *v,
            ));
        }
        assert!(auditor.is_blocked(imap));
    }

    #[test]
    fn bare_logins_share_the_bucket_of_the_default_domain_address() {
        let domain = Some("example.test");
        assert_eq!(account_login(" Alice ", domain), "alice@example.test");
        assert_eq!(
            account_login("alice@example.test", domain),
            "alice@example.test"
        );
        assert_eq!(
            account_login("alice@other.test", domain),
            "alice@other.test"
        );
        assert_eq!(account_login("Alice", None), "alice");
    }

    #[test]
    fn throttles_per_key_until_the_window_passes() {
        let throttle = FailureThrottle::new(2, Duration::from_secs(60)).unwrap();
        assert!(throttle.reserve("a", 0).is_ok());
        assert!(throttle.reserve("a", 1).is_ok());
        assert_eq!(throttle.reserve("a", 2), Err(ThrottleError::Throttled));
        assert!(
            throttle.reserve("b", 2).is_ok(),
            "other keys are independent"
        );
        assert!(throttle.reserve("a", 60_002).is_ok(), "window passed");
        throttle.release("a");
        throttle.clear("a");
        assert!(throttle.reserve("a", 60_003).is_ok());
        assert!(FailureThrottle::new(0, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn ipv6_counts_per_slash_64_and_mapped_ipv4_as_ipv4() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(client_bucket(a), client_bucket(b));
        assert_ne!(client_bucket(a), client_bucket(c));
        assert_eq!(client_bucket(a), "2001:db8:1:2::/64");
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(client_bucket(mapped), "192.0.2.7");
        assert_eq!(
            LoginKeys::new(Some(a), " Alice@Example.TEST "),
            LoginKeys::new(Some(b), "alice@example.test")
        );
    }

    #[test]
    fn a_stranger_cannot_lock_out_a_login_but_the_account_cap_holds() {
        let throttle = FailureThrottle::new(2, Duration::from_secs(60)).unwrap();
        let stranger_ip: IpAddr = "198.51.100.1".parse().unwrap();
        let stranger = LoginKeys::new(Some(stranger_ip), "alice");
        let owner = LoginKeys::new(Some("192.0.2.1".parse().unwrap()), "alice");
        throttle.reserve_login(&stranger, 0).unwrap();
        throttle.reserve_login(&stranger, 1).unwrap();
        assert_eq!(
            throttle.reserve_login(&stranger, 2),
            Err(ThrottleError::Throttled)
        );
        // The stranger's other logins are blocked too (per-client key).
        assert_eq!(
            throttle.reserve_login(&LoginKeys::new(Some(stranger_ip), "bob"), 2),
            Err(ThrottleError::Throttled)
        );
        // The owner still signs in from its own address.
        throttle.reserve_login(&owner, 3).unwrap();
        throttle.succeed_login(&owner);
        // Many clients together reach the account soft cap (2 * 10 = 20):
        // the stranger's 2 failures count, the owner's success does not.
        for n in 0..18u8 {
            let keys = LoginKeys::new(Some(IpAddr::from([203, 0, 113, n])), "alice");
            throttle.reserve_login(&keys, 10).unwrap();
        }
        let fresh = LoginKeys::new(Some("203.0.113.200".parse().unwrap()), "alice");
        assert_eq!(
            throttle.reserve_login(&fresh, 11),
            Err(ThrottleError::Throttled)
        );
        // A refused attempt counted nothing; releasing one frees one slot.
        throttle.release_login(&LoginKeys::new(
            Some(IpAddr::from([203, 0, 113, 0])),
            "alice",
        ));
        assert!(throttle.reserve_login(&fresh, 12).is_ok());
    }

    #[test]
    fn the_account_cap_spares_clients_that_signed_in_before() {
        let throttle = FailureThrottle::new(10, Duration::from_secs(60)).unwrap();
        let owner_ip: IpAddr = "192.0.2.1".parse().unwrap();
        let owner = LoginKeys::new(Some(owner_ip), "alice");
        throttle.reserve_login(&owner, 0).unwrap();
        throttle.succeed_login_at(&owner, 0);
        // 10 strangers x 10 failures fill the account cap (10 * 10 = 100).
        for n in 0..10u8 {
            let keys = LoginKeys::new(Some(IpAddr::from([203, 0, 113, n])), "alice");
            for _ in 0..10 {
                throttle.reserve_login(&keys, 10).unwrap();
            }
        }
        let new_ip = LoginKeys::new(Some("198.51.100.9".parse().unwrap()), "alice");
        assert_eq!(
            throttle.reserve_login(&new_ip, 11),
            Err(ThrottleError::Throttled)
        );
        // The owner's known address (same /64 for IPv6) still gets in.
        assert_eq!(throttle.reserve_login(&owner, 11), Ok(()));
        throttle.succeed_login_at(&owner, 11);
        // Known is per login: the owner's address is new for another account.
        assert!(!throttle.known_client(&LoginKeys::new(Some(owner_ip), "bob"), 11));
        // Without a client address nothing is ever known.
        let no_client = LoginKeys::new(None, "alice");
        throttle.succeed_login_at(&no_client, 11);
        assert!(!throttle.known_client(&no_client, 12));
        // Known expires after KNOWN_CLIENT_MS.
        assert!(throttle.known_client(&owner, 11 + KNOWN_CLIENT_MS - 1));
        assert!(!throttle.known_client(&owner, 11 + KNOWN_CLIENT_MS));
    }
}
