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

use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use sha2::{Digest, Sha256};

const SLOTS: usize = 65_536;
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
    max_failures: u32,
    window_ms: u64,
    slots: Mutex<Vec<(u32, u64)>>,
}

impl FailureThrottle {
    pub fn new(max_failures: u32, window: Duration) -> Result<Self, ThrottleError> {
        if !(1..=1_000).contains(&max_failures) || window.is_zero() {
            return Err(ThrottleError::Unavailable);
        }
        let mut key = [0u8; 32];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut key)
            .map_err(|_| ThrottleError::Unavailable)?;
        Ok(Self {
            key,
            max_failures,
            window_ms: window.as_millis() as u64,
            slots: Mutex::new(vec![(0, 0); SLOTS]),
        })
    }

    fn slot(&self, key: &str) -> usize {
        let digest = Sha256::new()
            .chain_update(self.key)
            .chain_update(key.as_bytes())
            .finalize();
        u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) as usize % SLOTS
    }

    /// Refuse when throttled, otherwise count this attempt as a failure until
    /// [`Self::clear`] (success) or [`Self::release`] (no verdict) undoes it.
    /// Check and count happen under one lock, so concurrent guesses cannot
    /// all pass.
    pub fn reserve(&self, key: &str, now_ms: u64) -> Result<(), ThrottleError> {
        self.reserve_all(&[(key, self.max_failures)], now_ms)
    }

    /// [`Self::reserve`] for several keys with their own limits, all or
    /// nothing under one lock: nothing is counted when any key is throttled.
    pub fn reserve_all(&self, keys: &[(&str, u32)], now_ms: u64) -> Result<(), ThrottleError> {
        let wanted: Vec<(usize, u32)> = keys
            .iter()
            .map(|(key, limit)| (self.slot(key), *limit))
            .collect();
        let mut slots = self.slots.lock().map_err(|_| ThrottleError::Unavailable)?;
        for &(slot, limit) in &wanted {
            let entry = &mut slots[slot];
            if entry.0 == 0 || now_ms.saturating_sub(entry.1) >= self.window_ms {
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
        let cap = self.max_failures.saturating_mul(ACCOUNT_CAP_FACTOR);
        let mut all = vec![(keys.client_login.as_str(), self.max_failures)];
        if let Some(client) = &keys.client {
            all.push((client.as_str(), self.max_failures));
        }
        all.push((keys.account.as_str(), cap));
        self.reserve_all(&all, now_ms)
    }

    /// Undo a login reservation that produced no verdict (backend unavailable).
    pub fn release_login(&self, keys: &LoginKeys) {
        self.release(&keys.client_login);
        if let Some(client) = &keys.client {
            self.release(client);
        }
        self.release(&keys.account);
    }

    /// A successful login: the (client, login) counter resets; this attempt
    /// no longer counts against the client or the account, whose earlier
    /// failures stay (a success cannot launder a guessing run).
    pub fn succeed_login(&self, keys: &LoginKeys) {
        self.clear(&keys.client_login);
        if let Some(client) = &keys.client {
            self.release(client);
        }
        self.release(&keys.account);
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
/// ActiveSync, webmail, ManageSieve, admin) builds them here, so the key
/// scheme lives in one place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginKeys {
    client_login: String,
    client: Option<String>,
    account: String,
}

impl LoginKeys {
    /// `login` is trimmed and lower-cased; `client` is bucketed with
    /// [`client_bucket`]. Without a client only the login keys apply.
    pub fn new(client: Option<IpAddr>, login: &str) -> Self {
        let login = login.trim().to_ascii_lowercase();
        let bucket = client.map(client_bucket);
        Self {
            client_login: format!("login:{}|{login}", bucket.as_deref().unwrap_or("-")),
            client: bucket.map(|bucket| format!("ip:{bucket}")),
            account: format!("account:{login}"),
        }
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

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
