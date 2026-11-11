//! Bounded login-failure throttle shared by admin login and SMTP AUTH.
//!
//! Counters live in fixed slots keyed by a per-process secret hash of the key
//! (username, address or client IP). Known and unknown accounts share slots,
//! so a refusal never reveals whether an account exists; memory stays bounded,
//! and an attacker cannot aim collisions at a chosen key without the secret.

use std::sync::Mutex;
use std::time::Duration;

use sha2::{Digest, Sha256};

const SLOTS: usize = 65_536;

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
        let slot = self.slot(key);
        let mut slots = self.slots.lock().map_err(|_| ThrottleError::Unavailable)?;
        let entry = &mut slots[slot];
        if entry.0 == 0 || now_ms.saturating_sub(entry.1) >= self.window_ms {
            *entry = (0, now_ms);
        }
        if entry.0 >= self.max_failures {
            return Err(ThrottleError::Throttled);
        }
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= self.max_failures {
            entry.1 = now_ms;
        }
        Ok(())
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
}
