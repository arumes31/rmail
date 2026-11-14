//! Bounded in-memory token-bucket rate limiting for the HTTP surface.
//!
//! One limiter holds a fixed number of keys (for example `route:client-ip`) and
//! a fixed burst/refill policy. Time is an explicit millisecond value, so the
//! behaviour is deterministic in tests and does not depend on a background
//! timer. The key set is bounded: when full, a bounded sample of keys is
//! inspected and an idle (fully refilled) or else the least-recently-used key
//! of that sample is evicted, so a hostile key stream can neither grow memory
//! without limit nor force a full scan under the caller's lock.
//!
//! This module only decides allow/deny; it does not read requests, resolve
//! client addresses (see [`crate::client_ip`]) or write HTTP responses.

use std::collections::HashMap;
use std::fmt;

/// Maximum burst (bucket capacity) in whole tokens.
pub const MAX_BURST: u32 = 10_000;
/// Maximum refill rate in tokens per second.
pub const MAX_REFILL_PER_SEC: u32 = 10_000;
/// Maximum number of tracked keys.
pub const MAX_KEYS: usize = 100_000;
/// Maximum accepted key length.
pub const MAX_KEY_BYTES: usize = 256;
/// Keys inspected per eviction, so a full limiter costs O(1) per new key.
const EVICTION_SAMPLE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitPolicy {
    /// Whole tokens a full bucket holds (the allowed burst).
    pub burst: u32,
    /// Tokens replenished per second.
    pub refill_per_sec: u32,
    /// Maximum concurrently tracked keys.
    pub max_keys: usize,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            burst: 60,
            refill_per_sec: 60,
            max_keys: 10_000,
        }
    }
}

impl RateLimitPolicy {
    /// Stricter policy for human-facing surfaces (user, admin, DAV): a page
    /// load's burst of requests passes, sustained guessing is held to 5/s.
    pub fn interactive() -> Self {
        Self {
            burst: 30,
            refill_per_sec: 5,
            ..Self::default()
        }
    }

    pub fn validate(self) -> Result<(), RateLimitError> {
        if !(1..=MAX_BURST).contains(&self.burst)
            || !(1..=MAX_REFILL_PER_SEC).contains(&self.refill_per_sec)
            || !(1..=MAX_KEYS).contains(&self.max_keys)
        {
            return Err(RateLimitError::InvalidPolicy);
        }
        Ok(())
    }

    fn capacity_milli(self) -> u64 {
        u64::from(self.burst) * 1_000
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allow {
        /// Whole tokens left after consuming one.
        remaining: u64,
    },
    Limited {
        /// Milliseconds until one token is available.
        retry_after_ms: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitError {
    InvalidPolicy,
    InvalidKey,
}

impl fmt::Display for RateLimitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "invalid rate limit policy",
            Self::InvalidKey => "invalid rate limit key",
        })
    }
}

impl std::error::Error for RateLimitError {}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    /// Available tokens in thousandths, so a 1 token/s refill can accrue
    /// sub-second progress without floating point.
    tokens_milli: u64,
    last_ms: u64,
}

/// Fixed-policy limiter keyed by caller-supplied strings.
#[derive(Debug)]
pub struct RateLimiter {
    policy: RateLimitPolicy,
    buckets: HashMap<String, Bucket>,
}

impl RateLimiter {
    pub fn new(policy: RateLimitPolicy) -> Result<Self, RateLimitError> {
        policy.validate()?;
        Ok(Self {
            policy,
            buckets: HashMap::new(),
        })
    }

    pub fn policy(&self) -> RateLimitPolicy {
        self.policy
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Consume one token for `key` at `now_ms`.
    pub fn check(&mut self, key: &str, now_ms: u64) -> Result<RateLimitDecision, RateLimitError> {
        validate_key(key)?;
        let policy = self.policy;
        if !self.buckets.contains_key(key)
            && self.buckets.len() >= policy.max_keys
            && let Some(victim) = self.eviction_victim(now_ms)
        {
            self.buckets.remove(&victim);
        }
        let bucket = self.buckets.entry(key.to_owned()).or_insert(Bucket {
            tokens_milli: policy.capacity_milli(),
            last_ms: now_ms,
        });
        let elapsed = now_ms.saturating_sub(bucket.last_ms);
        let refill = elapsed.saturating_mul(u64::from(policy.refill_per_sec));
        bucket.tokens_milli = bucket
            .tokens_milli
            .saturating_add(refill)
            .min(policy.capacity_milli());
        bucket.last_ms = now_ms;
        if bucket.tokens_milli >= 1_000 {
            bucket.tokens_milli -= 1_000;
            Ok(RateLimitDecision::Allow {
                remaining: bucket.tokens_milli / 1_000,
            })
        } else {
            let deficit = 1_000 - bucket.tokens_milli;
            Ok(RateLimitDecision::Limited {
                retry_after_ms: deficit.div_ceil(u64::from(policy.refill_per_sec)).max(1),
            })
        }
    }
}

impl RateLimiter {
    /// Pick a key to evict from a bounded sample: the first bucket that has
    /// refilled completely (evicting it changes no decision), else the least
    /// recently used one in the sample.
    /// shortcut: the sample is HashMap iteration order, so eviction is only
    /// approximately LRU; switch to an intrusive LRU list if that matters.
    fn eviction_victim(&self, now_ms: u64) -> Option<String> {
        let policy = self.policy;
        let mut oldest: Option<(&String, u64)> = None;
        for (name, bucket) in self.buckets.iter().take(EVICTION_SAMPLE) {
            let refill = now_ms
                .saturating_sub(bucket.last_ms)
                .saturating_mul(u64::from(policy.refill_per_sec));
            if bucket.tokens_milli.saturating_add(refill) >= policy.capacity_milli() {
                return Some(name.clone());
            }
            if oldest.is_none_or(|(_, last)| bucket.last_ms < last) {
                oldest = Some((name, bucket.last_ms));
            }
        }
        oldest.map(|(name, _)| name.clone())
    }
}

/// Rate-limit identity of a client address. IPv6 clients usually control a
/// whole /64, so they share one bucket per /64; IPv4-mapped IPv6 addresses are
/// keyed as their IPv4 address.
pub fn client_key(address: std::net::IpAddr) -> String {
    use std::net::{IpAddr, Ipv6Addr};
    match address {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let prefix = u128::from(v6) & !((1u128 << 64) - 1);
                format!("{}/64", Ipv6Addr::from(prefix))
            }
        },
    }
}

fn validate_key(key: &str) -> Result<(), RateLimitError> {
    if key.is_empty()
        || key.len() > MAX_KEY_BYTES
        || key
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(RateLimitError::InvalidKey);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter() -> RateLimiter {
        RateLimiter::new(RateLimitPolicy {
            burst: 3,
            refill_per_sec: 1,
            max_keys: 2,
        })
        .unwrap()
    }

    #[test]
    fn interactive_policy_limits_sustained_requests() {
        let mut limiter = RateLimiter::new(RateLimitPolicy::interactive()).unwrap();
        for _ in 0..30 {
            assert!(matches!(
                limiter.check("ip", 0).unwrap(),
                RateLimitDecision::Allow { .. }
            ));
        }
        assert!(matches!(
            limiter.check("ip", 0).unwrap(),
            RateLimitDecision::Limited { .. }
        ));
        // One second refills five requests, not sixty.
        for _ in 0..5 {
            assert!(matches!(
                limiter.check("ip", 1_000).unwrap(),
                RateLimitDecision::Allow { .. }
            ));
        }
        assert!(matches!(
            limiter.check("ip", 1_000).unwrap(),
            RateLimitDecision::Limited { .. }
        ));
    }

    #[test]
    fn burst_is_consumed_then_refilled() {
        let mut limiter = limiter();
        assert_eq!(
            limiter.check("ip-a", 0).unwrap(),
            RateLimitDecision::Allow { remaining: 2 }
        );
        assert_eq!(
            limiter.check("ip-a", 0).unwrap(),
            RateLimitDecision::Allow { remaining: 1 }
        );
        assert_eq!(
            limiter.check("ip-a", 0).unwrap(),
            RateLimitDecision::Allow { remaining: 0 }
        );
        assert_eq!(
            limiter.check("ip-a", 0).unwrap(),
            RateLimitDecision::Limited {
                retry_after_ms: 1_000
            }
        );
        // 500 ms accrues half a token: still limited, 500 ms to go.
        assert_eq!(
            limiter.check("ip-a", 500).unwrap(),
            RateLimitDecision::Limited {
                retry_after_ms: 500
            }
        );
        assert_eq!(
            limiter.check("ip-a", 1_000).unwrap(),
            RateLimitDecision::Allow { remaining: 0 }
        );
        // The bucket never exceeds its cap, even after a long idle period.
        assert_eq!(
            limiter.check("ip-a", 60_000).unwrap(),
            RateLimitDecision::Allow { remaining: 2 }
        );
    }

    #[test]
    fn keys_are_independent_and_new_keys_start_full() {
        let mut limiter = limiter();
        limiter.check("ip-a", 0).unwrap();
        limiter.check("ip-a", 0).unwrap();
        limiter.check("ip-a", 0).unwrap();
        assert_eq!(
            limiter.check("ip-b", 0).unwrap(),
            RateLimitDecision::Allow { remaining: 2 }
        );
        assert!(matches!(
            limiter.check("ip-a", 0).unwrap(),
            RateLimitDecision::Limited { .. }
        ));
        assert_eq!(limiter.len(), 2);
    }

    #[test]
    fn the_least_recently_used_key_is_evicted() {
        let mut limiter = limiter();
        limiter.check("old", 0).unwrap();
        limiter.check("new", 10).unwrap();
        limiter.check("newer", 20).unwrap();
        assert_eq!(limiter.len(), 2);
        // "old" is gone and starts with a full bucket again.
        assert_eq!(
            limiter.check("old", 30).unwrap(),
            RateLimitDecision::Allow { remaining: 2 }
        );
        assert_eq!(limiter.len(), 2);
    }

    #[test]
    fn idle_full_buckets_are_evicted_before_active_ones() {
        let mut limiter = limiter();
        limiter.check("idle", 0).unwrap();
        limiter.check("busy", 5_000).unwrap();
        // At 5_000 "idle" has refilled completely; "busy" is newer but was
        // just drained by one token, so the idle key goes first either way.
        limiter.check("new", 5_001).unwrap();
        assert_eq!(limiter.len(), 2);
        assert_eq!(
            limiter.check("busy", 5_001).unwrap(),
            RateLimitDecision::Allow { remaining: 1 }
        );
    }

    #[test]
    fn eviction_is_bounded_with_many_keys() {
        let mut limiter = RateLimiter::new(RateLimitPolicy {
            burst: 1,
            refill_per_sec: 1,
            max_keys: 1_000,
        })
        .unwrap();
        for index in 0..5_000u64 {
            limiter.check(&format!("k{index}"), index).unwrap();
            assert!(limiter.len() <= 1_000);
        }
    }

    #[test]
    fn ipv6_clients_share_a_bucket_per_64_and_mapped_ipv4_is_ipv4() {
        use std::net::IpAddr;
        let key = |text: &str| client_key(text.parse::<IpAddr>().unwrap());
        assert_eq!(key("198.51.100.7"), "198.51.100.7");
        assert_eq!(key("::ffff:198.51.100.7"), "198.51.100.7");
        assert_eq!(key("2001:db8:1:2::1"), "2001:db8:1:2::/64");
        assert_eq!(key("2001:db8:1:2:ffff:ffff:ffff:ffff"), "2001:db8:1:2::/64");
        assert_ne!(key("2001:db8:1:3::1"), key("2001:db8:1:2::1"));
    }

    #[test]
    fn invalid_policies_and_keys_fail_closed() {
        for policy in [
            RateLimitPolicy {
                burst: 0,
                ..RateLimitPolicy::default()
            },
            RateLimitPolicy {
                refill_per_sec: 0,
                ..RateLimitPolicy::default()
            },
            RateLimitPolicy {
                max_keys: 0,
                ..RateLimitPolicy::default()
            },
            RateLimitPolicy {
                burst: MAX_BURST + 1,
                ..RateLimitPolicy::default()
            },
            RateLimitPolicy {
                max_keys: MAX_KEYS + 1,
                ..RateLimitPolicy::default()
            },
        ] {
            assert_eq!(policy.validate(), Err(RateLimitError::InvalidPolicy));
            assert_eq!(
                RateLimiter::new(policy).err(),
                Some(RateLimitError::InvalidPolicy)
            );
        }
        let mut limiter = limiter();
        for key in ["", "a b", "a\nb", "a\tb"] {
            assert_eq!(
                limiter.check(key, 0),
                Err(RateLimitError::InvalidKey),
                "{key:?}"
            );
        }
        let long = "x".repeat(MAX_KEY_BYTES + 1);
        assert_eq!(limiter.check(&long, 0), Err(RateLimitError::InvalidKey));
        assert!(limiter.is_empty());
    }

    #[test]
    fn a_high_refill_rate_never_overfills_or_underflows_time() {
        let mut limiter = RateLimiter::new(RateLimitPolicy {
            burst: 2,
            refill_per_sec: 1_000,
            max_keys: 4,
        })
        .unwrap();
        assert_eq!(
            limiter.check("k", 100).unwrap(),
            RateLimitDecision::Allow { remaining: 1 }
        );
        // A clock that moves backwards must not refill or panic.
        assert_eq!(
            limiter.check("k", 50).unwrap(),
            RateLimitDecision::Allow { remaining: 0 }
        );
        // 1 ms at 1000 tokens/s is exactly one token.
        assert_eq!(
            limiter.check("k", 51).unwrap(),
            RateLimitDecision::Allow { remaining: 0 }
        );
        assert_eq!(
            limiter.check("k", 51).unwrap(),
            RateLimitDecision::Limited { retry_after_ms: 1 }
        );
        assert_eq!(
            limiter.check("k", 52).unwrap(),
            RateLimitDecision::Allow { remaining: 0 }
        );
    }
}
