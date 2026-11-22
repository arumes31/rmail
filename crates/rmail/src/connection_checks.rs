//! Cheap connection checks before DATA on the MX path, layered in front of
//! rspamd's content scoring: early talker, HELO validation, DNSBL, FCrDNS and
//! a per-IP karma score.
//!
//! ```text
//! MX_EARLY_TALKER_MS=1000   pause before the greeting; talking first -> 554 (0 = off)
//! MX_DNSBL_ZONES=zone,...   DNSBLs checked at MAIL (none by default)
//! OUTBOUND_DNS_SERVER=ip    resolver for FCrDNS (PTR); without it FCrDNS is skipped
//! MX_KARMA_DEFER=-10        karma at or below which an IP gets 421 at connect
//! ```
//!
//! Outcomes come from [`crate::smtp_hook_planner`]: a DNSBL listing rejects;
//! a missing/mismatched HELO or reverse DNS only lowers karma. The early
//! talker pause itself is enforced by the MX listener. Allow entries do not skip these checks.

use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::lmtp::Failure;
use crate::reputation_store::{KarmaStore, ReputationLimits};
use crate::smtp_checks::{
    DnsResolver as SyncResolver, FcrdnsLimits, HeloVerdict, ResolveFailure, assess_helo,
    check_fcrdns,
};
use crate::smtp_hook_planner::{Action, Condition, Observations, Policy, decide};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Karma deltas.
pub const KARMA_FLAG: i64 = -1;
pub const KARMA_BAD_RECIPIENT: i64 = -1;
pub const KARMA_REJECTED: i64 = -3;
pub const KARMA_ACCEPTED: i64 = 1;

pub struct ConnectionChecks {
    early_talker: Duration,
    dnsbl_zones: Vec<String>,
    resolver: Option<Arc<dyn crate::dns::DnsResolver>>,
    karma: Mutex<KarmaStore>,
    /// Admin-editable at runtime (karma page, `rmail.server_settings`).
    defer_at: AtomicI64,
    policy: Policy,
}

impl ConnectionChecks {
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Arc<Self>, &'static str> {
        let early_ms: u64 = lookup("MX_EARLY_TALKER_MS")
            .map_or(Ok(1000), |v| v.trim().parse())
            .map_err(|_| "invalid MX_EARLY_TALKER_MS")?;
        if early_ms > 10_000 {
            return Err("MX_EARLY_TALKER_MS must be at most 10000");
        }
        let dnsbl_zones: Vec<String> = lookup("MX_DNSBL_ZONES")
            .unwrap_or_default()
            .split(',')
            .map(|z| z.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|z| !z.is_empty())
            .collect();
        if dnsbl_zones.len() > 16
            || dnsbl_zones
                .iter()
                .any(|z| !crate::smtp_checks::valid_hostname(z))
        {
            return Err("MX_DNSBL_ZONES must be up to 16 comma-separated zone names");
        }
        let resolver: Option<Arc<dyn crate::dns::DnsResolver>> = match lookup("OUTBOUND_DNS_SERVER")
        {
            Some(value) => {
                let server = value
                    .parse::<std::net::SocketAddr>()
                    .or_else(|_| {
                        value
                            .parse::<IpAddr>()
                            .map(|ip| std::net::SocketAddr::new(ip, 53))
                    })
                    .map_err(|_| "invalid OUTBOUND_DNS_SERVER")?;
                Some(Arc::new(
                    crate::dns::UdpTcpResolver::new(crate::dns::ResolverConfig {
                        server,
                        ..Default::default()
                    })
                    .map_err(|_| "invalid OUTBOUND_DNS_SERVER")?,
                ))
            }
            None => None,
        };
        let defer_at: i64 = lookup("MX_KARMA_DEFER")
            .map_or(Ok(-10), |v| v.trim().parse())
            .map_err(|_| "invalid MX_KARMA_DEFER")?;
        Self::new(
            Duration::from_millis(early_ms),
            dnsbl_zones,
            resolver,
            defer_at,
        )
    }

    pub fn new(
        early_talker: Duration,
        dnsbl_zones: Vec<String>,
        resolver: Option<Arc<dyn crate::dns::DnsResolver>>,
        defer_at: i64,
    ) -> Result<Arc<Self>, &'static str> {
        let karma =
            KarmaStore::new(ReputationLimits::default()).map_err(|_| "invalid karma limits")?;
        let policy = Policy::audit()
            .with(Condition::DnsblListed, Action::Reject)
            .with(Condition::HeloMissing, Action::Flag)
            .with(Condition::HeloInvalid, Action::Flag)
            .with(Condition::HeloMismatch, Action::Flag)
            .with(Condition::FcrdnsNoPtr, Action::Flag)
            .with(Condition::FcrdnsMismatch, Action::Flag);
        Ok(Arc::new(Self {
            early_talker,
            dnsbl_zones,
            resolver,
            karma: Mutex::new(karma),
            defer_at: AtomicI64::new(defer_at),
            policy,
        }))
    }

    pub fn early_talker(&self) -> Duration {
        self.early_talker
    }

    /// 421 for an IP whose karma has fallen to the defer threshold.
    pub fn connect(&self, ip: IpAddr) -> Option<Failure> {
        let score = self
            .karma
            .lock()
            .ok()?
            .score(&ip.to_string(), crate::util::unix_now())?;
        (score <= self.defer_at())
            .then(|| Failure::new(421, "4.7.0", "Too many errors from your address, try later"))
    }

    pub fn defer_at(&self) -> i64 {
        self.defer_at.load(Ordering::Relaxed)
    }

    pub fn set_defer_at(&self, value: i64) {
        self.defer_at.store(value, Ordering::Relaxed);
    }

    /// Current karma scores, lowest first, at most `limit`.
    pub fn karma_entries(&self, limit: usize) -> Vec<(String, i64)> {
        self.karma
            .lock()
            .map(|karma| karma.live_entries(crate::util::unix_now(), limit))
            .unwrap_or_default()
    }

    /// Forget one address's karma (it starts again from zero).
    pub fn clear_karma(&self, ip: IpAddr) -> bool {
        self.karma
            .lock()
            .is_ok_and(|mut karma| karma.remove(&ip.to_string()))
    }

    pub fn dnsbl_zones(&self) -> &[String] {
        &self.dnsbl_zones
    }

    pub fn record(&self, ip: IpAddr, delta: i64) {
        if let Ok(mut karma) = self.karma.lock() {
            let _ = karma.record(&ip.to_string(), delta, crate::util::unix_now());
        }
    }

    /// Write the karma table to `path` (one `ip score updated` line each),
    /// replacing the file atomically.
    pub fn save_karma(&self, path: &std::path::Path) -> std::io::Result<()> {
        let entries = self.karma.lock().map(|k| k.entries()).unwrap_or_default();
        let text: String = entries
            .iter()
            .map(|(ip, score, updated)| format!("{ip} {score} {updated}\n"))
            .collect();
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(tmp, path)
    }

    /// Load a table written by [`Self::save_karma`]; a missing file is empty.
    /// Returns how many lines were read.
    pub fn load_karma(&self, path: &std::path::Path) -> std::io::Result<usize> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        };
        let entries: Vec<(String, i64, u64)> = text
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let ip = fields.next()?.parse::<IpAddr>().ok()?.to_string();
                let score = fields.next()?.parse().ok()?;
                let updated = fields.next()?.parse().ok()?;
                Some((ip, score, updated))
            })
            .collect();
        let count = entries.len();
        if let Ok(mut karma) = self.karma.lock() {
            karma.restore(entries, crate::util::unix_now());
        }
        Ok(count)
    }

    /// Save the karma table every five minutes and once more at shutdown.
    pub async fn persist_karma_loop(
        self: Arc<Self>,
        path: std::path::PathBuf,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        crate::reputation_store::persist_loop("karma", stop, || self.save_karma(&path)).await
    }

    /// Evaluate HELO, DNSBL and FCrDNS for one connection (async DNS). On
    /// acceptance, returns the forward-confirmed reverse DNS name, if any.
    pub async fn evaluate(&self, ip: IpAddr, helo: &str) -> Result<Option<String>, Failure> {
        let dnsbl = if self.dnsbl_zones.is_empty() {
            Vec::new()
        } else {
            crate::ops_checks::check_dnsbl(
                ip,
                &self.dnsbl_zones,
                DNS_TIMEOUT,
                self.resolver.as_deref(),
            )
            .await
        };
        let fcrdns = match &self.resolver {
            Some(resolver) => {
                let resolver = resolver.clone();
                let handle = tokio::runtime::Handle::current();
                tokio::task::spawn_blocking(move || {
                    let mut adapter = Adapter { resolver, handle };
                    check_fcrdns(ip, &mut adapter, FcrdnsLimits::default()).ok()
                })
                .await
                .ok()
                .flatten()
            }
            None => None,
        };
        let helo: HeloVerdict = assess_helo(helo, ip);
        let hostname = match &fcrdns {
            Some(crate::smtp_checks::FcrdnsVerdict::Confirmed(name)) => {
                Some(name.trim_end_matches('.').to_owned())
            }
            _ => None,
        };
        let observations = Observations {
            dnsbl: &dnsbl,
            helo: Some(helo),
            fcrdns,
        };
        let outcome = decide(&observations, &self.policy);
        let flags = outcome
            .findings
            .iter()
            .filter(|f| f.action == Action::Flag)
            .count() as i64;
        if flags > 0 {
            self.record(ip, KARMA_FLAG * flags);
        }
        match outcome.action {
            Action::Reject => {
                self.record(ip, KARMA_REJECTED);
                let listed: Vec<&str> = dnsbl
                    .iter()
                    .filter(|(_, r)| *r == crate::ops_checks::DnsblResult::Listed)
                    .map(|(zone, _)| zone.as_str())
                    .collect();
                Err(Failure::new(
                    554,
                    "5.7.1",
                    format!("Rejected: client address listed at {}", listed.join(", ")),
                ))
            }
            Action::Defer => Err(Failure::temporary("4.7.1", "Try again later")),
            Action::Flag | Action::Ignore => Ok(hostname),
        }
    }
}

/// Blocking PTR/forward lookups for FCrDNS over the async resolver.
struct Adapter {
    resolver: Arc<dyn crate::dns::DnsResolver>,
    handle: tokio::runtime::Handle,
}

impl SyncResolver for Adapter {
    fn reverse(&mut self, address: IpAddr) -> Result<Vec<String>, ResolveFailure> {
        let suffix = if address.is_ipv4() {
            "in-addr.arpa"
        } else {
            "ip6.arpa"
        };
        let name = format!("{}.{suffix}", crate::ops_checks::reverse_name(address));
        let records = self.lookup(&name, crate::dns::RecordType::Ptr)?;
        Ok(records
            .into_iter()
            .filter_map(|r| match r {
                crate::dns::Record::Ptr(name) => Some(name),
                _ => None,
            })
            .collect())
    }

    fn forward(&mut self, name: &str) -> Result<Vec<IpAddr>, ResolveFailure> {
        let mut addresses = Vec::new();
        for record_type in [crate::dns::RecordType::A, crate::dns::RecordType::Aaaa] {
            match self.lookup(name, record_type) {
                Ok(records) => addresses.extend(records.into_iter().filter_map(|r| match r {
                    crate::dns::Record::A(ip) => Some(IpAddr::V4(ip)),
                    crate::dns::Record::Aaaa(ip) => Some(IpAddr::V6(ip)),
                    _ => None,
                })),
                Err(ResolveFailure::NotFound) => {}
                Err(failure) => return Err(failure),
            }
        }
        if addresses.is_empty() {
            return Err(ResolveFailure::NotFound);
        }
        Ok(addresses)
    }
}

impl Adapter {
    fn lookup(
        &self,
        name: &str,
        record_type: crate::dns::RecordType,
    ) -> Result<Vec<crate::dns::Record>, ResolveFailure> {
        let resolver = self.resolver.clone();
        let result = self.handle.block_on(async move {
            tokio::time::timeout(DNS_TIMEOUT, resolver.lookup(name, record_type)).await
        });
        match result {
            Ok(Ok(records)) => Ok(records),
            Ok(Err(crate::dns::DnsError::NxDomain | crate::dns::DnsError::NoData)) => {
                Err(ResolveFailure::NotFound)
            }
            _ => Err(ResolveFailure::Failed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn karma_survives_a_restart_through_the_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("karma.state");
        let ip: IpAddr = "192.0.2.20".parse().unwrap();
        let before = ConnectionChecks::new(Duration::ZERO, Vec::new(), None, -3).unwrap();
        before.record(ip, -5);
        assert!(before.connect(ip).is_some());
        before.save_karma(&path).unwrap();

        let after = ConnectionChecks::new(Duration::ZERO, Vec::new(), None, -3).unwrap();
        assert!(after.connect(ip).is_none());
        assert_eq!(after.load_karma(&path).unwrap(), 1);
        assert!(after.connect(ip).is_some(), "the deferral must survive");

        // Garbage lines are skipped; a missing file is an empty table.
        std::fs::write(&path, "not-an-ip 1 2\n192.0.2.21 x 3\n").unwrap();
        assert_eq!(after.load_karma(&path).unwrap(), 0);
        assert_eq!(after.load_karma(&dir.path().join("absent")).unwrap(), 0);
    }

    #[tokio::test]
    async fn bad_helo_lowers_karma_until_the_ip_is_deferred() {
        let checks = ConnectionChecks::new(Duration::ZERO, Vec::new(), None, -3).unwrap();
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        assert!(checks.connect(ip).is_none());
        // A literal that is not the peer is only a flag (karma -1 each).
        for _ in 0..3 {
            assert!(checks.evaluate(ip, "[198.51.100.1]").await.is_ok());
        }
        let deferred = checks.connect(ip).unwrap();
        assert_eq!(deferred.code, 421);
        // A good HELO from another IP is untouched.
        let other: IpAddr = "192.0.2.11".parse().unwrap();
        assert!(checks.evaluate(other, "mail.example.org").await.is_ok());
        assert!(checks.connect(other).is_none());
        checks.record(other, KARMA_ACCEPTED);
        // An admin clears the deferred address; it may connect again.
        let worst = &checks.karma_entries(10)[0];
        assert!(worst.0 == ip.to_string() && worst.1 <= -3, "{worst:?}");
        assert!(checks.clear_karma(ip));
        assert!(!checks.clear_karma(ip));
        assert!(checks.connect(ip).is_none());
        let left = checks.karma_entries(10);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].0, other.to_string());
        // A stricter threshold applies at once.
        checks.set_defer_at(i64::MAX);
        assert!(checks.connect(other).is_some());
    }

    #[test]
    fn configuration_is_validated() {
        let none = |_: &str| None;
        assert_eq!(
            ConnectionChecks::from_lookup(none).unwrap().early_talker(),
            Duration::from_secs(1)
        );
        assert!(
            ConnectionChecks::from_lookup(|k| (k == "MX_EARLY_TALKER_MS").then(|| "99999".into()))
                .is_err()
        );
        assert!(
            ConnectionChecks::from_lookup(|k| (k == "MX_DNSBL_ZONES").then(|| "bad zone".into()))
                .is_err()
        );
        let zones = ConnectionChecks::from_lookup(|k| {
            (k == "MX_DNSBL_ZONES").then(|| "zen.example.org, bl.example.net".into())
        })
        .unwrap();
        assert_eq!(zones.dnsbl_zones, ["zen.example.org", "bl.example.net"]);
    }
}
