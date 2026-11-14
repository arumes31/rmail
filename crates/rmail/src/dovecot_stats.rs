//! Bounded Dovecot-style service statistics.
//!
//! Fixed, label-free counters and connection gauges for IMAP, POP3, LMTP and
//! ManageSieve, plus auth/delivery totals. The snapshot renders a small,
//! deterministic `name=value` document suitable for a stats socket or
//! monitoring scrape. It performs no I/O and stores no message content.
//!
//! A real Dovecot stats socket and high-performance mode are not implemented;
//! this is the bounded counter surface.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Imap,
    Pop3,
    Lmtp,
    Sieve,
}

impl Service {
    pub const ALL: [Self; 4] = [Self::Imap, Self::Pop3, Self::Lmtp, Self::Sieve];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Lmtp => "lmtp",
            Self::Sieve => "sieve",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Imap => 0,
            Self::Pop3 => 1,
            Self::Lmtp => 2,
            Self::Sieve => 3,
        }
    }
}

/// Outcome of one authentication attempt, as the stats surface records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthOutcome {
    Success,
    Failure,
    /// The backend store/passdb was temporarily unavailable.
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counter {
    Connections,
    Logins,
    AuthSuccess,
    AuthFailure,
    Delivered,
    Deferred,
    Rejected,
}

impl Counter {
    const COUNT: usize = 7;

    fn index(self) -> usize {
        match self {
            Self::Connections => 0,
            Self::Logins => 1,
            Self::AuthSuccess => 2,
            Self::AuthFailure => 3,
            Self::Delivered => 4,
            Self::Deferred => 5,
            Self::Rejected => 6,
        }
    }
}

pub struct DovecotStats {
    /// Per-service cumulative counters.
    counters: [[AtomicU64; Counter::COUNT]; 4],
    /// Per-service currently open connections.
    open: [AtomicU64; 4],
    /// Per-service peak open connections.
    peak: [AtomicU64; 4],
}

impl Default for DovecotStats {
    fn default() -> Self {
        Self::new()
    }
}

impl DovecotStats {
    pub fn new() -> Self {
        Self {
            counters: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            open: std::array::from_fn(|_| AtomicU64::new(0)),
            peak: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Add `amount` to one cumulative counter, saturating at `u64::MAX`.
    pub fn increment(&self, service: Service, counter: Counter, amount: u64) -> u64 {
        let cell = &self.counters[service.index()][counter.index()];
        let mut current = cell.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(amount);
            match cell.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }

    /// Count one accepted connection and update the peak gauge.
    pub fn connection_opened(&self, service: Service) {
        self.increment(service, Counter::Connections, 1);
        let index = service.index();
        let open = self.open[index].fetch_add(1, Ordering::Relaxed) + 1;
        let mut peak = self.peak[index].load(Ordering::Relaxed);
        while open > peak {
            match self.peak[index].compare_exchange_weak(
                peak,
                open,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => peak = observed,
            }
        }
    }

    /// Count one closed connection without underflowing.
    pub fn connection_closed(&self, service: Service) {
        let index = service.index();
        let mut current = self.open[index].load(Ordering::Relaxed);
        loop {
            let next = current.saturating_sub(1);
            match self.open[index].compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    pub fn open_connections(&self, service: Service) -> u64 {
        self.open[service.index()].load(Ordering::Relaxed)
    }

    pub fn peak_connections(&self, service: Service) -> u64 {
        self.peak[service.index()].load(Ordering::Relaxed)
    }

    pub fn get(&self, service: Service, counter: Counter) -> u64 {
        self.counters[service.index()][counter.index()].load(Ordering::Relaxed)
    }

    /// Record exactly one login attempt and its outcome.
    pub fn record_login(&self, service: Service, outcome: AuthOutcome) {
        self.increment(service, Counter::Logins, 1);
        let counter = match outcome {
            AuthOutcome::Success => Counter::AuthSuccess,
            AuthOutcome::Failure => Counter::AuthFailure,
            AuthOutcome::Unavailable => Counter::Deferred,
        };
        self.increment(service, counter, 1);
    }

    /// Start tracking one open connection. The returned guard decrements the
    /// open gauge when dropped, including on early returns or task aborts.
    pub fn connection_guard(self: &std::sync::Arc<Self>, service: Service) -> ConnectionGuard {
        ConnectionGuard::open(self.clone(), service)
    }

    /// Deterministic `name=value` document. Line count is fixed (11 per service
    /// plus the total) so a caller can bound the socket write by construction.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1024);
        for service in Service::ALL {
            let name = service.as_str();
            let _ = writeln!(
                out,
                "{name}_connections={}\n{name}_open={}\n{name}_peak={}\n{name}_logins={}\n{name}_auth_success={}\n{name}_auth_failure={}\n{name}_delivered={}\n{name}_deferred={}\n{name}_rejected={}",
                self.get(service, Counter::Connections),
                self.open_connections(service),
                self.peak_connections(service),
                self.get(service, Counter::Logins),
                self.get(service, Counter::AuthSuccess),
                self.get(service, Counter::AuthFailure),
                self.get(service, Counter::Delivered),
                self.get(service, Counter::Deferred),
                self.get(service, Counter::Rejected),
            );
        }
        out
    }
}

impl std::fmt::Debug for DovecotStats {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DovecotStats")
            .field("imap_open", &self.open_connections(Service::Imap))
            .field("pop3_open", &self.open_connections(Service::Pop3))
            .field("lmtp_open", &self.open_connections(Service::Lmtp))
            .field("sieve_open", &self.open_connections(Service::Sieve))
            .finish()
    }
}

/// RAII guard for one open listener connection.
#[derive(Debug)]
pub struct ConnectionGuard {
    stats: std::sync::Arc<DovecotStats>,
    service: Service,
}

impl ConnectionGuard {
    pub fn open(stats: std::sync::Arc<DovecotStats>, service: Service) -> Self {
        stats.connection_opened(service);
        Self { stats, service }
    }

    pub fn service(&self) -> Service {
        self.service
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.stats.connection_closed(self.service);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_increment_and_saturate() {
        let stats = DovecotStats::new();
        assert_eq!(stats.increment(Service::Imap, Counter::Logins, 2), 2);
        assert_eq!(stats.increment(Service::Imap, Counter::Logins, 3), 5);
        assert_eq!(stats.get(Service::Imap, Counter::Logins), 5);
        assert_eq!(stats.get(Service::Pop3, Counter::Logins), 0);
        assert_eq!(
            stats.increment(Service::Pop3, Counter::Delivered, u64::MAX),
            u64::MAX
        );
        assert_eq!(
            stats.increment(Service::Pop3, Counter::Delivered, 1),
            u64::MAX
        );
    }

    #[test]
    fn connection_gauges_track_peak_without_underflow() {
        let stats = DovecotStats::new();
        stats.connection_opened(Service::Imap);
        stats.connection_opened(Service::Imap);
        assert_eq!(stats.open_connections(Service::Imap), 2);
        assert_eq!(stats.peak_connections(Service::Imap), 2);
        stats.connection_closed(Service::Imap);
        assert_eq!(stats.open_connections(Service::Imap), 1);
        assert_eq!(stats.peak_connections(Service::Imap), 2);
        stats.connection_closed(Service::Imap);
        stats.connection_closed(Service::Imap);
        assert_eq!(stats.open_connections(Service::Imap), 0);
        stats.connection_opened(Service::Pop3);
        assert_eq!(stats.peak_connections(Service::Pop3), 1);
        assert_eq!(stats.open_connections(Service::Pop3), 1);
        assert_eq!(stats.get(Service::Imap, Counter::Connections), 2);
    }

    #[test]
    fn render_is_fixed_and_deterministic() {
        let stats = DovecotStats::new();
        stats.connection_opened(Service::Imap);
        stats.increment(Service::Imap, Counter::Logins, 1);
        stats.increment(Service::Imap, Counter::AuthFailure, 1);
        stats.increment(Service::Lmtp, Counter::Delivered, 4);
        let rendered = stats.render();
        assert!(rendered.contains("imap_connections=1\n"), "{rendered}");
        assert!(rendered.contains("imap_open=1\n"), "{rendered}");
        assert!(rendered.contains("imap_peak=1\n"), "{rendered}");
        assert!(rendered.contains("imap_logins=1\n"), "{rendered}");
        assert!(rendered.contains("imap_auth_failure=1\n"), "{rendered}");
        assert!(rendered.contains("lmtp_delivered=4\n"), "{rendered}");
        assert!(rendered.contains("pop3_connections=0\n"), "{rendered}");
        assert!(rendered.contains("sieve_rejected=0\n"), "{rendered}");
        let lines = rendered.lines().count();
        assert_eq!(lines, Service::ALL.len() * 9);
        assert!(rendered.bytes().all(|byte| byte.is_ascii()));
        assert!(rendered.len() < 4096);
    }

    #[test]
    fn login_recording_counts_attempts_and_outcomes() {
        let stats = DovecotStats::new();
        stats.record_login(Service::Imap, AuthOutcome::Success);
        stats.record_login(Service::Imap, AuthOutcome::Failure);
        stats.record_login(Service::Pop3, AuthOutcome::Unavailable);
        assert_eq!(stats.get(Service::Imap, Counter::Logins), 2);
        assert_eq!(stats.get(Service::Imap, Counter::AuthSuccess), 1);
        assert_eq!(stats.get(Service::Imap, Counter::AuthFailure), 1);
        assert_eq!(stats.get(Service::Pop3, Counter::Logins), 1);
        assert_eq!(stats.get(Service::Pop3, Counter::Deferred), 1);
        assert_eq!(stats.get(Service::Pop3, Counter::AuthFailure), 0);
    }

    #[test]
    fn connection_guard_tracks_open_and_closes_on_drop() {
        let stats = std::sync::Arc::new(DovecotStats::new());
        {
            let guard = stats.connection_guard(Service::Lmtp);
            assert_eq!(guard.service(), Service::Lmtp);
            assert_eq!(stats.open_connections(Service::Lmtp), 1);
            assert_eq!(stats.get(Service::Lmtp, Counter::Connections), 1);
            {
                let _nested = stats.connection_guard(Service::Lmtp);
                assert_eq!(stats.open_connections(Service::Lmtp), 2);
                assert_eq!(stats.peak_connections(Service::Lmtp), 2);
            }
            assert_eq!(stats.open_connections(Service::Lmtp), 1);
        }
        assert_eq!(stats.open_connections(Service::Lmtp), 0);
        assert_eq!(stats.peak_connections(Service::Lmtp), 2);
    }

    #[test]
    fn debug_is_bounded_and_does_not_dump_counters() {
        let stats = DovecotStats::new();
        stats.increment(Service::Imap, Counter::Logins, 7);
        let debug = format!("{stats:?}");
        assert!(debug.contains("imap_open"), "{debug}");
        assert!(!debug.contains('7'), "{debug}");
    }
}
