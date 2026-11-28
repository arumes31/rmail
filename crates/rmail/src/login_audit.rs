//! Bounded post-login audit log for IMAP and POP3.
//!
//! Records one line per login decision (success, failure, unavailable) and fixed
//! counters per protocol. Usernames are sanitized and truncated, peer addresses
//! are rendered from the socket, and passwords never enter this module.
//!
//! The listener owns one shared [`LoginAuditor`]; the ring is bounded so a
//! hostile login rate cannot grow memory without limit.
//!
//! Instances sharing one database also count failures and keep bans in
//! PostgreSQL ([`LoginAuditor::share`], `rmail.login_bans`); each instance
//! mirrors the shared bans ([`LoginAuditor::sync_loop`]).

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Mutex;

pub const MAX_RECORDS: usize = 1_024;
/// Failed logins from one address within `BLOCK_WINDOW_SECS` that block it
/// for `BLOCK_SECS` (fail2ban-like; loopback is never blocked).
pub const BLOCK_AFTER: u32 = 10;
pub const BLOCK_WINDOW_SECS: u64 = 600;
pub const BLOCK_SECS: u64 = 3_600;
const MAX_TRACKED: usize = 10_000;
pub const MAX_USERNAME_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginService {
    Imap,
    Pop3,
    Sieve,
}

impl LoginService {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Sieve => "sieve",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginOutcome {
    Success,
    Failure,
    Unavailable,
}

impl LoginOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoginCounters {
    pub imap_success: u64,
    pub imap_failure: u64,
    pub imap_unavailable: u64,
    pub pop3_success: u64,
    pub pop3_failure: u64,
    pub pop3_unavailable: u64,
    pub sieve_success: u64,
    pub sieve_failure: u64,
    pub sieve_unavailable: u64,
}

impl LoginCounters {
    fn increment(&mut self, service: LoginService, outcome: LoginOutcome) {
        let slot = match (service, outcome) {
            (LoginService::Imap, LoginOutcome::Success) => &mut self.imap_success,
            (LoginService::Imap, LoginOutcome::Failure) => &mut self.imap_failure,
            (LoginService::Imap, LoginOutcome::Unavailable) => &mut self.imap_unavailable,
            (LoginService::Pop3, LoginOutcome::Success) => &mut self.pop3_success,
            (LoginService::Pop3, LoginOutcome::Failure) => &mut self.pop3_failure,
            (LoginService::Pop3, LoginOutcome::Unavailable) => &mut self.pop3_unavailable,
            (LoginService::Sieve, LoginOutcome::Success) => &mut self.sieve_success,
            (LoginService::Sieve, LoginOutcome::Failure) => &mut self.sieve_failure,
            (LoginService::Sieve, LoginOutcome::Unavailable) => &mut self.sieve_unavailable,
        };
        *slot = slot.saturating_add(1);
    }
}

#[derive(Debug)]
pub struct LoginAuditor {
    records: Mutex<VecDeque<String>>,
    counters: Mutex<LoginCounters>,
    /// (hour, successes, failures) per hour of the last day, apart from the
    /// bounded record ring so busy servers are not undercounted.
    hourly: Mutex<[(u64, u64, u64); 24]>,
    capacity: usize,
    /// Address -> (failures, first failure of the window).
    failures: Mutex<std::collections::HashMap<IpAddr, (u32, u64)>>,
    /// Address -> blocked until (Unix seconds).
    blocked: std::sync::Arc<Mutex<std::collections::HashMap<IpAddr, u64>>>,
    /// Bans from this instance's own counts, kept apart from `blocked`
    /// (replaced by each pull of the shared bans), so a pull that missed a
    /// ban the database never recorded does not lift it.
    local_blocked: Mutex<std::collections::HashMap<IpAddr, u64>>,
    shared: std::sync::OnceLock<(sqlx::PgPool, tokio::runtime::Handle)>,
    /// (failures, window seconds, block seconds); defaults `BLOCK_*`, set by
    /// the admin lockout settings.
    limits: Mutex<(u32, u64, u64)>,
}

impl Default for LoginAuditor {
    fn default() -> Self {
        Self::new(MAX_RECORDS)
    }
}

impl LoginAuditor {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, 65_536);
        Self {
            records: Mutex::new(VecDeque::with_capacity(capacity.min(MAX_RECORDS))),
            counters: Mutex::new(LoginCounters::default()),
            hourly: Mutex::new([(0, 0, 0); 24]),
            capacity,
            failures: Mutex::default(),
            blocked: std::sync::Arc::default(),
            local_blocked: Mutex::default(),
            shared: std::sync::OnceLock::new(),
            limits: Mutex::new((BLOCK_AFTER, BLOCK_WINDOW_SECS, BLOCK_SECS)),
        }
    }

    fn track(&self, outcome: LoginOutcome, peer: IpAddr, now: u64) {
        if peer.is_loopback() {
            return;
        }
        let Ok(mut failures) = self.failures.lock() else {
            return;
        };
        match outcome {
            LoginOutcome::Success => {
                failures.remove(&peer);
            }
            LoginOutcome::Unavailable => {}
            LoginOutcome::Failure => {
                let (block_after, window, block_secs) = self.limits();
                self.count_shared(peer, (block_after, window, block_secs));
                if failures.len() >= MAX_TRACKED {
                    failures.retain(|_, (_, start)| now.saturating_sub(*start) < window);
                    if failures.len() >= MAX_TRACKED {
                        failures.clear();
                    }
                }
                let entry = failures.entry(peer).or_insert((0, now));
                if now.saturating_sub(entry.1) >= window {
                    *entry = (0, now);
                }
                entry.0 += 1;
                if entry.0 >= block_after {
                    failures.remove(&peer);
                    if let Ok(mut blocked) = self.local_blocked.lock() {
                        if blocked.len() >= MAX_TRACKED {
                            blocked.retain(|_, until| *until > now);
                        }
                        if blocked.len() < MAX_TRACKED {
                            blocked.insert(peer, now + block_secs);
                        }
                    }
                }
            }
        }
    }

    /// Also count failures and keep bans in the database, so a ban holds on
    /// every instance. Call from within the Tokio runtime.
    pub fn share(&self, pool: sqlx::PgPool) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let _ = self.shared.set((pool, runtime));
        }
    }

    /// One failure from `peer` in the shared counter (off the login path);
    /// a ban it reports applies here at once.
    fn count_shared(&self, peer: IpAddr, (after, window, block): (u32, u64, u64)) {
        let Some((pool, runtime)) = self.shared.get() else {
            return;
        };
        let (pool, blocked) = (pool.clone(), self.blocked.clone());
        let clamp = |n: u64| i32::try_from(n).unwrap_or(i32::MAX);
        runtime.spawn(async move {
            let until = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                sqlx::query_scalar::<_, Option<i64>>(
                    "SELECT rmail.login_ban_failure($1::inet,$2,$3,$4)",
                )
                .bind(peer.to_string())
                .bind(clamp(u64::from(after)))
                .bind(clamp(window))
                .bind(clamp(block))
                .fetch_one(&pool),
            )
            .await;
            if let Ok(Ok(Some(until))) = until
                && let Ok(mut blocked) = blocked.lock()
                && (blocked.len() < MAX_TRACKED || blocked.contains_key(&peer))
            {
                blocked.insert(peer, u64::try_from(until).unwrap_or(0));
            }
        });
    }

    /// Mirror the shared bans every few seconds until `stop` (no-op unless
    /// [`Self::share`]d). The database is the record: a ban lifted on another
    /// instance ends here at the next pull.
    pub async fn sync_loop(
        self: std::sync::Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) {
        let Some((pool, _)) = self.shared.get() else {
            return;
        };
        loop {
            let rows = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                sqlx::query_as::<_, (String, i64)>("SELECT * FROM rmail.login_bans_active()")
                    .fetch_all(pool),
            )
            .await;
            if let Ok(Ok(rows)) = rows
                && let Ok(mut blocked) = self.blocked.lock()
            {
                *blocked = rows
                    .into_iter()
                    .filter_map(|(peer, until)| {
                        Some((peer.parse().ok()?, u64::try_from(until).ok()?))
                    })
                    .collect();
                // A local ban the database now holds is its record from here
                // on, so a lift on another instance ends it at the next pull.
                if let Ok(mut local) = self.local_blocked.lock() {
                    local.retain(|peer, _| !blocked.contains_key(peer));
                }
            }
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
        }
    }

    /// [`Self::unblock`] here and in the shared bans; `Err` when the shared
    /// bans cannot be reached (the ban would come back with the next pull).
    pub(crate) async fn unblock_everywhere(&self, peer: IpAddr) -> Result<bool, ()> {
        let local = self.unblock(peer);
        let Some((pool, _)) = self.shared.get() else {
            return Ok(local);
        };
        let shared = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            sqlx::query_scalar::<_, bool>("SELECT rmail.login_ban_lift($1::inet)")
                .bind(peer.to_string())
                .fetch_one(pool),
        )
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
        Ok(local || shared)
    }

    /// The blocking limits in force: (failures, window seconds, block seconds).
    pub fn limits(&self) -> (u32, u64, u64) {
        self.limits.lock().map(|limits| *limits).unwrap_or((
            BLOCK_AFTER,
            BLOCK_WINDOW_SECS,
            BLOCK_SECS,
        ))
    }

    /// Change the blocking limits (admin lockout settings); zeros are ignored.
    pub fn set_limits(&self, failures: u32, window_secs: u64, block_secs: u64) {
        if failures == 0 || window_secs == 0 || block_secs == 0 {
            return;
        }
        if let Ok(mut limits) = self.limits.lock() {
            *limits = (failures, window_secs, block_secs);
        }
    }

    /// Whether connections from `peer` are refused right now.
    pub fn is_blocked(&self, peer: IpAddr) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.is_blocked_at(peer, now)
    }

    fn is_blocked_at(&self, peer: IpAddr, now: u64) -> bool {
        [&*self.blocked, &self.local_blocked].iter().any(|map| {
            map.lock()
                .is_ok_and(|blocked| blocked.get(&peer).is_some_and(|until| *until > now))
        })
    }

    /// Blocked addresses with their end time, soonest first.
    pub fn blocked(&self) -> Vec<(IpAddr, u64)> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut merged = std::collections::HashMap::new();
        for map in [&*self.blocked, &self.local_blocked] {
            if let Ok(blocked) = map.lock() {
                for (ip, until) in blocked.iter().filter(|(_, u)| **u > now) {
                    let end = merged.entry(*ip).or_insert(*until);
                    *end = (*end).max(*until);
                }
            }
        }
        let mut list: Vec<(IpAddr, u64)> = merged.into_iter().collect();
        list.sort_by_key(|(_, until)| *until);
        list
    }

    /// Lift a block; true when the address was blocked.
    pub fn unblock(&self, peer: IpAddr) -> bool {
        let lift = |map: &Mutex<std::collections::HashMap<IpAddr, u64>>| {
            map.lock()
                .is_ok_and(|mut blocked| blocked.remove(&peer).is_some())
        };
        // Both, without short-circuiting.
        lift(&self.blocked) | lift(&self.local_blocked)
    }

    /// Record one decision and return the rendered line (also retained).
    /// The result is always a single printable line.
    pub fn record(
        &self,
        service: LoginService,
        outcome: LoginOutcome,
        username: &str,
        peer: IpAddr,
        tls: bool,
        now_unix: u64,
    ) -> String {
        let login = username;
        let username = sanitize_username(username);
        let mut line = String::with_capacity(160);
        let _ = write!(
            line,
            "{} login {} user={} peer={} tls={} at={}",
            service.as_str(),
            outcome.as_str(),
            username,
            peer,
            if tls { "yes" } else { "no" },
            now_unix
        );
        if let Ok(mut counters) = self.counters.lock() {
            counters.increment(service, outcome);
        }
        if outcome != LoginOutcome::Unavailable
            && let Ok(mut hourly) = self.hourly.lock()
        {
            let hour = now_unix / 3600;
            let slot = &mut hourly[(hour % 24) as usize];
            if slot.0 != hour {
                *slot = (hour, 0, 0);
            }
            if outcome == LoginOutcome::Success {
                slot.1 = slot.1.saturating_add(1);
            } else {
                slot.2 = slot.2.saturating_add(1);
            }
        }
        self.track(outcome, peer, now_unix);
        if outcome == LoginOutcome::Success {
            // The full login, not the shortened copy kept for the log line.
            crate::last_seen::touch(login, service.as_str());
        }
        if let Ok(mut records) = self.records.lock() {
            if records.len() == self.capacity {
                records.pop_front();
            }
            records.push_back(line.clone());
        }
        line
    }

    pub fn counters(&self) -> LoginCounters {
        self.counters.lock().map(|value| *value).unwrap_or_default()
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.records
            .lock()
            .map(|records| records.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Successful and failed sign-ins in the 24 hourly buckets ending with
    /// the hour of `now_unix`.
    pub fn outcomes_last_day(&self, now_unix: u64) -> (u64, u64) {
        let hour = now_unix / 3600;
        self.hourly
            .lock()
            .map(|hourly| {
                hourly
                    .iter()
                    .filter(|slot| slot.0 + 24 > hour && slot.0 <= hour)
                    .fold((0, 0), |sum, slot| (sum.0 + slot.1, sum.1 + slot.2))
            })
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.records
            .lock()
            .map(|records| records.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn sanitize_username(username: &str) -> String {
    let mut out = String::with_capacity(username.len().min(MAX_USERNAME_BYTES));
    for character in username.chars() {
        let character = if character.is_control() || character == ' ' {
            '_'
        } else {
            character
        };
        if out.len() + character.len_utf8() > MAX_USERNAME_BYTES {
            break;
        }
        out.push(character);
    }
    if out.is_empty() { "-".to_owned() } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> IpAddr {
        "203.0.113.7".parse().unwrap()
    }

    #[test]
    fn last_activity_keeps_the_full_login_beyond_the_log_cut() {
        let address = format!("{}@long.example.test", "l".repeat(150));
        assert!(address.len() > MAX_USERNAME_BYTES);
        let line = LoginAuditor::new(4).record(
            LoginService::Imap,
            LoginOutcome::Success,
            &address,
            peer(),
            true,
            1,
        );
        assert!(!line.contains("@long.example.test"), "the log line is cut");
        assert_eq!(
            crate::last_seen::pending()
                .get(&address)
                .map(|(_, via)| *via),
            Some("imap")
        );
    }

    #[test]
    fn last_day_counts_outlive_the_record_ring() {
        // A ring of one record: the hourly counters still see everything.
        let auditor = LoginAuditor::new(1);
        let day = 86_400 * 100;
        for (outcome, at) in [
            (LoginOutcome::Success, day - 3600),
            (LoginOutcome::Success, day + 10),
            (LoginOutcome::Success, day + 20),
            (LoginOutcome::Failure, day + 30),
            (LoginOutcome::Unavailable, day + 40),
        ] {
            auditor.record(LoginService::Imap, outcome, "a", peer(), true, at);
        }
        assert_eq!(auditor.len(), 1);
        assert_eq!(auditor.outcomes_last_day(day + 50), (3, 1));
        // A day later the old hours have dropped out, even unrewritten.
        assert_eq!(auditor.outcomes_last_day(day + 23 * 3600), (2, 1));
        assert_eq!(auditor.outcomes_last_day(day + 24 * 3600), (0, 0));
    }

    #[test]
    fn records_one_printable_line_and_counts_per_protocol() {
        let auditor = LoginAuditor::default();
        let line = auditor.record(
            LoginService::Imap,
            LoginOutcome::Success,
            "alice",
            peer(),
            true,
            1_700_000_000,
        );
        assert_eq!(
            line,
            "imap login success user=alice peer=203.0.113.7 tls=yes at=1700000000"
        );
        auditor.record(
            LoginService::Imap,
            LoginOutcome::Failure,
            "alice",
            peer(),
            false,
            1,
        );
        auditor.record(
            LoginService::Pop3,
            LoginOutcome::Unavailable,
            "bob",
            peer(),
            true,
            2,
        );
        let counters = auditor.counters();
        assert_eq!(counters.imap_success, 1);
        assert_eq!(counters.imap_failure, 1);
        assert_eq!(counters.pop3_unavailable, 1);
        assert_eq!(counters.pop3_success, 0);
        assert_eq!(auditor.snapshot().len(), 3);
        assert!(auditor.snapshot().iter().all(|line| !line.contains('\n')));
    }

    #[test]
    fn usernames_are_sanitized_and_truncated() {
        let auditor = LoginAuditor::default();
        let line = auditor.record(
            LoginService::Pop3,
            LoginOutcome::Failure,
            "bad\r\nuser name",
            peer(),
            false,
            0,
        );
        assert!(
            line.starts_with("pop3 login failure user=bad__user_name "),
            "{line}"
        );
        assert!(!line.contains('\n') && !line.contains('\r'));
        let long = auditor.record(
            LoginService::Imap,
            LoginOutcome::Failure,
            &"x".repeat(MAX_USERNAME_BYTES + 50),
            peer(),
            false,
            0,
        );
        let user = long
            .split("user=")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap();
        assert!(user.len() <= MAX_USERNAME_BYTES);
        let empty = auditor.record(
            LoginService::Imap,
            LoginOutcome::Failure,
            "",
            peer(),
            false,
            0,
        );
        assert!(empty.contains("user=- "), "{empty}");
    }

    #[test]
    fn ring_is_bounded_and_keeps_the_newest_records() {
        let auditor = LoginAuditor::new(3);
        for index in 0..5 {
            auditor.record(
                LoginService::Imap,
                LoginOutcome::Success,
                &format!("u{index}"),
                peer(),
                true,
                index,
            );
        }
        let snapshot = auditor.snapshot();
        assert_eq!(snapshot.len(), 3);
        assert!(snapshot[0].contains("user=u2 "), "{snapshot:?}");
        assert!(snapshot[2].contains("user=u4 "), "{snapshot:?}");
        assert_eq!(auditor.counters().imap_success, 5);
    }

    #[test]
    fn sieve_and_all_outcomes_are_counted() {
        let auditor = LoginAuditor::new(1);
        for outcome in [
            LoginOutcome::Success,
            LoginOutcome::Failure,
            LoginOutcome::Unavailable,
        ] {
            auditor.record(LoginService::Sieve, outcome, "x", peer(), true, 0);
        }
        let counters = auditor.counters();
        assert_eq!(counters.sieve_success, 1);
        assert_eq!(counters.sieve_failure, 1);
        assert_eq!(counters.sieve_unavailable, 1);
        assert_eq!(auditor.len(), 1);
        assert!(!auditor.is_empty());
    }
}

/// `GET /api/v1/admin/logins`: the retained login decisions, newest first,
/// for the admin center's sign-in log (memory only; cleared on restart).
pub fn admin_router(
    auditor: std::sync::Arc<LoginAuditor>,
    authorizer: std::sync::Arc<dyn crate::admin_auth::AdminAuthorizer + Send + Sync>,
) -> axum::Router {
    use axum::response::IntoResponse;
    let blocked_auditor = auditor.clone();
    let blocked_authorizer = authorizer.clone();
    let blocked = axum::routing::get({
        let auditor = blocked_auditor.clone();
        let authorizer = blocked_authorizer.clone();
        move |headers: axum::http::HeaderMap| async move {
            if !authorizer.authorize(&headers) {
                return unauthorized();
            }
            let list: Vec<serde_json::Value> = auditor
                .blocked()
                .into_iter()
                .map(|(ip, until)| serde_json::json!({ "ip": ip.to_string(), "until": until }))
                .collect();
            axum::Json(serde_json::json!({ "blocked": list })).into_response()
        }
    })
    .delete(
        move |headers: axum::http::HeaderMap,
              client: Option<axum::Extension<crate::http_guard::ClientAddr>>,
              axum::extract::Query(query): axum::extract::Query<
            std::collections::HashMap<String, String>,
        >| async move {
            if !blocked_authorizer.authorize(&headers) {
                return unauthorized();
            }
            let Some(ip) = query.get("ip").and_then(|ip| ip.parse::<IpAddr>().ok()) else {
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({ "error": "give an IP address" })),
                )
                    .into_response();
            };
            let lifted = match blocked_auditor.unblock_everywhere(ip).await {
                Ok(lifted) => lifted,
                Err(()) => {
                    return (
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(serde_json::json!({ "error": "bans unavailable" })),
                    )
                        .into_response();
                }
            };
            if lifted {
                crate::admin_audit::record_global(
                    &headers,
                    client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip),
                    "logins.unblock",
                    &ip.to_string(),
                    serde_json::json!({}),
                )
                .await;
                axum::http::StatusCode::NO_CONTENT.into_response()
            } else {
                (
                    axum::http::StatusCode::NOT_FOUND,
                    axum::Json(serde_json::json!({ "error": "that address is not blocked" })),
                )
                    .into_response()
            }
        },
    );
    axum::Router::new()
        .route("/api/v1/admin/logins/blocked", blocked)
        .route(
            "/api/v1/admin/logins",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let auditor = auditor.clone();
                let authorizer = authorizer.clone();
                async move {
                    if !authorizer.authorize(&headers) {
                        return (
                            axum::http::StatusCode::UNAUTHORIZED,
                            axum::Json(serde_json::json!({ "error": "unauthorized" })),
                        )
                            .into_response();
                    }
                    let records: Vec<serde_json::Value> = auditor
                        .snapshot()
                        .iter()
                        .rev()
                        .map(|line| parse_line(line))
                        .collect();
                    axum::Json(serde_json::json!({ "records": records })).into_response()
                }
            }),
        )
}

fn unauthorized() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::UNAUTHORIZED,
        axum::Json(serde_json::json!({ "error": "unauthorized" })),
    )
        .into_response()
}

/// `imap login failure user=x peer=1.2.3.4 tls=yes at=170...` as JSON.
fn parse_line(line: &str) -> serde_json::Value {
    let mut parts = line.split(' ');
    let service = parts.next().unwrap_or("");
    let _ = parts.next();
    let outcome = parts.next().unwrap_or("");
    let mut record = serde_json::json!({ "service": service, "outcome": outcome });
    for part in parts {
        if let Some((key, value)) = part.split_once('=') {
            record[key] = serde_json::Value::String(value.to_owned());
        }
    }
    record
}

#[cfg(test)]
mod admin_tests {
    use super::*;

    #[test]
    fn repeated_failures_block_an_address_for_an_hour() {
        let auditor = LoginAuditor::default();
        let peer: IpAddr = "198.51.100.7".parse().unwrap();
        let now = 1_000_000;
        for i in 0..BLOCK_AFTER - 1 {
            auditor.record(
                LoginService::Imap,
                LoginOutcome::Failure,
                "x",
                peer,
                true,
                now + u64::from(i),
            );
        }
        assert!(!auditor.is_blocked_at(peer, now + 20));
        // A success resets the count.
        auditor.record(
            LoginService::Imap,
            LoginOutcome::Success,
            "x",
            peer,
            true,
            now + 20,
        );
        for i in 0..BLOCK_AFTER {
            auditor.record(
                LoginService::Pop3,
                LoginOutcome::Failure,
                "x",
                peer,
                true,
                now + 30 + u64::from(i),
            );
        }
        assert!(auditor.is_blocked_at(peer, now + 100));
        assert!(!auditor.is_blocked_at(peer, now + 100 + BLOCK_SECS));
        assert!(auditor.unblock(peer));
        assert!(!auditor.is_blocked_at(peer, now + 100));
        // Failures spread beyond the window never block; loopback never does.
        for i in 0..BLOCK_AFTER {
            auditor.record(
                LoginService::Imap,
                LoginOutcome::Failure,
                "x",
                peer,
                true,
                now + 10_000 + u64::from(i) * BLOCK_WINDOW_SECS,
            );
        }
        assert!(!auditor.is_blocked_at(peer, now + 20_000));
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        for _ in 0..BLOCK_AFTER * 2 {
            auditor.record(
                LoginService::Imap,
                LoginOutcome::Failure,
                "x",
                local,
                false,
                now,
            );
        }
        assert!(!auditor.is_blocked_at(local, now));
    }

    #[test]
    fn lines_parse_into_fields() {
        let auditor = LoginAuditor::new(4);
        let line = auditor.record(
            LoginService::Imap,
            LoginOutcome::Failure,
            "alice@example.test",
            "192.0.2.1".parse().unwrap(),
            true,
            1_700_000_000,
        );
        let record = parse_line(&line);
        assert_eq!(record["service"], "imap");
        assert_eq!(record["outcome"], "failure");
        assert_eq!(record["user"], "alice@example.test");
        assert_eq!(record["peer"], "192.0.2.1");
        assert_eq!(record["at"], "1700000000");
    }

    const TOKEN: &str = "rmail-admin-token-0123456789";

    #[tokio::test]
    async fn sign_in_log_and_unblock_need_an_admin() {
        use tower::ServiceExt;
        let auditor = std::sync::Arc::new(LoginAuditor::default());
        let peer: IpAddr = "192.0.2.77".parse().unwrap();
        let (attempts, _, _) = auditor.limits();
        for i in 0..attempts {
            auditor.record(
                LoginService::Imap,
                LoginOutcome::Failure,
                "x",
                peer,
                true,
                1_000 + u64::from(i),
            );
        }
        let app = admin_router(
            auditor.clone(),
            std::sync::Arc::new(crate::admin_auth::StaticToken::new(TOKEN).unwrap()),
        );
        let call = |method: &str, uri: &str, token: bool| {
            let mut builder = axum::http::Request::builder().method(method).uri(uri);
            if token {
                builder =
                    builder.header(axum::http::header::AUTHORIZATION, format!("Bearer {TOKEN}"));
            }
            app.clone()
                .oneshot(builder.body(axum::body::Body::empty()).unwrap())
        };
        for (method, uri) in [
            ("GET", "/api/v1/admin/logins"),
            ("GET", "/api/v1/admin/logins/blocked"),
            ("DELETE", "/api/v1/admin/logins/blocked?ip=192.0.2.77"),
        ] {
            let response = call(method, uri, false).await.unwrap();
            assert_eq!(
                response.status(),
                axum::http::StatusCode::UNAUTHORIZED,
                "{method} {uri}"
            );
        }
        assert!(auditor.is_blocked_at(peer, 1_100));
        let lifted = call("DELETE", "/api/v1/admin/logins/blocked?ip=192.0.2.77", true)
            .await
            .unwrap();
        assert_eq!(lifted.status(), axum::http::StatusCode::NO_CONTENT);
        assert!(!auditor.is_blocked_at(peer, 1_100));
        let again = call("DELETE", "/api/v1/admin/logins/blocked?ip=192.0.2.77", true)
            .await
            .unwrap();
        assert_eq!(again.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[test]
    fn lockout_limits_apply_to_new_failures() {
        let auditor = LoginAuditor::default();
        auditor.set_limits(2, 60, 120);
        assert_eq!(auditor.limits(), (2, 60, 120));
        auditor.set_limits(0, 60, 120);
        assert_eq!(auditor.limits(), (2, 60, 120), "zeros are ignored");
        let peer: IpAddr = "192.0.2.78".parse().unwrap();
        for at in [10, 11] {
            auditor.record(
                LoginService::Pop3,
                LoginOutcome::Failure,
                "y",
                peer,
                true,
                at,
            );
        }
        assert!(auditor.is_blocked_at(peer, 12));
        assert!(!auditor.is_blocked_at(peer, 11 + 120));
    }
}
