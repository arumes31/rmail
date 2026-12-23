//! Bounded post-login audit log for IMAP and ManageSieve.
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

/// Password spraying over every mail login (IMAP, SMTP AUTH, webmail,
/// ManageSieve, DAV/ActiveSync; fed by [`crate::failure_throttle`]): within
/// [`SPRAY_WINDOW_SECS`] one client failing for this many distinct accounts
/// is blocked for [`SPRAY_BLOCK_SECS`] ...
pub const SPRAY_ACCOUNTS_PER_CLIENT: usize = 5;
/// ... and so is every client of a burst: this many distinct accounts
/// failing from at least [`SPRAY_BURST_CLIENTS`] clients.
pub const SPRAY_BURST_ACCOUNTS: usize = 20;
pub const SPRAY_BURST_CLIENTS: usize = 5;
pub const SPRAY_WINDOW_SECS: u64 = 600;
pub const SPRAY_BLOCK_SECS: u64 = 24 * 3600;
/// A client that signed in successfully within this time is never blocked
/// for spraying (a shared NAT, a family behind one router).
pub const SPRAY_EXEMPT_SECS: u64 = 30 * 86_400;
/// Failures the detector remembers (oldest dropped first).
const SPRAY_FAILURES: usize = 4096;
const KNOWN_CLIENTS: usize = 65_536;
/// A known client's last success is written to the database again once the
/// stored one is this old.
const KNOWN_WRITE_SECS: u64 = 3600;
/// Spraying alert mails: at most one per this interval, coalescing the rest.
pub const SPRAY_ALERT_SECS: u64 = 3600;

/// What a spraying detection blocks, and why (for the alert mail).
#[derive(Clone, Debug, PartialEq, Eq)]
struct SprayHit {
    clients: Vec<IpAddr>,
    reason: String,
}

/// Recent login failures and recent successful clients.
/// shortcut: spray counts are per instance (multi-instance threshold scales by replica count).
#[derive(Debug, Default)]
struct Spray {
    /// (at, client, account), oldest first.
    failures: VecDeque<(u64, IpAddr, String)>,
    /// client -> (account -> live failure count in `failures`).
    client_accounts: std::collections::HashMap<IpAddr, std::collections::HashMap<String, u32>>,
    /// account -> live failure count in `failures`.
    account_counts: std::collections::HashMap<String, u32>,
    /// Client -> (last successful login, last time that was written to the database).
    known: std::collections::HashMap<IpAddr, (u64, u64)>,
}

impl Spray {
    fn dec(&mut self, ip: IpAddr, account: &str) {
        if let Some(accounts) = self.client_accounts.get_mut(&ip) {
            if let Some(count) = accounts.get_mut(account) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    accounts.remove(account);
                }
            }
            if accounts.is_empty() {
                self.client_accounts.remove(&ip);
            }
        }
        if let Some(count) = self.account_counts.get_mut(account) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.account_counts.remove(account);
            }
        }
    }

    fn remove_clients(&mut self, clients: &std::collections::HashSet<IpAddr>) {
        let mut removed = Vec::new();
        self.failures.retain(|(_, ip, account)| {
            if clients.contains(ip) {
                removed.push((*ip, account.clone()));
                false
            } else {
                true
            }
        });
        for (ip, account) in removed {
            self.dec(ip, &account);
        }
    }

    fn known(&self, client: IpAddr, now: u64) -> bool {
        self.known
            .get(&client)
            .is_some_and(|(at, _)| now.saturating_sub(*at) < SPRAY_EXEMPT_SECS)
    }

    /// A successful login; true when the database should hear of it: its
    /// stored last success is older than [`KNOWN_WRITE_SECS`] (or was never
    /// confirmed), so the persisted 30 days start at most that much early.
    fn success(&mut self, client: IpAddr, now: u64) -> bool {
        if self.client_accounts.contains_key(&client) {
            let set = std::collections::HashSet::from([client]);
            self.remove_clients(&set);
        }
        let written = self.known.get(&client).map_or(0, |(_, written)| *written);
        let write = written == 0 || now.saturating_sub(written) >= KNOWN_WRITE_SECS;
        if self.known.len() >= KNOWN_CLIENTS && !self.known.contains_key(&client) {
            self.known
                .retain(|_, (at, _)| now.saturating_sub(*at) < SPRAY_EXEMPT_SECS);
            if self.known.len() >= KNOWN_CLIENTS {
                return true;
            }
        }
        self.known.insert(client, (now, written));
        write
    }

    /// The database stored `client`'s success of `at`; until then a failed
    /// write leaves it due.
    fn written(&mut self, client: IpAddr, at: u64) {
        if let Some((_, written)) = self.known.get_mut(&client) {
            *written = (*written).max(at);
        }
    }

    /// One failed login of `account` from `client`; the clients to block.
    fn failure(&mut self, client: IpAddr, account: &str, now: u64) -> Option<SprayHit> {
        if self.known(client, now) {
            return None;
        }
        while self
            .failures
            .front()
            .is_some_and(|(at, _, _)| now.saturating_sub(*at) >= SPRAY_WINDOW_SECS)
            || self.failures.len() >= SPRAY_FAILURES
        {
            if let Some((_, old_ip, old_account)) = self.failures.pop_front() {
                self.dec(old_ip, &old_account);
            }
        }
        self.failures.push_back((now, client, account.to_owned()));
        *self
            .client_accounts
            .entry(client)
            .or_default()
            .entry(account.to_owned())
            .or_insert(0) += 1;
        *self.account_counts.entry(account.to_owned()).or_insert(0) += 1;
        let own_len = self.client_accounts.get(&client).map_or(0, |m| m.len());
        let accounts_len = self.account_counts.len();
        let clients_len = self.client_accounts.len();
        let minutes = SPRAY_WINDOW_SECS / 60;
        let hit = if own_len >= SPRAY_ACCOUNTS_PER_CLIENT {
            SprayHit {
                reason: format!(
                    "{client} failed to sign in to {own_len} different accounts within {minutes} minutes"
                ),
                clients: vec![client],
            }
        } else if accounts_len >= SPRAY_BURST_ACCOUNTS && clients_len >= SPRAY_BURST_CLIENTS {
            SprayHit {
                reason: format!(
                    "{accounts_len} different accounts failed to sign in from {clients_len} addresses within {minutes} minutes"
                ),
                clients: self.client_accounts.keys().copied().collect(),
            }
        } else {
            return None;
        };
        let hit_set: std::collections::HashSet<IpAddr> = hit.clients.iter().copied().collect();
        self.remove_clients(&hit_set);
        Some(hit)
    }
}

/// IPv4-mapped IPv6 addresses count as their IPv4 address; non-loopback IPv6
/// addresses are grouped by /64 since hosts control the low 64 bits.
pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) if v6.is_loopback() => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(std::net::Ipv6Addr::from(
                u128::from(v6) & !((1u128 << 64) - 1),
            )),
        },
        IpAddr::V4(_) => ip,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginService {
    Imap,
    Sieve,
}

impl LoginService {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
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
    local_blocked: std::sync::Arc<Mutex<std::collections::HashMap<IpAddr, u64>>>,
    shared: std::sync::OnceLock<(sqlx::PgPool, tokio::runtime::Handle)>,
    /// (failures, window seconds, block seconds); defaults `BLOCK_*`, set by
    /// the admin lockout settings.
    limits: Mutex<(u32, u64, u64)>,
    spray: std::sync::Arc<Mutex<Spray>>,
    /// Spraying detections not yet mailed to the admin ([`Self::spray_alert_loop`]).
    spray_alerts: std::sync::Arc<Mutex<Vec<String>>>,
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
            local_blocked: std::sync::Arc::default(),
            shared: std::sync::OnceLock::new(),
            limits: Mutex::new((BLOCK_AFTER, BLOCK_WINDOW_SECS, BLOCK_SECS)),
            spray: std::sync::Arc::default(),
            spray_alerts: std::sync::Arc::default(),
        }
    }

    /// A failed password login of `account` from the real client address
    /// `peer`: counts toward password-spraying detection (see
    /// [`SPRAY_ACCOUNTS_PER_CLIENT`]).
    pub fn login_failed(&self, peer: IpAddr, account: &str) {
        self.login_failed_at(peer, account, crate::util::unix_now());
    }

    fn login_failed_at(&self, peer: IpAddr, account: &str, now: u64) {
        let peer = canonical(peer);
        if peer.is_loopback() {
            return;
        }
        let hit = self
            .spray
            .lock()
            .ok()
            .and_then(|mut spray| spray.failure(peer, account, now));
        if let Some(hit) = hit {
            self.block_spray(hit, now);
        }
    }

    /// A successful login from `peer`: exempt from spraying blocks for
    /// [`SPRAY_EXEMPT_SECS`] (recorded in the database when shared).
    pub fn login_succeeded(&self, peer: IpAddr) {
        let peer = canonical(peer);
        let write = self
            .spray
            .lock()
            .is_ok_and(|mut spray| spray.success(peer, crate::util::unix_now()));
        if let (true, Some((pool, runtime))) = (write, self.shared.get()) {
            let (pool, spray) = (pool.clone(), self.spray.clone());
            let now = crate::util::unix_now();
            runtime.spawn(async move {
                let stored = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    sqlx::query("SELECT rmail.login_known_ip_touch($1::inet)")
                        .bind(peer.to_string())
                        .execute(&pool),
                )
                .await;
                // Only a stored success stops the next ones from being written.
                if matches!(stored, Ok(Ok(_)))
                    && let Ok(mut spray) = spray.lock()
                {
                    spray.written(peer, now);
                }
            });
        }
    }

    /// Block the clients of a spraying detection for [`SPRAY_BLOCK_SECS`]
    /// and queue the alert. Shared: clients the database knows from a
    /// successful login (also on other instances or before a restart) are
    /// spared, the rest are banned on every instance.
    fn block_spray(&self, hit: SprayHit, now: u64) {
        let local = |clients: &[IpAddr], until: u64| {
            if let Ok(mut blocked) = self.local_blocked.lock() {
                for client in clients {
                    if blocked.len() < MAX_TRACKED || blocked.contains_key(client) {
                        blocked.insert(*client, until);
                    }
                }
            }
        };
        let alert = |alerts: &Mutex<Vec<String>>, clients: &[IpAddr], reason: &str| {
            if let (false, Ok(mut alerts)) = (clients.is_empty(), alerts.lock()) {
                let list: Vec<String> = clients.iter().map(IpAddr::to_string).collect();
                let entry = format!("{reason}; blocked for 24 hours: {}", list.join(", "));
                if alerts.len() < 100 && !alerts.contains(&entry) {
                    alerts.push(entry);
                }
            }
        };
        let Some((pool, runtime)) = self.shared.get() else {
            local(&hit.clients, now + SPRAY_BLOCK_SECS);
            alert(&self.spray_alerts, &hit.clients, &hit.reason);
            return;
        };
        let (pool, blocked, local_blocked, alerts) = (
            pool.clone(),
            self.blocked.clone(),
            self.local_blocked.clone(),
            self.spray_alerts.clone(),
        );
        let clamp = |n: u64| i32::try_from(n).unwrap_or(i32::MAX);
        let block = clamp(SPRAY_BLOCK_SECS);
        let exempt_days = clamp(SPRAY_EXEMPT_SECS / 86_400);
        runtime.spawn(async move {
            let mut banned = Vec::new();
            for client in hit.clients {
                // Exemption check and ban in one statement (no race with a login).
                let until = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    sqlx::query_scalar::<_, Option<i64>>(
                        "SELECT rmail.login_spray_ban($1::inet,$2,$3)",
                    )
                    .bind(client.to_string())
                    .bind(block)
                    .bind(exempt_days)
                    .fetch_one(&pool),
                )
                .await;
                let (map, until) = match until {
                    // Signed in within 30 days (maybe on another instance): spared.
                    Ok(Ok(None)) => continue,
                    Ok(Ok(Some(until))) => (&blocked, u64::try_from(until).unwrap_or(0)),
                    // No database answer: a local ban, which the shared-ban
                    // sync keeps until it ends (it is not in the database).
                    _ => (&local_blocked, now + SPRAY_BLOCK_SECS),
                };
                if let Ok(mut map) = map.lock()
                    && (map.len() < MAX_TRACKED || map.contains_key(&client))
                {
                    map.insert(client, until);
                }
                banned.push(client);
            }
            alert(&alerts, &banned, &hit.reason);
        });
    }

    /// Detections waiting for the alert mail (drained).
    fn take_spray_alerts(&self) -> Vec<String> {
        self.spray_alerts
            .lock()
            .map(|mut alerts| std::mem::take(&mut *alerts))
            .unwrap_or_default()
    }

    /// Mail spraying detections through `mail` (the spool a running queue
    /// worker delivers, and the admin address), coalesced: at most one mail
    /// per [`SPRAY_ALERT_SECS`], each listing every detection since the last.
    /// Without `mail` they are logged.
    pub async fn spray_alert_loop(
        self: std::sync::Arc<Self>,
        queue: Option<std::sync::Arc<dyn crate::alias_forward::AliasForwarder + Send + Sync>>,
        fallback: Option<String>,
        hostname: String,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut last_sent: Option<u64> = None;
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
            }
            let now = crate::util::unix_now();
            if last_sent.is_some_and(|at| now.saturating_sub(at) < SPRAY_ALERT_SECS) {
                continue;
            }
            let alerts = self.take_spray_alerts();
            if alerts.is_empty() {
                continue;
            }
            // Every admin's notice address, plus LIMIT_NOTICE_ADMIN.
            let mut admins = match self.shared.get() {
                Some((pool, _)) => crate::ops_health::admin_notify_addresses(pool)
                    .await
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            admins.extend(fallback.clone());
            admins.sort();
            admins.dedup();
            let Some(queue) = queue.as_ref().filter(|_| !admins.is_empty()) else {
                for alert in &alerts {
                    eprintln!("login audit: password spraying: {alert}");
                }
                continue;
            };
            // Null sender: an alert never bounces back into a loop.
            let queued = admins.iter().all(|admin| {
                let message = spray_alert_message(&hostname, admin, &alerts, now);
                queue
                    .publish(None, std::slice::from_ref(admin), &message)
                    .is_ok()
            });
            if queued {
                last_sent = Some(now);
            } else {
                eprintln!("login audit: the password-spraying alert could not be queued");
                if let Ok(mut pending) = self.spray_alerts.lock() {
                    pending.splice(0..0, alerts);
                }
            }
        }
    }

    fn track(&self, outcome: LoginOutcome, peer: IpAddr, now: u64) {
        let peer = canonical(peer);
        if peer.is_loopback() {
            return;
        }
        let Ok(mut failures) = self.failures.lock() else {
            return;
        };
        match outcome {
            // A success does not clear the count (the shared database count
            // never did): signing in to one's own mailbox between guesses at
            // other accounts must not keep the address unbanned.
            LoginOutcome::Success | LoginOutcome::Unavailable => {}
            LoginOutcome::Failure => {
                let (block_after, window, block_secs) = self.limits();
                self.count_shared(peer, (block_after, window, block_secs));
                if failures.len() >= MAX_TRACKED {
                    failures.retain(|_, (_, start)| now.saturating_sub(*start) < window);
                    if failures.len() >= MAX_TRACKED {
                        let mut oldest: Vec<(u64, IpAddr)> = failures
                            .iter()
                            .map(|(ip, (_, start))| (*start, *ip))
                            .collect();
                        oldest.sort_unstable();
                        for (_, ip) in oldest.into_iter().take(MAX_TRACKED / 4) {
                            failures.remove(&ip);
                        }
                    }
                }
                let entry = failures.entry(peer).or_insert((0, now));
                if now.saturating_sub(entry.1) >= window {
                    *entry = (0, now);
                }
                entry.0 += 1;
                if entry.0 >= block_after {
                    failures.remove(&peer);
                    // When shared bans are active, cap the local interim ban so
                    // a lift on another instance cannot leave this one stuck for days.
                    let local_secs = if self.shared.get().is_some() {
                        block_secs.min(300)
                    } else {
                        block_secs
                    };
                    if let Ok(mut blocked) = self.local_blocked.lock() {
                        if blocked.len() >= MAX_TRACKED {
                            blocked.retain(|_, until| *until > now);
                        }
                        if blocked.len() < MAX_TRACKED {
                            blocked.insert(peer, now + local_secs);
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
        let (pool, blocked, local_blocked) = (
            pool.clone(),
            self.blocked.clone(),
            self.local_blocked.clone(),
        );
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
            if let Ok(Ok(Some(until))) = until {
                if let Ok(mut blocked) = blocked.lock()
                    && (blocked.len() < MAX_TRACKED || blocked.contains_key(&peer))
                {
                    blocked.insert(peer, u64::try_from(until).unwrap_or(0));
                }
                // Database now owns the ban record so a lift on any instance clears it.
                if let Ok(mut local) = local_blocked.lock() {
                    local.remove(&peer);
                }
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
        let peer = canonical(peer);
        let shared = match self.shared.get() {
            Some((pool, _)) => tokio::time::timeout(
                std::time::Duration::from_secs(5),
                sqlx::query_scalar::<_, bool>("SELECT rmail.login_ban_lift($1::inet)")
                    .bind(peer.to_string())
                    .fetch_one(pool),
            )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?,
            None => false,
        };
        let local = self.unblock(peer);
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
        let peer = canonical(peer);
        [&*self.blocked, &*self.local_blocked].iter().any(|map| {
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
        for map in [&*self.blocked, &*self.local_blocked] {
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
        let peer = canonical(peer);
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

/// The admin mail about password-spraying detections.
fn spray_alert_message(hostname: &str, admin: &str, alerts: &[String], now: u64) -> Vec<u8> {
    let mut body = String::from(
        "rmail detected password spraying (failed sign-ins across many accounts)\r\n\
         and blocked the addresses below from every mail login for 24 hours.\r\n\r\n",
    );
    for alert in alerts {
        body.push_str(&format!("- {alert}\r\n"));
    }
    body.push_str(
        "\r\nAddresses with a successful sign-in in the last 30 days are never blocked.\r\n\
         See and lift blocks in the admin center (Reporting, sign-in log).\r\n",
    );
    crate::submit::notice_message(
        hostname,
        admin,
        &format!("[rmail] Password spraying blocked on {hostname}"),
        &body,
        now,
    )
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

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, n])
    }

    #[test]
    fn one_client_failing_for_five_accounts_is_a_spray() {
        let mut spray = Spray::default();
        // Many failures for one account are not spraying (the throttle handles them).
        for _ in 0..20 {
            assert_eq!(spray.failure(ip(1), "account:ann", 100), None);
        }
        for account in ["bob", "cid", "dan"] {
            assert_eq!(spray.failure(ip(1), account, 100), None);
        }
        let hit = spray.failure(ip(1), "eve", 100).unwrap();
        assert_eq!(hit.clients, [ip(1)]);
        assert!(
            hit.reason.contains("5 different accounts"),
            "{}",
            hit.reason
        );
        // Its failures are spent: the next one starts over.
        assert_eq!(spray.failure(ip(1), "fay", 101), None);
        // Failures older than the window do not count.
        let mut spray = Spray::default();
        for (n, account) in ["a", "b", "c", "d"].iter().enumerate() {
            spray.failure(ip(2), account, n as u64);
        }
        assert_eq!(spray.failure(ip(2), "e", SPRAY_WINDOW_SECS), None);
    }

    #[test]
    fn a_burst_across_accounts_blocks_every_client_in_it() {
        let mut spray = Spray::default();
        let mut hit = None;
        // 5 clients, 4 accounts each: none alone reaches the per-client limit.
        for n in 0..SPRAY_BURST_ACCOUNTS {
            let client = ip((n % SPRAY_BURST_CLIENTS) as u8);
            assert!(hit.is_none());
            hit = spray.failure(client, &format!("user{n}"), 10);
        }
        let hit = hit.expect("20 accounts from 5 clients");
        assert_eq!(hit.clients.len(), SPRAY_BURST_CLIENTS);
        assert!(spray.failures.is_empty());
        // 20 accounts from only 4 clients is no burst.
        let mut spray = Spray::default();
        for n in 0..SPRAY_BURST_ACCOUNTS {
            let client = ip((n % 4) as u8);
            // Each client fails for 5 accounts here: the per-client rule fires instead.
            if let Some(hit) = spray.failure(client, &format!("user{n}"), 10) {
                assert_eq!(hit.clients.len(), 1);
            }
        }
    }

    #[test]
    fn clients_with_a_recent_successful_login_are_never_blocked() {
        let mut spray = Spray::default();
        assert!(spray.success(ip(1), 1_000), "the first success is written");
        // Until the database confirms it, later successes stay due.
        assert!(spray.success(ip(1), 1_500));
        spray.written(ip(1), 1_500);
        assert!(!spray.success(ip(1), 2_000), "stored recently");
        assert!(
            spray.success(ip(1), 1_500 + KNOWN_WRITE_SECS),
            "the stored success is refreshed hourly, so it stays within the hour"
        );
        for account in ["a", "b", "c", "d", "e", "f"] {
            assert_eq!(spray.failure(ip(1), account, 3_000), None);
        }
        // The exemption ends 30 days after the last success.
        let later = 1_500 + KNOWN_WRITE_SECS + SPRAY_EXEMPT_SECS + 1;
        for account in ["a", "b", "c", "d"] {
            assert_eq!(spray.failure(ip(1), account, later), None);
        }
        assert!(spray.failure(ip(1), "e", later).is_some());
    }

    #[test]
    fn a_detected_spray_bans_the_client_for_a_day_and_queues_one_alert() {
        let auditor = LoginAuditor::default();
        let now = 1_000_000;
        for account in ["a", "b", "c", "d", "e"] {
            auditor.login_failed_at(ip(9), account, now);
        }
        assert!(auditor.is_blocked_at(ip(9), now + SPRAY_BLOCK_SECS - 1));
        assert!(!auditor.is_blocked_at(ip(9), now + SPRAY_BLOCK_SECS));
        assert!(!auditor.is_blocked_at(ip(8), now));
        let alerts = auditor.take_spray_alerts();
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].contains("198.51.100.9"), "{}", alerts[0]);
        assert!(auditor.take_spray_alerts().is_empty());
        let mail = String::from_utf8(spray_alert_message("mx.test", "boss@mx.test", &alerts, now))
            .unwrap();
        assert!(mail.contains("To: <boss@mx.test>") || mail.contains("boss@mx.test"));
        assert!(mail.contains("198.51.100.9"));
        // An admin lifts it on the existing page.
        assert!(auditor.unblock(ip(9)));
        // Loopback is never counted, IPv4-mapped IPv6 is its IPv4 address.
        for account in ["a", "b", "c", "d", "e"] {
            auditor.login_failed_at("127.0.0.1".parse().unwrap(), account, now);
            auditor.login_failed_at("::ffff:198.51.100.7".parse().unwrap(), account, now);
        }
        assert!(!auditor.is_blocked_at("127.0.0.1".parse().unwrap(), now));
        assert!(auditor.is_blocked_at(ip(7), now));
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
            LoginService::Sieve,
            LoginOutcome::Unavailable,
            "bob",
            peer(),
            true,
            2,
        );
        let counters = auditor.counters();
        assert_eq!(counters.imap_success, 1);
        assert_eq!(counters.imap_failure, 1);
        assert_eq!(counters.sieve_unavailable, 1);
        assert_eq!(counters.sieve_success, 0);
        assert_eq!(auditor.snapshot().len(), 3);
        assert!(auditor.snapshot().iter().all(|line| !line.contains('\n')));
    }

    #[test]
    fn usernames_are_sanitized_and_truncated() {
        let auditor = LoginAuditor::default();
        let line = auditor.record(
            LoginService::Sieve,
            LoginOutcome::Failure,
            "bad\r\nuser name",
            peer(),
            false,
            0,
        );
        assert!(
            line.starts_with("sieve login failure user=bad__user_name "),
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
        // A success (the guesser's own mailbox) does not reset the count.
        auditor.record(
            LoginService::Imap,
            LoginOutcome::Success,
            "own",
            peer,
            true,
            now + 20,
        );
        auditor.record(
            LoginService::Sieve,
            LoginOutcome::Failure,
            "x",
            peer,
            true,
            now + 30,
        );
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
                LoginService::Sieve,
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

    #[test]
    fn ipv6_addresses_in_same_64_share_bans_and_spray_counts() {
        let auditor = LoginAuditor::default();
        auditor.set_limits(2, 60, 120);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::2".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        auditor.record(LoginService::Imap, LoginOutcome::Failure, "u", a, true, 10);
        auditor.record(LoginService::Imap, LoginOutcome::Failure, "u", b, true, 11);
        assert!(auditor.is_blocked_at(a, 12));
        assert!(auditor.is_blocked_at(b, 12));
        assert!(!auditor.is_blocked_at(other, 12));
        assert_eq!(
            canonical("::1".parse().unwrap()),
            "::1".parse::<IpAddr>().unwrap()
        );
        let mut spray = Spray::default();
        let prefix = canonical(a);
        for i in 0..SPRAY_ACCOUNTS_PER_CLIENT - 1 {
            assert!(
                spray
                    .failure(prefix, &format!("u{i}@ex.test"), 10)
                    .is_none()
            );
        }
        assert!(spray.failure(canonical(b), "last@ex.test", 11).is_some());
    }
}
