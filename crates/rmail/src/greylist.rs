//! Greylisting at the MX: the first message for a new (client network,
//! sender, recipient) triplet is deferred with 451; a retry after the delay
//! passes and the triplet, and its client network, are remembered.
//! Allow-listed senders and loopback/private clients are never delayed.
//!
//! ```text
//! GET/PUT /api/v1/admin/greylisting   {"enabled","delay_secs"} (+ "pending","passed")
//! ```
//!
//! Settings live in `rmail.server_settings` (key `greylisting`).
//! Triplets and known networks live in memory (bounded) and are saved to
//! `<data>/greylist.json` every five minutes and at shutdown, so a restart
//! does not greylist known senders again.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;

use crate::admin_audit::{Client, client_ip, reply};
use crate::admin_auth::AdminAuthorizer;

const KEY: &str = "greylisting";
const MAX_ENTRIES: usize = 200_000;
/// Unretried triplets are forgotten after a day.
const PENDING_TTL: u64 = 86_400;
/// Passed triplets and networks are remembered for 36 days since last use.
const PASSED_TTL: u64 = 36 * 86_400;
/// Pending (never retried) triplets one client network may hold: a network
/// that keeps opening new triplets without retrying any is not a patient
/// MTA, and it must not be able to push everyone else's entries out.
const MAX_PENDING_PER_NETWORK: usize = 1_000;

#[derive(Clone, Copy)]
struct Bounds {
    entries: usize,
    pending_per_network: usize,
}

const BOUNDS: Bounds = Bounds {
    entries: MAX_ENTRIES,
    pending_per_network: MAX_PENDING_PER_NETWORK,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct GreylistSettings {
    pub enabled: bool,
    #[serde(default = "default_delay")]
    pub delay_secs: u64,
}

fn default_delay() -> u64 {
    300
}

impl Default for GreylistSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            delay_secs: default_delay(),
        }
    }
}

#[derive(Default, Deserialize, Serialize)]
struct Store {
    /// Triplet -> (first seen, passed, last seen).
    triplets: HashMap<String, (u64, bool, u64)>,
    /// Client network -> last pass.
    networks: HashMap<String, u64>,
    /// Pending triplets per client network (derived; rebuilt on load).
    #[serde(skip)]
    pending: HashMap<String, usize>,
    /// When a capped network last triggered an expiry pass.
    #[serde(skip)]
    expired_at: u64,
}

impl Store {
    fn recount(&mut self) {
        self.pending.clear();
        for (key, (_, passed, _)) in &self.triplets {
            if !passed && let Some((net, _)) = key.split_once('|') {
                *self.pending.entry(net.to_owned()).or_default() += 1;
            }
        }
    }

    /// Drop expired entries; if a map is still full, evict down to 90%:
    /// pending triplets first (those of the networks holding the most, then
    /// the oldest), then the least recently used passed ones (networks:
    /// least recently used). Never everything at once, so a flood cannot
    /// wipe the entries of patient senders.
    // shortcut: a flood of one triplet per network looks like patient
    // senders; cap pending per /48 as well if that is abused.
    fn prune(&mut self, now: u64, max: usize) {
        self.triplets.retain(|_, (first, passed, last)| {
            if *passed {
                now.saturating_sub(*last) < PASSED_TTL
            } else {
                now.saturating_sub(*first) < PENDING_TTL
            }
        });
        self.networks
            .retain(|_, last| now.saturating_sub(*last) < PASSED_TTL);
        let target = max - max / 10;
        if self.triplets.len() >= max {
            self.recount();
            let mut order: Vec<(bool, usize, u64, &str)> = self
                .triplets
                .iter()
                .map(|(key, (first, passed, last))| {
                    // A flood from rotating networks evicts itself before
                    // the one triplet of a sender waiting to retry.
                    let crowd = key
                        .split_once('|')
                        .filter(|_| !*passed)
                        .and_then(|(net, _)| self.pending.get(net))
                        .map_or(usize::MAX, |held| usize::MAX - held);
                    (
                        *passed,
                        crowd,
                        if *passed { *last } else { *first },
                        key.as_str(),
                    )
                })
                .collect();
            // Pending (`false`) sort before passed, oldest first.
            let excess = self.triplets.len() - target;
            if excess > 0 {
                order.select_nth_unstable(excess - 1);
                let drop_keys: Vec<String> = order
                    .into_iter()
                    .take(excess)
                    .map(|(_, _, _, key)| key.to_owned())
                    .collect();
                for key in drop_keys {
                    self.triplets.remove(&key);
                }
            }
        }
        if self.networks.len() >= max {
            let mut order: Vec<(u64, &str)> = self
                .networks
                .iter()
                .map(|(key, last)| (*last, key.as_str()))
                .collect();
            let excess = self.networks.len() - target;
            if excess > 0 {
                order.select_nth_unstable(excess - 1);
                let drop_keys: Vec<String> = order
                    .into_iter()
                    .take(excess)
                    .map(|(_, key)| key.to_owned())
                    .collect();
                for key in drop_keys {
                    self.networks.remove(&key);
                }
            }
        }
        self.recount();
    }
}

pub struct Greylist {
    pool: PgPool,
    settings: Mutex<GreylistSettings>,
    store: Mutex<Store>,
    file: Option<std::path::PathBuf>,
}

/// /24 for IPv4, /64 for IPv6: providers retry from neighbouring addresses.
fn network(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}")
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}", s[0], s[1], s[2], s[3])
        }
    }
}

fn exempt(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

impl Greylist {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Self::with_file(pool, None)
    }

    /// Like [`Self::new`], restoring and saving the triplets in `file`.
    pub fn with_file(pool: PgPool, file: Option<std::path::PathBuf>) -> Arc<Self> {
        let store = file
            .as_ref()
            .and_then(|path| std::fs::read(path).ok())
            .and_then(|bytes| serde_json::from_slice::<Store>(&bytes).ok())
            .filter(|store| {
                store.triplets.len() <= MAX_ENTRIES && store.networks.len() <= MAX_ENTRIES
            })
            .map(|mut store| {
                store.recount();
                store
            })
            .unwrap_or_default();
        Arc::new(Self {
            pool,
            settings: Mutex::default(),
            store: Mutex::new(store),
            file,
        })
    }

    /// Write the triplets to the file (temp file + rename).
    pub fn save(&self) {
        let Some(path) = &self.file else {
            return;
        };
        let Ok(bytes) = self.store.lock().map(|store| serde_json::to_vec(&*store)) else {
            return;
        };
        let Ok(bytes) = bytes else {
            return;
        };
        if crate::util::write_atomic(path, &bytes, 0o600).is_err() {
            eprintln!("rmail: could not save the greylist");
        }
    }

    /// Save every five minutes and once more at `stop`.
    pub async fn save_loop(
        self: Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        let greylist = self.clone();
                        let _ = tokio::task::spawn_blocking(move || greylist.save()).await;
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(300)) => {
                    let greylist = self.clone();
                    let _ = tokio::task::spawn_blocking(move || greylist.save()).await;
                }
            }
        }
    }

    /// Load the stored settings (startup).
    pub async fn load(&self) {
        let value = crate::admin_settings::startup_setting(&self.pool, KEY).await;
        if let Some(settings) = value.and_then(|v| serde_json::from_value(v).ok())
            && let Ok(mut current) = self.settings.lock()
        {
            *current = settings;
        }
    }

    fn settings(&self) -> GreylistSettings {
        self.settings.lock().map(|s| *s).unwrap_or_default()
    }

    /// Seconds the client still has to wait, or `None` to accept.
    pub fn check(&self, ip: IpAddr, sender: &str, recipients: &[String]) -> Option<u64> {
        self.check_at(ip, sender, recipients, crate::util::unix_now())
    }

    fn check_at(&self, ip: IpAddr, sender: &str, recipients: &[String], now: u64) -> Option<u64> {
        self.check_bounded(ip, sender, recipients, now, BOUNDS)
    }

    fn check_bounded(
        &self,
        ip: IpAddr,
        sender: &str,
        recipients: &[String],
        now: u64,
        bounds: Bounds,
    ) -> Option<u64> {
        let settings = self.settings();
        if !settings.enabled || exempt(ip) || recipients.is_empty() {
            return None;
        }
        let net = network(ip);
        let mut store = self.store.lock().ok()?;
        if let Some(last) = store.networks.get_mut(&net)
            && now.saturating_sub(*last) < PASSED_TTL
        {
            *last = now;
            return None;
        }
        if store.triplets.len() >= bounds.entries || store.networks.len() >= bounds.entries {
            store.prune(now, bounds.entries);
        }
        let sender = sender.to_ascii_lowercase();
        let mut wait = 0;
        let mut passed = 0;
        for recipient in recipients {
            let key = format!("{net}|{sender}|{}", recipient.to_ascii_lowercase());
            if !store.triplets.contains_key(&key) {
                let mut pending = store.pending.get(&net).copied().unwrap_or(0);
                if pending >= bounds.pending_per_network {
                    // Unretried triplets expire after PENDING_TTL; drop them
                    // before refusing, or a network stays capped for good.
                    // At most once a minute: the pass walks the whole table.
                    if now.saturating_sub(store.expired_at) >= 60 {
                        store.expired_at = now;
                        store.prune(now, bounds.entries);
                        pending = store.pending.get(&net).copied().unwrap_or(0);
                    }
                }
                if pending >= bounds.pending_per_network {
                    // Defer without remembering yet another triplet.
                    wait = wait.max(settings.delay_secs);
                    continue;
                }
                store.pending.insert(net.clone(), pending + 1);
                store.triplets.insert(key.clone(), (now, false, now));
            }
            let Some(entry) = store.triplets.get_mut(&key) else {
                continue;
            };
            if !entry.1 && now.saturating_sub(entry.0) >= PENDING_TTL {
                *entry = (now, false, now);
            }
            if entry.1 || now.saturating_sub(entry.0) >= settings.delay_secs {
                if !entry.1 {
                    passed += 1;
                }
                entry.1 = true;
                entry.2 = now;
            } else {
                wait = wait.max(settings.delay_secs - now.saturating_sub(entry.0));
            }
        }
        if passed > 0
            && let Some(count) = store.pending.get_mut(&net)
        {
            *count = count.saturating_sub(passed);
        }
        if wait > 0 {
            return Some(wait);
        }
        store.networks.insert(net, now);
        None
    }

    pub fn router(self: Arc<Self>, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Router {
        Router::new()
            .route("/api/v1/admin/greylisting", get(show).put(update))
            .with_state((self, authorizer))
    }
}

type AdminState = (Arc<Greylist>, Arc<dyn AdminAuthorizer + Send + Sync>);

async fn show(State((greylist, authorizer)): State<AdminState>, headers: HeaderMap) -> Response {
    if !authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let settings = greylist.settings();
    let (pending, passed, networks) = greylist
        .store
        .lock()
        .map(|s| {
            let passed = s.triplets.values().filter(|t| t.1).count();
            (s.triplets.len() - passed, passed, s.networks.len())
        })
        .unwrap_or_default();
    Json(json!({
        "enabled": settings.enabled,
        "delay_secs": settings.delay_secs,
        "pending": pending,
        "passed": passed,
        "networks": networks,
    }))
    .into_response()
}

async fn update(
    State((greylist, authorizer)): State<AdminState>,
    client: Client,
    headers: HeaderMap,
    Json(settings): Json<GreylistSettings>,
) -> Response {
    if !authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !(30..=3600).contains(&settings.delay_secs) {
        return reply(
            StatusCode::BAD_REQUEST,
            "the delay must be 30 to 3600 seconds",
        );
    }
    let Ok(value) = serde_json::to_value(settings) else {
        return reply(StatusCode::BAD_REQUEST, "invalid settings");
    };
    let saved = sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(KEY)
    .bind(&value)
    .execute(&greylist.pool)
    .await;
    if saved.is_err() {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
    }
    if let Ok(mut current) = greylist.settings.lock() {
        *current = settings;
    }
    crate::admin_audit::record(
        &greylist.pool,
        &headers,
        client_ip(client),
        "greylisting.settings",
        KEY,
        value,
    )
    .await;
    Json(settings).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn first_attempt_waits_retry_passes_and_the_network_is_remembered() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let greylist = Greylist::new(pool);
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let rcpt = vec!["ann@example.test".to_owned()];
        assert_eq!(
            greylist.check_at(ip, "a@b.example", &rcpt, 1000),
            None,
            "off by default"
        );
        *greylist.settings.lock().unwrap() = GreylistSettings {
            enabled: true,
            delay_secs: 300,
        };
        assert_eq!(greylist.check_at(ip, "a@b.example", &rcpt, 1000), Some(300));
        assert_eq!(greylist.check_at(ip, "a@b.example", &rcpt, 1100), Some(200));
        assert_eq!(greylist.check_at(ip, "a@b.example", &rcpt, 1300), None);
        // A neighbour in the same /24 with another sender now passes at once.
        let neighbour: IpAddr = "203.0.113.77".parse().unwrap();
        assert_eq!(
            greylist.check_at(neighbour, "x@y.example", &rcpt, 1400),
            None
        );
        // Other networks still wait; private clients never do.
        let other: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(
            greylist.check_at(other, "a@b.example", &rcpt, 1400),
            Some(300)
        );
        let lan: IpAddr = "192.168.1.5".parse().unwrap();
        assert_eq!(greylist.check_at(lan, "a@b.example", &rcpt, 1400), None);

        // Saved triplets and networks survive a restart.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("greylist.json");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let first = Greylist::with_file(pool.clone(), Some(file.clone()));
        *first.settings.lock().unwrap() = GreylistSettings {
            enabled: true,
            delay_secs: 300,
        };
        assert!(first.check_at(ip, "a@b.example", &rcpt, 1000).is_some());
        assert_eq!(first.check_at(ip, "a@b.example", &rcpt, 1300), None);
        first.save();
        let second = Greylist::with_file(pool, Some(file));
        *second.settings.lock().unwrap() = GreylistSettings {
            enabled: true,
            delay_secs: 300,
        };
        assert_eq!(
            second.check_at(neighbour, "new@sender.example", &rcpt, 2000),
            None
        );
    }

    #[tokio::test]
    async fn a_flood_neither_wipes_patient_senders_nor_grows_without_bound() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let greylist = Greylist::new(pool);
        *greylist.settings.lock().unwrap() = GreylistSettings {
            enabled: true,
            delay_secs: 300,
        };
        let bounds = Bounds {
            entries: 50,
            pending_per_network: 10,
        };
        let rcpt = vec!["ann@example.test".to_owned()];
        let patient: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(
            greylist.check_bounded(patient, "a@b.example", &rcpt, 1000, bounds),
            Some(300)
        );
        // One network opens far more triplets than it may keep.
        let flood: IpAddr = "198.51.100.1".parse().unwrap();
        for n in 0..500 {
            let sender = format!("s{n}@spam.example");
            assert!(
                greylist
                    .check_bounded(flood, &sender, &rcpt, 1010, bounds)
                    .is_some()
            );
        }
        // The patient sender's triplet survived the single-network flood.
        assert_eq!(
            greylist.check_bounded(patient, "a@b.example", &rcpt, 1300, bounds),
            None
        );
        // Networks that each hold several pending triplets fill the table
        // after an older sender started waiting: they evict each other.
        let waiting: IpAddr = "192.0.2.50".parse().unwrap();
        assert!(
            greylist
                .check_bounded(waiting, "w@b.example", &rcpt, 1350, bounds)
                .is_some()
        );
        for n in 0..300u64 {
            let ip: IpAddr = format!("42.0.{}.1", n % 30).parse().unwrap();
            let sender = format!("s{n}@spam.example");
            let _ = greylist.check_bounded(ip, &sender, &rcpt, 1360, bounds);
        }
        assert_eq!(
            greylist.check_bounded(waiting, "w@b.example", &rcpt, 1700, bounds),
            None
        );
        // Many networks together: the table is evicted, not cleared.
        for n in 0..200u64 {
            let ip: IpAddr = format!("42.0.{n}.1").parse().unwrap();
            let _ = greylist.check_bounded(ip, "x@y.example", &rcpt, 1400 + n, bounds);
        }
        {
            let store = greylist.store.lock().unwrap();
            assert!(store.triplets.len() <= 50 + rcpt.len());
            assert!(
                store.pending.get(&network(flood)).copied().unwrap_or(0) <= 10,
                "per-network cap"
            );
        }
        // The flood network still can't pass without retrying a triplet.
        assert!(
            greylist
                .check_bounded(flood, "new@spam.example", &rcpt, 2000, bounds)
                .is_some()
        );
        assert!(exempt("::ffff:127.0.0.1".parse().unwrap()));
        assert!(exempt("::ffff:10.0.0.5".parse().unwrap()));
        assert!(!exempt("::ffff:93.184.216.34".parse().unwrap()));
        // Once its stale triplets expire, the capped network may queue new
        // ones again: a new triplet is recorded (it waits, then passes).
        let later = 2000 + PENDING_TTL + 1;
        assert_eq!(
            greylist.check_bounded(flood, "fresh@spam.example", &rcpt, later, bounds),
            Some(300)
        );
        assert_eq!(
            greylist.check_bounded(flood, "fresh@spam.example", &rcpt, later + 300, bounds),
            None
        );
    }
}
