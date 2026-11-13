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

use crate::admin_auth::AdminAuthorizer;

const KEY: &str = "greylisting";
const MAX_ENTRIES: usize = 200_000;
/// Unretried triplets are forgotten after a day.
const PENDING_TTL: u64 = 86_400;
/// Passed triplets and networks are remembered for 36 days since last use.
const PASSED_TTL: u64 = 36 * 86_400;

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
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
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
        let temp = path.with_extension("tmp");
        if std::fs::write(&temp, bytes)
            .and_then(|()| std::fs::rename(&temp, path))
            .is_err()
        {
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
        let value: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1")
                .bind(KEY)
                .fetch_optional(&self.pool)
                .await
                .ok()
                .flatten();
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
        self.check_at(ip, sender, recipients, now_secs())
    }

    fn check_at(&self, ip: IpAddr, sender: &str, recipients: &[String], now: u64) -> Option<u64> {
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
        if store.triplets.len() >= MAX_ENTRIES {
            store.triplets.retain(|_, (first, passed, last)| {
                if *passed {
                    now.saturating_sub(*last) < PASSED_TTL
                } else {
                    now.saturating_sub(*first) < PENDING_TTL
                }
            });
            store
                .networks
                .retain(|_, last| now.saturating_sub(*last) < PASSED_TTL);
            if store.triplets.len() >= MAX_ENTRIES {
                store.triplets.clear();
            }
        }
        let sender = sender.to_ascii_lowercase();
        let mut wait = 0;
        for recipient in recipients {
            let key = format!("{net}|{sender}|{}", recipient.to_ascii_lowercase());
            let entry = store.triplets.entry(key).or_insert((now, false, now));
            if !entry.1 && now.saturating_sub(entry.0) >= PENDING_TTL {
                *entry = (now, false, now);
            }
            if entry.1 || now.saturating_sub(entry.0) >= settings.delay_secs {
                entry.1 = true;
                entry.2 = now;
            } else {
                wait = wait.max(settings.delay_secs - now.saturating_sub(entry.0));
            }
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

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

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
    .bind(value)
    .execute(&greylist.pool)
    .await;
    if saved.is_err() {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
    }
    if let Ok(mut current) = greylist.settings.lock() {
        *current = settings;
    }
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
}
