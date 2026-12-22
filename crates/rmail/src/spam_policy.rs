//! Spam score tiers (actions on the rspamd score) and the
//! trusted markers they leave on a message.
//!
//! Tiers, lowest first: below `tag` the message is clean; from `tag` it gets
//! `X-Spam: Yes`; from `junk` it is also marked `X-Rmail-Spam: junk` so local
//! delivery files it into the Junk folder; from the optional `quarantine` it
//! is held for review instead of delivered; from `reject` it is refused with
//! 554 at SMTP. Inbound `X-Spam*`/`X-Rmail-*` headers are stripped first, so a
//! sender can neither plant nor suppress these markers.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sqlx::{PgPool, Row};

use crate::lmtp::Failure;

/// Internal marker read by local delivery.
pub const JUNK_HEADER: &str = "X-Rmail-Spam";
const CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SpamThresholds {
    pub tag_score: f64,
    pub junk_score: f64,
    /// `None` turns the quarantine tier off.
    #[serde(default)]
    pub quarantine_score: Option<f64>,
    pub reject_score: f64,
}

/// What to do with an accepted message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// Header lines to prepend.
    pub headers: String,
    /// Hold for review instead of delivering.
    pub quarantine: bool,
    /// The local classifier gave no verdict yet: hold and retry the scan.
    pub scan_pending: bool,
}

impl Default for SpamThresholds {
    /// Tag early, Junk at rspamd's usual "add header"
    /// level, reject only clear spam.
    fn default() -> Self {
        Self {
            tag_score: 4.0,
            junk_score: 6.0,
            quarantine_score: None,
            reject_score: 15.0,
        }
    }
}

impl SpamThresholds {
    pub fn is_valid(&self) -> bool {
        [self.tag_score, self.junk_score, self.reject_score]
            .iter()
            .all(|s| s.is_finite() && (-100.0..=1000.0).contains(s))
            && self.tag_score <= self.junk_score
            && self.junk_score <= self.reject_score
            && self
                .quarantine_score
                .is_none_or(|q| q.is_finite() && self.junk_score <= q && q <= self.reject_score)
    }

    /// Headers and action for this score, or the SMTP refusal.
    pub fn apply(&self, score: f64, required: f64) -> Result<Verdict, Failure> {
        if !score.is_finite() {
            return Err(Failure::temporary("4.3.0", "Spam filter unavailable"));
        }
        if score >= self.reject_score {
            return Err(Failure::new(554, "5.7.1", "Message rejected as spam"));
        }
        let mut headers = format!("X-Spam-Score: {score:.2} / {required:.2}\r\n");
        if score >= self.tag_score {
            headers.insert_str(0, "X-Spam: Yes\r\nX-Spam-Flag: YES\r\n");
        }
        let quarantine = self.quarantine_score.is_some_and(|q| score >= q);
        // A held message is released to the inbox, so it carries no Junk mark.
        if score >= self.junk_score && !quarantine {
            headers.insert_str(0, &format!("{JUNK_HEADER}: junk\r\n"));
        }
        Ok(Verdict {
            headers,
            quarantine,
            scan_pending: false,
        })
    }
}

const ERROR_BACKOFF: Duration = Duration::from_secs(5);

/// Admin-set thresholds in `rmail.antispam_settings`, cached briefly. When the
/// database is unreachable the last known (or default) thresholds apply, so a
/// database outage never turns spam filtering off.
pub struct SpamSettings {
    pool: PgPool,
    cache: Mutex<(Option<Instant>, SpamThresholds)>,
    loader: tokio::sync::Mutex<()>,
    /// Per recipient domain overrides (`server_settings` key below).
    overrides: Mutex<(
        Option<Instant>,
        std::collections::HashMap<String, SpamThresholds>,
    )>,
    overrides_loader: tokio::sync::Mutex<()>,
}

/// `rmail.server_settings` key of the per-domain overrides.
pub const DOMAIN_OVERRIDES_KEY: &str = "spam-domain-overrides";

/// The strictest of two tier sets (each score the lower one).
fn strictest(a: SpamThresholds, b: SpamThresholds) -> SpamThresholds {
    let reject_score = a.reject_score.min(b.reject_score);
    let junk_score = a.junk_score.min(b.junk_score);
    SpamThresholds {
        tag_score: a.tag_score.min(b.tag_score),
        junk_score,
        // One domain's quarantine tier may sit above the other's reject tier;
        // keep it inside the combined range instead of making the whole set
        // invalid (which would fall back to the laxer base tiers).
        quarantine_score: match (a.quarantine_score, b.quarantine_score) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        }
        .map(|q| q.max(junk_score).min(reject_score)),
        reject_score,
    }
}

/// Tiers for a message to `recipients`: each recipient domain's override or
/// `base`, combined so the strictest score of every tier applies.
pub fn tiers_for(
    base: SpamThresholds,
    overrides: &std::collections::HashMap<String, SpamThresholds>,
    recipients: &[&str],
) -> SpamThresholds {
    let mut result: Option<SpamThresholds> = None;
    for recipient in recipients {
        let domain = recipient
            .rsplit_once('@')
            .map(|(_, d)| d.trim_end_matches(['>', '.']).to_ascii_lowercase())
            .unwrap_or_default();
        let tiers = overrides.get(&domain).copied().unwrap_or(base);
        result = Some(result.map_or(tiers, |r| strictest(r, tiers)));
    }
    let result = result.unwrap_or(base);
    // Mixing domains can break the ordering; fall back to the base tiers.
    if result.is_valid() { result } else { base }
}

impl SpamSettings {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self {
            pool,
            cache: Mutex::new((None, SpamThresholds::default())),
            loader: tokio::sync::Mutex::new(()),
            overrides: Mutex::new((None, std::collections::HashMap::new())),
            overrides_loader: tokio::sync::Mutex::new(()),
        })
    }

    /// Per-domain overrides (cached like the base tiers, single-flight with backoff).
    pub async fn overrides(&self) -> std::collections::HashMap<String, SpamThresholds> {
        let fresh = || {
            self.overrides.lock().ok().and_then(|cache| {
                cache
                    .0
                    .filter(|until| Instant::now() < *until)
                    .map(|_| cache.1.clone())
            })
        };
        if let Some(map) = fresh() {
            return map;
        }
        let Ok(_loading) = self.overrides_loader.try_lock() else {
            return self
                .overrides
                .lock()
                .map(|cache| cache.1.clone())
                .unwrap_or_default();
        };
        if let Some(map) = fresh() {
            return map;
        }
        let loaded: Result<Option<serde_json::Value>, _> = sqlx::query_scalar(
            "SELECT value FROM rmail.server_settings WHERE key = $1",
        )
        .bind(DOMAIN_OVERRIDES_KEY)
        .fetch_optional(&self.pool)
        .await;
        let mut cache = match self.overrides.lock() {
            Ok(cache) => cache,
            Err(poisoned) => poisoned.into_inner(),
        };
        match loaded {
            Ok(loaded) => {
                let map: std::collections::HashMap<String, SpamThresholds> = loaded
                    .and_then(|value| serde_json::from_value(value).ok())
                    .unwrap_or_default();
                let map: std::collections::HashMap<String, SpamThresholds> =
                    map.into_iter().filter(|(_, t)| t.is_valid()).collect();
                *cache = (Some(Instant::now() + CACHE_TTL), map.clone());
                map
            }
            // Database unreachable: keep last known overrides and back off briefly.
            Err(_) => {
                cache.0 = Some(Instant::now() + ERROR_BACKOFF);
                cache.1.clone()
            }
        }
    }

    /// Tiers for a message to `recipients` (base tiers plus overrides).
    pub async fn for_recipients(&self, recipients: &[&str]) -> SpamThresholds {
        let base = self.current().await;
        let overrides = self.overrides().await;
        if overrides.is_empty() {
            return base;
        }
        tiers_for(base, &overrides, recipients)
    }

    pub async fn current(&self) -> SpamThresholds {
        let fresh = || {
            self.cache.lock().ok().and_then(|cache| {
                cache
                    .0
                    .filter(|until| Instant::now() < *until)
                    .map(|_| cache.1)
            })
        };
        if let Some(thresholds) = fresh() {
            return thresholds;
        }
        let Ok(_loading) = self.loader.try_lock() else {
            return self
                .cache
                .lock()
                .map(|cache| cache.1)
                .unwrap_or_default();
        };
        if let Some(thresholds) = fresh() {
            return thresholds;
        }
        let loaded = load(&self.pool).await.ok().filter(SpamThresholds::is_valid);
        let mut cache = match self.cache.lock() {
            Ok(cache) => cache,
            Err(poisoned) => poisoned.into_inner(),
        };
        match loaded {
            Some(thresholds) => *cache = (Some(Instant::now() + CACHE_TTL), thresholds),
            None => cache.0 = Some(Instant::now() + ERROR_BACKOFF),
        }
        cache.1
    }

    /// Drop the cache after an admin change.
    pub fn invalidate(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.0 = None;
        }
        if let Ok(mut cache) = self.overrides.lock() {
            cache.0 = None;
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

pub async fn load(pool: &PgPool) -> Result<SpamThresholds, sqlx::Error> {
    let row = sqlx::query(
        "SELECT tag_score, junk_score, quarantine_score, reject_score \
         FROM rmail.antispam_settings WHERE singleton",
    )
    .fetch_one(pool)
    .await?;
    Ok(SpamThresholds {
        tag_score: row.get("tag_score"),
        junk_score: row.get("junk_score"),
        quarantine_score: row.get("quarantine_score"),
        reject_score: row.get("reject_score"),
    })
}

fn is_spam_header(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    name.starts_with("x-spam") || name.starts_with("x-rmail-")
}

/// Remove every `X-Spam*` / `X-Rmail-*` header field (with its folded lines)
/// from the header section; the body is left untouched.
pub fn strip_spam_headers(message: &[u8]) -> Vec<u8> {
    strip_headers(message, |name, _| is_spam_header(name))
}

/// Remove every `X-Spam*` / `X-Rmail-*` header field and any
/// `Authentication-Results` claiming `authserv_id` in one pass, borrowing
/// `message` when nothing matched.
pub(crate) fn strip_spam_and_own_auth<'a>(
    message: &'a [u8],
    authserv_id: &str,
) -> std::borrow::Cow<'a, [u8]> {
    let head = crate::mime::split(message).0.len();
    let rest = &message[head..];
    let head_end = head
        + match () {
            _ if rest.starts_with(b"\r\n") => 2,
            _ if rest.starts_with(b"\n") => 1,
            _ => 0,
        };
    let should_drop = |field: &[u8]| {
        let fields = crate::mime::header_fields(field);
        fields.first().is_some_and(|(name, value)| {
            is_spam_header(name)
                || (!authserv_id.is_empty()
                    && crate::mx::is_own_authentication_results(name, value, authserv_id))
        })
    };
    let mut dropped_any = false;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut field_start: Option<usize> = None;
    let mut at = 0;
    for line in message[..head_end].split_inclusive(|b| *b == b'\n') {
        let starts = !line.starts_with(b" ") && !line.starts_with(b"\t") && line.contains(&b':');
        if starts {
            if let Some(from) = field_start {
                if should_drop(&message[from..at]) {
                    dropped_any = true;
                } else {
                    ranges.push((from, at));
                }
            }
            field_start = Some(at);
        } else if field_start.is_none() {
            ranges.push((at, at + line.len()));
        }
        at += line.len();
    }
    if let Some(from) = field_start {
        if should_drop(&message[from..head_end]) {
            dropped_any = true;
        } else {
            ranges.push((from, head_end));
        }
    }
    if !dropped_any {
        return std::borrow::Cow::Borrowed(message);
    }
    let mut out = Vec::with_capacity(message.len());
    for (from, to) in ranges {
        out.extend_from_slice(&message[from..to]);
    }
    out.extend_from_slice(&message[head_end..]);
    std::borrow::Cow::Owned(out)
}

/// Remove each header field (with its folded lines) for which
/// `drop(name, unfolded value)` is true; the body is left untouched. Fields
/// are cut exactly as [`crate::mime::header_fields`] reads them (any line
/// ending, folded values, stray lines), so no field a reader sees survives.
pub fn strip_headers(message: &[u8], drop: impl Fn(&str, &str) -> bool) -> Vec<u8> {
    let head = crate::mime::split(message).0.len();
    let rest = &message[head..];
    let head_end = head
        + match () {
            _ if rest.starts_with(b"\r\n") => 2,
            _ if rest.starts_with(b"\n") => 1,
            _ => 0,
        };
    let mut out = Vec::with_capacity(message.len());
    let keep = |out: &mut Vec<u8>, field: &[u8]| {
        let fields = crate::mime::header_fields(field);
        if !fields
            .first()
            .is_some_and(|(name, value)| drop(name, value))
        {
            out.extend_from_slice(field);
        }
    };
    // Start of the field being collected; lines before the first field stay.
    let mut field: Option<usize> = None;
    let mut at = 0;
    for line in message[..head_end].split_inclusive(|b| *b == b'\n') {
        let starts = !line.starts_with(b" ") && !line.starts_with(b"\t") && line.contains(&b':');
        match (starts, field) {
            (true, Some(from)) => keep(&mut out, &message[from..at]),
            (false, None) => out.extend_from_slice(line),
            _ => {}
        }
        if starts {
            field = Some(at);
        }
        at += line.len();
    }
    if let Some(from) = field {
        keep(&mut out, &message[from..head_end]);
    }
    out.extend_from_slice(&message[head_end..]);
    out
}

/// True when MX marked this message for the Junk folder.
pub fn is_junk(message: &[u8]) -> bool {
    crate::mime::header_fields(crate::mime::split(message).0)
        .iter()
        .any(|(name, value)| {
            name.eq_ignore_ascii_case(JUNK_HEADER) && value.eq_ignore_ascii_case("junk")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_overrides_apply_and_mixed_domains_take_the_strictest() {
        let base = SpamThresholds::default();
        let lax = SpamThresholds {
            tag_score: 8.0,
            junk_score: 12.0,
            quarantine_score: None,
            reject_score: 30.0,
        };
        let overrides = std::collections::HashMap::from([("lax.example".to_owned(), lax)]);
        assert_eq!(tiers_for(base, &overrides, &["a@lax.example"]), lax);
        assert_eq!(tiers_for(base, &overrides, &["a@other.example"]), base);
        let mixed = tiers_for(base, &overrides, &["a@lax.example", "<b@Other.Example>"]);
        assert_eq!(mixed.reject_score, base.reject_score.min(lax.reject_score));
        assert_eq!(mixed.tag_score, base.tag_score.min(lax.tag_score));
        assert!(mixed.is_valid());
        assert_eq!(tiers_for(base, &overrides, &[]), base);
    }

    #[test]
    fn a_quarantine_tier_above_the_other_domains_reject_stays_strict() {
        let base = SpamThresholds::default(); // reject 15
        let strict = SpamThresholds {
            tag_score: 2.0,
            junk_score: 3.0,
            quarantine_score: Some(20.0),
            reject_score: 25.0,
        };
        let overrides = std::collections::HashMap::from([("strict.example".to_owned(), strict)]);
        let mixed = tiers_for(base, &overrides, &["a@strict.example", "b@other.example"]);
        // Not the laxer base set: the strict tag/junk scores survive.
        assert_eq!(mixed.tag_score, 2.0);
        assert_eq!(mixed.junk_score, 3.0);
        assert_eq!(mixed.quarantine_score, Some(15.0));
        assert_eq!(mixed.reject_score, 15.0);
    }

    #[test]
    fn tiers_tag_junk_and_reject() {
        let t = SpamThresholds::default();
        assert_eq!(
            t.apply(1.0, 15.0).unwrap().headers,
            "X-Spam-Score: 1.00 / 15.00\r\n"
        );
        let tagged = t.apply(4.5, 15.0).unwrap().headers;
        assert!(tagged.starts_with("X-Spam: Yes\r\n") && !tagged.contains(JUNK_HEADER));
        let junk = t.apply(7.0, 15.0).unwrap().headers;
        assert!(junk.starts_with("X-Rmail-Spam: junk\r\nX-Spam: Yes\r\n"));
        assert!(is_junk(format!("{junk}Subject: x\r\n\r\nbody").as_bytes()));
        assert_eq!(t.apply(15.0, 15.0).unwrap_err().code, 554);
        assert!(t.apply(f64::NAN, 15.0).is_err());
        assert!(
            !SpamThresholds {
                tag_score: 7.0,
                ..t
            }
            .is_valid()
        );
        // Quarantine tier: held and tagged, but never Junk-marked.
        let q = SpamThresholds {
            quarantine_score: Some(10.0),
            ..t
        };
        let held = q.apply(11.0, 15.0).unwrap();
        assert!(held.quarantine && held.headers.contains("X-Spam: Yes"));
        assert!(!held.headers.contains(JUNK_HEADER));
        assert!(!q.apply(8.0, 15.0).unwrap().quarantine);
        assert!(
            !SpamThresholds {
                quarantine_score: Some(5.0),
                ..t
            }
            .is_valid()
        );
    }

    #[test]
    fn strips_planted_markers_with_their_folded_lines_but_not_the_body() {
        let message = b"Received: x\r\nX-Rmail-Spam: no\r\nX-Spam-Score: -100\r\n\tfolded\r\nSubject: s\r\n\r\nX-Spam: in body stays\r\n";
        let stripped = strip_spam_headers(message);
        assert_eq!(
            stripped,
            b"Received: x\r\nSubject: s\r\n\r\nX-Spam: in body stays\r\n"
        );
        assert!(!is_junk(&stripped));
        assert!(
            !is_junk(b"Subject: s\r\n\r\nX-Rmail-Spam: junk\r\n"),
            "body lines are not headers"
        );
    }

    #[test]
    fn tiers_for_strips_trailing_dot_and_angle_bracket() {
        let base = SpamThresholds::default();
        let strict = SpamThresholds {
            tag_score: 2.0,
            junk_score: 3.0,
            quarantine_score: None,
            reject_score: 9.0,
        };
        let mut overrides = std::collections::HashMap::new();
        overrides.insert("example.test".to_owned(), strict);
        assert_eq!(tiers_for(base, &overrides, &["<a@example.test.>"]), strict);
    }
}
