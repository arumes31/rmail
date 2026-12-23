//! Web Push "new mail" notifications for webmail. A push carries no payload
//! at all: only the VAPID `Authorization` (RFC 8292, the server key JMAP
//! push uses too), so the push service learns nothing about the mail; the
//! service worker shows a generic notification. Subscriptions live in
//! `rmail.webmail_push_subscriptions`; a background pass watches the INBOX
//! of every subscribed account and pushes when a new UID appears, at most
//! once per device and minute (claimed in PostgreSQL, so instances never
//! push twice). Push service URLs must be `https` and resolve to public
//! addresses, vetted again at every POST ([`crate::alerting::post_https`]).

use std::collections::HashMap;
use std::time::Duration;

use super::*;

/// Browsers one account may register.
pub const MAX_DEVICES: i64 = 10;
/// Consecutive delivery failures before a dead subscription is dropped.
const MAX_FAILURES: i32 = 20;
const SECRET_CONTEXT: &str = "webmail-push-endpoint";
/// How often the pass looks at the subscribed INBOXes.
const POLL: Duration = Duration::from_secs(15);
/// Push POSTs in flight at once, server-wide.
const MAX_POSTS: usize = 8;
/// RFC 8030 TTL: a "new mail" ping older than an hour is not worth showing.
const TTL_SECONDS: u32 = 3600;

/// Lowercase hex SHA-256 of the plaintext push endpoint (primary key).
pub fn endpoint_hash(endpoint: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, endpoint.as_bytes());
    crate::util::hex(digest.as_ref())
}

/// Register `endpoint` for `address`; false when the account already has
/// [`MAX_DEVICES`] others, or is no mailbox (any more).
pub async fn subscribe(
    pool: &sqlx::PgPool,
    address: &str,
    endpoint: &str,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Under the mailbox delete's address lock, like app passwords: one
    // registration per mailbox at a time, so the count below holds (the
    // statement after the lock sees every earlier one), and a late session
    // of a deleted mailbox adds nothing that would outlive it.
    let mailbox = address.to_ascii_lowercase();
    crate::mailbox_admin::lock_address(&mut tx, &mailbox).await?;
    // The mailboxes the push pass serves.
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM rmail.identity_recipient_users \
         WHERE lower(address) = $1 AND redirect_only IS NOT TRUE)",
    )
    .bind(&mailbox)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        return Ok(false);
    }
    let hash = endpoint_hash(endpoint);
    let sealed = crate::secret_box::seal(SECRET_CONTEXT, endpoint)
        .map_err(|_| sqlx::Error::Protocol("push endpoint could not be sealed".into()))?;
    let subscribed = sqlx::query_scalar(
        "WITH added AS (\
           INSERT INTO rmail.webmail_push_subscriptions (address, endpoint, endpoint_hash) \
           SELECT $1, $2, $4 WHERE (SELECT count(*) FROM rmail.webmail_push_subscriptions \
                                    WHERE address = $1) < $3 \
           ON CONFLICT (address, endpoint_hash) DO NOTHING RETURNING 1) \
         SELECT EXISTS (SELECT 1 FROM added) OR EXISTS (\
           SELECT 1 FROM rmail.webmail_push_subscriptions \
           WHERE address = $1 AND endpoint_hash = $4)",
    )
    .bind(&mailbox)
    .bind(sealed)
    .bind(MAX_DEVICES)
    .bind(hash)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(subscribed)
}

pub async fn unsubscribe(
    pool: &sqlx::PgPool,
    address: &str,
    endpoint: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM rmail.webmail_push_subscriptions WHERE address = $1 AND endpoint_hash = $2",
    )
    .bind(address)
    .bind(endpoint_hash(endpoint))
    .execute(pool)
    .await
    .map(drop)
}

/// The account's devices not pushed to in the last minute, marked pushed now.
pub async fn claim(pool: &sqlx::PgPool, address: &str) -> Result<Vec<String>, sqlx::Error> {
    let rows: Vec<String> = sqlx::query_scalar(
        "UPDATE rmail.webmail_push_subscriptions SET last_push = now() \
         WHERE address = $1 AND failures < $2 \
           AND (last_push IS NULL OR last_push < now() - interval '1 minute') \
         RETURNING endpoint",
    )
    .bind(address)
    .bind(MAX_FAILURES)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|stored| crate::secret_box::open(SECRET_CONTEXT, &stored).ok())
        .collect())
}

/// Count (and with `key`, seal) legacy plaintext webmail push endpoints.
pub(crate) async fn legacy_endpoints(
    pool: &sqlx::PgPool,
    key: Option<&crate::secret_box::SecretBox>,
) -> Result<usize, &'static str> {
    let database = |_| "the database is unavailable";
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT address, endpoint_hash, endpoint FROM rmail.webmail_push_subscriptions \
         WHERE endpoint NOT LIKE 'v1:%'",
    )
    .fetch_all(pool)
    .await
    .map_err(database)?;
    if let Some(key) = key {
        for (address, hash, plain) in &rows {
            let sealed = key
                .seal(SECRET_CONTEXT, plain)
                .map_err(|_| "a secret could not be sealed")?;
            sqlx::query(
                "UPDATE rmail.webmail_push_subscriptions SET endpoint = $3 \
                 WHERE address = $1 AND endpoint_hash = $2 AND endpoint = $4",
            )
            .bind(address)
            .bind(hash)
            .bind(sealed)
            .bind(plain)
            .execute(pool)
            .await
            .map_err(database)?;
        }
    }
    Ok(rows.len())
}

/// What a push's answer means for its subscription.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    /// 404/410: the browser unsubscribed or the subscription expired.
    Gone,
    Failed,
}

pub fn outcome(answer: &Result<u16, String>) -> Outcome {
    match answer {
        Ok(200..=299) => Outcome::Delivered,
        Ok(404 | 410) => Outcome::Gone,
        _ => Outcome::Failed,
    }
}

pub async fn record(
    pool: &sqlx::PgPool,
    address: &str,
    endpoint: &str,
    outcome: Outcome,
) -> Result<(), sqlx::Error> {
    let hash = endpoint_hash(endpoint);
    match outcome {
        Outcome::Delivered => sqlx::query(
            "UPDATE rmail.webmail_push_subscriptions SET last_ok = now(), failures = 0 \
                 WHERE address = $1 AND endpoint_hash = $2",
        )
        .bind(address)
        .bind(hash)
        .execute(pool)
        .await
        .map(drop),
        Outcome::Gone => sqlx::query(
            "DELETE FROM rmail.webmail_push_subscriptions \
                 WHERE address = $1 AND endpoint_hash = $2",
        )
        .bind(address)
        .bind(hash)
        .execute(pool)
        .await
        .map(drop),
        Outcome::Failed => {
            let failures: Option<i32> = sqlx::query_scalar(
                "UPDATE rmail.webmail_push_subscriptions SET failures = failures + 1 \
                 WHERE address = $1 AND endpoint_hash = $2 RETURNING failures",
            )
            .bind(address)
            .bind(&hash)
            .fetch_optional(pool)
            .await?;
            if failures.is_some_and(|n| n >= MAX_FAILURES) {
                sqlx::query(
                    "DELETE FROM rmail.webmail_push_subscriptions \
                     WHERE address = $1 AND endpoint_hash = $2",
                )
                .bind(address)
                .bind(hash)
                .execute(pool)
                .await
                .map(drop)?;
            }
            Ok(())
        }
    }
}

/// Header lines of a payload-less push to `endpoint`.
fn push_headers(vapid: &crate::jmap::Vapid, contact: &str, endpoint: &str) -> Option<String> {
    let now = i64::try_from(crate::util::unix_now()).unwrap_or(i64::MAX);
    let authorization = crate::jmap::vapid_authorization(vapid, contact, endpoint, now)?;
    Some(format!(
        "User-Agent: rmail-webmail\r\nTTL: {TTL_SECONDS}\r\nUrgency: normal\r\nAuthorization: {authorization}\r\n"
    ))
}

type SeenMark = (Option<Vec<std::time::SystemTime>>, (u32, u32));

/// `(UIDVALIDITY, highest UID)` of the account's INBOX, skipped when the
/// change token matches `previous`.
fn inbox_mark(
    state: &WebmailState,
    address: &str,
    previous: Option<&SeenMark>,
) -> Option<SeenMark> {
    // Opening creates a missing Maildir: never for a deleted mailbox.
    let (user, domain) = address.split_once('@')?;
    let path = crate::user_mailbox::user_maildir_path(
        &state.mail_root,
        &AuthenticatedUser {
            username: user.to_owned(),
            domain: Some(domain.to_owned()),
        },
    )
    .ok()?;
    if !path.is_dir() {
        return None;
    }
    let mailbox = state.open_address(address).ok()?;
    let token = mailbox.change_token("INBOX");
    if let (Some(tok), Some((prev_tok, prev_mark))) = (&token, previous)
        && prev_tok.as_ref() == Some(tok)
    {
        return Some((token, *prev_mark));
    }
    let snapshot = mailbox.snapshot("INBOX").ok()??;
    Some((
        token,
        (
            snapshot.uid_validity,
            snapshot.messages.last().map_or(0, |m| m.uid),
        ),
    ))
}

impl WebmailState {
    /// Start the push pass (with a database only).
    pub fn spawn_push(self: &Arc<Self>) {
        let Some(pool) = self.pool.clone() else {
            return;
        };
        let state = self.clone();
        tokio::spawn(async move {
            let contact = std::env::var("JMAP_PUSH_CONTACT")
                .ok()
                .map(|c| c.trim().to_owned())
                .filter(|c| c.starts_with("mailto:") || c.starts_with("https://"))
                .unwrap_or_else(|| {
                    format!(
                        "mailto:postmaster@{}",
                        state.authserv.as_deref().unwrap_or("localhost")
                    )
                });
            let slots = Arc::new(tokio::sync::Semaphore::new(MAX_POSTS));
            // Per address: `(change_token, (UIDVALIDITY, highest UID))` last seen.
            let mut seen: HashMap<String, SeenMark> = HashMap::new();
            let mut tick = tokio::time::interval(POLL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let Ok(vapid) = state
                    .vapid
                    .get_or_try_init(|| crate::jmap::load_vapid(&pool))
                    .await
                else {
                    continue;
                };
                // Only enabled mailboxes with storage (as for shared mailboxes).
                let Ok(addresses) = sqlx::query_scalar::<_, String>(
                    "SELECT DISTINCT s.address FROM rmail.webmail_push_subscriptions s \
                     JOIN rmail.identity_recipient_users u ON lower(u.address) = lower(s.address) \
                     WHERE u.disabled IS NOT TRUE AND u.redirect_only IS NOT TRUE LIMIT 10000",
                )
                .fetch_all(&pool)
                .await
                else {
                    continue;
                };
                seen.retain(|address, _| addresses.contains(address));
                for address in addresses {
                    let prev = seen.get(&address).cloned();
                    let (inner, who, prev_for_worker) =
                        (state.clone(), address.clone(), prev.clone());
                    let Ok(Some((token, mark))) = tokio::task::spawn_blocking(move || {
                        inbox_mark(&inner, &who, prev_for_worker.as_ref())
                    })
                    .await
                    else {
                        continue;
                    };
                    let new_mail =
                        prev.is_some_and(|(_, (validity, uid))| validity == mark.0 && mark.1 > uid);
                    if !new_mail {
                        seen.insert(address, (token, mark));
                        continue;
                    }
                    // Acquire a slot before claiming or advancing `seen` so slow push
                    // services never drop notifications or burn device cooldowns.
                    let Ok(first_slot) = slots.clone().try_acquire_owned() else {
                        continue;
                    };
                    seen.insert(address.clone(), (token, mark));
                    let mut first_slot = Some(first_slot);
                    for endpoint in claim(&pool, &address).await.unwrap_or_default() {
                        let slot = match first_slot.take() {
                            Some(slot) => slot,
                            None => match tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                slots.clone().acquire_owned(),
                            )
                            .await
                            {
                                Ok(Ok(slot)) => slot,
                                _ => break,
                            },
                        };
                        let Some(headers) = push_headers(vapid, &contact, &endpoint) else {
                            continue;
                        };
                        let (pool, address) = (pool.clone(), address.clone());
                        tokio::spawn(async move {
                            let _slot = slot;
                            let answer =
                                crate::alerting::post_https(&endpoint, &headers, b"").await;
                            let _ = record(&pool, &address, &endpoint, outcome(&answer)).await;
                        });
                    }
                }
            }
        });
    }
}

/// `{"key": VAPID public key (base64url) or null}`: what the browser
/// subscribes with.
/// With `?endpoint=`, also `"registered"`: whether this account has that
/// browser's subscription (the settings switch shows on only then).
pub(super) async fn push_key(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<PushQuery>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return Json(json!({ "key": null, "registered": false })).into_response();
    };
    let key = state
        .vapid
        .get_or_try_init(|| crate::jmap::load_vapid(pool))
        .await
        .ok()
        .map(|v| v.public.clone());
    let registered = match &query.endpoint {
        Some(endpoint) => registered(pool, &address, endpoint).await.unwrap_or(false),
        None => false,
    };
    Json(json!({ "key": key, "registered": registered })).into_response()
}

#[derive(Deserialize)]
pub(super) struct PushQuery {
    endpoint: Option<String>,
}

/// Whether `address` has registered `endpoint`.
pub async fn registered(
    pool: &sqlx::PgPool,
    address: &str,
    endpoint: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM rmail.webmail_push_subscriptions \
         WHERE address = $1 AND endpoint_hash = $2)",
    )
    .bind(address)
    .bind(endpoint_hash(endpoint))
    .fetch_one(pool)
    .await
}

#[derive(Deserialize)]
pub(super) struct PushRequest {
    endpoint: String,
}

/// Turn notifications on for this browser.
pub(super) async fn push_subscribe(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<PushRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "notifications are not available",
        );
    };
    let Some(url) = crate::jmap::push_url(&request.endpoint) else {
        return reply(
            StatusCode::BAD_REQUEST,
            "the push address must be an https:// URL",
        );
    };
    // Enforce per-account cap and hourly rate limit before DNS in vet_url().
    const MAX_CREATES_PER_HOUR: u32 = 20;
    static CREATES: std::sync::Mutex<std::collections::BTreeMap<String, (u64, u32)>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    let now = crate::util::unix_now();
    let allowed = {
        let mut counts = CREATES.lock().unwrap_or_else(|e| e.into_inner());
        counts.retain(|_, (start, _)| now < *start + 3600);
        if counts.len() >= 10_000 {
            false
        } else {
            let (_, used) = counts
                .entry(address.to_ascii_lowercase())
                .or_insert((now, 0));
            *used += 1;
            *used <= MAX_CREATES_PER_HOUR
        }
    };
    if !allowed {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many notification registrations; try again later",
        );
    }
    let existing: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rmail.webmail_push_subscriptions WHERE address = $1",
    )
    .bind(address.to_ascii_lowercase())
    .fetch_one(pool)
    .await
    .unwrap_or(0);
    if existing >= MAX_DEVICES
        && !registered(pool, &address, &request.endpoint)
            .await
            .unwrap_or(false)
    {
        return reply(
            StatusCode::CONFLICT,
            "notifications are already on for 10 browsers; turn one off first",
        );
    }
    if crate::jmap::vet_url(&url).await.is_err() {
        return reply(
            StatusCode::BAD_REQUEST,
            "the push address is not a public server",
        );
    }
    match subscribe(pool, &address, &request.endpoint).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => reply(
            StatusCode::CONFLICT,
            "notifications are already on for 10 browsers; turn one off first",
        ),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "the database is unavailable",
        ),
    }
}

/// Turn notifications off for this browser.
pub(super) async fn push_unsubscribe(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<PushRequest>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = &state.pool else {
        return StatusCode::NO_CONTENT.into_response();
    };
    match unsubscribe(pool, &address, &request.endpoint).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "the database is unavailable",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_answers_map_to_keep_drop_or_count() {
        assert_eq!(outcome(&Ok(201)), Outcome::Delivered);
        assert_eq!(outcome(&Ok(410)), Outcome::Gone);
        assert_eq!(outcome(&Ok(404)), Outcome::Gone);
        assert_eq!(outcome(&Ok(429)), Outcome::Failed);
        assert_eq!(outcome(&Err("timeout".into())), Outcome::Failed);
    }

    #[test]
    fn endpoint_hash_is_stable_sha256_hex() {
        let h = endpoint_hash("https://push.example.net/send/0");
        assert_eq!(h.len(), 64);
        assert!(
            h.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(h, endpoint_hash("https://push.example.net/send/0"));
        assert_ne!(h, endpoint_hash("https://push.example.net/send/1"));
    }

    #[tokio::test]
    async fn private_push_services_are_refused() {
        for endpoint in [
            "https://127.0.0.1/p",
            "https://[::1]/p",
            "https://10.0.0.1/p",
        ] {
            assert!(
                crate::alerting::post_https(endpoint, "", b"")
                    .await
                    .is_err()
            );
        }
        assert!(crate::jmap::push_url("http://push.example/p").is_none());
    }
}
