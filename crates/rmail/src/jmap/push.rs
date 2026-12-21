//! PushSubscription (RFC 8620 section 7.2): PushSubscription/get and /set,
//! stored in `rmail.jmap_push_subscriptions` (so every web instance sees
//! them), and a background pass that POSTs StateChange objects.
//!
//! A new subscription gets one PushVerification POST and nothing else until
//! the client sets the `verificationCode` it carried. The pass then compares
//! each verified subscription's Mailbox/Email/Thread states (the ones
//! EventSource computes) with the last StateChange pushed to it and claims a
//! new one in PostgreSQL before sending, so instances never push twice.
//!
//! The URL must be `https` and resolve to public addresses only, vetted again
//! for every POST and connected to directly (see
//! [`crate::alerting::post_https`]); POSTs are bounded in time and only the
//! status line of the answer is read. With `keys`, every body is encrypted
//! for the user agent (RFC 8291, `aes128gcm`). Every POST carries a VAPID
//! (RFC 8292) `Authorization` signed with the server's P-256 key, kept in
//! `rmail.jmap_vapid_key` and advertised in the Session (RFC 9749).
//!
//! A subscription is bound to the credential that created it
//! ([`crate::smtp_auth::SmtpAuthGrant::binding`]): /get and /set only see
//! those of the request's own credential, and the pass deletes those whose
//! credential changed or was revoked (RFC 8620 7.2). One made with a webmail
//! session is bound to that session too: it expires with it, and signing
//! out (or ending the session from the session list or the admin's "sign
//! out everywhere") deletes it in PostgreSQL, so every instance stops
//! pushing to it. The per-address create
//! limit and the pause after a failed push live in PostgreSQL, so they hold
//! across instances.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde_json::{Map, Value, json};

use super::mail::{ids_arg, object_arg, set_error, string_list};
use super::{Context, JmapState, MAX_OBJECTS_IN_SET, account_id, error, invalid, resolve_id};
use crate::user_mailbox::UserMailbox;

type Args = Map<String, Value>;

/// Longest a subscription lives; a later `expires` is lowered to this.
pub(super) const MAX_EXPIRES: Duration = Duration::from_secs(7 * 86_400);
/// Subscriptions one address may hold.
const MAX_PER_ADDRESS: i64 = 10;
/// Creates per address and hour: each one POSTs to a URL the client chose.
const MAX_CREATES_PER_HOUR: i32 = 20;
const MAX_TYPES: usize = 32;
const MAX_URL: usize = 2000;
/// How often the pass compares states.
const POLL: Duration = if cfg!(test) {
    Duration::from_millis(50)
} else {
    Duration::from_secs(10)
};
/// How often a credential with subscriptions is checked to still be current
/// (like the webmail's session revalidation).
const RECHECK: Duration = Duration::from_secs(60);
/// A subscription whose push failed (or was answered 429) waits this long.
const BACKOFF: Duration = Duration::from_secs(300);
/// How long a claimed StateChange waits for its POST to be confirmed before
/// another pass claims it again: well over a POST's own time limit plus the
/// wait for one of the [`MAX_DELIVERIES`] slots.
const LEASE: Duration = Duration::from_secs(900);
/// POSTs in flight at once, server-wide.
const MAX_DELIVERIES: usize = 16;
/// Verified subscriptions one pass looks at.
const MAX_PASS: i64 = 10_000;
/// RFC 8030 TTL a push service may hold a StateChange for.
const TTL_SECONDS: u32 = 3600;
/// RFC 8188 record size; one record carries the whole body.
const RECORD_SIZE: u32 = 4096;
const SECRET_CONTEXT: &str = "jmap-push";
const VAPID_CONTEXT: &str = "jmap-vapid";
/// VAPID JWT lifetime (RFC 8292 allows at most 24 hours).
const VAPID_LIFETIME: i64 = 12 * 3600;
const PROPERTIES: &[&str] = &[
    "id",
    "deviceClientId",
    "verificationCode",
    "expires",
    "types",
];

/// POSTs made instead of sent: URL, header lines and body (a test seam).
pub type PushLog = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

/// Folder change tokens and the Mailbox and Email states computed for them.
type Seen = (super::events::Tokens, (String, String));

pub(super) struct Push {
    pub(super) capture: Option<PushLog>,
    pool: Option<sqlx::PgPool>,
    /// VAPID `sub`: a `mailto:` or `https:` contact.
    pub(super) contact: String,
    /// The VAPID key, loaded (or made) once.
    vapid: tokio::sync::OnceCell<Vapid>,
    /// Per address: the folders' change tokens and the states computed for them.
    seen: Mutex<HashMap<String, Seen>>,
    /// When each credential binding was last found current.
    checked: Mutex<HashMap<String, Instant>>,
    /// How long such a check holds (none while capturing, for tests).
    recheck: Duration,
    deliveries: tokio::sync::Semaphore,
}

impl Push {
    pub(super) fn new(
        capture: Option<PushLog>,
        pool: Option<sqlx::PgPool>,
        contact: String,
    ) -> Self {
        Self {
            recheck: if capture.is_some() {
                Duration::ZERO
            } else {
                RECHECK
            },
            capture,
            pool,
            contact,
            vapid: tokio::sync::OnceCell::new(),
            seen: Mutex::default(),
            checked: Mutex::default(),
            deliveries: tokio::sync::Semaphore::new(MAX_DELIVERIES),
        }
    }

    /// POST to a subscription URL; the final status code.
    async fn post(&self, url: &str, keys: Option<&Keys>, json: &[u8]) -> Result<u16, String> {
        // A longer wait could outlast the claim's lease, and another pass
        // would then send the same StateChange as well.
        let _permit = tokio::time::timeout(LEASE / 2, self.deliveries.acquire())
            .await
            .map_err(|_| "no delivery slot in time".to_owned())?
            .map_err(|_| "shutting down".to_owned())?;
        let mut headers = format!(
            "User-Agent: rmail-jmap\r\nContent-Type: application/json\r\nTTL: {TTL_SECONDS}\r\n"
        );
        match self.vapid().await {
            Some(vapid) => {
                let value = vapid_authorization(vapid, &self.contact, url, now_seconds())
                    .ok_or_else(|| "the VAPID token could not be signed".to_owned())?;
                headers.push_str(&format!("Authorization: {value}\r\n"));
            }
            None => eprintln!("rmail: JMAP push sent without VAPID: the key is unavailable"),
        }
        let body = match keys {
            None => json.to_vec(),
            Some(keys) => {
                headers.push_str("Content-Encoding: aes128gcm\r\n");
                encrypt(&keys.p256dh, &keys.auth, json)
                    .ok_or_else(|| "the push could not be encrypted".to_owned())?
            }
        };
        if let Some(log) = &self.capture {
            lock(log).push((url.to_owned(), headers, body));
            return Ok(201);
        }
        crate::alerting::post_https(url, &headers, &body).await
    }

    /// The VAPID key: the stored one, else a new one stored first (the first
    /// instance wins). `None` without a database or when the stored key
    /// cannot be read (it is then neither replaced nor advertised).
    pub(super) async fn vapid(&self) -> Option<&Vapid> {
        let pool = self.pool.as_ref()?;
        match self.vapid.get_or_try_init(|| load_vapid(pool)).await {
            Ok(vapid) => Some(vapid),
            Err(error) => {
                eprintln!("rmail: JMAP VAPID key unavailable: {error}");
                None
            }
        }
    }
}

/// The server's VAPID key pair and its public key (base64url, uncompressed).
pub(crate) struct Vapid {
    key: ring::signature::EcdsaKeyPair,
    pub(crate) public: String,
}

impl Vapid {
    fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        use ring::signature::KeyPair as _;
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            der,
            &ring::rand::SystemRandom::new(),
        )
        .map_err(|_| "the stored key is not a P-256 PKCS#8 key".to_owned())?;
        let public = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.public_key());
        Ok(Self { key, public })
    }
}

pub(crate) async fn load_vapid(pool: &sqlx::PgPool) -> Result<Vapid, String> {
    let select = || {
        sqlx::query_scalar::<_, String>("SELECT private_key FROM rmail.jmap_vapid_key")
            .fetch_optional(pool)
    };
    let database = |_| "the database is unavailable".to_owned();
    let stored = match select().await.map_err(database)? {
        Some(stored) => stored,
        None => {
            let fresh = ring::signature::EcdsaKeyPair::generate_pkcs8(
                &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                &ring::rand::SystemRandom::new(),
            )
            .map_err(|_| "no key could be generated".to_owned())?;
            let encoded = zeroize::Zeroizing::new(
                base64::engine::general_purpose::STANDARD.encode(fresh.as_ref()),
            );
            let sealed = crate::secret_box::seal(VAPID_CONTEXT, &encoded)
                .map_err(|_| "the key could not be sealed".to_owned())?;
            sqlx::query(
                "INSERT INTO rmail.jmap_vapid_key (private_key) VALUES ($1) ON CONFLICT DO NOTHING",
            )
            .bind(sealed)
            .execute(pool)
            .await
            .map_err(database)?;
            select()
                .await
                .map_err(database)?
                .ok_or_else(|| "the key was not stored".to_owned())?
        }
    };
    let encoded = zeroize::Zeroizing::new(
        crate::secret_box::open(VAPID_CONTEXT, &stored)
            .map_err(|_| "the stored key cannot be decrypted".to_owned())?,
    );
    let der = zeroize::Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| "the stored key is not base64".to_owned())?,
    );
    Vapid::from_pkcs8(&der)
}

/// 1 when the stored VAPID private key is plaintext (written before a secret
/// key was configured), else 0; with `key` it is sealed in place (migration
/// 63). See [`crate::secret_box::legacy_plaintext`].
pub(crate) async fn legacy_vapid(
    pool: &sqlx::PgPool,
    key: Option<&crate::secret_box::SecretBox>,
) -> Result<usize, &'static str> {
    let database = |_| "the database is unavailable";
    let stored = sqlx::query_scalar::<_, String>("SELECT private_key FROM rmail.jmap_vapid_key")
        .fetch_optional(pool)
        .await
        .map_err(database)?
        .map(zeroize::Zeroizing::new);
    let Some(plain) = stored.filter(|stored| !crate::secret_box::is_sealed(stored)) else {
        return Ok(0);
    };
    if let Some(key) = key {
        let sealed = key
            .seal(VAPID_CONTEXT, &plain)
            .map_err(|_| "a secret could not be sealed")?;
        sqlx::query("SELECT rmail.jmap_vapid_reseal($1, $2)")
            .bind(plain.as_str())
            .bind(sealed)
            .execute(pool)
            .await
            .map_err(database)?;
    }
    Ok(1)
}

/// RFC 8292 `vapid t=<JWT>, k=<key>` for a POST to `url`: ES256, `aud` the
/// URL's origin, `exp` [`VAPID_LIFETIME`] after `now`.
pub(crate) fn vapid_authorization(
    vapid: &Vapid,
    contact: &str,
    url: &str,
    now: i64,
) -> Option<String> {
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let audience = url::Url::parse(url).ok()?.origin().ascii_serialization();
    let header = b64(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = json!({ "aud": audience, "exp": now + VAPID_LIFETIME, "sub": contact });
    let input = format!("{header}.{}", b64(claims.to_string().as_bytes()));
    let signature = vapid
        .key
        .sign(&ring::rand::SystemRandom::new(), input.as_bytes())
        .ok()?;
    Some(format!(
        "vapid t={input}.{}, k={}",
        b64(signature.as_ref()),
        vapid.public
    ))
}

/// A VAPID contact: `mailto:` with an address, or an `https:` URL; one line.
pub(super) fn vapid_contact(value: &str) -> Option<String> {
    let value = value.trim();
    let one_line = value.len() <= 256 && !value.bytes().any(|b| b.is_ascii_control());
    let valid = match value.strip_prefix("mailto:") {
        Some(address) => address.contains('@') && !address.contains(char::is_whitespace),
        None => {
            url::Url::parse(value).is_ok_and(|url| url.scheme() == "https" && url.host().is_some())
        }
    };
    (one_line && valid).then(|| value.to_owned())
}

/// The default VAPID contact: `mailto:` the postmaster of the web origin's host.
pub(super) fn default_contact(origin: &str) -> String {
    let host = url::Url::parse(origin)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "localhost".to_owned());
    format!("mailto:postmaster@{host}")
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// RFC 8291 user agent keys.
#[derive(Debug, PartialEq)]
struct Keys {
    p256dh: Vec<u8>,
    auth: Vec<u8>,
}

fn base64url(value: Option<&Value>) -> Option<Vec<u8>> {
    let text = value?.as_str()?.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

/// `{p256dh, auth}`: an uncompressed P-256 point and a 16-byte secret.
fn parse_keys(value: &Value) -> Option<Keys> {
    let object = value.as_object()?;
    if object.keys().any(|key| key != "p256dh" && key != "auth") {
        return None;
    }
    let keys = Keys {
        p256dh: base64url(object.get("p256dh"))?,
        auth: base64url(object.get("auth"))?,
    };
    (keys.p256dh.len() == 65 && keys.p256dh[0] == 4 && keys.auth.len() == 16).then_some(keys)
}

/// The RFC 8291 `aes128gcm` body for `plaintext`, from a fresh key and salt.
fn encrypt(ua_public: &[u8], auth: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    use ring::agreement;
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    let private = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).ok()?;
    let as_public = private.compute_public_key().ok()?;
    let mut salt = [0u8; 16];
    rng.fill(&mut salt).ok()?;
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, ua_public);
    agreement::agree_ephemeral(private, &peer, |secret| {
        seal(
            secret,
            as_public.as_ref(),
            ua_public,
            auth,
            &salt,
            plaintext,
        )
    })
    .ok()?
}

/// RFC 8291 section 3.4 and RFC 8188 from the ECDH secret on: one record,
/// no padding.
fn seal(
    ecdh_secret: &[u8],
    as_public: &[u8],
    ua_public: &[u8],
    auth: &[u8],
    salt: &[u8; 16],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    use ring::{aead, hkdf};
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let expand = |prk: &hkdf::Prk, info: &[&[u8]], len: usize| {
        let mut out = vec![0u8; len];
        prk.expand(info, Len(len)).ok()?.fill(&mut out).ok()?;
        Some(out)
    };
    // Delimiter and tag must fit the one record.
    if plaintext.len() + 17 > RECORD_SIZE as usize {
        return None;
    }
    let prk_key = hkdf::Salt::new(hkdf::HKDF_SHA256, auth).extract(ecdh_secret);
    let ikm = expand(&prk_key, &[b"WebPush: info\0", ua_public, as_public], 32)?;
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(&ikm);
    let cek = expand(&prk, &[b"Content-Encoding: aes128gcm\0"], 16)?;
    let nonce = expand(&prk, &[b"Content-Encoding: nonce\0"], 12)?;
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &cek).ok()?);
    let mut record = plaintext.to_vec();
    record.push(2);
    key.seal_in_place_append_tag(
        aead::Nonce::try_assume_unique_for_key(&nonce).ok()?,
        aead::Aad::empty(),
        &mut record,
    )
    .ok()?;
    let mut body = Vec::with_capacity(21 + as_public.len() + record.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(u8::try_from(as_public.len()).ok()?);
    body.extend_from_slice(as_public);
    body.extend_from_slice(&record);
    Some(body)
}

/// An `https` URL with a host and no user info (vetted for public addresses
/// separately).
pub(crate) fn push_url(value: &str) -> Option<url::Url> {
    let url = url::Url::parse(value).ok()?;
    (value.len() <= MAX_URL
        && url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none())
    .then_some(url)
}

/// Resolve the URL's host now: a private or local target is refused at
/// create time (and again at every POST).
pub(crate) async fn vet_url(url: &url::Url) -> Result<(), String> {
    let host = match url.host() {
        Some(url::Host::Domain(name)) => name.to_owned(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err("the URL has no host".into()),
    };
    let port = url.port_or_known_default().unwrap_or(443);
    crate::imap_migration::vetted_addresses(&host, port, false)
        .await
        .map(drop)
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn utc_date(seconds: i64) -> String {
    crate::rmail_http::rfc3339(UNIX_EPOCH + Duration::from_secs(seconds.max(0) as u64))
}

/// `expires` as Unix seconds, lowered to [`MAX_EXPIRES`]; null is the maximum.
fn expires_arg(value: Option<&Value>) -> Result<i64, &'static str> {
    let latest = now_seconds() + MAX_EXPIRES.as_secs() as i64;
    let text = match value {
        None | Some(Value::Null) => return Ok(latest),
        Some(Value::String(text)) => text,
        Some(_) => return Err("expires must be a UTCDate"),
    };
    // Fractional seconds are allowed and dropped.
    let whole = match text.split_once('.') {
        Some((head, _)) if text.ends_with('Z') => format!("{head}Z"),
        _ => text.clone(),
    };
    let seconds =
        crate::rmail_http::parse_rfc3339(&whole).map_err(|_| "expires must be a UTCDate")? as i64;
    if seconds <= now_seconds() {
        return Err("expires is in the past");
    }
    Ok(seconds.min(latest))
}

/// `types`: null (every type) or a short list of short names.
fn types_arg(value: Option<&Value>) -> Result<Option<Vec<String>>, &'static str> {
    if value.is_none_or(Value::is_null) {
        return Ok(None);
    }
    let types = string_list(value, "types").map_err(|_| "types must be a list of strings")?;
    if types.len() > MAX_TYPES || types.iter().any(|t| t.is_empty() || t.len() > 64) {
        return Err("too many or too long types");
    }
    Ok(Some(types))
}

fn pool(context: &Context) -> Result<sqlx::PgPool, Value> {
    context
        .state
        .webmail
        .pool
        .clone()
        .ok_or_else(|| error("unknownMethod", "PushSubscription needs the database"))
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Handle::current().block_on(future)
}

fn or_null(map: Map<String, Value>) -> Value {
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

/// The request's credential binding: push subscriptions are only seen by the
/// credential that created them (RFC 8620 7.2.1). A webmail sign-in adds a
/// line naming its session (a binding has no control characters), so the
/// session sees only its own, and signing out ends them
/// ([`end_webmail_sessions`]).
fn credential(context: &Context) -> Result<String, Value> {
    let binding = context.grant.as_ref().map(|grant| grant.binding());
    let binding = binding.ok_or_else(|| {
        error(
            "forbidden",
            "PushSubscription needs a password, app password or webmail sign-in",
        )
    })?;
    Ok(match &context.webmail_session {
        Some((id, _)) => format!("{binding}{}", session_line(id)),
        None => binding,
    })
}

/// What a webmail session adds to the credential binding.
fn session_line(id: &str) -> String {
    format!("\nwebmail {id}")
}

/// `expires` no later than the webmail session's own expiry, if any.
fn session_capped(context: &Context, expires: i64) -> i64 {
    context
        .webmail_session
        .as_ref()
        .map_or(expires, |(_, end)| expires.min(*end as i64))
}

/// End the push subscriptions made with these webmail sessions (signed out,
/// ended from the session list or by an admin). The rows are shared, so
/// this holds on every instance.
pub(crate) async fn end_webmail_sessions(pool: sqlx::PgPool, ended: Vec<(String, String)>) {
    for (address, id) in ended {
        let done = sqlx::query(
            "DELETE FROM rmail.jmap_push_subscriptions
             WHERE address = $1 AND right(credential, length($2)) = $2",
        )
        .bind(&address)
        .bind(session_line(&id))
        .execute(&pool)
        .await;
        if done.is_err() {
            eprintln!(
                "rmail: the push subscriptions of a signed-out session stay until it expires"
            );
        }
    }
}

/// Every push subscription `address` made through a webmail session, but
/// `keep`'s (admin "sign out everywhere", "sign out other sessions"),
/// sessions on any instance.
pub(crate) async fn end_all_webmail_sessions(
    pool: &sqlx::PgPool,
    address: &str,
    keep: Option<&str>,
) {
    let keep = keep.map(session_line).unwrap_or_default();
    let done = sqlx::query(
        "DELETE FROM rmail.jmap_push_subscriptions
         WHERE address = $1 AND strpos(credential, $2) > 0
           AND ($3 = '' OR right(credential, length($3)) <> $3)",
    )
    .bind(address)
    .bind(session_line(""))
    .bind(keep)
    .execute(pool)
    .await;
    if done.is_err() {
        eprintln!("rmail: the push subscriptions of signed-out sessions stay until they expire");
    }
}

type Row = (String, String, bool, String, Option<Vec<String>>, i64);

pub(super) fn push_get(context: &mut Context, args: &Args) -> Result<Value, Value> {
    let pool = pool(context)?;
    let credential = credential(context)?;
    let ids = ids_arg(args)?;
    let properties = match args.get("properties") {
        None | Some(Value::Null) => PROPERTIES.iter().map(|p| (*p).to_owned()).collect(),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item.as_str() {
                    Some("url" | "keys") => {
                        return Err(error("forbidden", "url and keys are never returned"));
                    }
                    Some(name) if PROPERTIES.contains(&name) => out.push(name.to_owned()),
                    _ => return Err(invalid(&format!("unsupported property: {item}"))),
                }
            }
            out
        }
        Some(_) => return Err(invalid("properties must be an array or null")),
    };
    let rows: Vec<Row> = block_on(
        sqlx::query_as(
            "SELECT id, device_client_id, verified, verification_code, types,
                    extract(epoch FROM expires_at)::bigint
             FROM rmail.jmap_push_subscriptions
             WHERE address = $1 AND credential = $2 AND expires_at > clock_timestamp()
             ORDER BY id",
        )
        .bind(&context.address)
        .bind(&credential)
        .fetch_all(&pool),
    )
    .map_err(|_| error("serverFail", "the database is unavailable"))?;
    let mut list = Vec::new();
    for (id, device, verified, code, types, expires) in &rows {
        if ids.as_ref().is_some_and(|ids| !ids.contains(id)) {
            continue;
        }
        // The code proves the client got the verification push: it is never
        // handed back before the client sent it.
        let all = json!({
            "id": id,
            "deviceClientId": device,
            "verificationCode": verified.then_some(code),
            "expires": utc_date(*expires),
            "types": types,
        });
        list.push(super::mail::pick(all, &Some(properties.clone()), "id"));
    }
    let not_found: Vec<&String> = ids
        .iter()
        .flatten()
        .filter(|id| !rows.iter().any(|row| &row.0 == *id))
        .collect();
    Ok(json!({ "list": list, "notFound": not_found }))
}

pub(super) fn push_set(context: &mut Context, args: &Args) -> Result<Value, Value> {
    let pool = pool(context)?;
    let credential = credential(context)?;
    if args.get("ifInState").is_some_and(|s| !s.is_null()) {
        return Err(invalid("PushSubscription/set takes no ifInState"));
    }
    let create = object_arg(args, "create")?;
    let update = object_arg(args, "update")?;
    let destroy = string_list(args.get("destroy"), "destroy")?;
    let count = create.map_or(0, Map::len) + update.map_or(0, Map::len) + destroy.len();
    if count > MAX_OBJECTS_IN_SET {
        return Err(error("requestTooLarge", "too many objects"));
    }
    let (mut created, mut not_created) = (Map::new(), Map::new());
    for (key, item) in create.into_iter().flatten() {
        let result = item
            .as_object()
            .ok_or_else(|| set_error("invalidProperties", "expected an object", &[]))
            .and_then(|item| create_one(context, &pool, &credential, item));
        match result {
            Ok(object) => {
                context.created.insert(key.clone(), object["id"].clone());
                created.insert(key.clone(), object);
            }
            Err(error) => {
                not_created.insert(key.clone(), error);
            }
        }
    }
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    for (id, patch) in update.into_iter().flatten() {
        let id = resolve_id(context, id);
        let result = patch
            .as_object()
            .ok_or_else(|| set_error("invalidProperties", "expected an object", &[]))
            .and_then(|patch| update_one(context, &pool, &credential, &id, patch));
        match result {
            Ok(changed) => {
                updated.insert(id, changed);
            }
            Err(error) => {
                not_updated.insert(id, error);
            }
        }
    }
    let ids: Vec<String> = destroy.iter().map(|id| resolve_id(context, id)).collect();
    let gone: Vec<String> = if ids.is_empty() {
        Vec::new()
    } else {
        block_on(
            sqlx::query_scalar(
                "DELETE FROM rmail.jmap_push_subscriptions
                 WHERE address = $1 AND credential = $2 AND id = ANY($3) RETURNING id",
            )
            .bind(&context.address)
            .bind(&credential)
            .bind(&ids)
            .fetch_all(&pool),
        )
        .map_err(|_| error("serverFail", "the database is unavailable"))?
    };
    let not_destroyed: Map<String, Value> = ids
        .iter()
        .filter(|id| !gone.contains(id))
        .map(|id| {
            (
                id.clone(),
                set_error("notFound", "no such subscription", &[]),
            )
        })
        .collect();
    Ok(json!({
        "created": or_null(created),
        "updated": or_null(updated),
        "destroyed": if gone.is_empty() { Value::Null } else { json!(gone) },
        "notCreated": or_null(not_created),
        "notUpdated": or_null(not_updated),
        "notDestroyed": or_null(not_destroyed),
    }))
}

fn create_one(
    context: &Context,
    pool: &sqlx::PgPool,
    credential: &str,
    item: &Args,
) -> Result<Value, Value> {
    let bad = |text: &str, property: &str| set_error("invalidProperties", text, &[property]);
    if let Some(unknown) = item.keys().find(|key| {
        ![
            "deviceClientId",
            "url",
            "keys",
            "verificationCode",
            "expires",
            "types",
        ]
        .contains(&key.as_str())
    }) {
        return Err(bad("this property cannot be set", unknown));
    }
    let device = item
        .get("deviceClientId")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty() && d.len() <= 255)
        .ok_or_else(|| bad("deviceClientId must be a string", "deviceClientId"))?;
    let url_text = item.get("url").and_then(Value::as_str).unwrap_or_default();
    let url =
        push_url(url_text).ok_or_else(|| bad("url must be an https:// URL with a host", "url"))?;
    let keys = match item.get("keys") {
        None | Some(Value::Null) => None,
        Some(value) => Some((
            parse_keys(value).ok_or_else(|| {
                bad(
                    "keys must hold a base64url P-256 point (p256dh) and 16-byte auth",
                    "keys",
                )
            })?,
            value.to_string(),
        )),
    };
    if item.get("verificationCode").is_some_and(|c| !c.is_null()) {
        return Err(bad(
            "verificationCode must be null on create",
            "verificationCode",
        ));
    }
    let expires = expires_arg(item.get("expires")).map_err(|text| bad(text, "expires"))?;
    let expires = session_capped(context, expires);
    let types = types_arg(item.get("types")).map_err(|text| bad(text, "types"))?;
    let unavailable = || set_error("forbidden", "the database is unavailable", &[]);
    // Check the per-account cap before burning create quota or doing DNS lookups.
    let existing: i64 = block_on(
        sqlx::query_scalar(
            "SELECT count(*) FROM rmail.jmap_push_subscriptions \
             WHERE address = $1 AND expires_at > clock_timestamp()",
        )
        .bind(&context.address)
        .fetch_one(pool),
    )
    .map_err(|_| unavailable())?;
    if existing >= MAX_PER_ADDRESS {
        return Err(set_error(
            "overQuota",
            "too many push subscriptions for this account",
            &[],
        ));
    }
    // Counted in PostgreSQL (every instance), in fixed hourly windows.
    let creates: i32 = block_on(
        sqlx::query_scalar(
            "INSERT INTO rmail.jmap_push_creates AS c (address, window_start, creates)
             VALUES ($1, clock_timestamp(), 1)
             ON CONFLICT (address) DO UPDATE SET
                 window_start = CASE WHEN c.window_start <= clock_timestamp() - interval '1 hour'
                                THEN clock_timestamp() ELSE c.window_start END,
                 creates = CASE WHEN c.window_start <= clock_timestamp() - interval '1 hour'
                           THEN 1 ELSE least(c.creates, $2) + 1 END
             RETURNING creates",
        )
        .bind(&context.address)
        .bind(MAX_CREATES_PER_HOUR)
        .fetch_one(pool),
    )
    .map_err(|_| unavailable())?;
    if creates > MAX_CREATES_PER_HOUR {
        return Err(set_error(
            "overQuota",
            "too many subscriptions created in the last hour",
            &[],
        ));
    }
    // The reason stays in the log: it would tell the client what a host
    // name resolves to from here.
    block_on(vet_url(&url)).map_err(|text| {
        eprintln!("rmail: push subscription url refused: {text}");
        bad("url refused", "url")
    })?;
    let id = crate::util::random_hex(12)
        .map(|hex| format!("P{hex}"))
        .ok_or_else(unavailable)?;
    let code = crate::util::random_hex(16).ok_or_else(unavailable)?;
    let sealed_url =
        crate::secret_box::seal(SECRET_CONTEXT, url.as_str()).map_err(|_| unavailable())?;
    let sealed_keys = keys
        .as_ref()
        .map(|(_, text)| crate::secret_box::seal(SECRET_CONTEXT, text))
        .transpose()
        .map_err(|_| unavailable())?;
    let stored = block_on(async {
        let mut tx = pool.begin().await?;
        crate::mailbox_admin::lock_address(&mut tx, &context.address.to_ascii_lowercase()).await?;
        let result = sqlx::query(
            "INSERT INTO rmail.jmap_push_subscriptions
                (id, address, device_client_id, url, keys, verification_code, types,
                 expires_at, credential)
             SELECT $1, $2, $3, $4, $5, $6, $7, to_timestamp($8), $10
             WHERE (SELECT count(*) FROM rmail.jmap_push_subscriptions
                    WHERE address = $2 AND expires_at > clock_timestamp()) < $9",
        )
        .bind(&id)
        .bind(&context.address)
        .bind(device)
        .bind(&sealed_url)
        .bind(&sealed_keys)
        .bind(&code)
        .bind(&types)
        .bind(expires as f64)
        .bind(MAX_PER_ADDRESS)
        .bind(credential)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(result)
    })
    .map_err(|_| unavailable())?;
    if stored.rows_affected() != 1 {
        return Err(set_error(
            "overQuota",
            "too many push subscriptions for this account",
            &[],
        ));
    }
    // A sign-out that ran during the insert: its delete missed this row.
    if let Some((session, _)) = &context.webmail_session
        && !context.state.webmail.users.session_alive(session)
    {
        let _ = block_on(
            sqlx::query("DELETE FROM rmail.jmap_push_subscriptions WHERE id = $1")
                .bind(&id)
                .execute(pool),
        );
        return Err(set_error("forbidden", "the session has ended", &[]));
    }
    // The one POST an unverified URL gets; the request does not wait for it.
    let verification = json!({
        "@type": "PushVerification",
        "pushSubscriptionId": id,
        "verificationCode": code,
    })
    .to_string();
    let push = context.state.push.clone();
    let url = url.to_string();
    tokio::runtime::Handle::current().spawn(async move {
        let keys = keys.map(|(keys, _)| keys);
        if let Err(error) = push
            .post(&url, keys.as_ref(), verification.as_bytes())
            .await
        {
            eprintln!("rmail: JMAP push verification failed: {error}");
        }
    });
    Ok(json!({ "id": id, "expires": utc_date(expires) }))
}

fn update_one(
    context: &Context,
    pool: &sqlx::PgPool,
    credential: &str,
    id: &str,
    patch: &Args,
) -> Result<Value, Value> {
    let bad = |text: &str, property: &str| set_error("invalidProperties", text, &[property]);
    if let Some(fixed) = patch
        .keys()
        .find(|key| !["verificationCode", "expires", "types"].contains(&key.as_str()))
    {
        return Err(bad("this property cannot be changed", fixed));
    }
    let unavailable = || set_error("forbidden", "the database is unavailable", &[]);
    let code: Option<String> = block_on(
        sqlx::query_scalar(
            "SELECT verification_code FROM rmail.jmap_push_subscriptions
             WHERE id = $1 AND address = $2 AND credential = $3
                 AND expires_at > clock_timestamp()",
        )
        .bind(id)
        .bind(&context.address)
        .bind(credential)
        .fetch_optional(pool),
    )
    .map_err(|_| unavailable())?;
    let code = code.ok_or_else(|| set_error("notFound", "no such subscription", &[]))?;
    let verify = match patch.get("verificationCode") {
        None | Some(Value::Null) => false,
        Some(Value::String(sent)) if *sent == code => true,
        Some(_) => return Err(bad("wrong verification code", "verificationCode")),
    };
    let expires = patch
        .contains_key("expires")
        .then(|| expires_arg(patch.get("expires")).map(|e| session_capped(context, e)))
        .transpose()
        .map_err(|text| bad(text, "expires"))?;
    let types = types_arg(patch.get("types")).map_err(|text| bad(text, "types"))?;
    block_on(
        sqlx::query(
            "UPDATE rmail.jmap_push_subscriptions
             SET verified = verified OR $3,
                 expires_at = COALESCE(to_timestamp($4), expires_at),
                 types = CASE WHEN $5 THEN $6 ELSE types END
             WHERE id = $1 AND address = $2 AND credential = $7",
        )
        .bind(id)
        .bind(&context.address)
        .bind(verify)
        .bind(expires.map(|e| e as f64))
        .bind(patch.contains_key("types"))
        .bind(&types)
        .bind(credential)
        .execute(pool),
    )
    .map_err(|_| unavailable())?;
    // The server may lower `expires`: say what it became.
    Ok(expires.map_or(Value::Null, |e| json!({ "expires": utc_date(e) })))
}

/// One verified subscription, as a pass reads it; the last field: a claim
/// whose lease ran out before its POST was confirmed (or a pause ended).
type Subscription = (
    String,
    String,
    String,
    Option<String>,
    Option<Vec<String>>,
    Option<String>,
    String,
    bool,
);

impl JmapState {
    /// Push StateChanges in the background, every [`POLL`]; nothing without
    /// a database.
    pub fn spawn_push(self: &Arc<Self>) {
        if self.webmail.pool.is_none() {
            return;
        }
        let state = self.clone();
        tokio::spawn(async move {
            loop {
                state.push_pass().await;
                tokio::time::sleep(POLL).await;
            }
        });
    }

    /// One pass: drop expired subscriptions, then claim and send a
    /// StateChange to every verified one whose states moved. POSTs run in
    /// their own tasks and never hold the pass up.
    pub async fn push_pass(&self) {
        let Some(pool) = self.webmail.pool.clone() else {
            return;
        };
        let _ = sqlx::query(
            "DELETE FROM rmail.jmap_push_subscriptions WHERE expires_at <= clock_timestamp()",
        )
        .execute(&pool)
        .await;
        let _ = sqlx::query(
            "DELETE FROM rmail.jmap_push_creates
             WHERE window_start <= clock_timestamp() - interval '1 hour'",
        )
        .execute(&pool)
        .await;
        // Unverified subscriptions too: a revoked credential's must not hold
        // the per-address cap until they expire.
        let Ok(credentials) = sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT credential FROM rmail.jmap_push_subscriptions LIMIT $1",
        )
        .bind(MAX_PASS)
        .fetch_all(&pool)
        .await
        else {
            return;
        };
        lock(&self.push.checked).retain(|credential, _| credentials.contains(credential));
        let mut live = std::collections::HashSet::new();
        for credential in credentials {
            if self.push_credential_live(&pool, &credential).await {
                live.insert(credential);
            }
        }
        let Ok(rows) = sqlx::query_as::<_, Subscription>(
            "SELECT id, address, url, keys, types, pushed, credential,
                 paused_until IS NOT NULL
             FROM rmail.jmap_push_subscriptions
             WHERE verified AND expires_at > clock_timestamp()
                 AND (paused_until IS NULL OR paused_until <= clock_timestamp())
             ORDER BY address LIMIT $1",
        )
        .bind(MAX_PASS)
        .fetch_all(&pool)
        .await
        else {
            return;
        };
        let mut by_address: BTreeMap<String, Vec<Subscription>> = BTreeMap::new();
        for row in rows {
            if live.contains(&row.6) {
                by_address.entry(row.1.clone()).or_default().push(row);
            }
        }
        lock(&self.push.seen).retain(|address, _| by_address.contains_key(address));
        for (address, subscriptions) in by_address {
            let Some((user, domain)) = address.split_once('@') else {
                continue;
            };
            let Ok(path) = crate::user_mailbox::user_maildir_path(
                &self.webmail.mail_root,
                &crate::imap::AuthenticatedUser {
                    username: user.to_owned(),
                    domain: Some(domain.to_owned()),
                },
            ) else {
                continue;
            };
            if !path.is_dir() {
                continue;
            }
            let Ok(mailbox) = self.webmail.open_address(&address) else {
                continue;
            };
            let Some(states) = self.push_states(&address, mailbox).await else {
                continue;
            };
            let account = account_id(&address);
            for (id, _, url, keys, types, pushed, _, unconfirmed) in subscriptions {
                let changed = super::events::changed(types.as_deref(), &states);
                if changed.is_empty() {
                    continue;
                }
                let body = json!({
                    "@type": "StateChange",
                    "changed": { account.clone(): changed },
                })
                .to_string();
                if pushed.as_deref() == Some(body.as_str()) && !unconfirmed {
                    continue;
                }
                // The claim is a lease in `paused_until`: a crash between
                // claim and POST leaves it to run out, and the next pass
                // claims the same StateChange again.
                let claimed = sqlx::query(
                    "UPDATE rmail.jmap_push_subscriptions
                     SET pushed = $2, paused_until = clock_timestamp() + make_interval(secs => $3)
                     WHERE id = $1 AND verified
                         AND (paused_until IS NULL OR paused_until <= clock_timestamp())
                         AND (pushed IS DISTINCT FROM $2 OR paused_until IS NOT NULL)",
                )
                .bind(&id)
                .bind(&body)
                .bind(LEASE.as_secs_f64())
                .execute(&pool)
                .await
                .is_ok_and(|done| done.rows_affected() == 1);
                if claimed {
                    tokio::spawn(deliver(
                        self.push.clone(),
                        pool.clone(),
                        id,
                        url,
                        keys,
                        body,
                    ));
                }
            }
        }
    }

    /// Whether the credential that created subscriptions is still current,
    /// checked at most every [`RECHECK`]. A changed or revoked one (new
    /// password, deleted app password, disabled or deleted mailbox) loses its
    /// subscriptions (RFC 8620 7.2); a check that cannot tell keeps them.
    /// The binding carries the mailbox's exact stored spelling, so a
    /// mixed-case mailbox is found although rows hold the lower-case address.
    async fn push_credential_live(&self, pool: &sqlx::PgPool, credential: &str) -> bool {
        let fresh = lock(&self.push.checked)
            .get(credential)
            .is_some_and(|at| at.elapsed() < self.push.recheck);
        if fresh {
            return true;
        }
        // Without the webmail session line: that ends with the session.
        let binding = credential.split('\n').next().unwrap_or_default();
        match self
            .webmail
            .users
            .authenticator()
            .binding_current(binding)
            .await
        {
            Ok(true) => {
                lock(&self.push.checked).insert(credential.to_owned(), Instant::now());
                true
            }
            Ok(false) => {
                let _ =
                    sqlx::query("DELETE FROM rmail.jmap_push_subscriptions WHERE credential = $1")
                        .bind(credential)
                        .execute(pool)
                        .await;
                false
            }
            Err(_) => false,
        }
    }

    /// The account's states, recomputed only when a folder's change token
    /// moved (or cannot be read).
    async fn push_states(&self, address: &str, mailbox: UserMailbox) -> Option<(String, String)> {
        let cached = lock(&self.push.seen).get(address).cloned();
        let (tokens, states) = tokio::task::spawn_blocking(move || {
            let tokens = super::events::tokens(&mailbox);
            let known = tokens
                .as_ref()
                .is_some_and(|t| t.iter().all(|(_, token)| token.is_some()));
            match cached {
                Some((old, states)) if known && tokens.as_ref() == Some(&old) => {
                    (tokens, Some(states))
                }
                _ => (tokens, super::events::states(&mailbox)),
            }
        })
        .await
        .ok()?;
        let mut seen = lock(&self.push.seen);
        match (tokens, &states) {
            (Some(tokens), Some(states)) => {
                seen.insert(address.to_owned(), (tokens, states.clone()));
            }
            _ => {
                seen.remove(address);
            }
        }
        states
    }
}

/// Send one claimed StateChange. 404/410 end the subscription (RFC 8030);
/// any other failure, 429 included, releases the claim and waits
/// [`BACKOFF`] before the next try.
async fn deliver(
    push: Arc<Push>,
    pool: sqlx::PgPool,
    id: String,
    url: String,
    keys: Option<String>,
    body: String,
) {
    let result = async {
        let url = crate::secret_box::open(SECRET_CONTEXT, &url)
            .map_err(|_| "the stored push URL cannot be decrypted".to_owned())?;
        let keys = match keys {
            None => None,
            Some(sealed) => Some(
                crate::secret_box::open(SECRET_CONTEXT, &sealed)
                    .ok()
                    .and_then(|text| serde_json::from_str(&text).ok())
                    .and_then(|value: Value| parse_keys(&value))
                    .ok_or_else(|| "the stored push keys cannot be read".to_owned())?,
            ),
        };
        push.post(&url, keys.as_ref(), body.as_bytes()).await
    }
    .await;
    match result {
        Ok(200..=299) => {
            // Delivered: the claim stands for good.
            let _ = sqlx::query(
                "UPDATE rmail.jmap_push_subscriptions SET paused_until = NULL
                 WHERE id = $1 AND pushed = $2",
            )
            .bind(&id)
            .bind(&body)
            .execute(&pool)
            .await;
        }
        Ok(404 | 410) => {
            let _ = sqlx::query("DELETE FROM rmail.jmap_push_subscriptions WHERE id = $1")
                .bind(&id)
                .execute(&pool)
                .await;
        }
        failure => {
            match failure {
                Ok(code) => eprintln!("rmail: JMAP push answered {code}"),
                Err(error) => eprintln!("rmail: JMAP push failed: {error}"),
            }
            // The pause is in PostgreSQL, so no instance retries before it ends.
            let _ = sqlx::query(
                "UPDATE rmail.jmap_push_subscriptions
                 SET paused_until = clock_timestamp() + make_interval(secs => $3),
                     pushed = CASE WHEN pushed = $2 THEN NULL ELSE pushed END
                 WHERE id = $1",
            )
            .bind(&id)
            .bind(&body)
            .bind(BACKOFF.as_secs_f64())
            .execute(&pool)
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .unwrap()
    }

    /// RFC 8291 appendix A, from the ECDH secret on.
    #[test]
    fn web_push_encryption_matches_rfc_8291() {
        let salt: [u8; 16] = b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let body = seal(
            &b64("kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs"),
            &b64("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIg Dll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"),
            &b64("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcx aOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            &salt,
            b"When I grow up, I want to be a watermelon",
        )
        .unwrap();
        let mut expected = b64(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z 9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml \
             mlMoZIIgDll6e3vCYLocInmYWAmS6Tlz AC8wEqKK6PBru3jl7A8",
        );
        assert_eq!(expected.len(), 86);
        expected.extend(b64(
            "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrd irN6GcG7sFz1y1sqLgVi1VhjVkHsUoEs bI_0LpXMuGvnzQ",
        ));
        assert_eq!(body, expected);
        // A body past one record is refused, not split.
        assert!(seal(&[0; 32], &[4; 65], &[4; 65], &[0; 16], &salt, &[0; 4080]).is_none());
    }

    #[test]
    fn encryption_runs_with_a_fresh_key() {
        let ua = ring::agreement::EphemeralPrivateKey::generate(
            &ring::agreement::ECDH_P256,
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();
        let ua_public = ua.compute_public_key().unwrap();
        let body = encrypt(ua_public.as_ref(), &[7; 16], b"{}").unwrap();
        // Salt, record size, key id length and key, then data + delimiter + tag.
        assert_eq!(body.len(), 16 + 4 + 1 + 65 + 2 + 1 + 16);
        assert_eq!(&body[16..21], &[0, 0, 16, 0, 65]);
        assert!(
            encrypt(&[4; 65], &[7; 16], b"{}").is_none(),
            "not a curve point"
        );
    }

    #[test]
    fn keys_urls_expires_and_types_are_checked() {
        let point = format!("B{}", "A".repeat(86));
        assert!(parse_keys(&json!({"p256dh": point, "auth": "AAAAAAAAAAAAAAAAAAAAAA"})).is_some());
        assert!(parse_keys(&json!({"p256dh": point, "auth": "AAAA"})).is_none());
        assert!(parse_keys(&json!({"p256dh": "AAAA", "auth": "AAAAAAAAAAAAAAAAAAAAAA"})).is_none());
        assert!(parse_keys(&json!({"p256dh": point})).is_none());
        assert!(push_url("https://push.example.com/x?y=1").is_some());
        for url in [
            "http://push.example.com/x",
            "https://user:pw@push.example.com/",
            "ftp://push.example.com/",
            "not a url",
        ] {
            assert!(push_url(url).is_none(), "{url}");
        }
        let latest = now_seconds() + MAX_EXPIRES.as_secs() as i64;
        assert!(expires_arg(None).unwrap() >= latest - 1);
        assert!(expires_arg(Some(&json!("2999-01-01T00:00:00Z"))).unwrap() <= latest);
        let soon = utc_date(now_seconds() + 3600);
        assert_eq!(utc_date(expires_arg(Some(&json!(soon))).unwrap()), soon);
        let fraction = soon.replace('Z', ".250Z");
        assert_eq!(utc_date(expires_arg(Some(&json!(fraction))).unwrap()), soon);
        assert!(expires_arg(Some(&json!("2000-01-01T00:00:00Z"))).is_err());
        assert!(expires_arg(Some(&json!("tomorrow"))).is_err());
        assert_eq!(
            types_arg(Some(&json!(["Email"]))).unwrap(),
            Some(vec!["Email".to_owned()])
        );
        assert_eq!(types_arg(Some(&Value::Null)).unwrap(), None);
        assert!(types_arg(Some(&json!("Email"))).is_err());
        assert!(types_arg(Some(&json!(vec!["Email"; 33]))).is_err());
    }

    #[test]
    fn vapid_tokens_verify_with_the_advertised_key() {
        let der = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();
        let vapid = Vapid::from_pkcs8(der.as_ref()).unwrap();
        let now = 1_700_000_000;
        let value = vapid_authorization(
            &vapid,
            "mailto:postmaster@example.test",
            "https://push.example.net:8443/send/abc?x=1",
            now,
        )
        .unwrap();
        let (token, key) = value
            .strip_prefix("vapid t=")
            .and_then(|rest| rest.split_once(", k="))
            .unwrap();
        assert_eq!(key, vapid.public);
        let public = b64(key);
        assert_eq!((public.len(), public[0]), (65, 4));
        let (input, signature) = token.rsplit_once('.').unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &public)
            .verify(input.as_bytes(), &b64(signature))
            .expect("ES256 signature");
        let (header, claims) = input.split_once('.').unwrap();
        let header: Value = serde_json::from_slice(&b64(header)).unwrap();
        assert_eq!(header, json!({"typ": "JWT", "alg": "ES256"}));
        let claims: Value = serde_json::from_slice(&b64(claims)).unwrap();
        assert_eq!(
            claims,
            json!({
                "aud": "https://push.example.net:8443",
                "exp": now + VAPID_LIFETIME,
                "sub": "mailto:postmaster@example.test",
            })
        );
        const { assert!(VAPID_LIFETIME <= 24 * 3600) };
        assert!(Vapid::from_pkcs8(b"not a key").is_err());
    }

    #[test]
    fn vapid_contacts_are_checked() {
        for good in ["mailto:ops@example.test", "https://example.test/contact"] {
            assert_eq!(vapid_contact(good).as_deref(), Some(good));
        }
        for bad in [
            "",
            "ops@example.test",
            "mailto:nobody",
            "http://example.test/",
            "mailto:a@b\r\nX-Evil: 1",
        ] {
            assert!(vapid_contact(bad).is_none(), "{bad:?}");
        }
        assert_eq!(
            default_contact("https://mail.example.test:8443"),
            "mailto:postmaster@mail.example.test"
        );
    }

    #[tokio::test]
    async fn private_push_targets_are_refused() {
        for url in [
            "https://127.0.0.1/push",
            "https://[::1]/push",
            "https://10.1.2.3/push",
            "https://192.168.0.1/push",
            "https://169.254.169.254/latest",
            "https://[fd00::1]/push",
            "https://[fe80::1]/push",
            "https://[::ffff:127.0.0.1]/push",
        ] {
            let error = vet_url(&push_url(url).unwrap()).await.unwrap_err();
            assert!(error.contains("private"), "{url}: {error}");
            let error = crate::alerting::post_https(url, "", b"{}")
                .await
                .unwrap_err();
            assert!(error.contains("private"), "{url}: {error}");
        }
    }
}
