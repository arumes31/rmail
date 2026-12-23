//! Passkey (WebAuthn) sign-in for admin accounts and mailboxes.
//!
//! The relying party id is the mail host name; the expected browser origin is
//! `WEBAUTHN_ORIGIN` (default `https://<MAIL_HOSTNAME>`). Verification is done
//! by `webauthn-rs`; credentials are stored in `rmail.admin_passkeys` and
//! `rmail.mailbox_passkeys` (migration 44) through `rmail_app`-only functions.
//!
//! Sign-in is discoverable: the browser offers the passkeys it holds for this
//! host, so no user name is sent and the server never reveals whether an
//! account has passkeys. Each ceremony gets a random request id that maps to
//! the server-side state in a bounded in-memory store for [`CHALLENGE_TTL`];
//! every request id works once. Signed-in owners register, list, rename and
//! delete their own passkeys. Bearer tokens only, no cookies (no CSRF).
//!
//! ```text
//! GET    /api/v1/admin/session/passkeys            own passkeys (admin session)
//! POST   /api/v1/admin/session/passkeys/options    -> {request, options}
//! POST   /api/v1/admin/session/passkeys            {request, name, credential}
//! PUT    /api/v1/admin/session/passkeys/{id}       {name}
//! DELETE /api/v1/admin/session/passkeys/{id}
//! POST   /api/v1/admin/session/passkey/options     -> {request, options}
//! POST   /api/v1/admin/session/passkey             {request, credential} -> session
//! (the same under /api/v1/user/passkeys and /api/v1/user/session/passkey)
//! ```

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
};

use crate::admin_audit::{client_ip, reply};
use crate::admin_session::{AdminUserLookup, SessionStore};
use crate::user_quarantine::UserQuarantineState;

/// How long a started registration or sign-in stays valid.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);
/// Pending ceremonies kept at once per store; the oldest is dropped beyond this.
pub const MAX_PENDING: usize = 1024;
/// Pending sign-ins one client (address bucket) may hold: beyond it that
/// client's own oldest goes, so a flood of option requests cannot evict the
/// ceremonies of other people.
pub const MAX_PENDING_PER_CLIENT: usize = 8;
/// Passkeys per account or mailbox (also enforced in SQL).
pub const MAX_PASSKEYS: usize = 20;
pub const MAX_NAME_BYTES: usize = 100;
const DB_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Admin,
    Mailbox,
}

/// Bounded single-use store with a fixed time to live.
pub struct ChallengeStore<T> {
    capacity: usize,
    ttl_ms: u64,
    entries: Mutex<HashMap<String, (u64, T)>>,
}

impl<T> ChallengeStore<T> {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_ms: ttl.as_millis() as u64,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Keep `value` and return its new random id (`None` without randomness).
    pub fn insert(&self, value: T, now_ms: u64) -> Option<String> {
        self.insert_capped(value, now_ms, usize::MAX, |_| false)
    }

    /// [`Self::insert`], first dropping the oldest entries matching `same`
    /// while `cap` or more of them are pending.
    pub fn insert_capped(
        &self,
        value: T,
        now_ms: u64,
        cap: usize,
        same: impl Fn(&T) -> bool,
    ) -> Option<String> {
        let id = crate::util::random_hex(16)?;
        let mut entries = self.entries.lock().ok()?;
        entries.retain(|_, (expires, _)| *expires > now_ms);
        let mut own: Vec<(u64, String)> = entries
            .iter()
            .filter(|(_, (_, value))| same(value))
            .map(|(key, (expires, _))| (*expires, key.clone()))
            .collect();
        own.sort();
        for (_, key) in own.iter().take((own.len() + 1).saturating_sub(cap.max(1))) {
            entries.remove(key);
        }
        while entries.len() >= self.capacity {
            let oldest = entries
                .iter()
                .min_by_key(|(_, (expires, _))| *expires)
                .map(|(key, _)| key.clone())?;
            entries.remove(&oldest);
        }
        entries.insert(id.clone(), (now_ms.saturating_add(self.ttl_ms), value));
        Some(id)
    }

    /// Remove and return a live entry; an id works at most once.
    pub fn take(&self, id: &str, now_ms: u64) -> Option<T> {
        let (expires, value) = self.entries.lock().ok()?.remove(id)?;
        (expires > now_ms).then_some(value)
    }

    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .map(|entries| entries.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

enum Pending {
    Register {
        kind: Kind,
        owner: String,
        handle: Uuid,
        state: PasskeyRegistration,
    },
    Login {
        kind: Kind,
        state: DiscoverableAuthentication,
        /// The asking client's address bucket, when known.
        client: Option<String>,
    },
}

/// One stored passkey as listed to its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPasskey {
    pub id: i64,
    pub name: String,
    pub credential_id: Vec<u8>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// The owner and record of a credential presented at sign-in.
#[derive(Clone, Debug)]
pub struct FoundPasskey {
    pub owner: String,
    pub user_handle: Uuid,
    pub passkey: Value,
}

pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ()>> + Send + 'a>>;

/// Passkey storage seam; `owner` is an admin username or a mailbox address.
pub trait PasskeyStore: Send + Sync {
    fn list<'a>(&'a self, kind: Kind, owner: &'a str) -> StoreFuture<'a, Vec<StoredPasskey>>;
    /// `false` when the owner is missing, at its limit, or the credential exists.
    fn add<'a>(
        &'a self,
        kind: Kind,
        owner: &'a str,
        name: &'a str,
        credential_id: &'a [u8],
        user_handle: Uuid,
        passkey: Value,
    ) -> StoreFuture<'a, bool>;
    fn find<'a>(
        &'a self,
        kind: Kind,
        credential_id: &'a [u8],
    ) -> StoreFuture<'a, Option<FoundPasskey>>;
    /// Persist a verified use; `false` when a nonzero counter did not grow.
    fn used<'a>(
        &'a self,
        kind: Kind,
        credential_id: &'a [u8],
        passkey: Value,
        sign_count: i64,
    ) -> StoreFuture<'a, bool>;
    fn rename<'a>(
        &'a self,
        kind: Kind,
        owner: &'a str,
        id: i64,
        name: &'a str,
    ) -> StoreFuture<'a, bool>;
    fn delete<'a>(&'a self, kind: Kind, owner: &'a str, id: i64) -> StoreFuture<'a, bool>;
}

/// Production store through the SECURITY DEFINER functions of migration 44.
pub struct PgPasskeys {
    pool: PgPool,
}

impl PgPasskeys {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn pick(kind: Kind, admin: &'static str, mailbox: &'static str) -> &'static str {
    match kind {
        Kind::Admin => admin,
        Kind::Mailbox => mailbox,
    }
}

async fn timed<T>(query: impl Future<Output = Result<T, sqlx::Error>>) -> Result<T, ()> {
    tokio::time::timeout(DB_TIMEOUT, query)
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

type ListRow = (i64, String, Vec<u8>, i64, Option<i64>);

impl PasskeyStore for PgPasskeys {
    fn list<'a>(&'a self, kind: Kind, owner: &'a str) -> StoreFuture<'a, Vec<StoredPasskey>> {
        let sql = pick(
            kind,
            "SELECT id,name,credential_id,extract(epoch FROM created_at)::bigint,\
             extract(epoch FROM last_used_at)::bigint FROM rmail.admin_passkey_list($1)",
            "SELECT id,name,credential_id,extract(epoch FROM created_at)::bigint,\
             extract(epoch FROM last_used_at)::bigint FROM rmail.mailbox_passkey_list($1)",
        );
        Box::pin(async move {
            let rows: Vec<ListRow> =
                timed(sqlx::query_as(sql).bind(owner).fetch_all(&self.pool)).await?;
            Ok(rows
                .into_iter()
                .map(
                    |(id, name, credential_id, created_at, last_used_at)| StoredPasskey {
                        id,
                        name,
                        credential_id,
                        created_at,
                        last_used_at,
                    },
                )
                .collect())
        })
    }

    fn add<'a>(
        &'a self,
        kind: Kind,
        owner: &'a str,
        name: &'a str,
        credential_id: &'a [u8],
        user_handle: Uuid,
        passkey: Value,
    ) -> StoreFuture<'a, bool> {
        let sql = pick(
            kind,
            "SELECT rmail.admin_passkey_add($1,$2,$3,$4::uuid,$5)",
            "SELECT rmail.mailbox_passkey_add($1,$2,$3,$4::uuid,$5)",
        );
        Box::pin(timed(
            sqlx::query_scalar::<_, bool>(sql)
                .bind(owner)
                .bind(name)
                .bind(credential_id)
                .bind(user_handle.to_string())
                .bind(passkey)
                .fetch_one(&self.pool),
        ))
    }

    fn find<'a>(
        &'a self,
        kind: Kind,
        credential_id: &'a [u8],
    ) -> StoreFuture<'a, Option<FoundPasskey>> {
        let sql = pick(
            kind,
            "SELECT owner,user_handle::text,passkey FROM rmail.admin_passkey_find($1)",
            "SELECT owner,user_handle::text,passkey FROM rmail.mailbox_passkey_find($1)",
        );
        Box::pin(async move {
            let row: Option<(String, String, Value)> = timed(
                sqlx::query_as(sql)
                    .bind(credential_id)
                    .fetch_optional(&self.pool),
            )
            .await?;
            row.map(|(owner, handle, passkey)| {
                Ok(FoundPasskey {
                    owner,
                    user_handle: Uuid::parse_str(&handle).map_err(|_| ())?,
                    passkey,
                })
            })
            .transpose()
        })
    }

    fn used<'a>(
        &'a self,
        kind: Kind,
        credential_id: &'a [u8],
        passkey: Value,
        sign_count: i64,
    ) -> StoreFuture<'a, bool> {
        let sql = pick(
            kind,
            "SELECT rmail.admin_passkey_used($1,$2,$3)",
            "SELECT rmail.mailbox_passkey_used($1,$2,$3)",
        );
        Box::pin(timed(
            sqlx::query_scalar::<_, bool>(sql)
                .bind(credential_id)
                .bind(passkey)
                .bind(sign_count)
                .fetch_one(&self.pool),
        ))
    }

    fn rename<'a>(
        &'a self,
        kind: Kind,
        owner: &'a str,
        id: i64,
        name: &'a str,
    ) -> StoreFuture<'a, bool> {
        let sql = pick(
            kind,
            "SELECT rmail.admin_passkey_rename($1,$2,$3)",
            "SELECT rmail.mailbox_passkey_rename($1,$2,$3)",
        );
        Box::pin(timed(
            sqlx::query_scalar::<_, bool>(sql)
                .bind(owner)
                .bind(id)
                .bind(name)
                .fetch_one(&self.pool),
        ))
    }

    fn delete<'a>(&'a self, kind: Kind, owner: &'a str, id: i64) -> StoreFuture<'a, bool> {
        let sql = pick(
            kind,
            "SELECT rmail.admin_passkey_delete($1,$2)",
            "SELECT rmail.mailbox_passkey_delete($1,$2)",
        );
        Box::pin(timed(
            sqlx::query_scalar::<_, bool>(sql)
                .bind(owner)
                .bind(id)
                .fetch_one(&self.pool),
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasskeyError {
    InvalidName,
    /// Unknown, used or expired request id (or one of another owner).
    Expired,
    /// The browser's answer did not verify.
    Rejected,
    /// No passkey of this kind has the credential id (e.g. one of the other
    /// kind). Answered like [`Self::Rejected`], but no guess: ids are random.
    Unknown,
    Limit,
    Duplicate,
    Unavailable,
}

impl PasskeyError {
    fn response(self) -> Response {
        let (status, message) = match self {
            Self::InvalidName => (
                StatusCode::BAD_REQUEST,
                "give the passkey a name of 1 to 100 characters",
            ),
            Self::Expired => (
                StatusCode::BAD_REQUEST,
                "the passkey request expired; try again",
            ),
            Self::Rejected | Self::Unknown => {
                (StatusCode::UNAUTHORIZED, "the passkey was not accepted")
            }
            Self::Limit => (StatusCode::CONFLICT, "at most 20 passkeys per account"),
            Self::Duplicate => (StatusCode::CONFLICT, "this passkey is already registered"),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "passkeys are unavailable right now",
            ),
        };
        reply(status, message)
    }
}

/// A trimmed display name without control characters.
fn clean_name(name: &str) -> Result<&str, PasskeyError> {
    let name = name.trim();
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(char::is_control) {
        return Err(PasskeyError::InvalidName);
    }
    Ok(name)
}

/// The WebAuthn relying party plus pending ceremonies and storage.
pub struct PasskeyService {
    webauthn: Webauthn,
    /// Separate stores: flooding the open sign-in options of one kind evicts
    /// neither registrations (which need a session) nor the other kind.
    registrations: ChallengeStore<Pending>,
    admin_logins: ChallengeStore<Pending>,
    mailbox_logins: ChallengeStore<Pending>,
    store: Arc<dyn PasskeyStore>,
    /// Optional shared DB pool for cross-instance pending challenges.
    pool: Option<PgPool>,
}

impl PasskeyService {
    /// `rp_id` is the mail host name; `origin` the URL browsers show for the
    /// web UI (scheme, host, optional port), on that host or a subdomain.
    pub fn new(rp_id: &str, origin: &str, store: Arc<dyn PasskeyStore>) -> Result<Self, String> {
        let origin = Url::parse(origin).map_err(|_| format!("invalid passkey origin {origin}"))?;
        let webauthn = WebauthnBuilder::new(rp_id, &origin)
            .and_then(|builder| builder.rp_name("Rmail").build())
            .map_err(|_| format!("passkey origin {origin} does not match host {rp_id}"))?;
        Ok(Self {
            webauthn,
            registrations: ChallengeStore::new(MAX_PENDING, CHALLENGE_TTL),
            admin_logins: ChallengeStore::new(MAX_PENDING, CHALLENGE_TTL),
            mailbox_logins: ChallengeStore::new(MAX_PENDING, CHALLENGE_TTL),
            store,
            pool: None,
        })
    }

    /// Share pending passkey ceremonies across instances via PostgreSQL.
    pub fn with_pool(mut self, pool: PgPool) -> Self {
        self.pool = Some(pool);
        self
    }

    async fn db_store_challenge(
        &self,
        pool: &PgPool,
        db_kind: &str,
        owner: &str,
        payload: &[u8],
    ) -> Result<String, PasskeyError> {
        use sha2::{Digest, Sha256};
        let id = crate::util::random_hex(16).ok_or(PasskeyError::Unavailable)?;
        let hash = Sha256::digest(id.as_bytes()).to_vec();
        let ttl_secs = i64::try_from(CHALLENGE_TTL.as_secs()).unwrap_or(300);
        let cap = if owner.is_empty() {
            MAX_PENDING as i64
        } else {
            MAX_PENDING_PER_CLIENT as i64
        };
        let stored = tokio::time::timeout(DB_TIMEOUT, async {
            let mut tx = pool.begin().await?;
            sqlx::query("DELETE FROM rmail.passkey_challenges WHERE expires_at <= now()")
                .execute(&mut *tx)
                .await?;
            // Keep at most `cap - 1` existing entries for this (kind, owner).
            if !owner.is_empty() {
                sqlx::query(
                    "DELETE FROM rmail.passkey_challenges WHERE token_hash IN ( \
                         SELECT token_hash FROM rmail.passkey_challenges \
                          WHERE kind = $1 AND owner = $2 \
                          ORDER BY expires_at DESC OFFSET $3 \
                     )",
                )
                .bind(db_kind)
                .bind(owner)
                .bind((cap - 1).max(0))
                .execute(&mut *tx)
                .await?;
            }
            // Enforce total cap per kind.
            sqlx::query(
                "DELETE FROM rmail.passkey_challenges WHERE token_hash IN ( \
                     SELECT token_hash FROM rmail.passkey_challenges \
                      WHERE kind = $1 \
                      ORDER BY expires_at DESC OFFSET $2 \
                 )",
            )
            .bind(db_kind)
            .bind((MAX_PENDING - 1) as i64)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO rmail.passkey_challenges(token_hash, kind, owner, payload, expires_at) \
                 VALUES($1, $2, $3, $4, clock_timestamp() + make_interval(secs => $5))",
            )
            .bind(hash)
            .bind(db_kind)
            .bind(owner)
            .bind(payload)
            .bind(ttl_secs)
            .execute(&mut *tx)
            .await?;
            tx.commit().await
        })
        .await;
        match stored {
            Ok(Ok(())) => Ok(id),
            _ => Err(PasskeyError::Unavailable),
        }
    }

    async fn db_take_challenge(
        &self,
        pool: &PgPool,
        db_kind: &str,
        id: &str,
    ) -> Result<Option<(String, Vec<u8>)>, PasskeyError> {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(id.as_bytes()).to_vec();
        let taken = tokio::time::timeout(
            DB_TIMEOUT,
            sqlx::query_as::<_, (String, Vec<u8>)>(
                "DELETE FROM rmail.passkey_challenges \
                 WHERE token_hash = $1 AND kind = $2 AND expires_at > now() \
                 RETURNING owner, payload",
            )
            .bind(hash)
            .bind(db_kind)
            .fetch_optional(pool),
        )
        .await;
        match taken {
            Ok(Ok(row)) => Ok(row),
            _ => Err(PasskeyError::Unavailable),
        }
    }

    fn logins(&self, kind: Kind) -> &ChallengeStore<Pending> {
        match kind {
            Kind::Admin => &self.admin_logins,
            Kind::Mailbox => &self.mailbox_logins,
        }
    }

    /// From `MAIL_HOSTNAME` and `WEBAUTHN_ORIGIN` (default `https://<host>`).
    pub fn from_env(hostname: &str, store: Arc<dyn PasskeyStore>) -> Result<Self, String> {
        let origin = std::env::var("WEBAUTHN_ORIGIN")
            .ok()
            .filter(|origin| !origin.trim().is_empty())
            .unwrap_or_else(|| format!("https://{hostname}"));
        Self::new(hostname, origin.trim(), store)
    }

    pub async fn list(&self, kind: Kind, owner: &str) -> Result<Vec<StoredPasskey>, PasskeyError> {
        self.store
            .list(kind, owner)
            .await
            .map_err(|()| PasskeyError::Unavailable)
    }

    /// Creation options for the browser and the request id to finish with.
    pub async fn register_start(
        &self,
        kind: Kind,
        owner: &str,
        now_ms: u64,
    ) -> Result<(String, Value), PasskeyError> {
        let existing = self.list(kind, owner).await?;
        if existing.len() >= MAX_PASSKEYS {
            return Err(PasskeyError::Limit);
        }
        // Each passkey gets its own random user handle; it carries no account data.
        let handle = Uuid::new_v4();
        let exclude = existing.into_iter().map(|p| p.credential_id).collect();
        let (options, state) = self
            .webauthn
            .start_passkey_registration(handle, owner, owner, Some(exclude))
            .map_err(|_| PasskeyError::Unavailable)?;
        let mut options = serde_json::to_value(&options).map_err(|_| PasskeyError::Unavailable)?;
        // Sign-in is discoverable (no user name), so ask for a resident key.
        if let Some(selection) = options
            .pointer_mut("/publicKey/authenticatorSelection")
            .and_then(Value::as_object_mut)
        {
            selection.insert("residentKey".into(), json!("required"));
            selection.insert("requireResidentKey".into(), json!(true));
        }
        let id = if let Some(pool) = &self.pool {
            let kind_tag = match kind {
                Kind::Admin => "admin",
                Kind::Mailbox => "mail",
            };
            let payload = serde_json::to_vec(&json!({
                "kind": kind_tag,
                "handle": handle,
                "state": state,
            }))
            .map_err(|_| PasskeyError::Unavailable)?;
            self.db_store_challenge(pool, "reg", owner, &payload)
                .await?
        } else {
            let pending = Pending::Register {
                kind,
                owner: owner.to_owned(),
                handle,
                state,
            };
            self.registrations
                .insert(pending, now_ms)
                .ok_or(PasskeyError::Unavailable)?
        };
        Ok((id, options))
    }

    /// Verify the browser's answer and store the new passkey for `owner`.
    pub async fn register_finish(
        &self,
        kind: Kind,
        owner: &str,
        request: &str,
        name: &str,
        credential: &RegisterPublicKeyCredential,
        now_ms: u64,
    ) -> Result<(), PasskeyError> {
        let name = clean_name(name)?;
        let (handle, state) = if let Some(pool) = &self.pool {
            let Some((pending_owner, payload)) =
                self.db_take_challenge(pool, "reg", request).await?
            else {
                return Err(PasskeyError::Expired);
            };
            let kind_tag = match kind {
                Kind::Admin => "admin",
                Kind::Mailbox => "mail",
            };
            let parsed: Value =
                serde_json::from_slice(&payload).map_err(|_| PasskeyError::Unavailable)?;
            if parsed.get("kind").and_then(Value::as_str) != Some(kind_tag)
                || pending_owner != owner
            {
                return Err(PasskeyError::Expired);
            }
            let handle: Uuid = serde_json::from_value(parsed["handle"].clone())
                .map_err(|_| PasskeyError::Unavailable)?;
            let state: PasskeyRegistration = serde_json::from_value(parsed["state"].clone())
                .map_err(|_| PasskeyError::Unavailable)?;
            (handle, state)
        } else {
            let Some(Pending::Register {
                kind: pending_kind,
                owner: pending_owner,
                handle,
                state,
            }) = self.registrations.take(request, now_ms)
            else {
                return Err(PasskeyError::Expired);
            };
            if pending_kind != kind || pending_owner != owner {
                return Err(PasskeyError::Expired);
            }
            (handle, state)
        };
        let passkey = self
            .webauthn
            .finish_passkey_registration(credential, &state)
            .map_err(|_| PasskeyError::Rejected)?;
        let record = serde_json::to_value(&passkey).map_err(|_| PasskeyError::Unavailable)?;
        match self
            .store
            .add(kind, owner, name, passkey.cred_id(), handle, record)
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(PasskeyError::Duplicate),
            Err(()) => Err(PasskeyError::Unavailable),
        }
    }

    /// Request options for a discoverable sign-in (no user name involved)
    /// from `client`, which holds at most [`MAX_PENDING_PER_CLIENT`] pending
    /// sign-ins. webauthn-rs 0.6 requests user verification (`Required`) here
    /// and its finish step refuses an assertion without the UV flag, which is
    /// why a passkey sign-in counts as both factors. Recheck on a major upgrade.
    pub fn login_start_from(
        &self,
        kind: Kind,
        client: Option<std::net::IpAddr>,
        now_ms: u64,
    ) -> Result<(String, Value), PasskeyError> {
        let client = client.map(crate::failure_throttle::client_bucket);
        let (options, state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|_| PasskeyError::Unavailable)?;
        let mut options = serde_json::to_value(&options).map_err(|_| PasskeyError::Unavailable)?;
        // A sign-in button opens the regular passkey dialog, not autofill.
        if let Some(options) = options.as_object_mut() {
            options.remove("mediation");
        }
        let cap = match client {
            Some(_) => MAX_PENDING_PER_CLIENT,
            None => usize::MAX,
        };
        let pending = Pending::Login {
            kind,
            state,
            client: client.clone(),
        };
        let id = self
            .logins(kind)
            .insert_capped(
                pending,
                now_ms,
                cap,
                |other| matches!(other, Pending::Login { client: theirs, .. } if *theirs == client),
            )
            .ok_or(PasskeyError::Unavailable)?;
        Ok((id, options))
    }

    /// Async variant of [`Self::login_start_from`] that stores pending
    /// ceremonies in PostgreSQL when [`Self::with_pool`] is configured.
    pub async fn login_start_async(
        &self,
        kind: Kind,
        client: Option<std::net::IpAddr>,
        now_ms: u64,
    ) -> Result<(String, Value), PasskeyError> {
        let Some(pool) = &self.pool else {
            return self.login_start_from(kind, client, now_ms);
        };
        let owner = client
            .map(crate::failure_throttle::client_bucket)
            .unwrap_or_default();
        let (options, state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|_| PasskeyError::Unavailable)?;
        let mut options = serde_json::to_value(&options).map_err(|_| PasskeyError::Unavailable)?;
        if let Some(options) = options.as_object_mut() {
            options.remove("mediation");
        }
        let db_kind = match kind {
            Kind::Admin => "admin",
            Kind::Mailbox => "mail",
        };
        let payload = serde_json::to_vec(&state).map_err(|_| PasskeyError::Unavailable)?;
        let id = self
            .db_store_challenge(pool, db_kind, &owner, &payload)
            .await?;
        Ok((id, options))
    }

    /// Verify a sign-in and return the owner. The stored counter only grows:
    /// a cloned authenticator replaying an old counter is refused.
    pub async fn login_finish(
        &self,
        kind: Kind,
        request: &str,
        credential: &PublicKeyCredential,
        now_ms: u64,
    ) -> Result<String, PasskeyError> {
        let state = if let Some(pool) = &self.pool {
            let db_kind = match kind {
                Kind::Admin => "admin",
                Kind::Mailbox => "mail",
            };
            let Some((_, payload)) = self.db_take_challenge(pool, db_kind, request).await? else {
                return Err(PasskeyError::Expired);
            };
            serde_json::from_slice(&payload).map_err(|_| PasskeyError::Unavailable)?
        } else {
            let Some(Pending::Login {
                kind: pending_kind,
                state,
                ..
            }) = self.logins(kind).take(request, now_ms)
            else {
                return Err(PasskeyError::Expired);
            };
            if pending_kind != kind {
                return Err(PasskeyError::Expired);
            }
            state
        };
        let (handle, credential_id) = self
            .webauthn
            .identify_discoverable_authentication(credential)
            .map_err(|_| PasskeyError::Rejected)?;
        let found = self
            .store
            .find(kind, credential_id)
            .await
            .map_err(|()| PasskeyError::Unavailable)?
            .ok_or(PasskeyError::Unknown)?;
        if found.user_handle != handle {
            return Err(PasskeyError::Rejected);
        }
        let mut passkey: Passkey =
            serde_json::from_value(found.passkey).map_err(|_| PasskeyError::Unavailable)?;
        let result = self
            .webauthn
            .finish_discoverable_authentication_v2(credential, state, &passkey)
            .map_err(|_| PasskeyError::Rejected)?;
        passkey.update_credential(&result);
        let record = serde_json::to_value(&passkey).map_err(|_| PasskeyError::Unavailable)?;
        match self
            .store
            .used(kind, credential_id, record, i64::from(result.counter()))
            .await
        {
            Ok(true) => Ok(found.owner),
            Ok(false) => Err(PasskeyError::Rejected),
            Err(()) => Err(PasskeyError::Unavailable),
        }
    }

    pub async fn rename(
        &self,
        kind: Kind,
        owner: &str,
        id: i64,
        name: &str,
    ) -> Result<bool, PasskeyError> {
        let name = clean_name(name)?;
        self.store
            .rename(kind, owner, id, name)
            .await
            .map_err(|()| PasskeyError::Unavailable)
    }

    pub async fn delete(&self, kind: Kind, owner: &str, id: i64) -> Result<bool, PasskeyError> {
        self.store
            .delete(kind, owner, id)
            .await
            .map_err(|()| PasskeyError::Unavailable)
    }
}

// ---- HTTP -------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterFinish {
    request: String,
    name: String,
    credential: RegisterPublicKeyCredential,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginFinish {
    request: String,
    credential: PublicKeyCredential,
}

/// Starting a registration re-proves the account: its current password and,
/// for admins with two-factor sign-in, a code. A stolen session alone must
/// not add a lasting way in.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

/// Parsed after the session check, so a signed-out call is a 401.
type ConfirmBody = Result<Json<Confirm>, axum::extract::rejection::JsonRejection>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    name: String,
}

fn options_reply(result: Result<(String, Value), PasskeyError>) -> Response {
    match result {
        Ok((request, options)) => {
            Json(json!({ "request": request, "options": options })).into_response()
        }
        Err(error) => error.response(),
    }
}

fn list_reply(result: Result<Vec<StoredPasskey>, PasskeyError>) -> Response {
    match result {
        Ok(passkeys) => {
            let passkeys: Vec<Value> = passkeys
                .into_iter()
                .map(|p| {
                    json!({
                        "id": p.id,
                        "name": p.name,
                        "created_at": p.created_at,
                        "last_used_at": p.last_used_at,
                    })
                })
                .collect();
            Json(json!({ "passkeys": passkeys })).into_response()
        }
        Err(error) => error.response(),
    }
}

fn changed_reply(result: Result<bool, PasskeyError>) -> Response {
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => reply(StatusCode::NOT_FOUND, "no such passkey"),
        Err(error) => error.response(),
    }
}

type Client = Option<Extension<crate::http_guard::ClientAddr>>;

/// Admin side: owners are admin accounts with a live session.
pub struct AdminPasskeys {
    service: Arc<PasskeyService>,
    sessions: Arc<SessionStore>,
    lookup: Arc<dyn AdminUserLookup>,
}

impl AdminPasskeys {
    pub fn new(
        service: Arc<PasskeyService>,
        sessions: Arc<SessionStore>,
        lookup: Arc<dyn AdminUserLookup>,
    ) -> Self {
        Self {
            service,
            sessions,
            lookup,
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(
                "/api/v1/admin/session/passkeys",
                axum::routing::get(admin_list).post(admin_register_finish),
            )
            .route(
                "/api/v1/admin/session/passkeys/options",
                post(admin_register_start),
            )
            .route(
                "/api/v1/admin/session/passkeys/{id}",
                put(admin_rename).delete(admin_delete),
            )
            .route(
                "/api/v1/admin/session/passkey/options",
                post(admin_login_start),
            )
            .route("/api/v1/admin/session/passkey", post(admin_login_finish))
            .layer(DefaultBodyLimit::max(64 * 1024))
            .with_state(self)
    }

    /// The signed-in admin's username (a session, never a machine token).
    async fn owner(&self, headers: &HeaderMap) -> Option<String> {
        match self
            .sessions
            .recheck(
                self.lookup.as_ref(),
                headers,
                crate::failure_throttle::now_ms(),
            )
            .await
        {
            Ok((_, Some(username))) => Some(username),
            _ => None,
        }
    }
}

macro_rules! owner_or_return {
    ($state:expr, $headers:expr) => {
        match $state.owner(&$headers).await {
            Some(owner) => owner,
            None => return reply(StatusCode::UNAUTHORIZED, "sign in first"),
        }
    };
}

async fn admin_list(State(state): State<Arc<AdminPasskeys>>, headers: HeaderMap) -> Response {
    let owner = owner_or_return!(state, headers);
    list_reply(state.service.list(Kind::Admin, &owner).await)
}

async fn admin_register_start(
    State(state): State<Arc<AdminPasskeys>>,
    headers: HeaderMap,
    client: Client,
    body: ConfirmBody,
) -> Response {
    let owner = owner_or_return!(state, headers);
    let body = match body {
        Ok(Json(body)) => body,
        Err(rejection) => return rejection.into_response(),
    };
    let password = body.password.map(zeroize::Zeroizing::new);
    if let Err(error) = state
        .sessions
        .confirm_factors_with_code(
            state.lookup.as_ref(),
            &owner,
            password.as_deref().map(String::as_bytes),
            body.code.as_deref(),
            crate::failure_throttle::now_ms(),
            client_ip(client),
        )
        .await
    {
        return crate::admin_session::error_response(error);
    }
    options_reply(
        state
            .service
            .register_start(Kind::Admin, &owner, crate::failure_throttle::now_ms())
            .await,
    )
}

async fn admin_register_finish(
    State(state): State<Arc<AdminPasskeys>>,
    client: Client,
    headers: HeaderMap,
    Json(body): Json<RegisterFinish>,
) -> Response {
    let owner = owner_or_return!(state, headers);
    let result = state
        .service
        .register_finish(
            Kind::Admin,
            &owner,
            &body.request,
            &body.name,
            &body.credential,
            crate::failure_throttle::now_ms(),
        )
        .await;
    if result.is_ok() {
        let detail = json!({ "name": body.name.trim() });
        crate::admin_audit::spawn_record_global(
            &headers,
            client_ip(client),
            "passkey.add",
            &owner,
            detail,
        );
    }
    changed_reply(result.map(|()| true))
}

async fn admin_rename(
    State(state): State<Arc<AdminPasskeys>>,
    client: Client,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<Rename>,
) -> Response {
    let owner = owner_or_return!(state, headers);
    let result = state
        .service
        .rename(Kind::Admin, &owner, id, &body.name)
        .await;
    if result == Ok(true) {
        let detail = json!({ "id": id, "name": body.name.trim() });
        crate::admin_audit::spawn_record_global(
            &headers,
            client_ip(client),
            "passkey.rename",
            &owner,
            detail,
        );
    }
    changed_reply(result)
}

async fn admin_delete(
    State(state): State<Arc<AdminPasskeys>>,
    client: Client,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let owner = owner_or_return!(state, headers);
    let result = state.service.delete(Kind::Admin, &owner, id).await;
    if result == Ok(true) {
        crate::admin_audit::spawn_record_global(
            &headers,
            client_ip(client),
            "passkey.delete",
            &owner,
            json!({ "id": id }),
        );
    }
    changed_reply(result)
}

async fn admin_login_start(State(state): State<Arc<AdminPasskeys>>, client: Client) -> Response {
    options_reply(
        state
            .service
            .login_start_async(
                Kind::Admin,
                client_ip(client),
                crate::failure_throttle::now_ms(),
            )
            .await,
    )
}

async fn admin_login_finish(
    State(state): State<Arc<AdminPasskeys>>,
    client: Client,
    Json(body): Json<LoginFinish>,
) -> Response {
    let client = client_ip(client);
    let now = crate::failure_throttle::now_ms();
    let recorded = match state.sessions.passkey_reserve(client, now).await {
        Ok(recorded) => recorded,
        Err(_) => {
            return reply(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed admin logins",
            );
        }
    };
    let username = match state
        .service
        .login_finish(Kind::Admin, &body.request, &body.credential, now)
        .await
    {
        Ok(username) => username,
        Err(
            error @ (PasskeyError::Expired | PasskeyError::Unknown | PasskeyError::Unavailable),
        ) => {
            state.sessions.passkey_release(client, false, recorded);
            return error.response();
        }
        Err(error) => return error.response(),
    };
    match state
        .sessions
        .grant_passkey(state.lookup.as_ref(), &username, now)
        .await
    {
        Ok((token, role, expires_at)) => {
            state.sessions.passkey_release(client, true, recorded);
            // The audit actor is the new session's account.
            let mut session = HeaderMap::new();
            if let Ok(value) = HeaderValue::from_str(&format!("Bearer {token}")) {
                session.insert(header::AUTHORIZATION, value);
            }
            crate::admin_audit::spawn_record_global(
                &session,
                client,
                "session.passkey",
                &username,
                json!({}),
            );
            Json(json!({
                "domains": state.sessions.domain_scope(&session, now).unwrap_or_default(),
                "token": token,
                "role": role.as_str(),
                "username": username,
                "expires_at": expires_at / 1000,
            }))
            .into_response()
        }
        // A disabled or deleted account: same answer as an unknown passkey.
        Err(crate::admin_session::SessionError::InvalidCredentials) => {
            PasskeyError::Rejected.response()
        }
        Err(_) => {
            state.sessions.passkey_release(client, false, recorded);
            PasskeyError::Unavailable.response()
        }
    }
}

/// Mailbox side: owners are mailboxes with a live webmail session.
pub struct MailPasskeys {
    service: Arc<PasskeyService>,
    users: Arc<UserQuarantineState>,
}

impl MailPasskeys {
    pub fn new(service: Arc<PasskeyService>, users: Arc<UserQuarantineState>) -> Self {
        Self { service, users }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(
                "/api/v1/user/passkeys",
                axum::routing::get(mail_list).post(mail_register_finish),
            )
            .route("/api/v1/user/passkeys/options", post(mail_register_start))
            .route(
                "/api/v1/user/passkeys/{id}",
                put(mail_rename).delete(mail_delete),
            )
            .route(
                "/api/v1/user/session/passkey/options",
                post(mail_login_start),
            )
            .route("/api/v1/user/session/passkey", post(mail_login_finish))
            .layer(DefaultBodyLimit::max(64 * 1024))
            .with_state(self)
    }

    async fn owner(&self, headers: &HeaderMap) -> Option<String> {
        self.users.signed_in(headers)
    }
}

async fn mail_list(State(state): State<Arc<MailPasskeys>>, headers: HeaderMap) -> Response {
    let owner = owner_or_return!(state, headers);
    list_reply(state.service.list(Kind::Mailbox, &owner).await)
}

async fn mail_register_start(
    State(state): State<Arc<MailPasskeys>>,
    client: Client,
    headers: HeaderMap,
    body: ConfirmBody,
) -> Response {
    let owner = owner_or_return!(state, headers);
    let body = match body {
        Ok(Json(body)) => body,
        Err(rejection) => return rejection.into_response(),
    };
    if let Some(response) = mailbox_password(&state.users, client, &owner, body.password).await {
        return response;
    }
    options_reply(
        state
            .service
            .register_start(Kind::Mailbox, &owner, crate::failure_throttle::now_ms())
            .await,
    )
}

/// Check the mailbox's current password with the login-failure budget of a
/// password sign-in; `Some` is the refusal. Wrong is 403: a 401 would end the
/// webmail session.
pub(crate) async fn mailbox_password(
    users: &UserQuarantineState,
    client: Client,
    address: &str,
    password: Option<String>,
) -> Option<Response> {
    let password = zeroize::Zeroizing::new(password.unwrap_or_default().into_bytes());
    if password.is_empty() {
        return Some(reply(
            StatusCode::BAD_REQUEST,
            "enter your current password",
        ));
    }
    let throttle = users.throttle();
    let keys = crate::failure_throttle::LoginKeys::new(client_ip(client), address);
    if throttle
        .reserve_login_shared(&keys, crate::failure_throttle::now_ms())
        .await
        .is_err()
    {
        return Some(reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts, try again later",
        ));
    }
    match users
        .authenticator()
        .authenticate_grant(address, &password)
        .await
    {
        Ok(Some(_)) => {
            throttle.succeed_login(&keys);
            None
        }
        Ok(None)
        | Err(
            crate::smtp_auth::SmtpAuthError::InvalidInput
            | crate::smtp_auth::SmtpAuthError::LimitExceeded
            | crate::smtp_auth::SmtpAuthError::UnsupportedCredential,
        ) => Some(reply(
            StatusCode::FORBIDDEN,
            "the current password is wrong",
        )),
        Err(_) => {
            throttle.release_login(&keys);
            Some(reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "password check unavailable",
            ))
        }
    }
}

async fn mail_register_finish(
    State(state): State<Arc<MailPasskeys>>,
    headers: HeaderMap,
    Json(body): Json<RegisterFinish>,
) -> Response {
    let owner = owner_or_return!(state, headers);
    let result = state
        .service
        .register_finish(
            Kind::Mailbox,
            &owner,
            &body.request,
            &body.name,
            &body.credential,
            crate::failure_throttle::now_ms(),
        )
        .await;
    changed_reply(result.map(|()| true))
}

async fn mail_rename(
    State(state): State<Arc<MailPasskeys>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<Rename>,
) -> Response {
    let owner = owner_or_return!(state, headers);
    changed_reply(
        state
            .service
            .rename(Kind::Mailbox, &owner, id, &body.name)
            .await,
    )
}

async fn mail_delete(
    State(state): State<Arc<MailPasskeys>>,
    client: Client,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let owner = owner_or_return!(state, headers);
    let result = state.service.delete(Kind::Mailbox, &owner, id).await;
    if result == Ok(true) {
        crate::admin_audit::spawn_record_as_global(
            format!("user:{owner}"),
            client_ip(client),
            "user.passkey.delete",
            &owner,
            json!({ "id": id }),
        );
    }
    changed_reply(result)
}

async fn mail_login_start(State(state): State<Arc<MailPasskeys>>, client: Client) -> Response {
    options_reply(
        state
            .service
            .login_start_async(
                Kind::Mailbox,
                client_ip(client),
                crate::failure_throttle::now_ms(),
            )
            .await,
    )
}

async fn mail_login_finish(
    State(state): State<Arc<MailPasskeys>>,
    client: Client,
    Json(body): Json<LoginFinish>,
) -> Response {
    let now = crate::failure_throttle::now_ms();
    // The login-failure budget shared with password sign-in and SMTP AUTH.
    let key = format!(
        "passkey:{}",
        client_ip(client)
            .map(crate::failure_throttle::client_bucket)
            .as_deref()
            .unwrap_or("-")
    );
    let throttle = state.users.throttle();
    if throttle.is_peer_blocked(client_ip(client)) {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts, try again later",
        );
    }
    let recorded = match throttle.reserve_shared(&key, now).await {
        Ok(recorded) => recorded,
        Err(_) => {
            return reply(
                StatusCode::TOO_MANY_REQUESTS,
                "too many attempts, try again later",
            );
        }
    };
    let address = match state
        .service
        .login_finish(Kind::Mailbox, &body.request, &body.credential, now)
        .await
    {
        Ok(address) => address,
        Err(
            error @ (PasskeyError::Expired | PasskeyError::Unknown | PasskeyError::Unavailable),
        ) => {
            throttle.release_shared(&key, recorded);
            return error.response();
        }
        Err(error) => return error.response(),
    };
    match state.users.passkey_session(&address).await {
        Ok(Some((token, address))) => {
            throttle.clear_shared(&key);
            Json(json!({ "token": token, "address": address })).into_response()
        }
        // Disabled or deleted mailbox: same answer as an unknown passkey.
        Ok(None) => PasskeyError::Rejected.response(),
        Err(_) => {
            throttle.release_shared(&key, recorded);
            PasskeyError::Unavailable.response()
        }
    }
}

#[cfg(test)]
mod tests;
