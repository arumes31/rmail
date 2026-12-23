//! End-user quarantine: a mailbox sign-in page and periodic digest emails.
//!
//! Users sign in with their mailbox address and password (the same check as
//! SMTP AUTH, throttled) and see only their own share of held mail. A digest
//! links to `/quarantine/`.
//!
//! With a server secret (`RMAIL_SECRET_KEY_FILE`), each spam-class item in a
//! digest also gets a one-click release link: an HMAC token (key derived from
//! the secret) over the item id, the recipient, the action "release" and an
//! expiry 7 days out. The link opens a confirm page; a GET changes nothing.
//! The page's POST (the token is the CSRF proof, plus a same-origin check)
//! releases only that recipient's share and trains it as ham. Each link works
//! once: used (item, recipient) pairs are remembered here until they expire,
//! and a released share is gone from the quarantine everywhere. Only rspamd
//! spam holds (`score`) get links and the endpoint refuses everything else:
//! phishing verdicts, mail-rule (admin policy) holds and imported entries.
//! Infected mail is never held. Whoever holds a digest (also a forward of it)
//! can release those listed messages to the original recipient, nothing else.
//!
//! ```text
//! POST   /api/v1/user/session                {"login","password"} -> {"token","address"}
//! DELETE /api/v1/user/session
//! GET    /api/v1/user/sessions               own webmail sessions: id, created, last_seen,
//!                                            ip, agent, method, current
//! DELETE /api/v1/user/sessions/{id}          end one of them
//! POST   /api/v1/user/sessions/revoke-others end all but the current one
//! GET    /api/v1/user/quarantine
//! POST   /api/v1/user/session/impersonate    {"code"} -> {"token","address","impersonated_by"}
//!                                            (one-time code from an admin's "sign in as")
//! POST   /api/v1/user/quarantine/{id}/release
//! DELETE /api/v1/user/quarantine/{id}
//! GET    /api/v1/user/quarantine/link?t=      digest link: confirm page (HTML)
//! POST   /api/v1/user/quarantine/link         t=<token> (form): release that one message
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::admin_audit::reply;
use crate::alias_forward::AliasForwarder;
use crate::quarantine_store::{QuarantineError, QuarantineStore};
use crate::smtp_auth::{SmtpAuthGrant, SmtpAuthenticator};

const SESSION_TTL: Duration = Duration::from_secs(3600);
const MAX_SESSIONS: usize = 4096;
/// Sessions per address: a new one beyond this ends that address's oldest,
/// so one account cannot fill [`MAX_SESSIONS`] for everyone else.
const MAX_SESSIONS_PER_ADDRESS: usize = 20;

/// How long an admin's one-time "sign in as" code can be exchanged.
const IMPERSONATION_CODE_TTL: Duration = Duration::from_secs(60);
const MAX_IMPERSONATION_CODES: usize = 64;

/// How long a successful re-check of a session's grant is trusted.
const REVALIDATE_INTERVAL: Duration = Duration::from_secs(60);

/// Signed-in user: mailbox address, the grant that proved it (webmail sends
/// with it; [`session_check`] re-validates it), expiry and last check.
struct UserSession {
    address: String,
    grant: Option<Arc<SmtpAuthGrant>>,
    expiry: Instant,
    checked: Instant,
    /// Shown to the user (never the token or its hash).
    id: String,
    meta: SessionMeta,
    created: u64,
    /// For revocations recorded by other instances (Unix milliseconds).
    created_ms: u64,
    last_seen: u64,
}

/// Where a session was signed in from, for the user's session list.
#[derive(Clone, Debug, Default)]
pub(crate) struct SessionMeta {
    pub ip: Option<std::net::IpAddr>,
    /// The browser's User-Agent, cut to [`MAX_AGENT_CHARS`].
    pub agent: String,
    /// "password", "passkey" or "admin".
    pub method: &'static str,
    /// The admin account that signed in as this user ([`crate::mailbox_admin`]):
    /// listed as method "admin:<name>"; account security stays closed to it.
    pub impersonator: Option<String>,
}

const MAX_AGENT_CHARS: usize = 200;

impl SessionMeta {
    fn new(ip: Option<std::net::IpAddr>, headers: &HeaderMap, method: &'static str) -> Self {
        let agent = headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_AGENT_CHARS)
            .collect();
        Self {
            ip,
            agent,
            method,
            impersonator: None,
        }
    }
}

impl UserSession {
    /// Live, and its last check is older than [`REVALIDATE_INTERVAL`].
    fn is_due(&self, now: Instant) -> bool {
        self.expiry > now && now.duration_since(self.checked) >= REVALIDATE_INTERVAL
    }
}

/// Bounded in-memory sessions: token hash -> session.
#[derive(Default)]
struct Sessions {
    map: Mutex<HashMap<[u8; 32], UserSession>>,
}

impl Sessions {
    #[cfg(test)]
    fn issue(
        &self,
        address: &str,
        grant: Option<Arc<SmtpAuthGrant>>,
        meta: SessionMeta,
    ) -> Option<String> {
        self.issue_ending(address, grant, meta)
            .map(|(token, _)| token)
    }

    /// A new session's token, and the address's oldest session when this
    /// one goes over [`MAX_SESSIONS_PER_ADDRESS`] (ended here).
    fn issue_ending(
        &self,
        address: &str,
        grant: Option<Arc<SmtpAuthGrant>>,
        meta: SessionMeta,
    ) -> Option<(String, Vec<Ended>)> {
        let token = crate::util::random_hex(32)?;
        let id = crate::util::random_hex(8)?;
        let created = crate::util::unix_now();
        let mut map = self.map.lock().ok()?;
        let now = Instant::now();
        map.retain(|_, session| session.expiry > now);
        let mut ended = Vec::new();
        let own: Vec<_> = map
            .iter()
            .filter(|(_, session)| session.address == address)
            .map(|(key, session)| (session.expiry, *key))
            .collect();
        if own.len() >= MAX_SESSIONS_PER_ADDRESS
            && let Some((_, oldest)) = own.into_iter().min()
            && let Some(session) = map.remove(&oldest)
        {
            ended.push((session.address, session.id));
        }
        if map.len() >= MAX_SESSIONS {
            return None;
        }
        map.insert(
            hash(&token),
            UserSession {
                address: address.to_owned(),
                grant,
                expiry: now + SESSION_TTL,
                checked: now,
                id,
                meta,
                created,
                created_ms: crate::failure_throttle::now_ms(),
                last_seen: created,
            },
        );
        Some((token, ended))
    }

    fn get(&self, token: &str) -> Option<(String, Option<Arc<SmtpAuthGrant>>)> {
        let mut map = self.map.lock().ok()?;
        let session = map.get_mut(&hash(token))?;
        if session.expiry <= Instant::now() {
            return None;
        }
        session.last_seen = crate::util::unix_now();
        Some((session.address.clone(), session.grant.clone()))
    }

    /// The live sessions of `address`, newest use first; `current` marks `token`'s.
    fn list(&self, address: &str, token: &str) -> Vec<serde_json::Value> {
        let Ok(map) = self.map.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        let current = hash(token);
        let mut sessions: Vec<_> = map
            .iter()
            .filter(|(_, session)| session.address == address && session.expiry > now)
            .map(|(key, session)| {
                json!({
                    "id": session.id,
                    "created": session.created,
                    "last_seen": session.last_seen,
                    "ip": session.meta.ip.map(|ip| ip.to_string()),
                    "agent": session.meta.agent,
                    "method": match &session.meta.impersonator {
                        Some(admin) => format!("admin:{admin}"),
                        None => session.meta.method.to_owned(),
                    },
                    "current": *key == current,
                })
            })
            .collect();
        sessions.sort_by_key(|session| std::cmp::Reverse(session["last_seen"].as_u64()));
        sessions
    }

    /// End `address`'s session with this id; false when there is none.
    fn revoke_id(&self, address: &str, id: &str) -> bool {
        !self
            .remove_where(|_, session| session.address == address && session.id == id)
            .is_empty()
    }

    /// The grant of a live session whose last check is older than
    /// [`REVALIDATE_INTERVAL`].
    fn due(&self, token: &str, now: Instant) -> Option<Arc<SmtpAuthGrant>> {
        let map = self.map.lock().ok()?;
        let session = map.get(&hash(token)).filter(|s| s.is_due(now))?;
        session.grant.clone()
    }

    /// A grantless (test) session that [`Self::due`] would re-check if it had a grant.
    #[cfg(test)]
    fn due_without_grant(&self, token: &str, now: Instant) -> bool {
        self.map.lock().is_ok_and(|map| {
            map.get(&hash(token))
                .is_some_and(|s| s.grant.is_none() && s.is_due(now))
        })
    }

    fn mark_checked(&self, token: &str, now: Instant) {
        if let Ok(mut map) = self.map.lock()
            && let Some(session) = map.get_mut(&hash(token))
        {
            session.checked = now;
        }
    }

    /// Give `token`'s session a fresh grant (after a password change).
    fn replace_grant(&self, token: &str, grant: Arc<SmtpAuthGrant>) {
        if let Ok(mut map) = self.map.lock()
            && let Some(session) = map.get_mut(&hash(token))
        {
            session.grant = Some(grant);
            session.checked = Instant::now();
        }
    }

    /// End every session of `address` except `keep`'s.
    fn revoke_others(&self, address: &str, keep: Option<&str>) -> Vec<Ended> {
        let keep = keep.map(hash);
        self.remove_where(|key, session| Some(*key) != keep && session.address == address)
    }

    fn revoke(&self, token: &str) -> Vec<Ended> {
        let token = hash(token);
        self.remove_where(|key, _| *key == token)
    }

    /// Remove the matching sessions; what ended.
    fn remove_where(&self, mut ends: impl FnMut(&[u8; 32], &UserSession) -> bool) -> Vec<Ended> {
        let Ok(mut map) = self.map.lock() else {
            return Vec::new();
        };
        let mut ended = Vec::new();
        map.retain(|key, session| {
            let end = ends(key, session);
            if end {
                ended.push((session.address.clone(), session.id.clone()));
            }
            !end
        });
        ended
    }

    /// Address, id and creation time (Unix ms) of `token`'s session.
    fn identity(&self, token: &str) -> Option<(String, String, u64)> {
        let map = self.map.lock().ok()?;
        let session = map.get(&hash(token))?;
        Some((
            session.address.clone(),
            session.id.clone(),
            session.created_ms,
        ))
    }

    /// The admin who signed in as the user with `token`'s live session.
    fn impersonator(&self, token: &str) -> Option<String> {
        let map = self.map.lock().ok()?;
        let session = map
            .get(&hash(token))
            .filter(|s| s.expiry > Instant::now())?;
        session.meta.impersonator.clone()
    }

    /// The address of the live session with this id.
    fn address_of(&self, id: &str) -> Option<String> {
        let now = Instant::now();
        let map = self.map.lock().ok()?;
        map.values()
            .find(|s| s.id == id && s.expiry > now)
            .map(|s| s.address.clone())
    }
}

/// A session that ended: its address and id.
type Ended = (String, String);

fn hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// A one-time code an admin got for signing in as `address`.
struct PendingImpersonation {
    address: String,
    admin: String,
    expiry: Instant,
}

pub struct UserQuarantineState {
    store: Arc<QuarantineStore>,
    auth: SmtpAuthenticator,
    throttle: Arc<crate::failure_throttle::FailureThrottle>,
    sessions: Sessions,
    /// Admin "sign in as" codes: code hash -> pending sign-in.
    // shortcut: in memory, so the webmail must exchange the code on the instance
    // that issued it (like the sessions themselves); share them for multi-instance.
    codes: Mutex<HashMap<[u8; 32], PendingImpersonation>>,
    /// Where JMAP push subscriptions live: they end with their session.
    pool: std::sync::OnceLock<sqlx::PgPool>,
    /// Digest release links: their key (none without a server secret) and
    /// the (item, recipient) pairs already released, until their expiry.
    link_key: Option<ring::hmac::Key>,
    used_links: Mutex<HashMap<(String, String), u64>>,
    /// Test seam: the re-check verdict for grantless sessions (None = skip).
    #[cfg(test)]
    revalidate_for_test: Mutex<Option<Result<bool, crate::smtp_auth::SmtpAuthError>>>,
}

impl UserQuarantineState {
    /// `throttle` is shared with SMTP AUTH, so both count against one budget.
    pub fn new(
        store: Arc<QuarantineStore>,
        auth: SmtpAuthenticator,
        throttle: Arc<crate::failure_throttle::FailureThrottle>,
    ) -> Self {
        Self {
            store,
            auth,
            throttle,
            sessions: Sessions::default(),
            codes: Mutex::default(),
            pool: std::sync::OnceLock::new(),
            link_key: release_link_key(),
            used_links: Mutex::default(),
            #[cfg(test)]
            revalidate_for_test: Mutex::new(None),
        }
    }

    /// Digest links signed and checked with `key` (tests).
    #[cfg(test)]
    fn with_link_key(mut self, key: ring::hmac::Key) -> Self {
        self.link_key = Some(key);
        self
    }

    /// The claim of a valid, unexpired release link.
    fn link_claim(&self, token: &str) -> Option<ReleaseClaim> {
        verify_release_token(self.link_key.as_ref()?, token, crate::util::unix_now())
    }

    /// Mark a link's share used (in Postgres when wired, else in memory);
    /// false when it already was (or, under a flood, when the in-memory cap is full).
    async fn claim_link(&self, claim: &ReleaseClaim, now: u64) -> bool {
        if let Some(pool) = self.pool.get() {
            let link_hash = release_link_hash(claim);
            let expires = claim.expires as i64;
            let _ = sqlx::query(
                "DELETE FROM rmail.quarantine_used_links WHERE expires_at < CURRENT_TIMESTAMP",
            )
            .execute(pool)
            .await;
            let inserted = sqlx::query_scalar::<_, Vec<u8>>(
                "INSERT INTO rmail.quarantine_used_links (link_hash, expires_at)
                 VALUES ($1, to_timestamp($2::double precision))
                 ON CONFLICT (link_hash) DO NOTHING
                 RETURNING link_hash",
            )
            .bind(&link_hash[..])
            .bind(expires)
            .fetch_optional(pool)
            .await;
            return match inserted {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(_) => false,
            };
        }
        let Ok(mut used) = self.used_links.lock() else {
            return false;
        };
        if used.len() >= MAX_USED_LINKS {
            used.retain(|_, expires| *expires >= now);
            if used.len() >= MAX_USED_LINKS {
                return false;
            }
        }
        used.insert((claim.id.clone(), claim.recipient.clone()), claim.expires)
            .is_none()
    }

    async fn link_used(&self, claim: &ReleaseClaim) -> bool {
        if let Some(pool) = self.pool.get() {
            let link_hash = release_link_hash(claim);
            return sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM rmail.quarantine_used_links
                 WHERE link_hash = $1 AND expires_at >= CURRENT_TIMESTAMP)",
            )
            .bind(&link_hash[..])
            .fetch_one(pool)
            .await
            .unwrap_or(true);
        }
        self.used_links.lock().map_or(true, |used| {
            used.contains_key(&(claim.id.clone(), claim.recipient.clone()))
        })
    }

    /// Forget a claim whose release did not happen (store unavailable).
    async fn unclaim_link(&self, claim: &ReleaseClaim) {
        if let Some(pool) = self.pool.get() {
            let link_hash = release_link_hash(claim);
            let _ = sqlx::query("DELETE FROM rmail.quarantine_used_links WHERE link_hash = $1")
                .bind(&link_hash[..])
                .execute(pool)
                .await;
            return;
        }
        if let Ok(mut used) = self.used_links.lock() {
            used.remove(&(claim.id.clone(), claim.recipient.clone()));
        }
    }

    /// The database holding JMAP push subscriptions (set by the webmail),
    /// shared impersonation codes, and used quarantine digest release links.
    pub fn set_pool(&self, pool: sqlx::PgPool) {
        let _ = self.pool.set(pool);
    }

    /// The push subscriptions made with these sessions end with them. The
    /// rows are shared, so this holds on every instance; when the database
    /// cannot be reached they still end with the session's expiry.
    fn end_push(&self, ended: Vec<Ended>) -> Option<tokio::task::JoinHandle<()>> {
        let pool = self.pool.get()?.clone();
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        (!ended.is_empty()).then(|| runtime.spawn(crate::jmap::end_webmail_sessions(pool, ended)))
    }

    /// A new session; the address's oldest ends when it has too many.
    fn issue(
        &self,
        address: &str,
        grant: Option<Arc<SmtpAuthGrant>>,
        meta: SessionMeta,
    ) -> Option<String> {
        let (token, ended) = self.sessions.issue_ending(address, grant, meta)?;
        self.end_push(ended);
        Some(token)
    }

    /// The signed-in webmail session's id and expiry (Unix seconds).
    pub(crate) fn session_id(&self, headers: &HeaderMap) -> Option<(String, u64)> {
        let token = bearer(headers)?;
        let map = self.sessions.map.lock().ok()?;
        let session = map
            .get(&hash(token))
            .filter(|s| s.expiry > Instant::now())?;
        Some((session.id.clone(), session.created + SESSION_TTL.as_secs()))
    }

    /// Whether the webmail session with this id is still signed in here.
    pub(crate) fn session_alive(&self, id: &str) -> bool {
        self.session_address(id).is_some()
    }

    /// Who the webmail session with this id is signed in as, while it lasts.
    pub(crate) fn session_address(&self, id: &str) -> Option<String> {
        self.sessions.address_of(id)
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/user/session", post(login).delete(logout))
            .route("/api/v1/user/session/impersonate", post(impersonate))
            .route("/api/v1/user/sessions", get(sessions))
            .route("/api/v1/user/sessions/{id}", delete(revoke_session))
            .route(
                "/api/v1/user/sessions/revoke-others",
                post(revoke_other_sessions),
            )
            .route("/api/v1/user/quarantine", get(list))
            .route(
                "/api/v1/user/quarantine/link",
                get(link_page).post(link_release),
            )
            .route("/api/v1/user/quarantine/{id}/release", post(release))
            .route("/api/v1/user/quarantine/{id}", delete(remove))
            .layer(axum::extract::DefaultBodyLimit::max(4096))
            .with_state(self)
    }

    /// Sign `token` out, as `DELETE /session` does (tests only).
    #[cfg(test)]
    pub(crate) fn end_session_for_test(&self, token: &str) {
        self.sessions.revoke(token);
    }

    /// A session for `address` without a password check (tests only).
    #[cfg(test)]
    pub(crate) fn session_for_test(&self, address: &str) -> String {
        self.sessions
            .issue(address, None, SessionMeta::default())
            .expect("session")
    }

    pub(crate) fn signed_in(&self, headers: &HeaderMap) -> Option<String> {
        let token = bearer(headers)?;
        self.sessions.get(token).map(|(address, _)| address)
    }

    /// The signed-in address and its authentication grant.
    pub(crate) fn session_grant(
        &self,
        headers: &HeaderMap,
    ) -> Option<(String, Arc<SmtpAuthGrant>)> {
        let token = bearer(headers)?;
        let (address, grant) = self.sessions.get(token)?;
        Some((address, grant?))
    }

    /// Sign in a mailbox already proven by a passkey: the same enabled-mailbox
    /// check and session (with a grant, so webmail can send) as a password
    /// sign-in. `Ok(None)` for a missing or disabled mailbox; `Err` when the
    /// store is unavailable or the session store is full. Call only after a
    /// verified passkey ([`crate::passkeys`]); public for the database contract.
    pub async fn passkey_session(
        &self,
        address: &str,
    ) -> Result<Option<(String, String)>, crate::smtp_auth::SmtpAuthError> {
        let meta = SessionMeta {
            method: "passkey",
            ..SessionMeta::default()
        };
        self.proven_session(self.auth.grant_for_passkey(address).await, meta)
            .await
    }

    /// A session from a grant minted without a password (passkey or admin
    /// "sign in as"): refused for a missing or disabled mailbox.
    async fn proven_session(
        &self,
        grant: Result<Option<SmtpAuthGrant>, crate::smtp_auth::SmtpAuthError>,
        meta: SessionMeta,
    ) -> Result<Option<(String, String)>, crate::smtp_auth::SmtpAuthError> {
        let grant = match grant {
            Ok(Some(grant)) => grant,
            Ok(None) | Err(crate::smtp_auth::SmtpAuthError::InvalidInput) => return Ok(None),
            Err(error) => return Err(error),
        };
        let address = match self.auth.read_sender_context(&grant).await? {
            Some(context) if context.disabled() != Some(true) => {
                context.address().to_ascii_lowercase()
            }
            _ => return Ok(None),
        };
        // A full session store: same refusal as a busy authenticator.
        let token = self
            .issue(&address, Some(Arc::new(grant)), meta)
            .ok_or(crate::smtp_auth::SmtpAuthError::Busy)?;
        Ok(Some((token, address)))
    }

    /// A one-time code (valid [`IMPERSONATION_CODE_TTL`]) stored in Postgres
    /// when configured (shared across instances), else in memory.
    pub(crate) async fn impersonation_code(&self, address: &str, admin: &str) -> Option<String> {
        let code = crate::util::random_hex(32)?;
        if let Some(pool) = self.pool.get() {
            let code_hash = hash(&code);
            let expires = (crate::util::unix_now() + IMPERSONATION_CODE_TTL.as_secs()) as i64;
            let _ = sqlx::query(
                "DELETE FROM rmail.impersonation_codes WHERE expires_at < CURRENT_TIMESTAMP",
            )
            .execute(pool)
            .await;
            let stored = sqlx::query(
                "INSERT INTO rmail.impersonation_codes (code_hash, address, actor, expires_at)
                 VALUES ($1, $2, $3, to_timestamp($4::double precision))",
            )
            .bind(&code_hash[..])
            .bind(address)
            .bind(admin)
            .bind(expires)
            .execute(pool)
            .await;
            return stored.ok().map(|_| code);
        }
        let mut codes = self.codes.lock().ok()?;
        let now = Instant::now();
        codes.retain(|_, pending| pending.expiry > now);
        if codes.len() >= MAX_IMPERSONATION_CODES {
            return None;
        }
        codes.insert(
            hash(&code),
            PendingImpersonation {
                address: address.to_owned(),
                admin: admin.to_owned(),
                expiry: now + IMPERSONATION_CODE_TTL,
            },
        );
        Some(code)
    }

    /// How many "sign in as" codes wait to be exchanged.
    #[cfg(test)]
    pub(crate) fn pending_codes(&self) -> usize {
        self.codes.lock().map_or(0, |codes| codes.len())
    }

    /// The pending sign-in of an unused, unexpired code; it is used up either way.
    async fn take_code(&self, code: &str) -> Option<PendingImpersonation> {
        let code_hash = hash(code);
        if let Some(pool) = self.pool.get() {
            let row: Option<(String, String, bool)> = sqlx::query_as(
                "DELETE FROM rmail.impersonation_codes
                 WHERE code_hash = $1
                 RETURNING address, actor, expires_at > CURRENT_TIMESTAMP",
            )
            .bind(&code_hash[..])
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            let (address, admin, live) = row?;
            return live.then_some(PendingImpersonation {
                address,
                admin,
                expiry: Instant::now() + IMPERSONATION_CODE_TTL,
            });
        }
        let pending = self.codes.lock().ok()?.remove(&code_hash)?;
        (pending.expiry > Instant::now()).then_some(pending)
    }

    /// The admin who signed in as the user of this request's session.
    pub(crate) fn impersonator(&self, headers: &HeaderMap) -> Option<String> {
        self.sessions.impersonator(bearer(headers)?)
    }

    /// The authenticator that issued the session grants.
    pub fn authenticator(&self) -> &SmtpAuthenticator {
        &self.auth
    }

    /// The login-failure throttle shared with SMTP AUTH.
    pub(crate) fn throttle(&self) -> &crate::failure_throttle::FailureThrottle {
        &self.throttle
    }

    /// After the signed-in user changed its password: every other session of
    /// the address ends, and this one keeps working with `grant` (the proof
    /// for the new password) when there is one.
    pub(crate) fn password_changed(&self, headers: &HeaderMap, grant: Option<SmtpAuthGrant>) {
        let Some(token) = bearer(headers) else {
            return;
        };
        let Some((address, _)) = self.sessions.get(token) else {
            return;
        };
        self.end_push(self.sessions.revoke_others(&address, Some(token)));
        if let Some(grant) = grant {
            self.sessions.replace_grant(token, Arc::new(grant));
        }
    }

    /// End every webmail/quarantine/PIM session of `address` (admin "sign out
    /// everywhere"), here at once and on other instances at their next
    /// re-check, with their push subscriptions; returns how many ended here.
    /// `None` when the shared revocation could not be recorded.
    pub async fn sign_out_everywhere(&self, address: &str) -> Option<usize> {
        let address = address.to_ascii_lowercase();
        let ended = self
            .sessions
            .remove_where(|_, session| session.address == address);
        let count = ended.len();
        if let Some(ending) = self.end_push(ended) {
            let _ = ending.await;
        }
        self.revoke_shared(&address, "", "").await.ok()?;
        if let Some(pool) = self.pool.get() {
            crate::jmap::end_all_webmail_sessions(pool, &address, None).await;
        }
        Some(count)
    }

    /// Record a revocation for every instance (migration 55): `session_id`
    /// alone, or with `""` every session of `address` older than now except
    /// `keep_id`'s. `Ok` without a database (a single instance).
    async fn revoke_shared(
        &self,
        address: &str,
        session_id: &str,
        keep_id: &str,
    ) -> Result<(), ()> {
        let Some(pool) = self.pool.get() else {
            return Ok(());
        };
        let ttl = i32::try_from(SESSION_TTL.as_secs()).unwrap_or(i32::MAX);
        tokio::time::timeout(
            Duration::from_secs(5),
            sqlx::query("SELECT rmail.webmail_session_revoke($1,$2,$3,$4)")
                .bind(address)
                .bind(session_id)
                .bind(keep_id)
                .bind(ttl)
                .execute(pool),
        )
        .await
        .map_err(|_| ())?
        .map(|_| ())
        .map_err(|_| ())
    }

    /// Whether another instance revoked `token`'s session (false without a
    /// database); `Err` when the database cannot tell.
    async fn revoked_elsewhere(&self, token: &str) -> Result<bool, ()> {
        let Some(pool) = self.pool.get() else {
            return Ok(false);
        };
        let Some((address, id, created_ms)) = self.sessions.identity(token) else {
            return Ok(false);
        };
        tokio::time::timeout(
            Duration::from_secs(5),
            sqlx::query_scalar::<_, bool>("SELECT rmail.webmail_session_revoked($1,$2,$3)")
                .bind(address)
                .bind(id)
                .bind(i64::try_from(created_ms).unwrap_or(i64::MAX))
                .fetch_one(pool),
        )
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
    }

    /// Wrap every router that reads these sessions (quarantine, webmail,
    /// PIM) so disabled, deleted or re-keyed mailboxes lose their sessions.
    pub fn with_session_check(self: Arc<Self>, router: Router) -> Router {
        router.layer(axum::middleware::from_fn_with_state(self, session_check))
    }
}

/// Refuse a request without a live session before its body is read, so
/// anonymous peers cannot make the large-body routers (webmail, PIM) buffer.
pub(crate) async fn require_session(
    State(state): State<Arc<UserQuarantineState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if state.signed_in(request.headers()).is_none() {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    }
    next.run(request).await
}

/// Re-check a session's grant against the auth store at most every
/// [`REVALIDATE_INTERVAL`]; an invalid grant ends the session before the
/// handler sees it. An unavailable store keeps it (retried next request).
async fn session_check(
    State(state): State<Arc<UserQuarantineState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if let Some(token) = bearer(request.headers()).map(str::to_owned) {
        if impersonation_refused(request.method(), request.uri().path())
            && state.sessions.impersonator(&token).is_some()
        {
            return reply(
                StatusCode::FORBIDDEN,
                "not allowed while an admin is signed in as this user",
            );
        }
        if let Some((address, _)) = state.sessions.get(&token) {
            crate::last_seen::touch(&address, "webmail");
        }
        let now = Instant::now();
        let verdict = match state.sessions.due(&token, now) {
            // Signed out on another instance, or the grant no longer holds.
            Some(grant) => Some(match state.revoked_elsewhere(&token).await {
                Ok(true) => Ok(false),
                Ok(false) => state.auth.revalidate(&grant).await,
                // Not marked checked: the next request asks again.
                Err(()) => Err(crate::smtp_auth::SmtpAuthError::Unavailable),
            }),
            #[cfg(test)]
            None if state.sessions.due_without_grant(&token, now) => {
                state.revalidate_for_test.lock().ok().and_then(|v| *v)
            }
            None => None,
        };
        match verdict {
            Some(Ok(true)) => state.sessions.mark_checked(&token, Instant::now()),
            Some(Ok(false)) => {
                state.end_push(state.sessions.revoke(&token));
            }
            Some(Err(_)) | None => {}
        }
    }
    next.run(request).await
}

/// Account security an admin signed in as the user must not change: the
/// password, passkeys, app passwords, phone setup links and other sessions.
/// Ending its own session (`DELETE /session`) stays open.
fn impersonation_refused(method: &axum::http::Method, path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/v1/user/") else {
        return false;
    };
    !matches!(*method, axum::http::Method::GET | axum::http::Method::HEAD)
        && matches!(
            rest.split('/').next(),
            Some("password" | "passkeys" | "app-passwords" | "device-setup" | "sessions")
        )
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    crate::util::bearer_token(headers).filter(|t| t.len() == 64)
}

#[derive(Deserialize)]
struct Login {
    login: String,
    password: String,
}

async fn login(
    State(state): State<Arc<UserQuarantineState>>,
    client: Option<Extension<crate::http_guard::ClientAddr>>,
    headers: HeaderMap,
    Json(body): Json<Login>,
) -> Response {
    let meta = SessionMeta::new(
        client.as_ref().map(|Extension(addr)| addr.0),
        &headers,
        "password",
    );
    // Same keys as SMTP AUTH: per client and login, per client, per account.
    let keys =
        crate::failure_throttle::LoginKeys::new(client.map(|Extension(addr)| addr.0), &body.login);
    if state
        .throttle
        .reserve_login_shared(&keys, crate::failure_throttle::now_ms())
        .await
        .is_err()
    {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts, try again later",
        );
    }
    let release = || state.throttle.release_login(&keys);
    let password = zeroize::Zeroizing::new(body.password.into_bytes());
    let grant = match state
        .auth
        .authenticate_grant(body.login.trim(), &password)
        .await
    {
        Ok(Some(grant)) => grant,
        // Size or cost limits: no password verdict, not counted as spraying.
        Err(crate::smtp_auth::SmtpAuthError::LimitExceeded) => {
            return reply(StatusCode::UNAUTHORIZED, "wrong address or password");
        }
        Ok(None)
        | Err(
            crate::smtp_auth::SmtpAuthError::InvalidInput
            | crate::smtp_auth::SmtpAuthError::UnsupportedCredential,
        ) => {
            state.throttle.fail_login(&keys);
            return reply(StatusCode::UNAUTHORIZED, "wrong address or password");
        }
        Err(_) => {
            release();
            return reply(StatusCode::SERVICE_UNAVAILABLE, "sign-in unavailable");
        }
    };
    let address = match state.auth.read_sender_context(&grant).await {
        Ok(Some(context)) if context.disabled() != Some(true) => {
            context.address().to_ascii_lowercase()
        }
        Ok(_) => return reply(StatusCode::UNAUTHORIZED, "wrong address or password"),
        Err(_) => {
            release();
            return reply(StatusCode::SERVICE_UNAVAILABLE, "sign-in unavailable");
        }
    };
    state.throttle.succeed_login(&keys);
    match state.issue(&address, Some(Arc::new(grant)), meta) {
        Some(token) => Json(json!({ "token": token, "address": address })).into_response(),
        None => reply(StatusCode::SERVICE_UNAVAILABLE, "too many sessions"),
    }
}

async fn sessions(State(state): State<Arc<UserQuarantineState>>, headers: HeaderMap) -> Response {
    let (Some(token), Some(address)) = (bearer(&headers), state.signed_in(&headers)) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let mut response =
        Json(json!({ "sessions": state.sessions.list(&address, token) })).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

async fn revoke_session(
    State(state): State<Arc<UserQuarantineState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(address) = state.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if state.sessions.revoke_id(&address, &id) {
        if let Some(ending) = state.end_push(vec![(address, id)]) {
            let _ = ending.await;
        }
        StatusCode::NO_CONTENT.into_response()
    } else if state.pool.get().is_some()
        && (1..=64).contains(&id.len())
        && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        // It may live on another instance: it ends at its next re-check.
        match state.revoke_shared(&address, &id, "").await {
            Ok(()) => {
                if let Some(ending) = state.end_push(vec![(address, id)]) {
                    let _ = ending.await;
                }
                StatusCode::NO_CONTENT.into_response()
            }
            Err(()) => reply(StatusCode::SERVICE_UNAVAILABLE, "sessions unavailable"),
        }
    } else {
        reply(StatusCode::NOT_FOUND, "no such session")
    }
}

async fn revoke_other_sessions(
    State(state): State<Arc<UserQuarantineState>>,
    headers: HeaderMap,
) -> Response {
    let (Some(token), Some(address)) = (bearer(&headers), state.signed_in(&headers)) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    if let Some(ending) = state.end_push(state.sessions.revoke_others(&address, Some(token))) {
        let _ = ending.await;
    }
    // And on other instances, keeping this one.
    let keep = state
        .session_id(&headers)
        .map(|(id, _)| id)
        .unwrap_or_default();
    match state.revoke_shared(&address, "", &keep).await {
        Ok(()) => {
            // Their push subscriptions too: an idle session on another
            // instance would not end its own before its next request.
            if let Some(pool) = state.pool.get()
                && !keep.is_empty()
            {
                crate::jmap::end_all_webmail_sessions(pool, &address, Some(&keep)).await;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(()) => reply(StatusCode::SERVICE_UNAVAILABLE, "sessions unavailable"),
    }
}

async fn logout(
    State(state): State<Arc<UserQuarantineState>>,
    client: Option<Extension<crate::http_guard::ClientAddr>>,
    headers: HeaderMap,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return StatusCode::NO_CONTENT.into_response();
    };
    let impersonated = state
        .sessions
        .impersonator(token)
        .zip(state.signed_in(&headers));
    let ended = state.sessions.revoke(token);
    if let Some((admin, address)) = impersonated
        && !ended.is_empty()
    {
        crate::admin_audit::record_as_global(
            &format!("admin:{admin}"),
            client.map(|Extension(addr)| addr.0),
            "mailbox.impersonate.end",
            &address,
            json!({}),
        )
        .await;
    }
    if let Some(ending) = state.end_push(ended) {
        let _ = ending.await;
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct ImpersonationCode {
    code: String,
}

/// Trade an admin's one-time "sign in as" code for a session of the user
/// (lifetime [`SESSION_TTL`], never renewed) that can read and send mail but
/// not change the account's security ([`impersonation_refused`]).
async fn impersonate(
    State(state): State<Arc<UserQuarantineState>>,
    client: Option<Extension<crate::http_guard::ClientAddr>>,
    headers: HeaderMap,
    Json(body): Json<ImpersonationCode>,
) -> Response {
    let Some(pending) = state.take_code(body.code.trim()).await else {
        return reply(
            StatusCode::UNAUTHORIZED,
            "the sign-in link expired or was used",
        );
    };
    let mut meta = SessionMeta::new(client.map(|Extension(addr)| addr.0), &headers, "admin");
    meta.impersonator = Some(pending.admin.clone());
    let grant = state.auth.grant_for_impersonation(&pending.address).await;
    match state.proven_session(grant, meta).await {
        Ok(Some((token, address))) => Json(json!({
            "token": token,
            "address": address,
            "impersonated_by": pending.admin,
        }))
        .into_response(),
        Ok(None) => reply(StatusCode::FORBIDDEN, "the mailbox is missing or disabled"),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "sign-in unavailable"),
    }
}

fn store_error(error: QuarantineError) -> Response {
    match error {
        QuarantineError::NotFound => reply(StatusCode::NOT_FOUND, "no such held message"),
        QuarantineError::Invalid => reply(StatusCode::BAD_REQUEST, "invalid request"),
        QuarantineError::Forbidden => reply(
            StatusCode::FORBIDDEN,
            "an administrator must release this message",
        ),
        QuarantineError::Unavailable => {
            reply(StatusCode::SERVICE_UNAVAILABLE, "quarantine unavailable")
        }
        QuarantineError::Published => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "released, but the held copy could not be removed",
        ),
    }
}

async fn list(State(state): State<Arc<UserQuarantineState>>, headers: HeaderMap) -> Response {
    let Some(address) = state.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let store = state.store.clone();
    let wanted = address.clone();
    match tokio::task::spawn_blocking(move || store.list(Some(&wanted))).await {
        Ok(Ok(held)) => {
            let held: Vec<_> = held
                .into_iter()
                .map(|mut message| {
                    let releasable = link_releasable(&message, &address);
                    // Never show who else a message was held for.
                    message.recipients = vec![address.clone()];
                    let mut shown = json!(message);
                    shown["releasable"] = json!(releasable);
                    shown
                })
                .collect();
            Json(json!({ "address": address, "messages": held })).into_response()
        }
        Ok(Err(error)) => store_error(error),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "quarantine unavailable"),
    }
}

async fn release(
    State(state): State<Arc<UserQuarantineState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    act(&state, &headers, id, true).await
}

async fn remove(
    State(state): State<Arc<UserQuarantineState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    act(&state, &headers, id, false).await
}

async fn act(
    state: &UserQuarantineState,
    headers: &HeaderMap,
    id: String,
    deliver: bool,
) -> Response {
    let Some(address) = state.signed_in(headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let store = state.store.clone();
    let result = tokio::task::spawn_blocking(move || {
        if deliver {
            // Policy and phishing holds are an administrator's to release, as
            // from a digest link. Another user's item stays an unknown id.
            if let Ok(held) = store.get(&id)
                && held
                    .recipients
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&address))
                && !link_releasable(&held, &address)
            {
                return Err(QuarantineError::Forbidden);
            }
            store.release_own(&id, &address)
        } else {
            store.delete(&id, Some(&address))
        }
    })
    .await;
    match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(error)) => store_error(error),
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "quarantine unavailable"),
    }
}

/// How long a digest release link works.
pub const RELEASE_LINK_SECS: u64 = 7 * 24 * 3600;
const RELEASE_LINK_CONTEXT: &str = "quarantine-release-link";
/// Used links remembered at most (each for up to 7 days).
const MAX_USED_LINKS: usize = 100_000;
const MAX_TOKEN_CHARS: usize = 2048;

/// The release-link key derived from the server secret; `None` without one.
fn release_link_key() -> Option<ring::hmac::Key> {
    crate::secret_box::mac_key(RELEASE_LINK_CONTEXT)
        .ok()
        .flatten()
}

const LINK_BASE64: base64::engine::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// What a valid release link allows: releasing `id` to `recipient`.
#[derive(Debug, PartialEq, Eq)]
struct ReleaseClaim {
    id: String,
    recipient: String,
    expires: u64,
}

/// `payload.tag`, both base64url: the payload names action, item,
/// recipient and expiry, the tag is the HMAC over it.
fn release_token(key: &ring::hmac::Key, id: &str, recipient: &str, expires: u64) -> String {
    use base64::Engine as _;
    let payload = format!(
        "release\n{id}\n{}\n{expires}",
        recipient.to_ascii_lowercase()
    );
    let tag = ring::hmac::sign(key, payload.as_bytes());
    format!(
        "{}.{}",
        LINK_BASE64.encode(payload),
        LINK_BASE64.encode(tag.as_ref())
    )
}

fn verify_release_token(key: &ring::hmac::Key, token: &str, now: u64) -> Option<ReleaseClaim> {
    use base64::Engine as _;
    if token.len() > MAX_TOKEN_CHARS {
        return None;
    }
    let (payload, tag) = token.split_once('.')?;
    let payload = LINK_BASE64.decode(payload).ok()?;
    ring::hmac::verify(key, &payload, &LINK_BASE64.decode(tag).ok()?).ok()?;
    let text = String::from_utf8(payload).ok()?;
    let mut fields = text.split('\n');
    let (action, id, recipient, expires) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    let expires: u64 = expires.parse().ok()?;
    (action == "release" && fields.next().is_none() && expires >= now).then(|| ReleaseClaim {
        id: id.to_owned(),
        recipient: recipient.to_owned(),
        expires,
    })
}

/// Only spam-score holds of this recipient may be released from a link.
/// Positive provenance only: the spam filter held it (see `SPAM_HOLD`).
fn link_releasable(held: &crate::quarantine_store::HeldMessage, recipient: &str) -> bool {
    held.spam_hold
        && held
            .recipients
            .iter()
            .any(|r| r.eq_ignore_ascii_case(recipient))
}

/// The POST comes from a page of this server (`Origin` names the `Host`).
fn same_origin(headers: &HeaderMap) -> bool {
    let text = |name| {
        headers
            .get(name)
            .and_then(|v: &header::HeaderValue| v.to_str().ok())
    };
    let (Some(origin), Some(host)) = (text(header::ORIGIN), text(header::HOST)) else {
        return false;
    };
    origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .is_some_and(|authority| authority.eq_ignore_ascii_case(host))
}

/// A small self-contained HTML page: no script, nothing remote, not cached.
/// `token` adds the release button (a POST form back to this page).
fn link_page_response(
    status: StatusCode,
    title: &str,
    text: &str,
    token: Option<&str>,
) -> Response {
    let escape = crate::activesync::escape_html;
    // The token is base64url and '.', checked before it gets here.
    let form = token.map_or_else(String::new, |token| {
        format!(
            "<form method=\"post\" action=\"/api/v1/user/quarantine/link\">\
             <input type=\"hidden\" name=\"t\" value=\"{token}\">\
             <button type=\"submit\">Release to my inbox</button></form>"
        )
    });
    let body = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title><style>body{{font:16px/1.5 system-ui,sans-serif;max-width:40em;\
         margin:3em auto;padding:0 1em}}button{{font:inherit;padding:.5em 1.2em}}\
         dd{{margin:0 0 .8em}}</style></head><body><h1>{title}</h1>{text}{form}\
         <p><a href=\"/quarantine/\">Open the quarantine page</a></p></body></html>",
        title = escape(title),
    );
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            // `same-origin`, not `no-referrer`: the latter makes the form's
            // Origin header "null" and the POST would fail its check.
            (header::REFERRER_POLICY, "same-origin"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            ),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        body,
    )
        .into_response()
}

fn invalid_link() -> Response {
    link_page_response(
        StatusCode::FORBIDDEN,
        "Link not valid",
        "<p>This release link is invalid or has expired. Sign in to the quarantine page to review held mail.</p>",
        None,
    )
}

fn link_gone() -> Response {
    link_page_response(
        StatusCode::GONE,
        "Nothing to release",
        "<p>This message was already released or deleted, or it cannot be released from a link.</p>",
        None,
    )
}

fn link_unavailable() -> Response {
    link_page_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "Try again later",
        "<p>The quarantine is not available right now. Please try again later.</p>",
        None,
    )
}

/// The held message of a link, when this recipient may release it from one;
/// else the page to show.
async fn link_target(
    state: &UserQuarantineState,
    claim: &ReleaseClaim,
) -> Result<crate::quarantine_store::HeldMessage, fn() -> Response> {
    let store = state.store.clone();
    let id = claim.id.clone();
    match tokio::task::spawn_blocking(move || store.get(&id)).await {
        Ok(Ok(held)) if link_releasable(&held, &claim.recipient) => Ok(held),
        Ok(Ok(_)) | Ok(Err(QuarantineError::NotFound | QuarantineError::Invalid)) => Err(link_gone),
        _ => Err(link_unavailable),
    }
}

#[derive(Deserialize)]
struct LinkQuery {
    t: String,
}

/// GET of a digest link: what would be released, and the button. Changes nothing.
async fn link_page(
    State(state): State<Arc<UserQuarantineState>>,
    axum::extract::Query(query): axum::extract::Query<LinkQuery>,
) -> Response {
    let Some(claim) = state.link_claim(&query.t) else {
        return invalid_link();
    };
    let held = match link_target(&state, &claim).await {
        Ok(held) => held,
        Err(page) => return page(),
    };
    if state.link_used(&claim).await {
        return link_gone();
    }
    let escape = crate::activesync::escape_html;
    let text = format!(
        "<p>This message to {} was held as suspected spam. Release it only if you trust it.</p>\
         <dl><dt>From</dt><dd>{}</dd><dt>Subject</dt><dd>{}</dd></dl>",
        escape(&claim.recipient),
        escape(&held.sender),
        escape(&held.subject),
    );
    link_page_response(
        StatusCode::OK,
        "Release this message?",
        &text,
        Some(&query.t),
    )
}

/// POST of the confirm page: release that one share, train it as ham.
async fn link_release(
    State(state): State<Arc<UserQuarantineState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let token = url::form_urlencoded::parse(&body)
        .find(|(key, _)| key == "t")
        .map(|(_, value)| value.into_owned());
    let Some(claim) = token.as_deref().and_then(|token| state.link_claim(token)) else {
        return invalid_link();
    };
    if !same_origin(&headers) {
        return link_page_response(
            StatusCode::FORBIDDEN,
            "Not released",
            "<p>Open the link from your digest again and use the button on that page.</p>",
            None,
        );
    }
    if let Err(page) = link_target(&state, &claim).await {
        return page();
    }
    if !state.claim_link(&claim, crate::util::unix_now()).await {
        return link_gone();
    }
    let store = state.store.clone();
    let (id, recipient) = (claim.id.clone(), claim.recipient.clone());
    match tokio::task::spawn_blocking(move || store.release_own(&id, &recipient)).await {
        Ok(Ok(())) => link_page_response(
            StatusCode::OK,
            "Released",
            "<p>The message is on its way to your inbox. It also teaches the spam filter that mail like this is wanted.</p>",
            None,
        ),
        Ok(Err(
            QuarantineError::NotFound | QuarantineError::Invalid | QuarantineError::Forbidden,
        )) => link_gone(),
        // Queued, only the held copy is left over: the link stays used.
        Ok(Err(QuarantineError::Published)) => link_page_response(
            StatusCode::OK,
            "Released",
            "<p>The message is on its way to your inbox. Its copy in the quarantine could not be removed yet; ignore it if it still shows there.</p>",
            None,
        ),
        // Nothing was queued: the link may be used again.
        Ok(Err(QuarantineError::Unavailable)) => {
            state.unclaim_link(&claim).await;
            link_unavailable()
        }
        // Unknown whether it was queued: keep the claim, never release twice.
        Err(_) => link_unavailable(),
    }
}

/// Digest settings: `QUARANTINE_DIGEST_HOURS` (default 24, 0 = off).
pub fn digest_interval(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<Duration>, &'static str> {
    let hours: u64 = lookup("QUARANTINE_DIGEST_HOURS")
        .map_or(Ok(24), |v| v.trim().parse())
        .map_err(|_| "invalid QUARANTINE_DIGEST_HOURS")?;
    if hours > 168 {
        return Err("QUARANTINE_DIGEST_HOURS must be between 0 and 168");
    }
    Ok((hours > 0).then(|| Duration::from_secs(hours * 3600)))
}

/// Build one digest message for `recipient` (plain text, CRLF) listing
/// `held` (the newest, at most [`MAX_DIGEST_ITEMS_PER_RECIPIENT`]) out of
/// `total` new held messages. With `links` (the release-link key)
/// spam-class items get a release link.
pub fn digest_message(
    hostname: &str,
    recipient: &str,
    held: &[crate::quarantine_store::HeldMessage],
    total: usize,
    now: u64,
    links: Option<&ring::hmac::Key>,
) -> Vec<u8> {
    let clean = |s: &str| {
        s.chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect::<String>()
    };
    let mut body = format!(
        "{} message(s) addressed to you were held as suspected spam.\r\n\
         Review, release or delete them at https://{hostname}/quarantine/\r\n\
         (sign in with your mailbox address and password). Held mail is\r\n\
         deleted automatically after 30 days.\r\n\r\n",
        total
    );
    for message in held.iter().take(MAX_DIGEST_ITEMS_PER_RECIPIENT) {
        body.push_str(&format!(
            "- {} | from {} | score {}\r\n",
            clean(&message.subject),
            clean(&message.sender),
            message
                .score
                .map_or_else(|| "-".to_owned(), |s| format!("{s:.1}"))
        ));
        if let Some(key) = links
            && link_releasable(message, recipient)
        {
            let token = release_token(key, &message.id, recipient, now + RELEASE_LINK_SECS);
            body.push_str(&format!(
                "  release (7 days): https://{hostname}/api/v1/user/quarantine/link?t={token}\r\n"
            ));
        }
    }
    let shown = held.len().min(MAX_DIGEST_ITEMS_PER_RECIPIENT);
    if total > shown {
        body.push_str(&format!(
            "... and {} more; see https://{hostname}/quarantine/\r\n",
            total - shown
        ));
    }
    format!(
        "From: Quarantine <postmaster@{hostname}>\r\nTo: <{recipient}>\r\n\
         Subject: You have {} held message(s)\r\nDate: {}\r\n\
         Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n{body}",
        total,
        crate::queue_dsn::rfc5322_date(now)
    )
    .into_bytes()
}

/// Every `interval`, send each local mailbox a digest of mail held for it
/// since the previous round.
pub async fn digest_loop(
    store: Arc<QuarantineStore>,
    directory: Arc<dyn crate::mx::RecipientDirectory>,
    queue: Arc<dyn AliasForwarder + Send + Sync>,
    hostname: String,
    interval: Duration,
    mut lock: Option<crate::instance_lock::InstanceLock>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(interval) => {}
        }
        if !crate::instance_lock::try_acquire(&mut lock).await {
            continue;
        }
        let (store, directory, queue, hostname) = (
            store.clone(),
            directory.clone(),
            queue.clone(),
            hostname.clone(),
        );
        let since = interval.as_secs();
        let sent = tokio::task::spawn_blocking(move || {
            send_digests(&store, &*directory, &*queue, &hostname, since)
        })
        .await;
        if !matches!(sent, Ok(Ok(_))) {
            eprintln!("quarantine digest round failed");
        }
    }
}

/// Max entries included in one recipient's quarantine digest email (DocDR-B).
const MAX_DIGEST_ITEMS_PER_RECIPIENT: usize = 100;

fn release_link_hash(claim: &ReleaseClaim) -> [u8; 32] {
    use ring::digest::SHA256;
    let mut ctx = ring::digest::Context::new(&SHA256);
    ctx.update(claim.id.as_bytes());
    ctx.update(&[0]);
    ctx.update(claim.recipient.as_bytes());
    let out = ctx.finish();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(out.as_ref());
    bytes
}

/// One digest round (blocking); returns how many digests were queued.
pub fn send_digests(
    store: &QuarantineStore,
    directory: &dyn crate::mx::RecipientDirectory,
    queue: &(dyn AliasForwarder + Send + Sync),
    hostname: &str,
    window_secs: u64,
) -> Result<usize, QuarantineError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let cutoff = now.saturating_sub(window_secs);
    let mut by_recipient: HashMap<String, (usize, Vec<crate::quarantine_store::HeldMessage>)> =
        HashMap::new();
    for message in store.list_matching(None, |entry| entry.held_at >= cutoff)? {
        let recipients = message.recipients;
        let base = crate::quarantine_store::HeldMessage {
            recipients: Vec::new(),
            ..message
        };
        for recipient in recipients {
            let (total, bucket) = by_recipient.entry(recipient).or_default();
            *total += 1;
            if bucket.len() < MAX_DIGEST_ITEMS_PER_RECIPIENT {
                bucket.push(base.clone());
            }
        }
    }
    let links = release_link_key();
    let mut sent = 0;
    for (recipient, (total, held)) in by_recipient {
        let domain = recipient.rsplit_once('@').map_or("", |(_, d)| d);
        if !directory.is_local_domain(domain).unwrap_or(false) {
            continue;
        }
        let digest = digest_message(hostname, &recipient, &held, total, now, links.as_ref());
        if queue
            .publish(None, std::slice::from_ref(&recipient), &digest)
            .is_ok()
        {
            sent += 1;
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Local;
    impl crate::mx::RecipientDirectory for Local {
        fn route(&self, _: &str) -> Result<crate::mx::Route, crate::mx::LookupError> {
            Err(crate::mx::LookupError)
        }
        fn is_local_domain(&self, domain: &str) -> Result<bool, crate::mx::LookupError> {
            Ok(domain == "example.test")
        }
    }

    type Published = (Option<String>, Vec<String>, Vec<u8>);

    #[derive(Default)]
    struct Queue(Mutex<Vec<Published>>);
    impl AliasForwarder for Queue {
        fn publish(
            &self,
            sender: Option<&str>,
            recipients: &[String],
            message: &[u8],
        ) -> Result<(), crate::alias_forward::ForwardError> {
            self.0.lock().unwrap().push((
                sender.map(str::to_owned),
                recipients.to_vec(),
                message.to_vec(),
            ));
            Ok(())
        }
    }

    #[test]
    fn digests_go_only_to_local_mailboxes_with_new_held_mail() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::open(dir.path(), Arc::new(Queue::default())).unwrap();
        store
            .hold(
                Some("spam@bad.example"),
                &["ann@example.test".into(), "out@remote.example".into()],
                b"X-Spam-Score: 9.0 / 15\r\nSubject: Prize\r\n\r\nx\r\n",
            )
            .unwrap();
        let queue = Queue::default();
        assert_eq!(
            send_digests(&store, &Local, &queue, "mx.test", 86_400).unwrap(),
            1
        );
        let sent = queue.0.lock().unwrap();
        assert_eq!(sent[0].0, None, "null sender: digests never bounce");
        assert_eq!(sent[0].1, ["ann@example.test"]);
        let text = String::from_utf8(sent[0].2.clone()).unwrap();
        assert!(text.contains("Subject: You have 1 held message(s)"));
        assert!(text.contains("https://mx.test/quarantine/"));
        assert!(text.contains("- Prize | from spam@bad.example | score 9.0"));
        assert!(!text.contains("out@remote.example"));
    }

    #[test]
    fn digests_filter_window_early_and_cap_entries_per_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::open(dir.path(), Arc::new(Queue::default())).unwrap();
        let now = crate::util::unix_now();
        // Old entry outside window must be ignored; > MAX_DIGEST_ITEMS_PER_RECIPIENT capped.
        let old = crate::queue_spool::QueueJob::new(
            "old-0",
            "spam@bad.example",
            vec![crate::queue_spool::RecipientState::new("ann@example.test").unwrap()],
            b"Subject: Old\r\n\r\nx\r\n".to_vec(),
            now.saturating_sub(10_000),
            crate::queue_spool::QueuePolicy {
                expiry_secs: crate::quarantine_store::RETENTION_SECS,
                ..crate::queue_spool::QueuePolicy::default()
            },
        )
        .unwrap();
        crate::queue_spool::QueueSpool::open(dir.path().join("held"))
            .unwrap()
            .publish(&old)
            .unwrap();
        for i in 0..=MAX_DIGEST_ITEMS_PER_RECIPIENT {
            let msg = format!("Subject: Recent {i}\r\n\r\nx\r\n");
            let _ = store.hold(
                Some("spam@bad.example"),
                &["ann@example.test".into()],
                msg.as_bytes(),
            );
        }
        let queue = Queue::default();
        assert_eq!(
            send_digests(&store, &Local, &queue, "mx.test", 3600).unwrap(),
            1
        );
        let body = String::from_utf8(queue.0.lock().unwrap()[0].2.clone()).unwrap();
        assert!(
            !body.contains("Old"),
            "expired window item must be excluded"
        );
        let recent_count = body.matches("- Recent ").count();
        assert!(recent_count > 0 && recent_count <= MAX_DIGEST_ITEMS_PER_RECIPIENT);
        assert!(body.contains(&format!("You have {recent_count} held message(s)")));
        // Over the cap only the newest are listed; the count and a last line
        // say how many there are in all.
        let one = store.list(None).unwrap().swap_remove(0);
        let held = vec![one; MAX_DIGEST_ITEMS_PER_RECIPIENT + 1];
        let total = MAX_DIGEST_ITEMS_PER_RECIPIENT + 7;
        let body = String::from_utf8(digest_message(
            "mx.test",
            "ann@example.test",
            &held,
            total,
            now,
            None,
        ))
        .unwrap();
        assert_eq!(
            body.matches("- Recent ").count(),
            MAX_DIGEST_ITEMS_PER_RECIPIENT
        );
        assert!(body.contains(&format!("You have {total} held message(s)")));
        assert!(body.contains(&format!("{total} message(s) addressed to you")));
        assert!(body.contains("... and 7 more; see https://mx.test/quarantine/"));
    }

    #[test]
    fn one_address_cannot_fill_the_session_store() {
        let sessions = Sessions::default();
        let first = sessions
            .issue_ending("ann@example.test", None, SessionMeta::default())
            .unwrap();
        assert!(first.1.is_empty());
        for _ in 1..MAX_SESSIONS_PER_ADDRESS {
            assert!(
                sessions
                    .issue_ending("ann@example.test", None, SessionMeta::default())
                    .unwrap()
                    .1
                    .is_empty()
            );
        }
        let (_, ended) = sessions
            .issue_ending("ann@example.test", None, SessionMeta::default())
            .unwrap();
        assert_eq!(ended.len(), 1, "the oldest session ends");
        assert_eq!(ended[0].0, "ann@example.test");
        assert!(sessions.get(&first.0).is_none());
        assert_eq!(
            sessions.list("ann@example.test", "").len(),
            MAX_SESSIONS_PER_ADDRESS
        );
        assert!(
            sessions
                .issue("bob@example.test", None, SessionMeta::default())
                .is_some()
        );
    }

    #[test]
    fn sessions_expire_and_revoke() {
        let sessions = Sessions::default();
        let token = sessions
            .issue("ann@example.test", None, SessionMeta::default())
            .unwrap();
        assert_eq!(
            sessions.get(&token).map(|(address, _)| address).as_deref(),
            Some("ann@example.test")
        );
        sessions.revoke(&token);
        assert!(sessions.get(&token).is_none());
        assert_eq!(
            digest_interval(|_| None).unwrap(),
            Some(Duration::from_secs(86_400))
        );
        assert_eq!(digest_interval(|_| Some("0".into())).unwrap(), None);
        assert!(digest_interval(|_| Some("999".into())).is_err());
    }

    #[test]
    fn a_password_change_ends_the_other_sessions_of_the_address() {
        let sessions = Sessions::default();
        let current = sessions
            .issue("ann@example.test", None, SessionMeta::default())
            .unwrap();
        let other = sessions
            .issue("ann@example.test", None, SessionMeta::default())
            .unwrap();
        let bob = sessions
            .issue("bob@example.test", None, SessionMeta::default())
            .unwrap();
        sessions.revoke_others("ann@example.test", Some(&current));
        assert!(sessions.get(&current).is_some());
        assert!(sessions.get(&other).is_none());
        assert!(sessions.get(&bob).is_some());
        // Grantless sessions (tests) have nothing to re-check.
        let later = Instant::now() + REVALIDATE_INTERVAL + Duration::from_secs(1);
        assert!(sessions.due(&current, later).is_none());
    }

    #[tokio::test]
    async fn a_session_no_longer_valid_is_revoked_after_the_revalidate_interval() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(UserQuarantineState::new(
            Arc::new(QuarantineStore::open(dir.path(), Arc::new(Queue::default())).unwrap()),
            SmtpAuthenticator::new(
                "postgres://u:p@127.0.0.1:1/x",
                crate::smtp_auth::SmtpAuthPolicy::default(),
            )
            .unwrap(),
            crate::submit::default_throttle(),
        ));
        // The auth store now says the credential is no longer valid.
        *state.revalidate_for_test.lock().unwrap() = Some(Ok(false));
        let token = state.session_for_test("ann@example.test");
        let router = state.clone().with_session_check(state.clone().router());
        let list = |router: Router| {
            let token = token.clone();
            async move {
                let request = Request::get("/api/v1/user/quarantine")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap();
                router.oneshot(request).await.unwrap().status()
            }
        };

        // Within the interval the last check is trusted.
        assert_eq!(list(router.clone()).await, StatusCode::OK);

        // Once the interval has passed, the next request re-checks and fails.
        let past = Instant::now()
            .checked_sub(REVALIDATE_INTERVAL + Duration::from_secs(1))
            .unwrap();
        state
            .sessions
            .map
            .lock()
            .unwrap()
            .get_mut(&hash(&token))
            .unwrap()
            .checked = past;
        assert_eq!(list(router.clone()).await, StatusCode::UNAUTHORIZED);
        assert!(state.sessions.get(&token).is_none());
    }

    fn test_state(dir: &std::path::Path) -> Arc<UserQuarantineState> {
        Arc::new(UserQuarantineState::new(
            Arc::new(QuarantineStore::open(dir, Arc::new(Queue::default())).unwrap()),
            SmtpAuthenticator::new(
                "postgres://u:p@127.0.0.1:1/x",
                crate::smtp_auth::SmtpAuthPolicy::default(),
            )
            .unwrap(),
            crate::submit::default_throttle(),
        ))
    }

    #[tokio::test]
    async fn an_admin_sign_in_code_works_once_and_expires() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        let code = state
            .impersonation_code("ann@example.test", "ops")
            .await
            .unwrap();
        assert_eq!(code.len(), 64);
        let pending = state.take_code(&code).await.expect("first use");
        assert_eq!(
            (pending.address.as_str(), pending.admin.as_str()),
            ("ann@example.test", "ops")
        );
        assert!(state.take_code(&code).await.is_none(), "single use");
        let late = state
            .impersonation_code("ann@example.test", "ops")
            .await
            .unwrap();
        for pending in state.codes.lock().unwrap().values_mut() {
            pending.expiry = Instant::now() - Duration::from_secs(1);
        }
        assert!(state.take_code(&late).await.is_none(), "expired");

        // Over HTTP: a code is used up even when the sign-in then fails (here
        // the auth store is down); an unknown or used code is refused.
        let router = state.clone().router();
        let exchange = |code: String| {
            let router = router.clone();
            async move {
                let request = Request::post("/api/v1/user/session/impersonate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "code": code }).to_string()))
                    .unwrap();
                router.oneshot(request).await.unwrap().status()
            }
        };
        let code = state
            .impersonation_code("ann@example.test", "ops")
            .await
            .unwrap();
        assert_eq!(
            exchange(code.clone()).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(exchange(code).await, StatusCode::UNAUTHORIZED);
        assert_eq!(exchange("0".repeat(64)).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_admin_signed_in_as_the_user_cannot_change_account_security() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        let admin = state
            .sessions
            .issue(
                "ann@example.test",
                None,
                SessionMeta {
                    method: "admin",
                    impersonator: Some("ops".into()),
                    ..SessionMeta::default()
                },
            )
            .unwrap();
        let own = state.session_for_test("ann@example.test");
        // Stand-ins for the webmail, passkey and device-setup routes.
        let ok = || async { StatusCode::OK };
        let app = state.clone().with_session_check(
            state
                .clone()
                .router()
                .route("/api/v1/user/password", post(ok))
                .route("/api/v1/user/passkeys/options", post(ok))
                .route("/api/v1/user/passkeys/{id}", delete(ok).put(ok))
                .route("/api/v1/user/app-passwords", get(ok).post(ok))
                .route("/api/v1/user/app-passwords/{id}", delete(ok))
                .route("/api/v1/user/device-setup", post(ok))
                .route("/api/v1/user/mail/send", post(ok)),
        );
        let call = |method: Method, uri: &'static str, token: String| {
            let app = app.clone();
            async move {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap();
                app.oneshot(request).await.unwrap().status()
            }
        };
        let refused = [
            (Method::POST, "/api/v1/user/password"),
            (Method::POST, "/api/v1/user/passkeys/options"),
            (Method::PUT, "/api/v1/user/passkeys/1"),
            (Method::DELETE, "/api/v1/user/passkeys/1"),
            (Method::POST, "/api/v1/user/app-passwords"),
            (Method::DELETE, "/api/v1/user/app-passwords/1"),
            (Method::POST, "/api/v1/user/device-setup"),
            (Method::DELETE, "/api/v1/user/sessions/abcd"),
            (Method::POST, "/api/v1/user/sessions/revoke-others"),
        ];
        for (method, uri) in refused.clone() {
            assert_eq!(
                call(method.clone(), uri, admin.clone()).await,
                StatusCode::FORBIDDEN,
                "{method} {uri}"
            );
        }
        // Reading, sending and ending its own session stay open.
        assert_eq!(
            call(Method::GET, "/api/v1/user/app-passwords", admin.clone()).await,
            StatusCode::OK
        );
        assert_eq!(
            call(Method::POST, "/api/v1/user/mail/send", admin.clone()).await,
            StatusCode::OK
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {admin}").parse().unwrap(),
        );
        assert_eq!(state.impersonator(&headers).as_deref(), Some("ops"));
        let list = state.sessions.list("ann@example.test", &admin);
        assert!(
            list.iter()
                .any(|s| s["method"] == "admin:ops" && s["current"] == true)
        );
        assert_eq!(
            call(Method::DELETE, "/api/v1/user/session", admin.clone()).await,
            StatusCode::NO_CONTENT
        );
        assert!(state.signed_in(&headers).is_none());
        // The user's own session is not limited.
        for (method, uri) in refused {
            assert_ne!(
                call(method.clone(), uri, own.clone()).await,
                StatusCode::FORBIDDEN,
                "the user's own session: {method} {uri}"
            );
        }
    }

    #[test]
    fn users_list_and_end_their_own_sessions() {
        let sessions = Sessions::default();
        let meta = |agent: &str| SessionMeta {
            ip: Some("192.0.2.7".parse().unwrap()),
            agent: agent.into(),
            method: "password",
            impersonator: None,
        };
        let current = sessions
            .issue("ann@example.test", None, meta("Firefox"))
            .unwrap();
        let phone = sessions
            .issue("ann@example.test", None, meta("Safari"))
            .unwrap();
        let bob = sessions
            .issue("bob@example.test", None, meta("Chrome"))
            .unwrap();
        let list = sessions.list("ann@example.test", &current);
        assert_eq!(list.len(), 2);
        let mine = list.iter().find(|s| s["current"] == true).unwrap();
        assert_eq!(mine["agent"], "Firefox");
        assert_eq!(mine["ip"], "192.0.2.7");
        let other = list.iter().find(|s| s["current"] == false).unwrap();
        let other_id = other["id"].as_str().unwrap().to_owned();
        // Bob cannot end Ann's session by its id.
        assert!(!sessions.revoke_id("bob@example.test", &other_id));
        assert!(sessions.get(&phone).is_some());
        assert!(sessions.revoke_id("ann@example.test", &other_id));
        assert!(sessions.get(&phone).is_none());
        assert!(sessions.get(&current).is_some() && sessions.get(&bob).is_some());
        // The User-Agent is cut and loses control characters.
        let mut headers = HeaderMap::new();
        headers.insert(header::USER_AGENT, "x".repeat(500).parse().unwrap());
        assert_eq!(
            SessionMeta::new(None, &headers, "password").agent.len(),
            MAX_AGENT_CHARS
        );
    }

    fn link_key() -> ring::hmac::Key {
        crate::secret_box::SecretBox::from_key_bytes(&[9u8; 32])
            .unwrap()
            .mac_key(RELEASE_LINK_CONTEXT)
    }

    #[test]
    fn release_tokens_bind_item_recipient_action_and_expiry() {
        use base64::Engine as _;
        let key = link_key();
        let token = release_token(&key, "job1", "Ann@Example.TEST", 1_000);
        let claim = verify_release_token(&key, &token, 999).unwrap();
        assert_eq!(
            claim,
            ReleaseClaim {
                id: "job1".into(),
                recipient: "ann@example.test".into(),
                expires: 1_000
            }
        );
        assert!(verify_release_token(&key, &token, 1_000).is_some());
        assert!(
            verify_release_token(&key, &token, 1_001).is_none(),
            "expired"
        );
        // Another purpose's key from the same secret does not verify it.
        let other = crate::secret_box::SecretBox::from_key_bytes(&[9u8; 32])
            .unwrap()
            .mac_key("another purpose");
        assert!(verify_release_token(&other, &token, 0).is_none());
        // A changed payload (another recipient) breaks the tag.
        let (_, tag) = token.split_once('.').unwrap();
        let forged = format!(
            "{}.{tag}",
            LINK_BASE64.encode("release\njob1\nmallory@example.test\n1000")
        );
        assert!(verify_release_token(&key, &forged, 0).is_none());
        // A correctly signed token for another action is no release link.
        let payload = "delete\njob1\nann@example.test\n1000";
        let other_action = format!(
            "{}.{}",
            LINK_BASE64.encode(payload),
            LINK_BASE64.encode(ring::hmac::sign(&key, payload.as_bytes()))
        );
        assert!(verify_release_token(&key, &other_action, 0).is_none());
        assert!(verify_release_token(&key, "garbage", 0).is_none());
    }

    #[test]
    fn digests_link_only_spam_class_items() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::open(dir.path(), Arc::new(Queue::default())).unwrap();
        let scored = b"X-Spam-Score: 9.0 / 15\r\nSubject: Prize\r\n\r\nx\r\n".to_vec();
        let hold = |message: &[u8]| {
            store
                .hold(Some("s@bad.example"), &["ann@example.test".into()], message)
                .unwrap()
        };
        let spam_hold = crate::quarantine_store::SPAM_HOLD.as_bytes();
        let spam = hold(&[spam_hold, &scored].concat());
        // A mail rule also held it, a phishing verdict, and an entry without
        // our spam-hold provenance (imported, or held before it existed).
        hold(
            &[
                crate::quarantine_store::POLICY_HOLD.as_bytes(),
                spam_hold,
                &scored,
            ]
            .concat(),
        );
        hold(
            &[
                b"X-Rmail-Antispam: phishing\r\n".as_slice(),
                spam_hold,
                &scored,
            ]
            .concat(),
        );
        hold(&scored);
        let held = store.list(None).unwrap();
        assert_eq!(held.len(), 4);
        let key = link_key();
        let text = String::from_utf8(digest_message(
            "mx.example.test",
            "ann@example.test",
            &held,
            held.len(),
            100,
            Some(&key),
        ))
        .unwrap();
        let links: Vec<&str> = text
            .lines()
            .filter_map(|line| line.split("?t=").nth(1))
            .collect();
        assert_eq!(links.len(), 1, "{text}");
        let claim = verify_release_token(&key, links[0], 100).unwrap();
        assert_eq!(claim.id, spam);
        assert_eq!(claim.expires, 100 + RELEASE_LINK_SECS);
        assert!(text.contains("https://mx.example.test/api/v1/user/quarantine/link?t="));
        // Without a server secret there are no links at all.
        let plain = digest_message(
            "mx.example.test",
            "ann@example.test",
            &held,
            held.len(),
            100,
            None,
        );
        assert!(!String::from_utf8(plain).unwrap().contains("?t="));
    }

    #[tokio::test]
    async fn a_release_that_queued_nothing_frees_the_link_again() {
        struct Down;
        impl AliasForwarder for Down {
            fn publish(
                &self,
                _: Option<&str>,
                _: &[String],
                _: &[u8],
            ) -> Result<(), crate::alias_forward::ForwardError> {
                Err(crate::alias_forward::ForwardError)
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(QuarantineStore::open(dir.path(), Arc::new(Down)).unwrap());
        let message = [
            crate::quarantine_store::SPAM_HOLD.as_bytes(),
            b"X-Spam-Score: 9.0 / 15\r\nSubject: s\r\n\r\nx\r\n",
        ]
        .concat();
        let id = store
            .hold(
                Some("s@bad.example"),
                &["ann@example.test".into()],
                &message,
            )
            .unwrap();
        let state = UserQuarantineState::new(
            store,
            SmtpAuthenticator::new(
                "postgres://u:p@127.0.0.1:1/x",
                crate::smtp_auth::SmtpAuthPolicy::default(),
            )
            .unwrap(),
            crate::submit::default_throttle(),
        )
        .with_link_key(link_key());
        let state = Arc::new(state);
        let token = release_token(
            &link_key(),
            &id,
            "ann@example.test",
            crate::util::unix_now() + 60,
        );
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "mail.example.test".parse().unwrap());
        headers.insert(header::ORIGIN, "https://mail.example.test".parse().unwrap());
        let response = link_release(
            State(state.clone()),
            headers,
            axum::body::Bytes::from(format!("t={token}")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let claim = state.link_claim(&token).unwrap();
        assert!(
            !state.link_used(&claim).await,
            "nothing was queued: usable again"
        );
    }

    #[tokio::test]
    async fn a_digest_link_confirms_on_get_and_releases_once_on_a_same_origin_post() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let store = Arc::new(QuarantineStore::open(dir.path(), queue.clone()).unwrap());
        let unmarked = b"X-Spam-Score: 9.0 / 15\r\nSubject: <b>Prize</b>\r\n\r\nx\r\n".to_vec();
        let scored = [crate::quarantine_store::SPAM_HOLD.as_bytes(), &unmarked].concat();
        let recipients = ["ann@example.test".to_owned(), "bob@example.test".to_owned()];
        let spam = store
            .hold(Some("s@bad.example"), &recipients, &scored)
            .unwrap();
        let policy = store
            .hold(
                Some("s@bad.example"),
                &recipients,
                &[crate::quarantine_store::POLICY_HOLD.as_bytes(), &scored].concat(),
            )
            .unwrap();
        let legacy = store
            .hold(Some("s@bad.example"), &recipients, &unmarked)
            .unwrap();
        let key = link_key();
        let state = Arc::new(
            UserQuarantineState::new(
                store.clone(),
                SmtpAuthenticator::new(
                    "postgres://u:p@127.0.0.1:1/x",
                    crate::smtp_auth::SmtpAuthPolicy::default(),
                )
                .unwrap(),
                crate::submit::default_throttle(),
            )
            .with_link_key(link_key()),
        );
        let later = crate::util::unix_now() + 3600;
        let token = release_token(&key, &spam, "ann@example.test", later);
        let call = |request: Request<Body>| {
            let router = state.clone().router();
            async move {
                let response = router.oneshot(request).await.unwrap();
                let status = response.status();
                let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                (status, String::from_utf8(body.to_vec()).unwrap())
            }
        };
        let get = |token: &str| {
            Request::get(format!("/api/v1/user/quarantine/link?t={token}"))
                .body(Body::empty())
                .unwrap()
        };
        let post = |token: &str, origin: Option<&str>| {
            let mut request = Request::post("/api/v1/user/quarantine/link")
                .header(header::HOST, "mail.example.test")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some(origin) = origin {
                request = request.header(header::ORIGIN, origin);
            }
            request.body(Body::from(format!("t={token}"))).unwrap()
        };

        // GET shows what would be released (escaped) and changes nothing.
        for _ in 0..2 {
            let (status, page) = call(get(&token)).await;
            assert_eq!(status, StatusCode::OK);
            assert!(page.contains("&lt;b&gt;Prize&lt;/b&gt;") && !page.contains("<b>Prize"));
            assert!(page.contains("method=\"post\""));
        }
        assert!(queue.0.lock().unwrap().is_empty());
        assert_eq!(store.get(&spam).unwrap().recipients.len(), 2);

        // A cross-site or origin-less POST is refused, even with the token.
        for origin in [None, Some("https://evil.example")] {
            assert_eq!(call(post(&token, origin)).await.0, StatusCode::FORBIDDEN);
        }
        assert!(queue.0.lock().unwrap().is_empty());

        // The same-origin POST releases only ann's share, once.
        let origin = Some("https://mail.example.test");
        assert_eq!(call(post(&token, origin)).await.0, StatusCode::OK);
        {
            let published = queue.0.lock().unwrap();
            assert_eq!(published.len(), 1);
            assert_eq!(published[0].1, ["ann@example.test"]);
        }
        assert_eq!(store.get(&spam).unwrap().recipients, ["bob@example.test"]);
        assert_eq!(call(post(&token, origin)).await.0, StatusCode::GONE);
        assert_eq!(call(get(&token)).await.0, StatusCode::GONE);
        assert_eq!(queue.0.lock().unwrap().len(), 1);

        // Policy holds are refused even with a validly signed link.
        let refused = release_token(&key, &policy, "ann@example.test", later);
        assert_eq!(call(get(&refused)).await.0, StatusCode::GONE);
        assert_eq!(call(post(&refused, origin)).await.0, StatusCode::GONE);
        // So are entries without the spam-hold marker, signed link or not.
        let unproven = release_token(&key, &legacy, "ann@example.test", later);
        assert_eq!(call(get(&unproven)).await.0, StatusCode::GONE);
        assert_eq!(call(post(&unproven, origin)).await.0, StatusCode::GONE);
        // A link for someone who is not a recipient, and an expired one.
        let stranger = release_token(&key, &spam, "eve@example.test", later);
        assert_eq!(call(get(&stranger)).await.0, StatusCode::GONE);
        let expired = release_token(&key, &spam, "bob@example.test", 1);
        assert_eq!(call(post(&expired, origin)).await.0, StatusCode::FORBIDDEN);
        assert_eq!(queue.0.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_signed_in_user_releases_spam_holds_but_not_policy_holds() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let queue = Arc::new(Queue::default());
        let store = Arc::new(QuarantineStore::open(dir.path(), queue.clone()).unwrap());
        let scored = [
            crate::quarantine_store::SPAM_HOLD.as_bytes(),
            b"X-Spam-Score: 9.0 / 15\r\nSubject: x\r\n\r\nx\r\n",
        ]
        .concat();
        let recipients = ["ann@example.test".to_owned()];
        let spam = store
            .hold(Some("s@bad.example"), &recipients, &scored)
            .unwrap();
        let policy = store
            .hold(
                Some("s@bad.example"),
                &recipients,
                &[crate::quarantine_store::POLICY_HOLD.as_bytes(), &scored].concat(),
            )
            .unwrap();
        let state = Arc::new(UserQuarantineState::new(
            store.clone(),
            SmtpAuthenticator::new(
                "postgres://u:p@127.0.0.1:1/x",
                crate::smtp_auth::SmtpAuthPolicy::default(),
            )
            .unwrap(),
            crate::submit::default_throttle(),
        ));
        let token = state.session_for_test("ann@example.test");
        let call = |request: axum::http::request::Builder| {
            let router = state.clone().router();
            let request = request
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            async move {
                let response = router.oneshot(request).await.unwrap();
                let status = response.status();
                let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                (status, String::from_utf8(body.to_vec()).unwrap())
            }
        };
        let release = |id: &str| Request::post(format!("/api/v1/user/quarantine/{id}/release"));

        // The list says which holds the user may release.
        let (status, body) = call(Request::get("/api/v1/user/quarantine")).await;
        assert_eq!(status, StatusCode::OK);
        let listed: serde_json::Value = serde_json::from_str(&body).unwrap();
        for message in listed["messages"].as_array().unwrap() {
            assert_eq!(message["releasable"], json!(message["id"] == json!(spam)));
        }

        // Someone else learns nothing about the item: the unknown-id answer.
        let other = state.session_for_test("eve@example.test");
        let request = Request::post(format!("/api/v1/user/quarantine/{policy}/release"))
            .header(header::AUTHORIZATION, format!("Bearer {other}"))
            .body(Body::empty())
            .unwrap();
        let response = state.clone().router().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        assert_eq!(call(release(&policy)).await.0, StatusCode::FORBIDDEN);
        assert!(queue.0.lock().unwrap().is_empty());
        assert!(store.get(&policy).is_ok(), "still held, and deletable");
        assert_eq!(call(release(&spam)).await.0, StatusCode::NO_CONTENT);
        assert_eq!(queue.0.lock().unwrap().len(), 1);
        let remove = Request::delete(format!("/api/v1/user/quarantine/{policy}"));
        assert_eq!(call(remove).await.0, StatusCode::NO_CONTENT);
    }
}
