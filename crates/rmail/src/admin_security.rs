//! Admin security settings and alerts.
//!
//! ```text
//! GET /api/v1/admin/security          settings in force
//! PUT /api/v1/admin/security          {"require_mfa"?, "allowlist"?, "lockout"?}
//! GET /api/v1/admin/security/alerts   [?days=7]
//! ```
//!
//! Settings live in `rmail.server_settings`:
//! - `admin_allowlist` `{"cidrs":[...]}`: client networks that may use the
//!   admin API at all (sign-in included); empty allows every address. A list
//!   that does not contain the caller's own address is refused, so a save
//!   cannot lock the caller out. `ADMIN_IP_ALLOWLIST=off` in the environment
//!   ignores the stored list (escape hatch after a locked-out address change).
//! - `admin_require_mfa` `{"enabled":bool}`: password-only admin sign-ins may
//!   only enrol a second factor. `ADMIN_REQUIRE_MFA=true` keeps it on; it can
//!   only be turned on by an admin session whose own account has two-factor
//!   sign-in (TOTP or a passkey), and changing it needs a session, not a token.
//! - `lockout` `{"attempts","window_secs","ban_secs"}`: failed sign-ins from
//!   one address within the window ban it for `ban_secs` (IMAP,
//!   ManageSieve); the shared mailbox sign-in throttle (SMTP AUTH, webmail,
//!   DAV, ActiveSync) takes the same attempts and window. The admin sign-in
//!   throttle is separate and unchanged.
//!
//! Alerts are derived from the audit log (sign-ins from a new address,
//! two-factor removed, these settings changed, bans lifted) plus the current
//! failed-login bans. Every change here is audited. Domain admins cannot reach
//! these routes ([`crate::admin_scope::route_allowed`]); viewers may read.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rmail_config::{IpNetwork, RelayAcl};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};

use crate::admin_audit::{client_ip, reply};
use crate::admin_auth::AdminAuthorizer;
use crate::admin_session::{AdminUserLookup, SessionStore};
use crate::failure_throttle::FailureThrottle;
use crate::login_audit::LoginAuditor;

const ALLOWLIST_KEY: &str = "admin_allowlist";
const MFA_KEY: &str = "admin_require_mfa";
const LOCKOUT_KEY: &str = "lockout";
const MAX_NETWORKS: usize = 100;
const ATTEMPTS: std::ops::RangeInclusive<u32> = 3..=100;
const WINDOW_SECS: std::ops::RangeInclusive<u64> = 60..=86_400;
const BAN_SECS: std::ops::RangeInclusive<u64> = 60..=604_800;
/// Failed mailbox sign-ins in a day that raise an alert.
const MANY_FAILURES: u64 = 50;

/// The admin client allowlist. Until the stored list is read at startup
/// every admin request is refused (503) rather than allowed.
pub struct AdminAllowlist {
    /// `None` until loaded: (the networks as saved, parsed).
    list: RwLock<Option<(Vec<String>, RelayAcl)>>,
    /// `ADMIN_IP_ALLOWLIST=off`: the stored list is ignored.
    off: bool,
    /// Every stored admin auth policy (allowlist, MFA, lockout) is applied;
    /// until then the gate refuses, also with `off`.
    ready: std::sync::atomic::AtomicBool,
}

impl AdminAllowlist {
    pub fn new(off: bool) -> Arc<Self> {
        Arc::new(Self {
            list: RwLock::new(None),
            off,
            ready: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn mark_ready(&self) {
        self.ready.store(true, std::sync::atomic::Ordering::Release);
    }

    fn clear(&self) {
        if let Ok(mut list) = self.list.write() {
            *list = None;
        }
    }

    fn set(&self, networks: Vec<String>, acl: RelayAcl) {
        if let Ok(mut list) = self.list.write() {
            *list = Some((networks, acl));
        }
    }

    fn networks(&self) -> Vec<String> {
        self.list
            .read()
            .ok()
            .and_then(|list| list.as_ref().map(|(networks, _)| networks.clone()))
            .unwrap_or_default()
    }

    /// `None` while not loaded; otherwise whether `client` may continue.
    fn allows(&self, client: Option<IpAddr>) -> Option<bool> {
        if !self.ready.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        if self.off {
            return Some(true);
        }
        let list = self.list.read().ok()?;
        let (_, acl) = list.as_ref()?;
        Some(acl.is_empty() || client.is_some_and(|ip| acl.contains(ip)))
    }
}

/// Refuse admin requests from addresses outside the allowlist. Runs inside
/// the HTTP guard (which resolves the client address through the trusted
/// proxies) and before authentication.
pub async fn allowlist_gate(
    State(list): State<Arc<AdminAllowlist>>,
    request: Request,
    next: Next,
) -> Response {
    let client = request
        .extensions()
        .get::<crate::http_guard::ClientAddr>()
        .map(|addr| addr.0);
    match list.allows(client) {
        Some(true) => next.run(request).await,
        Some(false) => reply(
            StatusCode::FORBIDDEN,
            "the admin center cannot be used from this address",
        ),
        None => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "the admin center is starting, try again shortly",
        ),
    }
}

/// [`allowlist_gate`] around an admin router.
pub fn with_allowlist(router: Router, list: Arc<AdminAllowlist>) -> Router {
    router.layer(axum::middleware::from_fn_with_state(list, allowlist_gate))
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Lockout {
    attempts: u32,
    window_secs: u64,
    ban_secs: u64,
}

impl Lockout {
    fn valid(self) -> bool {
        ATTEMPTS.contains(&self.attempts)
            && WINDOW_SECS.contains(&self.window_secs)
            && BAN_SECS.contains(&self.ban_secs)
    }
}

pub struct SecurityState {
    pool: PgPool,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    sessions: Arc<SessionStore>,
    lookup: Arc<dyn AdminUserLookup>,
    allowlist: Arc<AdminAllowlist>,
    logins: Arc<LoginAuditor>,
    throttle: Arc<FailureThrottle>,
    /// One writer at a time (saves and the startup load), so the policy in
    /// force always matches the last stored one.
    writer: tokio::sync::Mutex<()>,
}

impl SecurityState {
    pub fn new(
        pool: PgPool,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        sessions: Arc<SessionStore>,
        lookup: Arc<dyn AdminUserLookup>,
        allowlist: Arc<AdminAllowlist>,
        logins: Arc<LoginAuditor>,
        throttle: Arc<FailureThrottle>,
    ) -> Self {
        Self {
            pool,
            authorizer,
            sessions,
            lookup,
            allowlist,
            logins,
            throttle,
            writer: tokio::sync::Mutex::new(()),
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/security", get(settings).put(save))
            .route("/api/v1/admin/security/alerts", get(alerts))
            .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
            .with_state(self)
    }

    /// Apply the stored settings (run in the background at startup), retried
    /// until the database answers: until then every admin request gets 503,
    /// also with `ADMIN_IP_ALLOWLIST=off`.
    pub async fn load(&self) {
        let _writer = self.writer.lock().await;
        let read = |key| crate::admin_settings::startup_setting_result(&self.pool, key);
        // All three or none: the admin API opens only with every policy applied.
        let (allowlist, mfa, lockout) = loop {
            match (
                read(ALLOWLIST_KEY).await,
                read(MFA_KEY).await,
                read(LOCKOUT_KEY).await,
            ) {
                (Ok(allowlist), Ok(mfa), Ok(lockout)) => break (allowlist, mfa, lockout),
                _ => tokio::time::sleep(Duration::from_secs(30)).await,
            }
        };
        self.apply_stored(allowlist, mfa, lockout);
    }

    /// [`Self::load`] at startup, then [`Self::reload`] every 30 s until
    /// `stop`: instances sharing the database apply each other's changes.
    pub async fn refresh_loop(
        self: Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        self.load().await;
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
            let _ = self.reload().await;
        }
    }

    /// Re-read and apply the stored settings once; on a database error the
    /// settings in force stay (never reset to the defaults).
    pub async fn reload(&self) -> Result<(), String> {
        let _writer = self.writer.lock().await;
        let read = |key: &'static str| async move {
            tokio::time::timeout(
                Duration::from_secs(5),
                sqlx::query_scalar::<_, Value>(
                    "SELECT value FROM rmail.server_settings WHERE key = $1",
                )
                .bind(key)
                .fetch_optional(&self.pool),
            )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())
        };
        match (
            read(ALLOWLIST_KEY).await,
            read(MFA_KEY).await,
            read(LOCKOUT_KEY).await,
        ) {
            (Ok(allowlist), Ok(mfa), Ok(lockout)) => {
                self.apply_stored(allowlist, mfa, lockout);
                Ok(())
            }
            _ => Err("admin security settings unavailable".to_owned()),
        }
    }

    /// Apply stored settings and open the admin API.
    fn apply_stored(&self, allowlist: Option<Value>, mfa: Option<Value>, lockout: Option<Value>) {
        if let Some(on) = mfa.and_then(|value| value.get("enabled").and_then(Value::as_bool)) {
            self.sessions.set_require_mfa(on);
        }
        if let Some(lockout) = lockout
            .and_then(|value| serde_json::from_value::<Lockout>(value).ok())
            .filter(|lockout| lockout.valid())
        {
            self.apply_lockout(lockout);
        }
        match allowlist {
            None => self.allowlist.set(Vec::new(), RelayAcl::default()),
            Some(value) => match stored_networks(&value) {
                Some((networks, acl)) => self.allowlist.set(networks, acl),
                // Fail closed on both startup and live reload; ADMIN_IP_ALLOWLIST=off escapes.
                None => {
                    self.allowlist.clear();
                    eprintln!(
                        "rmail: the stored admin allowlist is invalid; admin access stays closed"
                    );
                }
            },
        }
        self.allowlist.mark_ready();
    }

    fn apply_lockout(&self, lockout: Lockout) {
        self.logins
            .set_limits(lockout.attempts, lockout.window_secs, lockout.ban_secs);
        let _ = self
            .throttle
            .set_limits(lockout.attempts, Duration::from_secs(lockout.window_secs));
    }

    fn lockout(&self) -> Lockout {
        let (attempts, window_secs, ban_secs) = self.logins.limits();
        Lockout {
            attempts,
            window_secs,
            ban_secs,
        }
    }
}

fn stored_networks(value: &Value) -> Option<(Vec<String>, RelayAcl)> {
    let networks: Vec<String> = value
        .get("cidrs")?
        .as_array()?
        .iter()
        .map(|entry| entry.as_str().map(str::to_owned))
        .collect::<Option<_>>()?;
    let acl = parse_networks(&networks).ok()?;
    Some((networks, acl))
}

/// Parse up to [`MAX_NETWORKS`] addresses or CIDR networks.
fn parse_networks(networks: &[String]) -> Result<RelayAcl, String> {
    if networks.len() > MAX_NETWORKS {
        return Err(format!("at most {MAX_NETWORKS} networks"));
    }
    networks
        .iter()
        .map(|network| {
            let network = network.trim();
            if network.is_empty() || network.len() > 64 {
                return Err("an entry is empty or too long".to_owned());
            }
            IpNetwork::parse(network).map_err(|_| format!("not an address or network: {network}"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(RelayAcl::new)
}

type Client = Option<axum::Extension<crate::http_guard::ClientAddr>>;

async fn settings(
    State(state): State<Arc<SecurityState>>,
    headers: HeaderMap,
    client: Client,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let (attempts, window) = state.throttle.limits();
    Json(json!({
        "require_mfa": state.sessions.require_mfa(),
        "require_mfa_forced": state.sessions.mfa_forced(),
        "allowlist": state.allowlist.networks(),
        "allowlist_disabled": state.allowlist.off,
        "client_ip": client_ip(client).map(|ip| ip.to_canonical().to_string()),
        "lockout": state.lockout(),
        "throttle": { "attempts": attempts, "window_secs": window.as_secs() },
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveRequest {
    #[serde(default)]
    require_mfa: Option<bool>,
    #[serde(default)]
    allowlist: Option<Vec<String>>,
    #[serde(default)]
    lockout: Option<Lockout>,
}

async fn store_in(
    executor: impl sqlx::PgExecutor<'_>,
    key: &str,
    value: &Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(key)
    .bind(value)
    .execute(executor)
    .await
    .map(|_| ())
}

async fn save(
    State(state): State<Arc<SecurityState>>,
    headers: HeaderMap,
    client: Client,
    Json(request): Json<SaveRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let client = client_ip(client);
    let _writer = state.writer.lock().await;
    // Everything is checked before anything is saved.
    let allowlist = match request.allowlist {
        None => None,
        Some(networks) => {
            let networks: Vec<String> = networks
                .iter()
                .map(|network| network.trim().to_owned())
                .filter(|network| !network.is_empty())
                .collect();
            let acl = match parse_networks(&networks) {
                Ok(acl) => acl,
                Err(message) => return reply(StatusCode::BAD_REQUEST, &message),
            };
            if !acl.is_empty() {
                match client {
                    Some(ip) if acl.contains(ip) => {}
                    Some(ip) => {
                        return reply(
                            StatusCode::BAD_REQUEST,
                            &format!(
                                "the list must include your own address ({}), or you would lock yourself out",
                                ip.to_canonical()
                            ),
                        );
                    }
                    None => {
                        return reply(
                            StatusCode::BAD_REQUEST,
                            "your address is unknown, so the list cannot be checked",
                        );
                    }
                }
            }
            Some((networks, acl))
        }
    };
    if request.lockout.is_some_and(|lockout| !lockout.valid()) {
        return reply(
            StatusCode::BAD_REQUEST,
            "lockout: 3 to 100 attempts, a window of 60 s to 1 day, a ban of 60 s to 7 days",
        );
    }
    if let Some(on) = request.require_mfa {
        if !on && state.sessions.mfa_forced() {
            return reply(
                StatusCode::CONFLICT,
                "ADMIN_REQUIRE_MFA=true in the server environment keeps two-factor sign-in required",
            );
        }
        let Some((username, _)) = state
            .sessions
            .session_account(&headers, crate::failure_throttle::now_ms())
        else {
            return reply(
                StatusCode::FORBIDDEN,
                "sign in with an admin account to change two-factor enforcement",
            );
        };
        if on && !state.sessions.require_mfa() {
            let totp = state.lookup.totp(&username).await;
            let passkey = state.lookup.has_passkey(&username).await;
            match (totp, passkey) {
                (Ok(Some(_)), _) | (_, Ok(true)) => {}
                (Ok(None), Ok(false)) => {
                    return reply(
                        StatusCode::FORBIDDEN,
                        "set up two-factor sign-in or a passkey for your own account first",
                    );
                }
                _ => return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
            }
        }
    }

    let mut pending_audit: Vec<(&'static str, Value)> = Vec::new();
    let allowlist_value = allowlist
        .as_ref()
        .map(|(networks, _)| json!({ "cidrs": networks }));
    let mfa_value = request.require_mfa.map(|on| json!({ "enabled": on }));
    let lockout_value = request.lockout.map(|lockout| json!(lockout));
    if allowlist_value.is_some() || mfa_value.is_some() || lockout_value.is_some() {
        let committed = async {
            let mut tx = state.pool.begin().await?;
            if let Some(value) = &allowlist_value {
                store_in(&mut *tx, ALLOWLIST_KEY, value).await?;
                pending_audit.push(("security.allowlist", value.clone()));
            }
            if let Some(value) = &mfa_value {
                store_in(&mut *tx, MFA_KEY, value).await?;
                pending_audit.push(("security.mfa", value.clone()));
            }
            if let Some(value) = &lockout_value {
                store_in(&mut *tx, LOCKOUT_KEY, value).await?;
                pending_audit.push(("security.lockout", value.clone()));
            }
            tx.commit().await
        }
        .await;
        if committed.is_err() {
            return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
        }
    }
    if let Some((networks, acl)) = allowlist {
        state.allowlist.set(networks, acl);
    }
    if let Some(on) = request.require_mfa {
        state.sessions.set_require_mfa(on);
    }
    if let Some(lockout) = request.lockout {
        state.apply_lockout(lockout);
    }
    for (action, value) in pending_audit {
        crate::admin_audit::spawn_record_global(&headers, client, action, "", value);
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct AlertQuery {
    days: Option<i32>,
}

/// The alert kind of an audit action returned by `admin_security_alerts`.
fn alert_kind(action: &str) -> &'static str {
    match action {
        "session.login" | "session.passkey" => "new_sign_in_address",
        "session.totp.disable" | "passkey.delete" => "second_factor_removed",
        "logins.unblock" => "ban_lifted",
        "admin.create" | "token.create" => "credential_created",
        "session.login.failed" => "sign_in_code_failed",
        "admin.update" => "admin_changed",
        "tls.upload" => "certificate_uploaded",
        _ => "security_setting_changed",
    }
}

async fn alerts(
    State(state): State<Arc<SecurityState>>,
    headers: HeaderMap,
    Query(query): Query<AlertQuery>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let days = query.days.unwrap_or(7).clamp(1, 90);
    let rows = sqlx::query(
        "SELECT id, at::text AS at, actor, action, target, client_ip FROM \
         rmail.admin_security_alerts(clock_timestamp() - make_interval(days => $1), 200)",
    )
    .bind(days)
    .fetch_all(&state.pool)
    .await;
    let Ok(rows) = rows else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "audit log unavailable");
    };
    let alerts: Vec<Value> = rows
        .iter()
        .map(|row| {
            let action: String = row.get("action");
            json!({
                "id": row.get::<i64, _>("id"),
                "at": row.get::<String, _>("at"),
                "kind": alert_kind(&action),
                "action": action,
                "actor": row.get::<String, _>("actor"),
                "target": row.get::<String, _>("target"),
                "client_ip": row.get::<Option<String>, _>("client_ip"),
            })
        })
        .collect();
    let bans: Vec<Value> = state
        .logins
        .blocked()
        .into_iter()
        .map(|(ip, until)| json!({ "ip": ip.to_string(), "until": until }))
        .collect();
    let now = crate::failure_throttle::now_ms() / 1000;
    let (_, failed) = state.logins.outcomes_last_day(now);
    Json(json!({
        "alerts": alerts,
        "bans": bans,
        "failed_last_day": failed,
        "many_failures": failed >= MANY_FAILURES,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_session::{AdminRecord, LookupFuture, RecordFuture, Role, TotpFuture};
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";
    const PASSWORD: &[u8] = b"correct horse battery staple";

    struct Accounts {
        hash: String,
        enforce_during_login: std::sync::OnceLock<Arc<SessionStore>>,
    }

    impl AdminUserLookup for Accounts {
        fn lookup(&self, username: &str) -> LookupFuture<'_> {
            let found = matches!(username, "plain" | "secure");
            let hash = self.hash.clone();
            Box::pin(async move {
                Ok(found.then_some(AdminRecord {
                    id: 1,
                    password_hash: hash,
                    disabled: false,
                    role: Role::Admin,
                    domains: Vec::new(),
                }))
            })
        }
        fn record_login(&self, _id: i64) -> RecordFuture<'_> {
            Box::pin(async {})
        }
        fn totp(&self, _username: &str) -> TotpFuture<'_> {
            // Simulates an admin switching enforcement on mid-login after the password check.
            if let Some(store) = self.enforce_during_login.get() {
                store.set_require_mfa(true);
            }
            Box::pin(async { Ok(None) })
        }
        fn has_passkey(&self, username: &str) -> crate::admin_session::SetTotpFuture<'_> {
            let secure = username == "secure";
            Box::pin(async move { Ok(secure) })
        }
    }

    struct Fixture {
        app: Router,
        state: Arc<SecurityState>,
        sessions: Arc<SessionStore>,
        lookup: Arc<Accounts>,
        allowlist: Arc<AdminAllowlist>,
    }

    fn setup(require_mfa: bool, mfa_forced: bool) -> Fixture {
        let sessions = Arc::new(
            SessionStore::new(crate::admin_session::SessionLimits {
                require_mfa,
                mfa_forced,
                ..Default::default()
            })
            .unwrap(),
        );
        let lookup = Arc::new(Accounts {
            hash: crate::admin_users::hash_with_rounds(PASSWORD, 1_000).unwrap(),
            enforce_during_login: std::sync::OnceLock::new(),
        });
        let allowlist = AdminAllowlist::new(false);
        let authorizer: Arc<dyn AdminAuthorizer + Send + Sync> =
            Arc::new(crate::admin_auth::AnyAuthorizer::new(vec![
                Arc::new(crate::admin_auth::StaticToken::new(TOKEN).unwrap()),
                Arc::new(crate::admin_session::SessionAuthorizer::new(
                    sessions.clone(),
                    Role::Admin,
                )),
            ]));
        let state = Arc::new(SecurityState::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
                .unwrap(),
            authorizer,
            sessions.clone(),
            lookup.clone(),
            allowlist.clone(),
            Arc::new(LoginAuditor::default()),
            crate::submit::default_throttle(),
        ));
        Fixture {
            app: state.clone().router(),
            state,
            sessions,
            lookup,
            allowlist,
        }
    }

    #[tokio::test]
    async fn enforcement_switched_on_during_a_login_limits_that_session() {
        let fixture = setup(false, false);
        let _ = fixture
            .lookup
            .enforce_during_login
            .set(fixture.sessions.clone());
        let token = login(&fixture, "plain").await;
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        assert!(
            fixture
                .sessions
                .enroll_only(&headers, crate::failure_throttle::now_ms())
        );
    }

    #[tokio::test]
    async fn a_reload_the_database_cannot_answer_keeps_the_policy_in_force() {
        let fixture = setup(false, false);
        fixture.state.apply_stored(
            None,
            Some(json!({ "enabled": true })),
            Some(json!({ "attempts": 4, "window_secs": 120, "ban_secs": 600 })),
        );
        assert!(fixture.state.reload().await.is_err());
        assert!(fixture.sessions.require_mfa());
        assert_eq!(fixture.state.lockout().attempts, 4);
    }

    #[tokio::test]
    async fn the_admin_api_opens_only_after_every_stored_policy_is_applied() {
        let fixture = setup(false, false);
        assert_eq!(fixture.allowlist.allows(None), None);
        fixture.state.apply_stored(
            None,
            Some(json!({ "enabled": true })),
            Some(json!({ "attempts": 4, "window_secs": 120, "ban_secs": 600 })),
        );
        assert!(fixture.sessions.require_mfa());
        assert_eq!(fixture.state.lockout().attempts, 4);
        assert_eq!(fixture.allowlist.allows(None), Some(true));
        // A corrupt stored list keeps it closed.
        let corrupt = setup(false, false);
        corrupt
            .state
            .apply_stored(Some(json!({ "cidrs": ["bogus"] })), None, None);
        assert_eq!(corrupt.allowlist.allows(None), None);
    }

    async fn login(fixture: &Fixture, username: &str) -> String {
        fixture
            .sessions
            .login_with_code(
                fixture.lookup.as_ref(),
                username,
                PASSWORD,
                None,
                crate::failure_throttle::now_ms(),
                None,
            )
            .await
            .unwrap()
            .0
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        bearer: Option<&str>,
        client: Option<&str>,
        body: &str,
    ) -> (StatusCode, Value) {
        let mut builder = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header(axum::http::header::CONTENT_TYPE, "application/json");
        if let Some(bearer) = bearer {
            builder = builder.header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {bearer}"),
            );
        }
        let mut request = builder
            .body(axum::body::Body::from(body.to_owned()))
            .unwrap();
        if let Some(client) = client {
            request
                .extensions_mut()
                .insert(crate::http_guard::ClientAddr(client.parse().unwrap()));
        }
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn security_routes_need_an_admin() {
        let fixture = setup(false, false);
        for (method, uri, body) in [
            ("GET", "/api/v1/admin/security", ""),
            ("PUT", "/api/v1/admin/security", r#"{"allowlist":[]}"#),
            ("GET", "/api/v1/admin/security/alerts", ""),
        ] {
            let (status, _) = call(&fixture.app, method, uri, None, None, body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            let (status, _) = call(
                &fixture.app,
                method,
                uri,
                Some("wrong-token-0123456789"),
                None,
                body,
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
        let (status, body) = call(
            &fixture.app,
            "GET",
            "/api/v1/admin/security",
            Some(TOKEN),
            Some("192.0.2.9"),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["require_mfa"], false);
        assert_eq!(body["client_ip"], "192.0.2.9");
        assert_eq!(body["lockout"]["attempts"], 10);
        assert_eq!(body["throttle"]["window_secs"], 900);
    }

    #[tokio::test]
    async fn an_allowlist_without_the_callers_address_is_refused() {
        let fixture = setup(false, false);
        let put = |client: Option<&'static str>, body: &'static str| {
            let app = fixture.app.clone();
            async move {
                call(
                    &app,
                    "PUT",
                    "/api/v1/admin/security",
                    Some(TOKEN),
                    client,
                    body,
                )
                .await
            }
        };
        let (status, body) = put(Some("192.0.2.9"), r#"{"allowlist":["198.51.100.0/24"]}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("192.0.2.9"));
        let (status, _) = put(None, r#"{"allowlist":["198.51.100.0/24"]}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "unknown caller address");
        let (status, _) = put(Some("192.0.2.9"), r#"{"allowlist":["not-a-network"]}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = put(Some("192.0.2.9"), r#"{"allowlist":["192.0.2.0/33"]}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = put(Some("192.0.2.9"), r#"{"unknown":true}"#).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        // Bad lockout values are refused before anything is saved.
        for lockout in [
            r#"{"lockout":{"attempts":2,"window_secs":600,"ban_secs":3600}}"#,
            r#"{"lockout":{"attempts":10,"window_secs":10,"ban_secs":3600}}"#,
            r#"{"lockout":{"attempts":10,"window_secs":600,"ban_secs":9999999}}"#,
        ] {
            let (status, _) = put(Some("192.0.2.9"), lockout).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{lockout}");
        }
        assert!(fixture.allowlist.networks().is_empty());
    }

    #[tokio::test]
    async fn mfa_enforcement_needs_a_session_with_its_own_second_factor() {
        let fixture = setup(false, false);
        let on = r#"{"require_mfa":true}"#;
        // A machine token has no account to check.
        let (status, _) = call(
            &fixture.app,
            "PUT",
            "/api/v1/admin/security",
            Some(TOKEN),
            None,
            on,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let plain = login(&fixture, "plain").await;
        let (status, body) = call(
            &fixture.app,
            "PUT",
            "/api/v1/admin/security",
            Some(&plain),
            None,
            on,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body["error"].as_str().unwrap().contains("own account"));
        assert!(!fixture.sessions.require_mfa());

        // Forced by the environment: it cannot be turned off.
        let forced = setup(false, true);
        let (status, _) = call(
            &forced.app,
            "PUT",
            "/api/v1/admin/security",
            Some(TOKEN),
            None,
            r#"{"require_mfa":false}"#,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(forced.sessions.require_mfa());
    }

    #[tokio::test]
    async fn the_allowlist_gate_refuses_until_loaded_and_outside_the_list() {
        let list = AdminAllowlist::new(false);
        let app = with_allowlist(
            Router::new().route("/api/v1/admin/x", get(|| async { "ok" })),
            list.clone(),
        );
        let status = |client: &'static str| {
            let app = app.clone();
            async move {
                call(&app, "GET", "/api/v1/admin/x", None, Some(client), "")
                    .await
                    .0
            }
        };
        assert_eq!(status("192.0.2.9").await, StatusCode::SERVICE_UNAVAILABLE);
        list.set(Vec::new(), RelayAcl::default());
        assert_eq!(status("192.0.2.9").await, StatusCode::SERVICE_UNAVAILABLE);
        list.mark_ready();
        assert_eq!(status("192.0.2.9").await, StatusCode::OK);
        let networks = vec!["192.0.2.0/24".to_owned()];
        list.set(networks.clone(), parse_networks(&networks).unwrap());
        assert_eq!(status("192.0.2.9").await, StatusCode::OK);
        assert_eq!(status("::ffff:192.0.2.9").await, StatusCode::OK);
        assert_eq!(status("198.51.100.1").await, StatusCode::FORBIDDEN);
        let (unknown, _) = call(&app, "GET", "/api/v1/admin/x", None, None, "").await;
        assert_eq!(unknown, StatusCode::FORBIDDEN);
        // The environment escape hatch ignores the list, but still waits
        // until the stored MFA and lockout policies are applied.
        let off = AdminAllowlist::new(true);
        let open = with_allowlist(
            Router::new().route("/api/v1/admin/x", get(|| async { "ok" })),
            off.clone(),
        );
        let outsider = || {
            let open = open.clone();
            async move {
                call(
                    &open,
                    "GET",
                    "/api/v1/admin/x",
                    None,
                    Some("198.51.100.1"),
                    "",
                )
                .await
                .0
            }
        };
        assert_eq!(outsider().await, StatusCode::SERVICE_UNAVAILABLE);
        off.mark_ready();
        assert_eq!(outsider().await, StatusCode::OK);
    }

    #[test]
    fn stored_lists_and_alert_kinds() {
        assert!(stored_networks(&json!({ "cidrs": ["10.0.0.0/8", "2001:db8::1"] })).is_some());
        assert!(stored_networks(&json!({ "cidrs": ["bogus"] })).is_none());
        assert!(stored_networks(&json!({ "cidrs": [1] })).is_none());
        assert!(parse_networks(&vec!["10.0.0.1".to_owned(); MAX_NETWORKS + 1]).is_err());
        assert_eq!(alert_kind("session.login"), "new_sign_in_address");
        assert_eq!(alert_kind("session.totp.disable"), "second_factor_removed");
        assert_eq!(alert_kind("security.allowlist"), "security_setting_changed");
        assert_eq!(alert_kind("logins.unblock"), "ban_lifted");
        assert_eq!(alert_kind("token.create"), "credential_created");
        assert_eq!(alert_kind("session.login.failed"), "sign_in_code_failed");
        assert_eq!(alert_kind("admin.update"), "admin_changed");
        assert_eq!(alert_kind("tls.upload"), "certificate_uploaded");
    }

    #[tokio::test]
    async fn mid_login_mfa_flip_requires_passkey_for_passkey_admin() {
        let fixture = setup(false, false);
        let _ = fixture
            .lookup
            .enforce_during_login
            .set(fixture.sessions.clone());
        let error = fixture
            .sessions
            .login_with_code(
                fixture.lookup.as_ref(),
                "secure",
                PASSWORD,
                None,
                1_000,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error, crate::admin_session::SessionError::PasskeyRequired);
    }
}
