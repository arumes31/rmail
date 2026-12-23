//! Opt-in admin facade: merges the authenticated admin routers behind one
//! authorizer so the live HTTP server can expose them as a unit.
//!
//! Composition only. Each router keeps its own bounds, error mapping and
//! authorization checks; this module does not add routes beyond merging the
//! existing quota, queue, status and quarantine routers.

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};

use crate::admin_auth::AdminAuthorizer;
use crate::connection_registry::ConnectionRegistry;
use crate::diagnostics_web::{DiagnosticsLimits, DiagnosticsWebState};
use crate::dovecot_stats::DovecotStats;
use crate::http_guard::GuardState;
use crate::monitoring_snapshot::SnapshotLimits;
use crate::monitoring_thresholds::{Thresholds, ThresholdsWebState};
use crate::queue_spool::{QueuePolicy, QueueSpool};
use crate::queue_web::{QueueViewLimits, QueueWebState};
use crate::quota_store::QuotaStore;
use crate::quota_web::QuotaWebState;
use crate::redis_admin::{RedisAdmin, RedisAdminState};
use crate::stats::DailyStats;
use crate::status_web::StatusWebState;
use crate::tls_admin::TlsAdminState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminApiError {
    InvalidQueue,
    InvalidStatus,
    InvalidQuarantine,
}

impl std::fmt::Display for AdminApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidQueue => "invalid admin queue configuration",
            Self::InvalidStatus => "invalid admin status configuration",
            Self::InvalidQuarantine => "invalid admin quarantine configuration",
        })
    }
}

impl std::error::Error for AdminApiError {}

pub struct AdminApiParts {
    pub authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    /// Held spam (`/data/quarantine`). `None` keeps the routes absent.
    pub quarantine: Option<Arc<crate::quarantine_store::QuarantineStore>>,
    /// Allow list for the quarantine's "release and allow sender".
    pub sender_lists: Option<Arc<crate::sender_lists::SenderLists>>,
    /// Present only when `QUOTA_STORE_DIR` is configured.
    pub quota_store: Option<QuotaStore>,
    pub mail_root: PathBuf,
    pub spool: QueueSpool,
    pub daily: Arc<DailyStats>,
    pub dovecot: Arc<DovecotStats>,
    pub policy: QueuePolicy,
    /// Redis command seam. `None` keeps the flush route absent.
    pub redis: Option<Arc<dyn RedisAdmin>>,
    /// Live connection registry. `None` keeps the diagnostics route absent.
    pub connections: Option<Arc<ConnectionRegistry>>,
    /// TLS material upload. `None` keeps the upload route absent.
    pub tls: Option<Arc<TlsAdminState>>,
    /// Monitoring thresholds. `None` keeps the thresholds route absent.
    pub thresholds: Option<Thresholds>,
    /// Optional pre-built thresholds state (shared with settings reload).
    pub thresholds_state: Option<Arc<ThresholdsWebState>>,
    /// Where operator settings (thresholds) are kept; `None` keeps them in memory.
    pub settings_pool: Option<sqlx::PgPool>,
    /// Overview, maintenance mode and reloads. `None` keeps those routes absent.
    pub ops: Option<crate::admin_ops::OpsParts>,
}

/// Build the merged router. Every endpoint still checks `authorizer` first.
pub fn router(parts: AdminApiParts) -> Result<Router, AdminApiError> {
    let authorizer = parts.authorizer;
    let queue = Arc::new(
        QueueWebState::new(
            parts.spool.clone(),
            parts.policy,
            authorizer.clone(),
            QueueViewLimits::default(),
        )
        .map_err(|_| AdminApiError::InvalidQueue)?,
    );
    let status = Arc::new(
        StatusWebState::new(
            parts.spool.clone(),
            parts.daily.clone(),
            Some(parts.dovecot),
            parts.policy,
            authorizer.clone(),
            SnapshotLimits::default(),
        )
        .map_err(|_| AdminApiError::InvalidStatus)?,
    );
    let mut router = queue.router().merge(status.router());
    if let Some(ops) = parts.ops {
        let state = Arc::new(crate::admin_ops::OpsState {
            parts: ops,
            spool: parts.spool.clone(),
            policy: parts.policy,
            daily: parts.daily.clone(),
            quarantine: parts.quarantine.clone(),
            connections: parts.connections.clone(),
            pool: parts.settings_pool.clone(),
            authorizer: authorizer.clone(),
            blocking: crate::admin_ops::OpsState::blocking_slots(),
        });
        router = router.merge(state.router());
    }
    if let Some(store) = parts.quota_store {
        let quota = Arc::new(QuotaWebState::new(
            store,
            parts.mail_root,
            authorizer.clone(),
        ));
        router = router.merge(quota.router());
    }
    if let Some(store) = parts.quarantine {
        let quarantine = Arc::new(
            crate::quarantine_store::QuarantineAdminState::new(store, authorizer.clone())
                .with_lists(parts.sender_lists),
        );
        router = router.merge(quarantine.router());
    }
    if let Some(state) = parts.thresholds_state {
        if parts.settings_pool.is_some() {
            let loading = state.clone();
            tokio::spawn(async move { loading.load().await });
        }
        router = router.merge(state.router());
    } else if let Some(thresholds) = parts.thresholds {
        let mut state = ThresholdsWebState::new(
            parts.spool.clone(),
            parts.daily.clone(),
            parts.policy,
            SnapshotLimits::default(),
            thresholds,
            authorizer.clone(),
        )
        .map_err(|_| AdminApiError::InvalidStatus)?;
        if let Some(pool) = parts.settings_pool.clone() {
            state = state.with_store(pool);
        }
        let state = Arc::new(state);
        if parts.settings_pool.is_some() {
            let loading = state.clone();
            tokio::spawn(async move { loading.load().await });
        }
        router = router.merge(state.router());
    }
    if let Some(tls) = parts.tls {
        router = router.merge(tls.router());
    }
    if let Some(connections) = parts.connections {
        let diagnostics = Arc::new(
            DiagnosticsWebState::new(
                connections,
                authorizer.clone(),
                DiagnosticsLimits::default(),
            )
            .map_err(|_| AdminApiError::InvalidStatus)?,
        );
        router = router.merge(diagnostics.router());
    }
    if let Some(redis) = parts.redis {
        let state = Arc::new(
            RedisAdminState::new(redis, authorizer, std::time::Duration::from_secs(5))
                .map_err(|_| AdminApiError::InvalidQueue)?,
        );
        router = router.merge(state.router());
    }
    Ok(router)
}

async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Refuse an unauthenticated admin call before its body is read or parsed (a
/// handler's own check only runs after JSON extraction). The session endpoint
/// stays open because it is the login itself.
/// With `sessions`, only on a route in [`crate::admin_scope::route_allowed`]
/// does a domain-admin session get the [`crate::admin_scope::DOMAIN_MARKER`]
/// its authorizer requires.
pub fn with_auth_scoped(
    router: Router,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    sessions: Option<Arc<crate::admin_session::SessionStore>>,
) -> Router {
    router.layer(middleware::from_fn(
        move |mut request: axum::extract::Request, next: middleware::Next| {
            // Only this layer may mark a request as a read (viewer sessions)
            // or as domain-scoped (domain admins).
            let marker = crate::admin_session::READ_ONLY_MARKER;
            let scope_marker = crate::admin_scope::DOMAIN_MARKER;
            let safe_marker = crate::admin_session::SAFE_METHOD_MARKER;
            request.headers_mut().remove(marker);
            request.headers_mut().remove(scope_marker);
            request.headers_mut().remove(safe_marker);
            if matches!(
                *request.method(),
                axum::http::Method::GET | axum::http::Method::HEAD
            ) {
                request
                    .headers_mut()
                    .insert(safe_marker, HeaderValue::from_static("1"));
            }
            // Viewers also re-authenticate and manage their own TOTP/passkeys
            // (those handlers act only on the session's account).
            let path = request.uri().path();
            let own_passkeys = path
                .strip_prefix("/api/v1/admin/session/passkeys")
                .is_some_and(|rest| {
                    rest.is_empty() || rest.strip_prefix('/').is_some_and(|id| !id.contains('/'))
                });
            let own_session_action = (*request.method() == axum::http::Method::POST
                && path == "/api/v1/admin/session/reauth")
                || (matches!(
                    *request.method(),
                    axum::http::Method::POST | axum::http::Method::DELETE
                ) && path == "/api/v1/admin/session/totp");
            if own_passkeys
                || own_session_action
                || matches!(
                    *request.method(),
                    axum::http::Method::GET | axum::http::Method::HEAD
                )
            {
                request
                    .headers_mut()
                    .insert(marker, HeaderValue::from_static("1"));
            }
            let domains = sessions.as_ref().and_then(|sessions| {
                sessions.domain_scope(request.headers(), crate::failure_throttle::now_ms())
            });
            let route_open =
                crate::admin_scope::route_allowed(request.method(), request.uri().path());
            // A signed-in domain admin outside its routes is forbidden, not signed out.
            let forbidden = domains.is_some() && !route_open;
            if let Some(value) = domains
                .filter(|_| route_open)
                .and_then(|domains| crate::admin_scope::marker_value(&domains))
                .and_then(|value| HeaderValue::from_str(&value).ok())
            {
                request.headers_mut().insert(scope_marker, value);
            }
            // Sign-in itself (password or passkey) needs no session yet.
            let allowed = matches!(
                request.uri().path(),
                "/api/v1/admin/session"
                    | "/api/v1/admin/session/passkey/options"
                    | "/api/v1/admin/session/passkey"
            ) || authorizer.authorize(request.headers())
                // ADMIN_REQUIRE_MFA: a password-only session may enrol a second
                // factor (those handlers re-check the session themselves).
                || ((own_passkeys || request.uri().path() == "/api/v1/admin/session/totp")
                    && sessions.as_ref().is_some_and(|sessions| {
                        sessions.enroll_only(request.headers(), crate::failure_throttle::now_ms())
                    }));
            // Step-up: destructive requests from a session need a recent
            // password (and code) check; the UI asks and retries.
            let stale = allowed
                && crate::admin_session::needs_step_up(request.method(), request.uri().path())
                && sessions.as_ref().is_some_and(|sessions| {
                    sessions.recently_verified(request.headers(), crate::failure_throttle::now_ms())
                        == Some(false)
                });
            async move {
                if stale {
                    return (
                        StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({ "error": "reauth_required" })),
                    )
                        .into_response();
                }
                if !allowed {
                    return if forbidden {
                        crate::admin_scope::outside()
                    } else {
                        (
                            StatusCode::UNAUTHORIZED,
                            axum::Json(serde_json::json!({ "error": "unauthorized" })),
                        )
                            .into_response()
                    };
                }
                next.run(request).await
            }
        },
    ))
}

/// Apply the shared HTTP guard (trusted-proxy client IP + token bucket) to the
/// admin surface. The server must provide `ConnectInfo<SocketAddr>`.
/// Admin JSON (session login included) carries mail metadata, so every
/// response is also marked `no-store` for browser and proxy caches.
pub fn with_guard(router: Router, guard: Arc<GuardState>) -> Router {
    router
        .layer(middleware::map_response(no_store))
        .layer(middleware::from_fn_with_state(
            guard,
            crate::http_guard::guard,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use crate::http_rate_limit::RateLimitPolicy;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Request, StatusCode, header};
    use rmail_config::RelayAcl;
    use std::net::SocketAddr;
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    fn parts(root: &std::path::Path) -> AdminApiParts {
        let spool = QueueSpool::create(root.join("queue")).unwrap();
        let store = QuotaStore::create(root.join("quota")).unwrap();
        AdminApiParts {
            authorizer: Arc::new(StaticToken::new(TOKEN).unwrap()),
            quarantine: None,
            sender_lists: None,
            quota_store: Some(store),
            mail_root: root.join("mail"),
            spool,
            daily: Arc::new(DailyStats::new(2).unwrap()),
            dovecot: Arc::new(DovecotStats::new()),
            policy: QueuePolicy::default(),
            redis: None,
            connections: None,
            tls: None,
            thresholds: None,
            thresholds_state: None,
            settings_pool: None,
            ops: None,
        }
    }

    fn app(parts: AdminApiParts) -> Router {
        crate::http_router(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
                .unwrap(),
            crate::HttpSettings::default(),
        )
        .merge(router(parts).unwrap())
    }

    fn request(uri: &str, token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    async fn status(app: &Router, uri: &str, token: Option<&str>) -> StatusCode {
        app.clone()
            .oneshot(request(uri, token))
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn passkey_sign_in_needs_no_session_but_passkey_management_does() {
        let reached = || async { "reached" };
        let inner = Router::new()
            .route(
                "/api/v1/admin/session/passkey/options",
                axum::routing::post(reached),
            )
            .route(
                "/api/v1/admin/session/passkey",
                axum::routing::post(reached),
            )
            .route(
                "/api/v1/admin/session/passkeys",
                axum::routing::post(reached),
            );
        let app = with_auth_scoped(inner, Arc::new(StaticToken::new(TOKEN).unwrap()), None);
        let post = |uri: &str| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .body(Body::empty())
                .unwrap()
        };
        for open in [
            "/api/v1/admin/session/passkey/options",
            "/api/v1/admin/session/passkey",
        ] {
            let response = app.clone().oneshot(post(open)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{open}");
        }
        let response = app
            .oneshot(post("/api/v1/admin/session/passkeys"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn only_this_layer_marks_reads_and_a_forged_marker_is_removed() {
        let marker = crate::admin_session::READ_ONLY_MARKER;
        let seen = |headers: axum::http::HeaderMap| async move {
            if headers.contains_key(crate::admin_session::READ_ONLY_MARKER) {
                "marked"
            } else {
                "unmarked"
            }
        };
        let inner = Router::new().route("/api/v1/admin/x", axum::routing::get(seen).post(seen));
        let app = with_auth_scoped(inner, Arc::new(StaticToken::new(TOKEN).unwrap()), None);
        let call = |method: &str, forged: bool| {
            let mut builder = Request::builder()
                .method(method)
                .uri("/api/v1/admin/x")
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
            if forged {
                builder = builder.header(marker, "1");
            }
            builder.body(Body::empty()).unwrap()
        };
        let body = |response: axum::response::Response| async move {
            let bytes = axum::body::to_bytes(response.into_body(), 64)
                .await
                .unwrap();
            String::from_utf8(bytes.to_vec()).unwrap()
        };
        let get = app.clone().oneshot(call("GET", false)).await.unwrap();
        assert_eq!(body(get).await, "marked");
        let post = app.clone().oneshot(call("POST", true)).await.unwrap();
        assert_eq!(body(post).await, "unmarked");
    }

    struct OneAdmin(crate::admin_session::AdminRecord);

    impl crate::admin_session::AdminUserLookup for OneAdmin {
        fn lookup(&self, _username: &str) -> crate::admin_session::LookupFuture<'_> {
            let record = self.0.clone();
            Box::pin(async move { Ok(Some(record)) })
        }
        fn record_login(&self, _id: i64) -> crate::admin_session::RecordFuture<'_> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn viewers_manage_their_own_passkeys_but_write_nothing_else() {
        use crate::admin_session::{AdminRecord, Role, SessionAuthorizer, SessionStore};
        let sessions = Arc::new(SessionStore::new(Default::default()).unwrap());
        let password = b"viewer password";
        let record = AdminRecord {
            id: 1,
            password_hash: crate::admin_users::hash_with_rounds(password, 1_000).unwrap(),
            disabled: false,
            role: Role::Viewer,
            domains: Vec::new(),
        };
        let now = crate::failure_throttle::now_ms();
        let (viewer, _, _) = sessions
            .login_with_code(&OneAdmin(record), "view", password, None, now, None)
            .await
            .unwrap();
        let ok = || async { "ok" };
        let any = || axum::routing::get(ok).post(ok).put(ok).delete(ok);
        let inner = Router::new()
            .route("/api/v1/admin/session/passkeys", any())
            .route("/api/v1/admin/session/passkeys/options", any())
            .route("/api/v1/admin/session/passkeys/{id}", any())
            .route("/api/v1/admin/session/passkeys/{id}/x", any())
            .route("/api/v1/admin/mailboxes", any())
            .route("/api/v1/admin/admins/{id}", any());
        let app = with_auth_scoped(
            inner,
            Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin)),
            Some(sessions),
        );
        let call = |method: &str, uri: &str| {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {viewer}"))
                .body(Body::empty())
                .unwrap();
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap().status() }
        };
        for (method, uri) in [
            ("GET", "/api/v1/admin/session/passkeys"),
            ("POST", "/api/v1/admin/session/passkeys"),
            ("POST", "/api/v1/admin/session/passkeys/options"),
            ("PUT", "/api/v1/admin/session/passkeys/3"),
            ("DELETE", "/api/v1/admin/session/passkeys/3"),
            ("GET", "/api/v1/admin/mailboxes"),
        ] {
            assert_eq!(call(method, uri).await, StatusCode::OK, "{method} {uri}");
        }
        for (method, uri) in [
            ("POST", "/api/v1/admin/mailboxes"),
            ("DELETE", "/api/v1/admin/admins/3"),
            ("PUT", "/api/v1/admin/admins/3"),
            ("POST", "/api/v1/admin/session/passkeys/3/x"),
        ] {
            assert_eq!(
                call(method, uri).await,
                StatusCode::UNAUTHORIZED,
                "{method} {uri}"
            );
        }
    }

    #[tokio::test]
    async fn domain_admins_reach_only_allowlisted_routes_with_their_own_scope() {
        use crate::admin_session::{AdminRecord, Role, SessionAuthorizer, SessionStore};
        let sessions = Arc::new(SessionStore::new(Default::default()).unwrap());
        let password = b"domain admin password";
        let mut record = AdminRecord {
            id: 1,
            password_hash: crate::admin_users::hash_with_rounds(password, 1_000).unwrap(),
            disabled: false,
            role: Role::Domain,
            domains: vec!["own.test".into()],
        };
        let now = crate::failure_throttle::now_ms();
        let (domain, _, _) = sessions
            .login_with_code(&OneAdmin(record.clone()), "dom", password, None, now, None)
            .await
            .unwrap();
        record.role = Role::Admin;
        record.domains.clear();
        let (admin, _, _) = sessions
            .login_with_code(&OneAdmin(record), "root", password, None, now, None)
            .await
            .unwrap();
        // Echo the scope marker the handler sees.
        let seen = |headers: axum::http::HeaderMap| async move {
            headers
                .get(crate::admin_scope::DOMAIN_MARKER)
                .map_or("none".to_owned(), |v| v.to_str().unwrap().to_owned())
        };
        let inner = Router::new()
            .route(
                "/api/v1/admin/mailboxes",
                axum::routing::get(seen).post(seen),
            )
            .route("/api/v1/admin/domains", axum::routing::get(seen).post(seen))
            .route("/api/v1/admin/settings", axum::routing::get(seen))
            .route("/api/v1/admin/admins", axum::routing::get(seen).post(seen))
            .route("/api/v1/admin/tokens", axum::routing::get(seen))
            .route("/api/v1/admin/dkim", axum::routing::get(seen))
            .route("/api/v1/admin/queue", axum::routing::get(seen))
            .route("/api/v1/admin/trace/top", axum::routing::get(seen))
            .route("/api/v1/admin/trace/traffic", axum::routing::get(seen));
        let app = with_auth_scoped(
            inner,
            Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin)),
            Some(sessions),
        );
        let call = |method: &str, uri: &str, token: &str, forged: Option<&str>| {
            let mut builder = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"));
            if let Some(forged) = forged {
                builder = builder.header(crate::admin_scope::DOMAIN_MARKER, forged);
            }
            let request = builder.body(Body::empty()).unwrap();
            let app = app.clone();
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap();
                (status, String::from_utf8(bytes.to_vec()).unwrap())
            }
        };
        // Allowlisted: the handler sees the session's own domains, even when
        // the client forged another scope.
        for (method, uri) in [
            ("GET", "/api/v1/admin/mailboxes"),
            ("POST", "/api/v1/admin/mailboxes"),
            ("GET", "/api/v1/admin/domains"),
        ] {
            let (status, body) = call(method, uri, &domain, Some("other.test")).await;
            assert_eq!(status, StatusCode::OK, "{method} {uri}");
            assert_eq!(body, "own.test", "{method} {uri}");
        }
        // Everything else is forbidden, forged marker or not.
        for (method, uri) in [
            ("POST", "/api/v1/admin/domains"),
            ("GET", "/api/v1/admin/settings"),
            ("GET", "/api/v1/admin/admins"),
            ("POST", "/api/v1/admin/admins"),
            ("GET", "/api/v1/admin/tokens"),
            ("GET", "/api/v1/admin/dkim"),
            ("GET", "/api/v1/admin/queue"),
            ("GET", "/api/v1/admin/trace/top"),
            ("GET", "/api/v1/admin/trace/traffic"),
        ] {
            for forged in [None, Some("own.test")] {
                let (status, _) = call(method, uri, &domain, forged).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri} {forged:?}");
            }
        }
        // A full admin is never scoped, and a forged marker is removed.
        let (status, body) = call("GET", "/api/v1/admin/mailboxes", &admin, Some("own.test")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "none");
        let (status, _) = call("GET", "/api/v1/admin/settings", &admin, None).await;
        assert_eq!(status, StatusCode::OK);
        // Unknown bearer: still 401.
        let (status, _) = call("GET", "/api/v1/admin/mailboxes", &"0".repeat(64), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn merged_admin_routes_require_the_token_and_do_not_conflict() {
        let root = tempfile::tempdir().unwrap();
        let app = app(parts(root.path()));
        for uri in [
            "/api/v1/admin/quota",
            "/api/v1/admin/queue",
            "/api/v1/admin/status",
        ] {
            assert_eq!(
                status(&app, uri, None).await,
                StatusCode::UNAUTHORIZED,
                "{uri}"
            );
            assert_eq!(
                status(&app, uri, Some(TOKEN)).await,
                StatusCode::OK,
                "{uri}"
            );
        }
        // Untouched live routes still work next to the admin facade.
        assert_eq!(status(&app, "/livez", None).await, StatusCode::OK);
        // The legacy inline console and quota page are gone.
        for uri in ["/adm/console/", "/adm/console/index.html", "/adm/quota"] {
            assert_eq!(
                status(&app, uri, None).await,
                StatusCode::NOT_FOUND,
                "{uri}"
            );
        }
    }

    fn ops(
        root: &std::path::Path,
    ) -> (
        crate::admin_ops::OpsParts,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = runs.clone();
        let reload = crate::admin_ops::Reload {
            id: "fake",
            label: "Fake component",
            run: Arc::new(move || {
                let counter = counter.clone();
                Box::pin(async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok("reloaded".to_owned())
                })
            }),
        };
        let parts = crate::admin_ops::OpsParts {
            data_root: Some(root.to_path_buf()),
            logins: Some(Arc::new(crate::login_audit::LoginAuditor::default())),
            reloads: vec![reload],
            ..Default::default()
        };
        (parts, runs)
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[tokio::test]
    async fn overview_maintenance_and_reloads_need_the_token_and_work() {
        let root = tempfile::tempdir().unwrap();
        let mut parts = parts(root.path());
        let (ops, runs) = ops(root.path());
        let maintenance = ops.maintenance.clone();
        parts.ops = Some(ops);
        let app = app(parts).merge(crate::admin_ops::public_router(maintenance.clone()));
        let routes = [
            ("GET", "/api/v1/admin/overview", ""),
            ("GET", "/api/v1/admin/certificate", ""),
            ("GET", "/api/v1/admin/maintenance", ""),
            ("PUT", "/api/v1/admin/maintenance", r#"{"enabled":true}"#),
            ("GET", "/api/v1/admin/reload", ""),
            ("POST", "/api/v1/admin/reload/fake", ""),
        ];
        for (method, uri, body) in routes {
            let (status, _) = call(&app, method, uri, None, body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(maintenance.get().is_none());

        let (status, overview) = call(&app, "GET", "/api/v1/admin/overview", Some(TOKEN), "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(overview["queue"]["messages"], 0);
        assert_eq!(overview["maintenance"]["enabled"], false);
        assert_eq!(overview["quarantine"]["configured"], false);
        assert_eq!(overview["certificate"]["configured"], false);
        assert_eq!(overview["antispam"]["rspamd"]["configured"], false);
        assert_eq!(overview["sign_ins"]["success"], 0);
        assert!(overview["disk"]["free_bytes"].is_u64(), "{overview}");
        assert!(overview["traffic"]["values"].is_object(), "{overview}");
        // No registry in these parts: that tile alone is unavailable.
        assert_eq!(overview["connections"]["error"], "unavailable");
        assert_eq!(overview["dnsbl"]["configured"], false);
        let (status, certificate) =
            call(&app, "GET", "/api/v1/admin/certificate", Some(TOKEN), "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(certificate["configured"], false);

        let put =
            |body: &'static str| call(&app, "PUT", "/api/v1/admin/maintenance", Some(TOKEN), body);
        let (status, _) = put(r#"{"enabled":true,"message":"a\r\nb"}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(maintenance.get().is_none());
        let (status, saved) = put(r#"{"enabled":true,"message":"Upgrade until 22:00"}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(saved["message"], "Upgrade until 22:00");
        // Shared with the SMTP listeners at once, no restart.
        assert_eq!(
            maintenance.smtp_reply().unwrap(),
            "421 4.3.2 Upgrade until 22:00\r\n"
        );
        let (_, overview) = call(&app, "GET", "/api/v1/admin/overview", Some(TOKEN), "").await;
        assert_eq!(overview["maintenance"]["enabled"], true);
        let (status, public) = call(&app, "GET", "/api/v1/maintenance", None, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            public,
            serde_json::json!({ "enabled": true, "message": "Upgrade until 22:00" })
        );
        let (status, _) = put(r#"{"enabled":false}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert!(maintenance.smtp_reply().is_none());

        let (status, list) = call(&app, "GET", "/api/v1/admin/reload", Some(TOKEN), "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["components"][0]["id"], "fake");
        for _ in 0..2 {
            let (status, result) =
                call(&app, "POST", "/api/v1/admin/reload/fake", Some(TOKEN), "").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(result["message"], "reloaded");
        }
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 2);
        let (status, _) = call(&app, "POST", "/api/v1/admin/reload/docker", Some(TOKEN), "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn viewers_read_the_overview_but_only_admins_change_maintenance_or_reload() {
        use crate::admin_session::{AdminRecord, Role, SessionAuthorizer, SessionStore};
        let sessions = Arc::new(SessionStore::new(Default::default()).unwrap());
        let password = b"some admin password";
        let now = crate::failure_throttle::now_ms();
        let mut tokens = Vec::new();
        for (role, domains) in [
            (Role::Viewer, vec![]),
            (Role::Domain, vec!["own.test".to_owned()]),
            (Role::Admin, vec![]),
        ] {
            let record = AdminRecord {
                id: 1,
                password_hash: crate::admin_users::hash_with_rounds(password, 1_000).unwrap(),
                disabled: false,
                role,
                domains,
            };
            let (token, _, _) = sessions
                .login_with_code(&OneAdmin(record), "someone", password, None, now, None)
                .await
                .unwrap();
            tokens.push(token);
        }
        let (viewer, domain, admin) = (&tokens[0], &tokens[1], &tokens[2]);
        let root = tempfile::tempdir().unwrap();
        let authorizer: Arc<dyn AdminAuthorizer + Send + Sync> =
            Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin));
        let mut parts = parts(root.path());
        parts.authorizer = authorizer.clone();
        parts.ops = Some(ops(root.path()).0);
        // DNS health and blocklists; no request below reaches the resolver.
        let dns = Arc::new(
            crate::dns_health::DnsHealthState::from_lookup(
                |key| (key == "OUTBOUND_DNS_SERVER").then(|| "127.0.0.1:9".to_owned()),
                "mail.own.test".into(),
                authorizer.clone(),
            )
            .unwrap()
            .with_dnsbl(None),
        );
        // Alerting; no request below sends an alert.
        let alerts = Arc::new(crate::alerting::AlertState::new(
            crate::alerting::AlertSources {
                spool: QueueSpool::create(root.path().join("alert-queue")).unwrap(),
                policy: QueuePolicy::default(),
                data_root: None,
                certificate_file: None,
                filter: None,
                health: Default::default(),
            },
            None,
            "mail.own.test".into(),
            None,
            authorizer.clone(),
        ));
        let app = with_auth_scoped(
            router(parts)
                .unwrap()
                .merge(dns.router())
                .merge(alerts.router()),
            authorizer,
            Some(sessions),
        );
        let on = r#"{"enabled":true,"message":"x"}"#;
        let zones = r#"{"zones":["bl.example.org"]}"#;
        for (token, method, uri, body, expected) in [
            (viewer, "GET", "/api/v1/admin/overview", "", StatusCode::OK),
            (
                viewer,
                "GET",
                "/api/v1/admin/maintenance",
                "",
                StatusCode::OK,
            ),
            (
                viewer,
                "PUT",
                "/api/v1/admin/maintenance",
                on,
                StatusCode::UNAUTHORIZED,
            ),
            (
                viewer,
                "POST",
                "/api/v1/admin/reload/fake",
                "",
                StatusCode::UNAUTHORIZED,
            ),
            (
                domain,
                "GET",
                "/api/v1/admin/overview",
                "",
                StatusCode::FORBIDDEN,
            ),
            (
                domain,
                "PUT",
                "/api/v1/admin/maintenance",
                on,
                StatusCode::FORBIDDEN,
            ),
            (
                domain,
                "POST",
                "/api/v1/admin/reload/fake",
                "",
                StatusCode::FORBIDDEN,
            ),
            (
                admin,
                "PUT",
                "/api/v1/admin/maintenance",
                on,
                StatusCode::OK,
            ),
            (
                admin,
                "POST",
                "/api/v1/admin/reload/fake",
                "",
                StatusCode::OK,
            ),
            (viewer, "GET", "/api/v1/admin/dnsbl", "", StatusCode::OK),
            (
                viewer,
                "PUT",
                "/api/v1/admin/dnsbl",
                zones,
                StatusCode::UNAUTHORIZED,
            ),
            (
                viewer,
                "POST",
                "/api/v1/admin/dnsbl/check",
                "",
                StatusCode::UNAUTHORIZED,
            ),
            (
                domain,
                "GET",
                "/api/v1/admin/dnsbl",
                "",
                StatusCode::FORBIDDEN,
            ),
            (
                domain,
                "POST",
                "/api/v1/admin/dnsbl/check",
                "",
                StatusCode::FORBIDDEN,
            ),
            (admin, "PUT", "/api/v1/admin/dnsbl", zones, StatusCode::OK),
            // Domain admins reach the DNS health handler (400 is its own
            // answer), but only for their domains.
            (
                domain,
                "GET",
                "/api/v1/admin/dns-health?domain=bad%20name",
                "",
                StatusCode::BAD_REQUEST,
            ),
            (
                domain,
                "GET",
                "/api/v1/admin/dns-health?domain=other.test",
                "",
                StatusCode::FORBIDDEN,
            ),
            (
                domain,
                "GET",
                "/api/v1/admin/dns-lookup?target=other.test",
                "",
                StatusCode::FORBIDDEN,
            ),
            (viewer, "GET", "/api/v1/admin/alerts", "", StatusCode::OK),
            (
                viewer,
                "PUT",
                "/api/v1/admin/alerts",
                "{}",
                StatusCode::UNAUTHORIZED,
            ),
            (
                viewer,
                "POST",
                "/api/v1/admin/alerts/test",
                "",
                StatusCode::UNAUTHORIZED,
            ),
            (
                domain,
                "GET",
                "/api/v1/admin/alerts",
                "",
                StatusCode::FORBIDDEN,
            ),
            (
                domain,
                "PUT",
                "/api/v1/admin/alerts",
                "{}",
                StatusCode::FORBIDDEN,
            ),
            (
                domain,
                "POST",
                "/api/v1/admin/alerts/test",
                "",
                StatusCode::FORBIDDEN,
            ),
            (admin, "PUT", "/api/v1/admin/alerts", "{}", StatusCode::OK),
            // Nothing saved to send to: the handler answers, not the auth layer.
            (
                admin,
                "POST",
                "/api/v1/admin/alerts/test",
                "",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, _) = call(&app, method, uri, Some(token), body).await;
            assert_eq!(status, expected, "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn certificate_route_reports_expiry_issuer_and_names() {
        let root = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["mail.example.test".into()]).unwrap();
        let file = root.path().join("cert.pem");
        std::fs::write(&file, params.self_signed(&key).unwrap().pem()).unwrap();
        let mut parts = parts(root.path());
        let (mut ops, _) = ops(root.path());
        ops.certificate_file = Some(file);
        parts.ops = Some(ops);
        let app = app(parts);
        let (status, cert) = call(&app, "GET", "/api/v1/admin/certificate", Some(TOKEN), "").await;
        assert_eq!(status, StatusCode::OK, "{cert}");
        assert_eq!(cert["names"], serde_json::json!(["mail.example.test"]));
        assert!(cert["issuer"].as_str().unwrap().contains("rcgen"), "{cert}");
        assert!(cert["not_after"].is_string(), "{cert}");
        assert!(cert["expires_in_seconds"].is_i64(), "{cert}");
    }

    struct FakeRedis;

    impl RedisAdmin for FakeRedis {
        fn flush(
            &self,
            _scope: crate::redis_admin::FlushScope,
        ) -> crate::redis_admin::RedisFuture<'_, u64> {
            Box::pin(async { Ok(1) })
        }
    }

    #[tokio::test]
    async fn redis_flush_is_composed_and_protected() {
        let root = tempfile::tempdir().unwrap();
        let mut parts = parts(root.path());
        parts.redis = Some(Arc::new(FakeRedis));
        let app = app(parts);
        let post = |token: Option<&str>| {
            let mut builder = Request::builder()
                .method("POST")
                .uri("/api/v1/admin/redis/flush")
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(token) = token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            builder
                .body(Body::from(r#"{"confirm":true,"scope":"all"}"#))
                .unwrap()
        };
        assert_eq!(
            app.clone().oneshot(post(None)).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone()
                .oneshot(post(Some(TOKEN)))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn admin_surface_is_rate_limited_with_connect_info() {
        let root = tempfile::tempdir().unwrap();
        let guard = Arc::new(
            GuardState::new(
                RelayAcl::loopback_only(),
                8,
                RateLimitPolicy {
                    burst: 1,
                    refill_per_sec: 1,
                    ..RateLimitPolicy::default()
                },
                "admin",
            )
            .unwrap(),
        );
        let app = with_guard(router(parts(root.path())).unwrap(), guard);
        let peer: SocketAddr = "203.0.113.5:4000".parse().unwrap();
        let request = || {
            let mut request = Request::builder()
                .uri("/api/v1/admin/queue")
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(ConnectInfo(peer));
            request
        };
        let first = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(first.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(first.headers()[header::CACHE_CONTROL], "no-store");
        let second = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(second.headers().contains_key(header::RETRY_AFTER));

        // Without a peer the guard fails closed instead of trusting headers.
        let missing = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/queue")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn quarantine_is_absent_without_a_store_and_limits_are_validated() {
        let root = tempfile::tempdir().unwrap();
        let app = app(parts(root.path()));
        assert_eq!(
            status(&app, "/api/v1/admin/quarantine", Some(TOKEN)).await,
            StatusCode::NOT_FOUND
        );

        let mut invalid = parts(root.path());
        invalid.policy.base_retry_secs = 0;
        assert!(matches!(router(invalid), Err(AdminApiError::InvalidQueue)));
    }

    #[tokio::test]
    async fn viewer_may_reauth_and_manage_own_totp() {
        use crate::admin_session::{Role, SessionAuthorizer, SessionLimits, SessionStore};
        let sessions = Arc::new(SessionStore::new(SessionLimits::default()).unwrap());
        let (token, _, _) = sessions
            .grant(Role::Viewer, None, crate::failure_throttle::now_ms())
            .unwrap();
        let authorizer: Arc<dyn AdminAuthorizer + Send + Sync> =
            Arc::new(SessionAuthorizer::new(sessions.clone(), Role::Admin));
        let ok = || async { StatusCode::OK };
        let inner = Router::new()
            .route("/api/v1/admin/session/reauth", axum::routing::post(ok))
            .route(
                "/api/v1/admin/session/totp",
                axum::routing::post(ok).delete(ok),
            )
            .route("/api/v1/admin/queue", axum::routing::post(ok));
        let app = with_auth_scoped(inner, authorizer, Some(sessions));
        let send = |method: axum::http::Method, path: &'static str| {
            let app = app.clone();
            let token = token.clone();
            async move {
                app.oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        };
        assert_eq!(
            send(axum::http::Method::POST, "/api/v1/admin/session/reauth").await,
            StatusCode::OK
        );
        assert_eq!(
            send(axum::http::Method::POST, "/api/v1/admin/session/totp").await,
            StatusCode::OK
        );
        assert_eq!(
            send(axum::http::Method::DELETE, "/api/v1/admin/session/totp").await,
            StatusCode::OK
        );
        assert_eq!(
            send(axum::http::Method::POST, "/api/v1/admin/queue").await,
            StatusCode::UNAUTHORIZED
        );
    }
}
