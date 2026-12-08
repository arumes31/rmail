//! Authenticated admin HTTP API for the persisted quota store.
//!
//! This is a self-contained axum router that the admin surface can merge. It
//! never ships an unauthenticated quota endpoint: every request must pass the
//! injected [`QuotaAuthorizer`] (for example a session check or a static
//! operator token). Bodies are bounded to 16 KiB and mutations validate through
//! [`QuotaConfig`] before the atomic store write.
//!
//! Routes (all under the admin prefix):
//!
//! ```text
//! GET    /api/v1/admin/quota
//! POST   /api/v1/admin/quota/user
//! DELETE /api/v1/admin/quota/user/{address}
//! POST   /api/v1/admin/quota/domain
//! DELETE /api/v1/admin/quota/domain/{domain}
//! POST   /api/v1/admin/quota/warn
//! POST   /api/v1/admin/quota/refresh
//! ```

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::admin_scope::{address_allowed, domain_allowed, domain_scope, outside};
use crate::quota_cli::refresh_state;
use crate::quota_report::{QuotaConfig, QuotaReport};
use crate::quota_store::{QuotaStore, QuotaStoreError};

/// Authorization seam shared with the other admin APIs.
pub use crate::admin_auth::{AdminAuthorizer as QuotaAuthorizer, StaticToken};

pub struct QuotaWebState {
    store: QuotaStore,
    mail_root: PathBuf,
    authorizer: Arc<dyn QuotaAuthorizer + Send + Sync>,
    /// Serializes config read-modify-write so concurrent edits cannot lose
    /// each other's changes; the store write itself is temp+rename.
    edit: tokio::sync::Mutex<()>,
}

impl QuotaWebState {
    pub fn new(
        store: QuotaStore,
        mail_root: PathBuf,
        authorizer: Arc<dyn QuotaAuthorizer + Send + Sync>,
    ) -> Self {
        Self {
            store,
            mail_root,
            authorizer,
            edit: tokio::sync::Mutex::new(()),
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/quota", get(get_quota))
            .route("/api/v1/admin/quota/user", post(set_user))
            .route("/api/v1/admin/quota/user/{address}", delete(remove_user))
            .route("/api/v1/admin/quota/domain", post(set_domain))
            .route("/api/v1/admin/quota/domain/{domain}", delete(remove_domain))
            .route("/api/v1/admin/quota/warn", post(set_warn))
            .route("/api/v1/admin/quota/refresh", post(refresh))
            .layer(DefaultBodyLimit::max(16 * 1024))
            .with_state(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuotaWebError {
    InvalidToken,
    InvalidRequest,
    MissingEntry,
    Store(QuotaStoreError),
    Scan,
}

impl std::fmt::Display for QuotaWebError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidToken => "invalid quota API token",
            Self::InvalidRequest => "invalid quota request",
            Self::MissingEntry => "quota entry does not exist",
            Self::Store(error) => match error {
                QuotaStoreError::InvalidRoot => "quota store root is invalid",
                QuotaStoreError::Missing => "quota store file is missing",
                QuotaStoreError::Io => "quota store I/O failed",
                QuotaStoreError::Corrupt => "quota store is corrupt",
                QuotaStoreError::InvalidConfig => "quota configuration is invalid",
                QuotaStoreError::Duplicate => "duplicate quota entry",
                QuotaStoreError::TooLarge => "quota store file is too large",
            },
            Self::Scan => "quota scan failed",
        })
    }
}

impl std::error::Error for QuotaWebError {}

impl From<QuotaStoreError> for QuotaWebError {
    fn from(error: QuotaStoreError) -> Self {
        Self::Store(error)
    }
}

#[derive(Deserialize)]
struct SetUserRequest {
    address: String,
    limit_bytes: u64,
}

#[derive(Deserialize)]
struct SetDomainRequest {
    domain: String,
    limit_bytes: u64,
}

#[derive(Deserialize)]
struct SetWarnRequest {
    warn_percent: u8,
}

async fn get_quota(State(state): State<Arc<QuotaWebState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let config = match load_or_default(&state.store) {
        Ok(config) => config,
        Err(error) => return error_response(error),
    };
    let mut state_report = match state.store.load_state() {
        Ok(report) => Some(report),
        Err(QuotaStoreError::Missing) => None,
        Err(error) => return error_response(error.into()),
    };
    // A domain admin sees only its domains (and no server-wide total).
    let mut config = config;
    if let Some(scope) = domain_scope(&headers) {
        config
            .users
            .retain(|(address, _)| address_allowed(&scope, address));
        config
            .domains
            .retain(|(domain, _)| domain_allowed(&scope, domain));
        if let Some(report) = state_report.as_mut() {
            report
                .users
                .retain(|user| address_allowed(&scope, &user.address));
            report
                .domains
                .retain(|domain| domain_allowed(&scope, &domain.domain));
            report.total_bytes = report.users.iter().map(|user| user.used_bytes).sum();
        }
    }
    Json(json!({
        "warn_percent": config.warn_percent,
        "users": config.users.iter().map(|(address, limit)| json!({
            "address": address,
            "limit_bytes": limit,
        })).collect::<Vec<_>>(),
        "domains": config.domains.iter().map(|(domain, limit)| json!({
            "domain": domain,
            "limit_bytes": limit,
        })).collect::<Vec<_>>(),
        "state": state_report.as_ref().map(state_json),
    }))
    .into_response()
}

fn state_json(report: &QuotaReport) -> serde_json::Value {
    json!({
        "total_bytes": report.total_bytes,
        "users": report.users.iter().map(|user| json!({
            "address": user.address,
            "used_bytes": user.used_bytes,
            "limit_bytes": user.limit_bytes,
            "state": user.state.as_str(),
            "truncated": user.truncated,
        })).collect::<Vec<_>>(),
        "domains": report.domains.iter().map(|domain| json!({
            "domain": domain.domain,
            "used_bytes": domain.used_bytes,
            "limit_bytes": domain.limit_bytes,
            "state": domain.state.as_str(),
            "users": domain.users,
        })).collect::<Vec<_>>(),
    })
}

async fn set_user(
    State(state): State<Arc<QuotaWebState>>,
    headers: HeaderMap,
    Json(body): Json<SetUserRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    if let Some(scope) = domain_scope(&headers)
        && !address_allowed(&scope, &body.address)
    {
        return outside();
    }
    // An address delivery cannot resolve would be refused as a whole
    // configuration at the next start.
    if !crate::quota_store::deliverable(&body.address) {
        return error_response(QuotaWebError::InvalidRequest);
    }
    // Stored as delivery resolves it, so every lookup matches one entry.
    let address = crate::maildir_sink::quota_address(&body.address);
    let _edit = state.edit.lock().await;
    let mut config = match load_or_default(&state.store) {
        Ok(config) => config,
        Err(error) => return error_response(error),
    };
    config
        .users
        .retain(|(known, _)| crate::maildir_sink::quota_address(known) != address);
    config.users.push((address.clone(), body.limit_bytes));
    if config.validate().is_err() {
        return error_response(QuotaWebError::InvalidRequest);
    }
    if let Err(error) = save(&state, config) {
        return error_response(error);
    }
    ok(json!({"user": address, "limit_bytes": body.limit_bytes}))
}

async fn remove_user(
    State(state): State<Arc<QuotaWebState>>,
    headers: HeaderMap,
    Path(address): Path<String>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    if let Some(scope) = domain_scope(&headers)
        && !address_allowed(&scope, &address)
    {
        return outside();
    }
    let _edit = state.edit.lock().await;
    let mut config = match load_or_default(&state.store) {
        Ok(config) => config,
        Err(error) => return error_response(error),
    };
    let before = config.users.len();
    let wanted = crate::maildir_sink::quota_address(&address);
    config
        .users
        .retain(|(known, _)| crate::maildir_sink::quota_address(known) != wanted);
    if config.users.len() == before {
        return error_response(QuotaWebError::MissingEntry);
    }
    if let Err(error) = save(&state, config) {
        return error_response(error);
    }
    ok(json!({"removed_user": address}))
}

async fn set_domain(
    State(state): State<Arc<QuotaWebState>>,
    headers: HeaderMap,
    Json(body): Json<SetDomainRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let _edit = state.edit.lock().await;
    let mut config = match load_or_default(&state.store) {
        Ok(config) => config,
        Err(error) => return error_response(error),
    };
    let domain = crate::maildir_sink::quota_domain(&body.domain);
    config
        .domains
        .retain(|(known, _)| crate::maildir_sink::quota_domain(known) != domain);
    config.domains.push((domain.clone(), body.limit_bytes));
    if config.validate().is_err() {
        return error_response(QuotaWebError::InvalidRequest);
    }
    if let Err(error) = save(&state, config) {
        return error_response(error);
    }
    ok(json!({"domain": domain, "limit_bytes": body.limit_bytes}))
}

async fn remove_domain(
    State(state): State<Arc<QuotaWebState>>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let _edit = state.edit.lock().await;
    let mut config = match load_or_default(&state.store) {
        Ok(config) => config,
        Err(error) => return error_response(error),
    };
    let before = config.domains.len();
    let wanted = crate::maildir_sink::quota_domain(&domain);
    config
        .domains
        .retain(|(known, _)| crate::maildir_sink::quota_domain(known) != wanted);
    if config.domains.len() == before {
        return error_response(QuotaWebError::MissingEntry);
    }
    if let Err(error) = save(&state, config) {
        return error_response(error);
    }
    ok(json!({"removed_domain": domain}))
}

async fn set_warn(
    State(state): State<Arc<QuotaWebState>>,
    headers: HeaderMap,
    Json(body): Json<SetWarnRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let _edit = state.edit.lock().await;
    let mut config = match load_or_default(&state.store) {
        Ok(config) => config,
        Err(error) => return error_response(error),
    };
    config.warn_percent = body.warn_percent;
    if config.validate().is_err() {
        return error_response(QuotaWebError::InvalidRequest);
    }
    if let Err(error) = save(&state, config) {
        return error_response(error);
    }
    ok(json!({"warn_percent": body.warn_percent}))
}

async fn refresh(State(state): State<Arc<QuotaWebState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    // The refresh installs the stored config live: not between an edit's
    // save and its own install.
    let _edit = state.edit.lock().await;
    let store = state.store.clone();
    let mail_root = state.mail_root.clone();
    match tokio::task::spawn_blocking(move || refresh_state(&store, &mail_root)).await {
        Ok(Ok(report)) => ok(json!({
            "users": report.users.len(),
            "domains": report.domains.len(),
            "total_bytes": report.total_bytes,
        })),
        Ok(Err(QuotaStoreError::InvalidRoot)) => error_response(QuotaWebError::Scan),
        Ok(Err(error)) => error_response(error.into()),
        Err(_) => error_response(QuotaWebError::Scan),
    }
}

/// Persist `config` and make it the live one: delivery and user writes
/// apply it from their next session or write, without a restart.
fn save(state: &QuotaWebState, config: QuotaConfig) -> Result<(), QuotaWebError> {
    state.store.save_config(&config)?;
    crate::maildir_sink::install_store_quota(&state.mail_root, Arc::new(config));
    Ok(())
}

fn load_or_default(store: &QuotaStore) -> Result<QuotaConfig, QuotaWebError> {
    match store.load_config() {
        Ok(config) => Ok(config),
        Err(QuotaStoreError::Missing) => Ok(QuotaConfig::default()),
        Err(error) => Err(error.into()),
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

fn ok(body: serde_json::Value) -> Response {
    Json(body).into_response()
}

fn error_response(error: QuotaWebError) -> Response {
    let status = match error {
        QuotaWebError::InvalidToken => StatusCode::UNAUTHORIZED,
        QuotaWebError::InvalidRequest => StatusCode::BAD_REQUEST,
        QuotaWebError::MissingEntry => StatusCode::NOT_FOUND,
        QuotaWebError::Scan => StatusCode::INTERNAL_SERVER_ERROR,
        QuotaWebError::Store(QuotaStoreError::InvalidConfig | QuotaStoreError::Duplicate) => {
            StatusCode::BAD_REQUEST
        }
        QuotaWebError::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let message = error.to_string();
    (status, Json(json!({"error": message}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, header};
    use std::fs;
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    fn state(root: &std::path::Path) -> (Arc<QuotaWebState>, QuotaStore) {
        let store = QuotaStore::create(root.join("quota")).unwrap();
        let mail = root.join("mail");
        fs::create_dir_all(mail.join("example.test").join("alice")).unwrap();
        fs::write(
            mail.join("example.test").join("alice").join("message"),
            vec![b'x'; 10],
        )
        .unwrap();
        let authorizer = Arc::new(StaticToken::new(TOKEN).unwrap());
        (
            Arc::new(QuotaWebState::new(store.clone(), mail, authorizer)),
            store,
        )
    }

    fn request(method: &str, uri: &str, body: Option<&str>, token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(body) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_owned())
            }
            None => Body::empty(),
        };
        builder.body(body).unwrap()
    }

    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn unauthorized_requests_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let (state, _store) = state(root.path());
        let router = state.router();
        for (method, uri, body) in [
            ("GET", "/api/v1/admin/quota", None),
            (
                "POST",
                "/api/v1/admin/quota/user",
                Some(r#"{"address":"a@example.test","limit_bytes":10}"#),
            ),
            ("POST", "/api/v1/admin/quota/refresh", None),
        ] {
            let (status, value) = call(&router, request(method, uri, body, None)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            assert_eq!(value["error"], "unauthorized");
        }
        let (status, _) = call(
            &router,
            request(
                "GET",
                "/api/v1/admin/quota",
                None,
                Some("wrong-token-0123456789"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_edits_do_not_lose_updates() {
        let root = tempfile::tempdir().unwrap();
        let (state, store) = state(root.path());
        let router = state.router();
        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..16 {
            let router = router.clone();
            tasks.spawn(async move {
                let body = format!(r#"{{"address":"u{index}@example.test","limit_bytes":10}}"#);
                call(
                    &router,
                    request("POST", "/api/v1/admin/quota/user", Some(&body), Some(TOKEN)),
                )
                .await
                .0
            });
        }
        while let Some(status) = tasks.join_next().await {
            assert_eq!(status.unwrap(), StatusCode::OK);
        }
        assert_eq!(store.load_config().unwrap().users.len(), 16);
    }

    #[tokio::test]
    async fn reads_and_edits_config_and_persists_it() {
        let root = tempfile::tempdir().unwrap();
        let (state, store) = state(root.path());
        let router = state.router();

        let (status, value) = call(
            &router,
            request("GET", "/api/v1/admin/quota", None, Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["warn_percent"], 90);
        assert_eq!(value["users"].as_array().unwrap().len(), 0);
        assert!(value["state"].is_null());

        let (status, value) = call(
            &router,
            request(
                "POST",
                "/api/v1/admin/quota/user",
                Some(r#"{"address":"Alice@Example.TEST","limit_bytes":10}"#),
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["limit_bytes"], 10);
        let (status, _) = call(
            &router,
            request(
                "POST",
                "/api/v1/admin/quota/user",
                Some(r#"{"address":"alice@example.test","limit_bytes":20}"#),
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let config = store.load_config().unwrap();
        assert_eq!(config.users.len(), 1);
        assert_eq!(config.users[0].1, 20);

        let (status, _) = call(
            &router,
            request(
                "POST",
                "/api/v1/admin/quota/domain",
                Some(r#"{"domain":"example.test","limit_bytes":1000}"#),
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &router,
            request(
                "POST",
                "/api/v1/admin/quota/warn",
                Some(r#"{"warn_percent":80}"#),
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let config = store.load_config().unwrap();
        assert_eq!(config.domains[0].1, 1000);
        assert_eq!(config.warn_percent, 80);

        let (status, value) = call(
            &router,
            request(
                "DELETE",
                "/api/v1/admin/quota/user/alice@example.test",
                None,
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert!(store.load_config().unwrap().users.is_empty());
        let (status, _) = call(
            &router,
            request(
                "DELETE",
                "/api/v1/admin/quota/user/alice@example.test",
                None,
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call(
            &router,
            request(
                "DELETE",
                "/api/v1/admin/quota/domain/example.test",
                None,
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn quota_edits_apply_to_delivery_without_a_restart() {
        use crate::lmtp::{DeliveryResult, RecipientSink};
        let root = tempfile::tempdir().unwrap();
        let (state, store) = state(root.path());
        let delivery = crate::lmtp_server::LocalDelivery::open(
            root.path().join("mail"),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let router = state.router();
        let set = |limit: u64| {
            let body = format!(r#"{{"address":"Alice@Example.TEST.","limit_bytes":{limit}}}"#);
            request("POST", "/api/v1/admin/quota/user", Some(&body), Some(TOKEN))
        };
        // One sink for the whole test, like a long-lived LMTP connection.
        let mut sink = delivery.sink().unwrap();
        let mut deliver = || sink.deliver("alice@example.test", &[b'x'; 50]);

        assert_eq!(call(&router, set(10)).await.0, StatusCode::OK);
        // Stored the way delivery resolves the address.
        assert_eq!(
            store.load_config().unwrap().users,
            vec![("alice@example.test".to_owned(), 10)]
        );
        assert!(matches!(deliver(), DeliveryResult::Failed(f) if f.code == 452));
        assert_eq!(call(&router, set(10_000)).await.0, StatusCode::OK);
        assert_eq!(deliver(), DeliveryResult::Delivered);
        assert_eq!(call(&router, set(20)).await.0, StatusCode::OK);
        assert!(matches!(deliver(), DeliveryResult::Failed(f) if f.code == 452));
    }

    #[tokio::test]
    async fn refresh_installs_edits_made_outside_the_api() {
        let root = tempfile::tempdir().unwrap();
        let (state, store) = state(root.path());
        let router = state.router();
        // As `rmail quota set-user` does: straight to the store.
        store
            .save_config(&QuotaConfig {
                users: vec![("alice@example.test".into(), 5)],
                ..QuotaConfig::default()
            })
            .unwrap();
        let mail = root.path().join("mail");
        assert!(crate::maildir_sink::store_quotas(&mail).is_none());
        let request = request("POST", "/api/v1/admin/quota/refresh", None, Some(TOKEN));
        assert_eq!(call(&router, request).await.0, StatusCode::OK);
        let live = crate::maildir_sink::store_quotas(&mail).unwrap();
        assert_eq!(live.users, vec![("alice@example.test".to_owned(), 5)]);
    }

    #[tokio::test]
    async fn domain_edits_match_one_normalised_entry() {
        let root = tempfile::tempdir().unwrap();
        let (state, store) = state(root.path());
        let router = state.router();
        for body in [
            r#"{"domain":"Example.TEST.","limit_bytes":100}"#,
            r#"{"domain":"example.test","limit_bytes":1000}"#,
        ] {
            let request = request(
                "POST",
                "/api/v1/admin/quota/domain",
                Some(body),
                Some(TOKEN),
            );
            assert_eq!(call(&router, request).await.0, StatusCode::OK);
        }
        assert_eq!(
            store.load_config().unwrap().domains,
            vec![("example.test".to_owned(), 1000)]
        );
        let request = request(
            "DELETE",
            "/api/v1/admin/quota/domain/example.test.",
            None,
            Some(TOKEN),
        );
        assert_eq!(call(&router, request).await.0, StatusCode::OK);
        assert!(store.load_config().unwrap().domains.is_empty());
    }

    #[tokio::test]
    async fn invalid_edits_are_rejected_without_writing() {
        let root = tempfile::tempdir().unwrap();
        let (state, store) = state(root.path());
        let router = state.router();
        for body in [
            r#"{"address":"no-at","limit_bytes":10}"#,
            r#"{"address":"a b@example.test","limit_bytes":10}"#,
            // Addresses delivery cannot resolve would break the next start.
            r#"{"address":"..@example.test","limit_bytes":10}"#,
            r#"{"address":"a!b@example.test","limit_bytes":10}"#,
            r#"{"address":"a@example.test","limit_bytes":0}"#,
            r#"{"address":"a@example.test"}"#,
        ] {
            let (status, _) = call(
                &router,
                request("POST", "/api/v1/admin/quota/user", Some(body), Some(TOKEN)),
            )
            .await;
            assert!(
                status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY,
                "{body}: {status}"
            );
        }
        let (status, _) = call(
            &router,
            request(
                "POST",
                "/api/v1/admin/quota/warn",
                Some(r#"{"warn_percent":100}"#),
                Some(TOKEN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(store.load_config().is_err());
    }

    #[tokio::test]
    async fn refresh_persists_and_returns_state() {
        let root = tempfile::tempdir().unwrap();
        let (state, store) = state(root.path());
        let router = state.router();
        let _ = call(
            &router,
            request(
                "POST",
                "/api/v1/admin/quota/user",
                Some(r#"{"address":"alice@example.test","limit_bytes":5}"#),
                Some(TOKEN),
            ),
        )
        .await;
        let (status, value) = call(
            &router,
            request("POST", "/api/v1/admin/quota/refresh", None, Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        assert_eq!(value["users"], 1);
        assert_eq!(value["total_bytes"], 10);

        let report = store.load_state().unwrap();
        assert_eq!(report.users[0].used_bytes, 10);
        assert_eq!(report.users[0].state.as_str(), "exceeded");

        let (status, value) = call(
            &router,
            request("GET", "/api/v1/admin/quota", None, Some(TOKEN)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["state"]["total_bytes"], 10);
    }

    #[test]
    fn static_tokens_are_bounded_and_not_debugged() {
        let long = "x".repeat(513);
        for bad in ["", "short", "has space in the token value", long.as_str()] {
            assert!(StaticToken::new(bad).is_err(), "{bad:?}");
        }
        let token = StaticToken::new(TOKEN).unwrap();
        assert_eq!(format!("{token:?}"), "StaticToken([REDACTED])");
    }
}
