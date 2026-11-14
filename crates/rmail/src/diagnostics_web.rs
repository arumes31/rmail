//! Authenticated live connection diagnostics endpoint.
//!
//! Reads one bounded snapshot from the in-process [`ConnectionRegistry`] and
//! returns the validated observations plus per-service summaries. No message
//! content or credentials are included.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::connection_diagnostics::{
    Diagnostics, DiagnosticsError, Limits, MAX_CONNECTIONS, MAX_IDLE_SECONDS, collect,
};
use crate::connection_registry::ConnectionRegistry;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiagnosticsLimits {
    pub max_connections: usize,
}

impl Default for DiagnosticsLimits {
    fn default() -> Self {
        Self {
            max_connections: MAX_CONNECTIONS,
        }
    }
}

impl DiagnosticsLimits {
    pub fn validate(self) -> Result<(), DiagnosticsError> {
        if !(1..=MAX_CONNECTIONS).contains(&self.max_connections) {
            return Err(DiagnosticsError::InvalidLimits);
        }
        Ok(())
    }
}

pub struct DiagnosticsWebState {
    registry: Arc<ConnectionRegistry>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    limits: DiagnosticsLimits,
}

impl DiagnosticsWebState {
    pub fn new(
        registry: Arc<ConnectionRegistry>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
        limits: DiagnosticsLimits,
    ) -> Result<Self, DiagnosticsError> {
        limits.validate()?;
        Ok(Self {
            registry,
            authorizer,
            limits,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/diagnostics/connections", get(connections))
            .with_state(self)
    }
}

async fn connections(
    State(state): State<Arc<DiagnosticsWebState>>,
    headers: HeaderMap,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    let limits = Limits {
        max_connections: state.limits.max_connections,
        max_idle_seconds: MAX_IDLE_SECONDS,
    };
    match collect(state.registry.as_ref(), limits) {
        Ok(diagnostics) => Json(diagnostics_json(&diagnostics)).into_response(),
        Err(DiagnosticsError::InvalidLimits) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid diagnostics limits"})),
        )
            .into_response(),
        Err(DiagnosticsError::TooMany) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "too many connections to list"})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "connection diagnostics unavailable"})),
        )
            .into_response(),
    }
}

fn diagnostics_json(diagnostics: &Diagnostics) -> serde_json::Value {
    json!({
        "connections": diagnostics.connections.iter().map(|connection| json!({
            "service": connection.service.as_str(),
            "peer": connection.peer.to_string(),
            "tls": connection.tls,
            "authenticated": connection.authenticated,
            "state": connection.state.as_str(),
            "idle_seconds": connection.idle_seconds,
        })).collect::<Vec<_>>(),
        "summaries": diagnostics.summaries.iter().map(|(service, summary)| json!({
            "service": service.as_str(),
            "total": summary.total,
            "tls": summary.tls,
            "authenticated": summary.authenticated,
            "unauthenticated": summary.unauthenticated,
            "oldest_idle_seconds": summary.oldest_idle_seconds,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use crate::connection_diagnostics::{ConnectionState, Service};
    use crate::connection_registry::RegistryLimits;
    use axum::body::Body;
    use axum::http::{Request, header};
    use std::net::{IpAddr, Ipv4Addr};
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    fn state() -> (Arc<ConnectionRegistry>, Arc<DiagnosticsWebState>) {
        let registry = Arc::new(ConnectionRegistry::new(RegistryLimits::default()).unwrap());
        let tracked = registry
            .open(Service::Imap, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), true)
            .unwrap();
        tracked.set_user("alice@example.test");
        tracked.set_state(ConnectionState::Ready);
        std::mem::forget(tracked);
        let state = Arc::new(
            DiagnosticsWebState::new(
                registry.clone(),
                Arc::new(StaticToken::new(TOKEN).unwrap()),
                DiagnosticsLimits::default(),
            )
            .unwrap(),
        );
        (registry, state)
    }

    fn request(token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().uri("/api/v1/admin/diagnostics/connections");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn lists_live_connections_and_requires_auth() {
        let (registry, state) = state();
        let router = state.router();
        let (status, _) = call(&router, request(None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, value) = call(&router, request(Some(TOKEN))).await;
        assert_eq!(status, StatusCode::OK, "{value:?}");
        let connections = value["connections"].as_array().unwrap();
        assert_eq!(connections.len(), 1);
        assert_eq!(connections[0]["service"], "imap");
        assert_eq!(connections[0]["peer"], "192.0.2.7");
        assert_eq!(connections[0]["tls"], true);
        assert_eq!(connections[0]["authenticated"], "alice@example.test");
        assert!(connections[0].get("payload").is_none());
        let imap = value["summaries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|summary| summary["service"] == "imap")
            .unwrap();
        assert_eq!(imap["total"], 1);
        assert_eq!(imap["tls"], 1);
        assert_eq!(imap["authenticated"], 1);

        drop(registry);
    }

    #[tokio::test]
    async fn limits_and_empty_registry_are_validated() {
        assert!(
            DiagnosticsWebState::new(
                Arc::new(ConnectionRegistry::new(RegistryLimits::default()).unwrap()),
                Arc::new(StaticToken::new(TOKEN).unwrap()),
                DiagnosticsLimits { max_connections: 0 },
            )
            .is_err()
        );

        let state = Arc::new(
            DiagnosticsWebState::new(
                Arc::new(ConnectionRegistry::new(RegistryLimits::default()).unwrap()),
                Arc::new(StaticToken::new(TOKEN).unwrap()),
                DiagnosticsLimits::default(),
            )
            .unwrap(),
        );
        let (status, value) = call(&state.router(), request(Some(TOKEN))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(value["connections"].as_array().unwrap().is_empty());
        assert_eq!(
            value["summaries"].as_array().unwrap().len(),
            Service::ALL.len()
        );
    }
}
