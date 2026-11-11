//! HTTP-01 responder: `GET /.well-known/acme-challenge/{token}` from memory.
//!
//! Tokens exist only while an order is in flight and are removed afterwards.
//! A reverse proxy in front must forward this path on port 80 to rmail.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

pub const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/{token}";

#[derive(Clone, Default)]
pub struct ChallengeTokens {
    inner: Arc<Mutex<HashMap<String, String>>>,
}

impl ChallengeTokens {
    pub fn insert(&self, token: &str, key_authorization: &str) -> bool {
        if !valid_token(token) {
            return false;
        }
        self.lock()
            .insert(token.to_owned(), key_authorization.to_owned());
        true
    }

    pub fn remove(&self, token: &str) {
        self.lock().remove(token);
    }

    pub fn get(&self, token: &str) -> Option<String> {
        if !valid_token(token) {
            return None;
        }
        self.lock().get(token).cloned()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route(CHALLENGE_PATH, get(respond))
            .with_state(self.clone())
    }
}

/// RFC 8555 tokens are base64url without padding.
pub fn valid_token(token: &str) -> bool {
    (1..=256).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

async fn respond(State(tokens): State<ChallengeTokens>, Path(token): Path<String>) -> Response {
    match tokens.get(&token) {
        Some(value) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            value,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    async fn get_path(router: Router, path: &str) -> (StatusCode, String) {
        let response = router
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn acme_http01_serves_only_known_valid_tokens() {
        let tokens = ChallengeTokens::default();
        assert!(tokens.insert("abc_DEF-123", "abc_DEF-123.thumb"));
        assert!(!tokens.insert("../etc", "x"));
        assert!(!tokens.insert("", "x"));
        let router = tokens.router();
        assert_eq!(
            get_path(router.clone(), "/.well-known/acme-challenge/abc_DEF-123").await,
            (StatusCode::OK, "abc_DEF-123.thumb".into())
        );
        for path in [
            "/.well-known/acme-challenge/unknown",
            "/.well-known/acme-challenge/a.b",
            "/.well-known/acme-challenge/%2e%2e",
        ] {
            assert_eq!(
                get_path(router.clone(), path).await.0,
                StatusCode::NOT_FOUND
            );
        }
        tokens.remove("abc_DEF-123");
        assert_eq!(
            get_path(router, "/.well-known/acme-challenge/abc_DEF-123")
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    }
}
