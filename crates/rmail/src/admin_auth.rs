//! Shared authentication seam for the admin HTTP APIs.
//!
//! The live admin surface can inject its session/role check through
//! [`AdminAuthorizer`]. [`StaticToken`] is a bounded operator bearer token for
//! local/standalone use; it compares equal-length values in constant time and
//! redacts itself from `Debug`.

use std::sync::Arc;

use axum::http::{HeaderMap, header};

pub const MIN_TOKEN_BYTES: usize = 16;
/// Floor for the operator-set `ADMIN_API_TOKEN` (checked at startup).
pub const MIN_CONFIGURED_TOKEN_BYTES: usize = 32;
pub const MAX_TOKEN_BYTES: usize = 512;

pub trait AdminAuthorizer {
    fn authorize(&self, headers: &HeaderMap) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminAuthError {
    InvalidToken,
}

impl std::fmt::Display for AdminAuthError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("invalid admin API token")
    }
}

impl std::error::Error for AdminAuthError {}

#[derive(Clone)]
pub struct StaticToken {
    token: String,
}

impl StaticToken {
    pub fn new(token: impl Into<String>) -> Result<Self, AdminAuthError> {
        let token = token.into();
        if !(MIN_TOKEN_BYTES..=MAX_TOKEN_BYTES).contains(&token.len())
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(AdminAuthError::InvalidToken);
        }
        Ok(Self { token })
    }
}

impl std::fmt::Debug for StaticToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StaticToken([REDACTED])")
    }
}

impl AdminAuthorizer for StaticToken {
    fn authorize(&self, headers: &HeaderMap) -> bool {
        let Some(value) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let provided = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "));
        provided
            .is_some_and(|provided| constant_time_eq(self.token.as_bytes(), provided.as_bytes()))
    }
}

/// Accepts a request when any inner authorizer accepts it.
pub struct AnyAuthorizer {
    authorizers: Vec<Arc<dyn AdminAuthorizer + Send + Sync>>,
}

impl AnyAuthorizer {
    pub fn new(authorizers: Vec<Arc<dyn AdminAuthorizer + Send + Sync>>) -> Self {
        Self { authorizers }
    }
}

impl AdminAuthorizer for AnyAuthorizer {
    fn authorize(&self, headers: &HeaderMap) -> bool {
        self.authorizers
            .iter()
            .any(|authorizer| authorizer.authorize(headers))
    }
}

pub(crate) fn constant_time_eq(expected: &[u8], provided: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    // Compare digests so the timing does not leak the expected length either.
    let (expected, provided) = (Sha256::digest(expected), Sha256::digest(provided));
    let mut difference = 0u8;
    for (left, right) in expected.iter().zip(provided.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn any_authorizer_accepts_when_one_inner_accepts() {
        let first = Arc::new(StaticToken::new(TOKEN).unwrap());
        let second = Arc::new(StaticToken::new("other-admin-token-9876543210").unwrap());
        let any = AnyAuthorizer::new(vec![first, second]);
        assert!(any.authorize(&headers(&format!("Bearer {TOKEN}"))));
        assert!(any.authorize(&headers("Bearer other-admin-token-9876543210")));
        assert!(!any.authorize(&headers("Bearer wrong-token-0123456789")));
        assert!(!any.authorize(&HeaderMap::new()));
    }

    #[test]
    fn tokens_are_bounded_compared_and_redacted() {
        let long = "x".repeat(MAX_TOKEN_BYTES + 1);
        for bad in ["", "short", "has space in the token value", long.as_str()] {
            assert!(StaticToken::new(bad).is_err(), "{bad:?}");
        }
        let token = StaticToken::new(TOKEN).unwrap();
        assert!(token.authorize(&headers(&format!("Bearer {TOKEN}"))));
        assert!(token.authorize(&headers(&format!("bearer {TOKEN}"))));
        assert!(!token.authorize(&headers("Bearer wrong-token-0123456789")));
        assert!(!token.authorize(&headers(&format!("Basic {TOKEN}"))));
        assert!(!token.authorize(&HeaderMap::new()));
        assert_eq!(format!("{token:?}"), "StaticToken([REDACTED])");
    }
}
