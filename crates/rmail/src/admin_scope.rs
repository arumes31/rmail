//! Domain-admin scope: which admin routes a domain admin may call and which
//! domains it may touch there.
//!
//! [`crate::admin_api::with_auth_scoped`] removes any client copy of
//! [`DOMAIN_MARKER`], and only for a live domain-admin session on a route in
//! [`route_allowed`] sets it to the session's domains. The session authorizer
//! refuses a domain session on any request without the marker, so a route
//! missing from the allowlist stays closed. Allowlisted handlers read
//! [`domain_scope`] and filter lists / refuse targets outside the domains.

use axum::http::{HeaderMap, Method};

/// Internal request header carrying the domain admin's comma-joined domains.
pub const DOMAIN_MARKER: &str = "x-rmail-admin-domains";

/// The domains this request is limited to; `None` when it is not a
/// domain-admin request (full admin, viewer or machine token).
pub fn domain_scope(headers: &HeaderMap) -> Option<Vec<String>> {
    let value = headers.get(DOMAIN_MARKER)?;
    // A malformed marker limits to nothing rather than to everything.
    let domains = value.to_str().unwrap_or_default();
    Some(
        domains
            .split(',')
            .filter(|domain| !domain.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

/// Header value for `domains`; `None` when there are none or one is invalid.
pub fn marker_value(domains: &[String]) -> Option<String> {
    (!domains.is_empty() && domains.iter().all(|domain| valid_domain(domain)))
        .then(|| domains.join(","))
}

/// A normalized domain name: lower-case labels of `[a-z0-9-]`, at least two.
pub fn valid_domain(domain: &str) -> bool {
    (3..=253).contains(&domain.len())
        && domain.contains('.')
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

pub fn domain_allowed(scope: &[String], domain: &str) -> bool {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    scope.contains(&domain)
}

/// Whether `address` (`local@domain`) belongs to one of the `scope` domains.
pub fn address_allowed(scope: &[String], address: &str) -> bool {
    address
        .trim()
        .rsplit_once('@')
        .is_some_and(|(local, domain)| !local.is_empty() && domain_allowed(scope, domain))
}

/// 403 for a domain admin: a target outside its domains or a route it cannot use.
pub fn outside() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({
            "error": "not allowed: domain admins manage only the mailboxes of their domains"
        })),
    )
        .into_response()
}

/// The admin routes a domain admin may call at all (deny by default).
pub fn route_allowed(method: &Method, path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/v1/admin/") else {
        return false;
    };
    let segments: Vec<&str> = rest.split('/').collect();
    let get = *method == Method::GET || *method == Method::HEAD;
    let post = *method == Method::POST;
    let delete = *method == Method::DELETE;
    let one = |segment: &str| !segment.is_empty();
    match segments.as_slice() {
        ["domains"] => get,
        ["domains", name] => one(name) && *method == Method::PUT,
        ["mailboxes"] => get || post,
        ["mailboxes", address] => one(address) && *address != "import" && delete,
        // The handlers check the address (and a share's member) against the scope.
        ["mailboxes", address, "detail"] => one(address) && get,
        ["mailboxes", address, "signout"] => one(address) && post,
        ["mailboxes", address, "device-setup"] => one(address) && post,
        ["mailboxes", address, "shares"] => one(address) && (get || post),
        ["mailboxes", address, "shares", member] => one(address) && one(member) && delete,
        ["mailboxes", address, "app-passwords"] => one(address) && (get || post),
        ["mailboxes", address, "app-passwords", id] => one(address) && one(id) && delete,
        ["quota"] => get,
        ["quota", "user"] => post,
        ["quota", "user", address] => one(address) && delete,
        ["quarantine"] => get,
        ["quarantine", "bulk"] => post,
        ["quarantine", id] => one(id) && (get || delete),
        ["quarantine", id, "release"] => one(id) && post,
        ["trace"] => get,
        // The handler checks the domain against the scope.
        ["dns-health"] => get,
        // Own two-factor sign-in and passkeys only (the handlers use the
        // session's account).
        ["session", "totp"] => get || post || delete,
        // Step-up for their own DELETEs (`needs_step_up`).
        ["session", "reauth"] => post,
        ["session", "passkeys"] => get || post,
        ["session", "passkeys", "options"] => post,
        ["session", "passkeys", id] => one(id) && (*method == Method::PUT || delete),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_routes_are_open_to_domain_admins() {
        for (method, path) in [
            (Method::GET, "/api/v1/admin/domains"),
            (Method::PUT, "/api/v1/admin/domains/example.test"),
            (Method::GET, "/api/v1/admin/mailboxes"),
            (Method::POST, "/api/v1/admin/mailboxes"),
            (Method::DELETE, "/api/v1/admin/mailboxes/a@example.test"),
            (Method::GET, "/api/v1/admin/mailboxes/a@example.test/detail"),
            (
                Method::POST,
                "/api/v1/admin/mailboxes/a@example.test/signout",
            ),
            (
                Method::POST,
                "/api/v1/admin/mailboxes/a@example.test/device-setup",
            ),
            (Method::GET, "/api/v1/admin/mailboxes/a@example.test/shares"),
            (
                Method::POST,
                "/api/v1/admin/mailboxes/a@example.test/shares",
            ),
            (
                Method::DELETE,
                "/api/v1/admin/mailboxes/a@example.test/shares/b@example.test",
            ),
            (Method::POST, "/api/v1/admin/quota/user"),
            (Method::GET, "/api/v1/admin/quarantine/abc"),
            (Method::POST, "/api/v1/admin/quarantine/abc/release"),
            (Method::POST, "/api/v1/admin/quarantine/bulk"),
            (Method::GET, "/api/v1/admin/trace"),
            (Method::GET, "/api/v1/admin/dns-health"),
            (
                Method::GET,
                "/api/v1/admin/mailboxes/a@example.test/app-passwords",
            ),
            (
                Method::POST,
                "/api/v1/admin/mailboxes/a@example.test/app-passwords",
            ),
            (
                Method::DELETE,
                "/api/v1/admin/mailboxes/a@example.test/app-passwords/1",
            ),
        ] {
            assert!(route_allowed(&method, path), "{method} {path}");
        }
        assert!(
            route_allowed(&Method::POST, "/api/v1/admin/session/reauth"),
            "domain admins step up before a DELETE"
        );
        assert!(!route_allowed(&Method::GET, "/api/v1/admin/session/reauth"));
        for (method, path) in [
            (Method::POST, "/api/v1/admin/domains"),
            (Method::DELETE, "/api/v1/admin/domains/example.test"),
            (Method::POST, "/api/v1/admin/mailboxes/import"),
            (Method::POST, "/api/v1/admin/mailboxes/a@example.test/empty"),
            // "Sign in as this user" is for full admins only.
            (
                Method::POST,
                "/api/v1/admin/mailboxes/a@example.test/impersonate",
            ),
            (
                Method::POST,
                "/api/v1/admin/mailboxes/a@example.test/detail",
            ),
            (
                Method::GET,
                "/api/v1/admin/mailboxes/a@example.test/signout",
            ),
            (
                Method::GET,
                "/api/v1/admin/mailboxes/a@example.test/device-setup",
            ),
            (
                Method::DELETE,
                "/api/v1/admin/mailboxes/a@example.test/shares",
            ),
            (
                Method::GET,
                "/api/v1/admin/mailboxes/a@example.test/shares/b@x.test",
            ),
            (Method::GET, "/api/v1/admin/quota/notify"),
            (Method::PUT, "/api/v1/admin/quota/notify"),
            (Method::GET, "/api/v1/admin/logins"),
            (Method::DELETE, "/api/v1/admin/logins/blocked"),
            (Method::GET, "/api/v1/admin/audit"),
            (Method::GET, "/api/v1/admin/security"),
            (Method::PUT, "/api/v1/admin/security"),
            (Method::GET, "/api/v1/admin/security/alerts"),
            (
                Method::PUT,
                "/api/v1/admin/mailboxes/a@example.test/app-passwords/1",
            ),
            (Method::GET, "/api/v1/admin/mobile/devices"),
            (Method::POST, "/api/v1/admin/quota/domain"),
            (Method::POST, "/api/v1/admin/quota/warn"),
            (Method::POST, "/api/v1/admin/quota/refresh"),
            (Method::GET, "/api/v1/admin/settings"),
            (Method::GET, "/api/v1/admin/admins"),
            (Method::POST, "/api/v1/admin/admins"),
            (Method::GET, "/api/v1/admin/tokens"),
            (Method::GET, "/api/v1/admin/dkim"),
            (Method::GET, "/api/v1/admin/dns-lookup"),
            (Method::POST, "/api/v1/admin/setup-test"),
            (Method::GET, "/api/v1/admin/setup-test/message/0"),
            (Method::GET, "/api/v1/admin/dnsbl"),
            (Method::POST, "/api/v1/admin/dnsbl/check"),
            (Method::GET, "/api/v1/admin/certificate"),
            (Method::GET, "/api/v1/admin/queue"),
            (Method::POST, "/api/v1/admin/queue/bulk"),
            (Method::GET, "/api/v1/admin/trace/top"),
            (Method::GET, "/api/v1/admin/trace/live"),
            (Method::GET, "/api/v1/admin/trace/traffic"),
            (Method::GET, "/api/v1/admin/alerts"),
            (Method::PUT, "/api/v1/admin/alerts"),
            (Method::POST, "/api/v1/admin/alerts/test"),
            (Method::GET, "/api/v1/admin/antispam/observed"),
            (Method::GET, "/api/v1/admin/antispam/bayes"),
            (Method::POST, "/api/v1/admin/rules/test"),
            (Method::POST, "/api/v1/admin/rules/order"),
            (Method::GET, "/api/v1/admin/rules"),
            (Method::GET, "/api/v1/admin/mailboxes/"),
            (Method::GET, "/api/v1/admin/"),
            (Method::GET, "/other"),
        ] {
            assert!(!route_allowed(&method, path), "{method} {path}");
        }
    }

    #[test]
    fn scope_marker_and_address_checks() {
        let scope = vec!["example.test".to_owned(), "b.example".to_owned()];
        assert!(address_allowed(&scope, "Ann@Example.TEST"));
        assert!(!address_allowed(&scope, "ann@other.test"));
        assert!(!address_allowed(&scope, "ann@sub.example.test"));
        assert!(!address_allowed(&scope, "@example.test"));
        assert!(!address_allowed(&scope, "example.test"));
        assert!(domain_allowed(&scope, "B.example."));
        assert_eq!(
            marker_value(&scope).as_deref(),
            Some("example.test,b.example")
        );
        assert_eq!(marker_value(&[]), None);
        assert_eq!(marker_value(&["Bad,Domain".to_owned()]), None);
        assert_eq!(marker_value(&["nodot".to_owned()]), None);
        let mut headers = HeaderMap::new();
        assert_eq!(domain_scope(&headers), None);
        headers.insert(DOMAIN_MARKER, "example.test,b.example".parse().unwrap());
        assert_eq!(domain_scope(&headers), Some(scope));
        headers.insert(DOMAIN_MARKER, "".parse().unwrap());
        assert_eq!(domain_scope(&headers), Some(vec![]));
    }
}
