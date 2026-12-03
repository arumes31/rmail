use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use rmail::{HttpSettings, http_router};
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;
use tower::ServiceExt;

fn unavailable_database() -> sqlx::PgPool {
    PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(100))
        .connect_lazy("postgresql://lab:synthetic-secret@127.0.0.1:1/lab")
        .unwrap()
}

async fn call(method: &str, uri: &str) -> axum::http::Response<Body> {
    http_router(unavailable_database(), HttpSettings::default())
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(if method == "GET" { "" } else { "{}" }))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn get(uri: &str) -> axum::http::Response<Body> {
    call("GET", uri).await
}

async fn body_string(response: axum::http::Response<Body>) -> String {
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn web_and_adm_documents_are_served_with_a_strict_policy() {
    for (uri, marker) in [("/web/", "web-app"), ("/adm/", "adm-app")] {
        let response = get(uri).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        let policy = response
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(policy.contains("default-src 'self'"));
        assert!(policy.contains("script-src 'self'"));
        assert!(policy.contains("frame-ancestors 'none'"));
        assert!(policy.contains("object-src 'none'"));
        assert!(!policy.contains("unsafe-inline"));
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        assert!(response.headers().contains_key("referrer-policy"));
        let body = body_string(response).await;
        assert!(body.contains(marker), "{uri} lost its application root");
        // Only the inline SVG favicon namespace may mention a URL scheme.
        for scheme in ["src=\"http", "href=\"http", "src=\"//", "href=\"//"] {
            assert!(!body.contains(scheme), "{uri} loads an external asset");
        }
    }
}

#[tokio::test]
async fn admin_script_uses_the_real_session_api_and_keeps_the_token_in_memory() {
    let script = body_string(get("/assets/adm.js").await).await;
    for expected in [
        "\"/api/v1/admin\"",
        "\"/session\"",
        "Authorization",
        "/queue",
        "/quarantine",
        "/quota",
        "/status",
        "/status/thresholds",
        "/diagnostics/connections",
        "/redis/flush",
    ] {
        assert!(script.contains(expected), "missing {expected:?}");
    }
    for forbidden in ["localStorage", "sessionStorage", "innerHTML", "fixtures"] {
        assert!(!script.contains(forbidden), "adm.js uses {forbidden}");
    }
    // Admin accounts sign in by username; no mailbox address or token fallback.
    assert!(script.contains("{ username, password, code }"));
    assert!(script.contains("rmail admin add <username>"));
    // (API tokens are managed on their own page, never typed into the login form.)
    for forbidden in ["adm-login-token", "{ address, password }"] {
        assert!(
            !script.contains(forbidden),
            "adm.js still has {forbidden:?}"
        );
    }
    let page = body_string(get("/adm/").await).await;
    assert!(page.contains("Admin user"));
    assert!(!page.contains("adm-login-token"));
    assert!(!page.contains("type=\"email\""));
    let entry = body_string(get("/assets/web.js").await).await;
    let mut scripts = vec![("web.js".to_string(), entry.clone())];
    for module in entry.split("from \"/assets/").skip(1) {
        let name = module[..module.find('?').unwrap()].to_string();
        let script = body_string(get(&format!("/assets/{name}")).await).await;
        scripts.push((name, script));
    }
    assert!(scripts.len() > 5, "web.js imports its modules");
    for (name, script) in &scripts {
        for forbidden in ["/api/v1/webmail", "innerHTML", "fixtures"] {
            assert!(!script.contains(forbidden), "{name} uses {forbidden}");
        }
    }
}

#[tokio::test]
async fn fixture_api_and_legacy_consoles_are_gone() {
    for (method, uri) in [
        ("GET", "/api/v1/webmail/bootstrap"),
        ("GET", "/api/v1/webmail/messages"),
        ("POST", "/api/v1/webmail/messages"),
        ("GET", "/api/v1/webmail/folders"),
        ("GET", "/api/v1/admin/bootstrap"),
        ("GET", "/api/v1/admin/navigation"),
        ("GET", "/api/v1/admin/pages/recipients/mailboxes"),
        ("GET", "/api/v1/admin/recipients"),
        ("GET", "/api/v1/admin/antispam/llm"),
        ("GET", "/api/v1/admin/mailflow/messagetrace"),
        ("POST", "/api/v1/admin/rows"),
        ("POST", "/api/v1/admin/forms"),
        ("POST", "/api/v1/admin/quarantine/release"),
        ("GET", "/adm/console/"),
        ("GET", "/adm/console/index.html"),
        ("GET", "/adm/quota"),
    ] {
        assert_eq!(
            call(method, uri).await.status(),
            StatusCode::NOT_FOUND,
            "{method} {uri}"
        );
    }
}

#[tokio::test]
async fn legacy_paths_redirect_to_the_canonical_surfaces() {
    for (uri, location) in [
        ("/", "/web/"),
        ("/webmail", "/web/"),
        ("/webmail/", "/web/"),
        ("/admin", "/adm/"),
        ("/admin/", "/adm/"),
    ] {
        let response = get(uri).await;
        assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY, "{uri}");
        assert_eq!(response.headers().get(header::LOCATION).unwrap(), location);
    }
}

#[tokio::test]
async fn assets_are_a_closed_whitelist_with_local_fonts() {
    let response = get("/assets/base.css").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/css; charset=utf-8"
    );
    assert!(body_string(response).await.contains("--mt-accent"));

    let response = get("/assets/fonts/lucide.woff2").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "font/woff2"
    );
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=31536000, immutable"
    );

    for uri in [
        "/assets/unknown.css",
        "/assets/../Cargo.toml",
        "/assets/fonts/../../Cargo.toml",
    ] {
        assert_eq!(get(uri).await.status(), StatusCode::NOT_FOUND, "{uri}");
    }
}
