use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use mailtron::{HttpSettings, MonitoringConfig, http_router};
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;
use tower::ServiceExt;

fn unavailable_database() -> sqlx::PgPool {
    PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(100))
        .connect_lazy("postgresql://lab:synthetic-secret@127.0.0.1:1/lab")
        .unwrap()
}

fn settings() -> HttpSettings {
    HttpSettings {
        version: "0.1.0 FREE".into(),
        hostname: "mail.example.test".into(),
        monitoring: MonitoringConfig {
            enabled: true,
            token: "0123456789abcdef0123456789abcdef".into(),
        },
        submission_enabled: true,
        smtps_enabled: true,
        imap_enabled: true,
        pop3_enabled: true,
        ..HttpSettings::default()
    }
}

async fn request(
    router: axum::Router,
    method: &str,
    uri: &str,
    body: &str,
    token: Option<&str>,
) -> axum::http::Response<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    router
        .oneshot(builder.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn monitoring_is_absent_unless_an_operator_enables_it() {
    let router = http_router(unavailable_database(), HttpSettings::default());
    let response = request(router, "GET", "/api/v1/monitoring/health", "", None).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn monitoring_requires_the_exact_bearer_token() {
    for token in [None, Some("wrong-token")] {
        let response = request(
            http_router(unavailable_database(), settings()),
            "GET",
            "/api/v1/monitoring/health",
            "",
            token,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .unwrap()
                .to_str()
                .unwrap(),
            "Bearer realm=\"the legacy server monitoring\""
        );
    }
}

#[tokio::test]
async fn monitoring_health_is_200_even_when_the_database_is_unavailable() {
    let response = request(
        http_router(unavailable_database(), settings()),
        "GET",
        "/api/v1/monitoring/health",
        "",
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(!text.contains("synthetic-secret"));
    assert!(!text.contains("127.0.0.1"));
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["schema"], 1);
    assert_eq!(json["status"], "critical");
    assert_eq!(json["services"]["http"]["status"], "ok");
    assert_eq!(json["services"]["database"]["status"], "critical");
    assert_eq!(json["instance"]["version"], "0.1.0 FREE");
}

#[tokio::test]
async fn prometheus_metrics_use_the_legacy_names_and_bounded_labels() {
    let response = request(
        http_router(unavailable_database(), settings()),
        "GET",
        "/api/v1/monitoring/metrics",
        "",
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("legacy_up 0"));
    assert!(text.contains("legacy_health_status 2"));
    assert!(text.contains("legacy_service_up{service=\"http\"} 1"));
    assert!(text.contains("legacy_build_info{version=\"0.1.0_FREE\"} 1"));
    assert!(!text.contains("0123456789abcdef"));
}

#[tokio::test]
async fn version_is_public_plain_text() {
    let response = request(
        http_router(unavailable_database(), settings()),
        "GET",
        "/version",
        "",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    assert_eq!(String::from_utf8(body.to_vec()).unwrap(), "0.1.0 FREE\n");
}

#[tokio::test]
async fn autoconfig_requires_a_configured_submission_listener() {
    let response = request(
        http_router(unavailable_database(), HttpSettings::default()),
        "GET",
        "/mail/config-v1.1.xml?email=user%40example.test",
        "",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let response = request(
        http_router(unavailable_database(), settings()),
        "GET",
        "/mail/config-v1.1.xml?email=user%26name%40example.test",
        "",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("<domain>example.test</domain>"));
    assert!(text.contains("<port>587</port>"));
    assert!(text.contains("<port>465</port>"));
    assert!(text.contains("user&amp;name@example.test"));
    assert!(!text.contains("user&name@example.test"));
}

#[tokio::test]
async fn autodiscover_returns_outlook_settings_and_rejects_unimplemented_mobilesync() {
    let outlook = r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/request/2006">
  <Request>
    <EMailAddress>user@example.test</EMailAddress>
    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
  </Request>
</Autodiscover>"#;
    let response = request(
        http_router(unavailable_database(), settings()),
        "POST",
        "/autodiscover/autodiscover.xml",
        outlook,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("<Type>IMAP</Type>"));
    assert!(text.contains("<Type>POP3</Type>"));
    assert!(text.contains("<Type>SMTP</Type>"));
    assert!(text.contains("<LoginName>user@example.test</LoginName>"));

    let mobile = outlook.replace(
        "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a",
        "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006",
    );
    let response = request(
        http_router(unavailable_database(), settings()),
        "POST",
        "/autodiscover/autodiscover.xml",
        &mobile,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn dav_discovery_redirects_stay_compatible() {
    for path in ["/.well-known/caldav", "/.well-known/carddav"] {
        let response = request(
            http_router(unavailable_database(), HttpSettings::default()),
            "GET",
            path,
            "",
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(response.headers()[header::LOCATION], "/dav/");
    }
}
