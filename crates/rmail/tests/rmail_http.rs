use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use rmail::{HttpSettings, MonitoringConfig, http_router};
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
            "Bearer realm=\"rmail monitoring\""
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
    assert_eq!(json["degraded"], false);
}

#[tokio::test]
async fn an_expired_certificate_and_a_down_sidecar_report_degraded() {
    let directory = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["mail.example.test".into()]).unwrap();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(90);
    params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    let file = directory.path().join("fullchain.pem");
    std::fs::write(&file, params.self_signed(&key).unwrap().pem()).unwrap();
    let health = rmail::ops_health::Health::new(Some(file), None);
    health.set_sidecars_down(vec!["clamav"]);
    let response = request(
        http_router(
            unavailable_database(),
            HttpSettings {
                health,
                ..settings()
            },
        ),
        "GET",
        "/api/v1/monitoring/health",
        "",
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["degraded"], true);
    assert_eq!(
        json["degraded_reasons"],
        serde_json::json!(["certificate_expired", "clamav_down"])
    );
}

#[tokio::test]
async fn prometheus_metrics_use_the_rmail_names_and_bounded_labels() {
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
    assert!(text.contains("rmail_up 0"));
    assert!(text.contains("rmail_health_status 2"));
    assert!(text.contains("rmail_service_up{service=\"http\"} 1"));
    assert!(text.contains("rmail_build_info{version=\"0.1.0_FREE\"} 1"));
    assert!(!text.contains("0123456789abcdef"));
}

#[tokio::test]
async fn version_requires_the_monitoring_token() {
    for uri in ["/version", "/VERSION"] {
        let anonymous = request(
            http_router(unavailable_database(), settings()),
            "GET",
            uri,
            "",
            None,
        )
        .await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "{uri}");
        let disabled = request(
            http_router(unavailable_database(), HttpSettings::default()),
            "GET",
            uri,
            "",
            None,
        )
        .await;
        assert_eq!(disabled.status(), StatusCode::NOT_FOUND, "{uri}");
    }
    let response = request(
        http_router(unavailable_database(), settings()),
        "GET",
        "/version",
        "",
        Some("0123456789abcdef0123456789abcdef"),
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

    // Thunderbird and Android clients ask with `emailaddress`.
    let response = request(
        http_router(unavailable_database(), settings()),
        "GET",
        "/mail/config-v1.1.xml?emailaddress=ann%40hosted.example",
        "",
        None,
    )
    .await;
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("<domain>hosted.example</domain>"), "{text}");
}

#[tokio::test]
async fn autodiscover_returns_desktop_settings_and_rejects_unimplemented_mobilesync() {
    let desktop = r#"<?xml version="1.0" encoding="utf-8"?>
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
        desktop,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("<Type>IMAP</Type>"));
    assert!(!text.contains("<Type>POP3</Type>"));
    assert!(text.contains("<Type>SMTP</Type>"));
    assert!(text.contains("<LoginName>user@example.test</LoginName>"));

    let mobile = desktop.replace(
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
async fn monitoring_probes_the_configured_submission_listener() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut settings = settings();
    settings.submission_bind = Some(address);
    settings.disable_clamav = true;
    let response = request(
        http_router(unavailable_database(), settings),
        "GET",
        "/api/v1/monitoring/health",
        "",
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["services"]["submission"]["status"], "ok");
    assert!(json["services"].get("clamav").is_none());
    drop(listener);
}

#[tokio::test]
async fn monitoring_reports_the_persistent_instance_id() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("instance-id"),
        "123e4567-e89b-42d3-a456-426614174000\n",
    )
    .unwrap();
    let mut settings = settings();
    settings.storage_path = directory.path().to_path_buf();
    let response = request(
        http_router(unavailable_database(), settings),
        "GET",
        "/api/v1/monitoring/health",
        "",
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json["instance"]["id"],
        "123e4567-e89b-42d3-a456-426614174000"
    );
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

#[tokio::test]
async fn discovery_advertises_the_actual_plaintext_ports_and_schemes() {
    let mut settings = settings();
    settings.imaps_bind = Some("127.0.0.1:1993".parse().unwrap());
    settings.imap_bind = Some("127.0.0.1:1143".parse().unwrap());
    settings.smtps_bind = None;
    settings.submission_bind = Some("127.0.0.1:1587".parse().unwrap());
    settings.smtps_enabled = false;

    let response = request(
        http_router(unavailable_database(), settings.clone()),
        "GET",
        "/mail/config-v1.1.xml?email=user%40example.test",
        "",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    for port in ["1993", "1143", "1587"] {
        assert!(text.contains(&format!("<port>{port}</port>")), "{text}");
    }
    assert!(!text.contains("<port>995</port>"), "{text}");
    assert!(!text.contains("<port>465</port>"), "{text}");
    assert!(text.contains("<socketType>STARTTLS</socketType>"), "{text}");

    let desktop = r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/request/2006">
  <Request>
    <EMailAddress>user@example.test</EMailAddress>
    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
  </Request>
</Autodiscover>"#;
    let response = request(
        http_router(unavailable_database(), settings),
        "POST",
        "/autodiscover/autodiscover.xml",
        desktop,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    for port in ["1993", "1143", "1587"] {
        assert!(text.contains(&format!("<Port>{port}</Port>")), "{text}");
    }
    assert!(!text.contains("<Port>995</Port>"), "{text}");
    assert!(!text.contains("<Port>465</Port>"), "{text}");
    assert!(text.contains("<Encryption>tls</Encryption>"), "{text}");
}

#[tokio::test]
async fn monitoring_reports_storage_capacity_for_the_data_root() {
    let directory = tempfile::tempdir().unwrap();
    let mut settings = settings();
    settings.storage_path = directory.path().to_path_buf();
    let response = request(
        http_router(unavailable_database(), settings.clone()),
        "GET",
        "/api/v1/monitoring/health",
        "",
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let storage = &json["storage"];
    let total = storage["total_bytes"].as_u64().expect("storage total");
    let used = storage["used_bytes"].as_u64().expect("storage used");
    let free = storage["free_bytes"].as_u64().expect("storage free");
    let percent = storage["used_percent"].as_f64().expect("storage percent");
    assert!(total > 0);
    assert_eq!(used.saturating_add(free), total);
    assert!((0.0..=100.0).contains(&percent), "{percent}");

    let response = request(
        http_router(unavailable_database(), settings),
        "GET",
        "/api/v1/monitoring/metrics",
        "",
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("rmail_storage_total_bytes"), "{text}");
    assert!(text.contains("rmail_storage_used_percent"), "{text}");
}
