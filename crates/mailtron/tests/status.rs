use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use mailtron::status_router;
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;
use tower::ServiceExt;

fn unavailable_database() -> sqlx::PgPool {
    PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(100))
        .connect_lazy("postgresql://lab:synthetic-secret@127.0.0.1:1/lab")
        .unwrap()
}

#[tokio::test]
async fn liveness_does_not_depend_on_database_availability() {
    let response = status_router(unavailable_database())
        .oneshot(
            Request::builder()
                .uri("/livez")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "alive");
    assert_eq!(json["production_ready"], false);
}

#[tokio::test]
async fn unavailable_database_is_not_ready_and_does_not_leak_connection_details() {
    let response = status_router(unavailable_database())
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(!text.contains("synthetic-secret"));
    assert!(!text.contains("127.0.0.1"));
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["database"], "unavailable");
    assert_eq!(json["production_ready"], false);
}

#[tokio::test]
async fn legacy_monitoring_is_not_accidentally_exposed_without_authentication() {
    let response = status_router(unavailable_database())
        .oneshot(
            Request::builder()
                .uri("/admin/api/v1/monitoring/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
