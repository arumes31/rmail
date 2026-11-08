use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::time::Duration;

mod attachment;
mod attachment_archive;
mod attachment_primitives;
mod authority_guard;
pub mod data_headers;
mod ecma_string;
pub mod envelope_address;
mod envelope_idna;
pub mod header_address;
pub mod header_decode;
pub mod identity_import;
pub mod identity_projection;
pub mod message_stream;
pub mod migration;
pub mod mime_body;
mod password_verify;
pub mod queue_payload;
pub mod raw_headers;
pub mod redirect_membership;
pub mod sender_normalization;
pub mod sender_policy;
pub mod smtp_auth;
pub mod smtp_data;
pub mod smtp_input;
pub mod smtp_path_command;
pub mod submission;
pub mod tls_server;
pub mod webauthn_projection;

/// Process/database probes for the development runtime, not Legacy's monitoring API.
pub fn status_router(pool: PgPool) -> Router {
    Router::new()
        .route("/livez", get(liveness))
        .route("/readyz", get(readiness))
        .with_state(pool)
}

async fn liveness() -> Json<Value> {
    Json(json!({"status": "alive", "production_ready": false}))
}

async fn readiness(State(pool): State<PgPool>) -> (StatusCode, Json<Value>) {
    let database = tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query_scalar::<_, i64>("SELECT version FROM mailtron.runtime_schema")
            .fetch_one(&pool),
    )
    .await;
    if matches!(database, Ok(Ok(version)) if version == migration::RUNTIME_SCHEMA_CONTRACT_VERSION)
    {
        (
            StatusCode::OK,
            Json(json!({"database": "ready", "production_ready": false})),
        )
    } else {
        // SQL/driver errors may include connection details. Never return them to callers.
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"database": "unavailable", "production_ready": false})),
        )
    }
}
