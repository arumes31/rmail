use axum::Router;
use sqlx::PgPool;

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
pub mod legacy_http;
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

pub use mailtron_config::MonitoringConfig;
pub use legacy_http::{HttpSettings, http_router};

/// Historical process/database probes. Monitoring stays disabled here so the
/// `/api/v1/monitoring/*` routes are absent unless an explicit operator token
/// is configured through `http_router`.
pub fn status_router(pool: PgPool) -> Router {
    http_router(pool, HttpSettings::default())
}
