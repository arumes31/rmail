//! Binary upload (RFC 8620 section 6.1): `POST /jmap/upload/{accountId}/`.
//! Blobs live for [`BLOB_LIFETIME`] for Email/import, Email/set attachments
//! and download; the Email they end up in is a copy.

use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::{ClientAddr, JmapState, account_id, client_ip, problem, unauthorized};

/// One upload; also the cap on one raw message to import.
pub(super) const MAX_SIZE_UPLOAD: usize = crate::webmail::MAX_ATTACHMENT_BYTES;
/// Uploads one account may hold at once (bytes and count).
const ACCOUNT_BYTES: usize = 2 * MAX_SIZE_UPLOAD;
const ACCOUNT_BLOBS: usize = 64;
/// Uploads held server-wide.
const SERVER_BYTES: usize = 256 * 1024 * 1024;
/// RFC 8620 6: unreferenced blobs are kept at least an hour.
const BLOB_LIFETIME: Duration = Duration::from_secs(3600);
pub(super) const MAX_CONCURRENT_UPLOAD: usize = 2;

struct Blob {
    account: String,
    id: String,
    media_type: String,
    bytes: Vec<u8>,
    expires: Instant,
}

/// shortcut: uploads are held in memory (bounded above) and lost on restart;
/// spool them to disk if larger or longer-lived uploads are needed.
#[derive(Default)]
pub(super) struct Blobs(std::sync::Mutex<Vec<Blob>>);

impl Blobs {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Blob>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Store a blob for `account`; its id, or why it was refused.
    pub(super) fn put(
        &self,
        account: &str,
        media_type: &str,
        bytes: Vec<u8>,
    ) -> Result<String, &'static str> {
        let id = crate::util::random_hex(16)
            .map(|hex| format!("U{hex}"))
            .ok_or("random numbers are unavailable")?;
        let now = Instant::now();
        let mut blobs = self.lock();
        blobs.retain(|blob| blob.expires > now);
        let (mut mine, mut count) = (0usize, 0usize);
        for blob in blobs.iter().filter(|blob| blob.account == account) {
            mine += blob.bytes.len();
            count += 1;
        }
        let all: usize = blobs.iter().map(|blob| blob.bytes.len()).sum();
        if count >= ACCOUNT_BLOBS || mine + bytes.len() > ACCOUNT_BYTES {
            return Err("this account holds too many uploads; try again later");
        }
        if all + bytes.len() > SERVER_BYTES {
            return Err("the server holds too many uploads; try again later");
        }
        blobs.push(Blob {
            account: account.to_owned(),
            id: id.clone(),
            media_type: media_type.to_owned(),
            bytes,
            expires: now + BLOB_LIFETIME,
        });
        Ok(id)
    }

    /// Type and bytes of `account`'s live blob `id`.
    pub(super) fn get(&self, account: &str, id: &str) -> Option<(String, Vec<u8>)> {
        let now = Instant::now();
        self.lock()
            .iter()
            .find(|blob| blob.account == account && blob.id == id && blob.expires > now)
            .map(|blob| (blob.media_type.clone(), blob.bytes.clone()))
    }
}

/// The upload's `Content-Type` when it is a plain media type.
fn media_type(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|t| {
            t.len() <= 100
                && t.contains('/')
                && t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "/.+-".contains(c))
        })
        .unwrap_or_else(|| "application/octet-stream".to_owned())
}

pub(super) async fn upload(
    State(state): State<std::sync::Arc<JmapState>>,
    Path(account): Path<String>,
    headers: HeaderMap,
    client: ClientAddr,
    body: axum::body::Body,
) -> Response {
    if state.cross_site(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some((address, _)) = state.sign_in(&headers, client_ip(client)).await else {
        return unauthorized();
    };
    let account = account.trim_end_matches('/').to_owned();
    if account != account_id(&address) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(_slot) = state.uploads.try_acquire(&address) else {
        return problem(
            "limit",
            "too many concurrent uploads",
            Some("maxConcurrentUpload"),
        );
    };
    // Read only after sign-in and a slot: anonymous peers never get a body buffered.
    let bytes = match crate::activesync::read_body(
        &headers,
        body,
        MAX_SIZE_UPLOAD,
        crate::webmail::BODY_READ_DEADLINE,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(StatusCode::PAYLOAD_TOO_LARGE) => {
            return problem("limit", "upload too large", Some("maxSizeUpload"));
        }
        Err(status) => return status.into_response(),
    };
    let media_type = media_type(&headers);
    let size = bytes.len();
    match state.blobs.put(&account, &media_type, bytes.to_vec()) {
        Ok(blob) => (
            StatusCode::CREATED,
            axum::Json(json!({
                "accountId": account,
                "blobId": blob,
                "type": media_type,
                "size": size,
            })),
        )
            .into_response(),
        Err(text) => (StatusCode::TOO_MANY_REQUESTS, text).into_response(),
    }
}
