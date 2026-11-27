//! Binary upload (RFC 8620 section 6.1): `POST /jmap/upload/{accountId}/`.
//! Blobs live for [`BLOB_LIFETIME`] for Email/import, Email/set attachments
//! and download; the Email they end up in is a copy (an imported upload is
//! dropped at once).

use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::{ClientAddr, JmapState, account_id, client_ip, problem};

/// One upload; also the cap on one raw message to import.
pub(super) const MAX_SIZE_UPLOAD: usize = crate::webmail::MAX_ATTACHMENT_BYTES;
/// Uploads one account may hold at once (bytes and count): one full-size
/// upload plus a little, a tenth of the server-wide store.
pub(super) const ACCOUNT_BYTES: usize = MAX_SIZE_UPLOAD + 5 * 1024 * 1024;
const ACCOUNT_BLOBS: usize = 64;
/// Uploads held server-wide.
const SERVER_BYTES: usize = 10 * ACCOUNT_BYTES;
/// RFC 8620 6: unreferenced blobs are kept at least an hour.
const BLOB_LIFETIME: Duration = Duration::from_secs(3600);
pub(super) const MAX_CONCURRENT_UPLOAD: usize = 2;

struct Blob {
    account: String,
    id: String,
    media_type: String,
    bytes: Bytes,
    expires: Instant,
}

/// shortcut: uploads are held in memory (bounded above) and lost on restart;
/// spool them to disk if larger or longer-lived uploads are needed.
#[derive(Default)]
pub(super) struct Blobs(std::sync::Mutex<Vec<Blob>>);

/// Why an upload does not fit.
const ACCOUNT_FULL: &str = "this account holds too many uploads; try again later";
const SERVER_FULL: &str = "the server holds too many uploads; try again later";

impl Blobs {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Blob>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `size` more bytes fit `account`'s and the server's share,
    /// after dropping expired blobs.
    fn fits(blobs: &mut Vec<Blob>, account: &str, size: usize) -> Result<(), &'static str> {
        let now = Instant::now();
        blobs.retain(|blob| blob.expires > now);
        let (mut mine, mut count, mut all) = (0usize, 0usize, 0usize);
        for blob in blobs.iter() {
            all += blob.bytes.len();
            if blob.account == account {
                mine += blob.bytes.len();
                count += 1;
            }
        }
        if count >= ACCOUNT_BLOBS || mine + size > ACCOUNT_BYTES {
            return Err(ACCOUNT_FULL);
        }
        if all + size > SERVER_BYTES {
            return Err(SERVER_FULL);
        }
        Ok(())
    }

    /// Refuse a declared upload size before its body is read.
    pub(super) fn room(&self, account: &str, size: usize) -> Result<(), &'static str> {
        Self::fits(&mut self.lock(), account, size)
    }

    /// Store a blob for `account`; its id, or why it was refused.
    pub(super) fn put(
        &self,
        account: &str,
        media_type: &str,
        bytes: Bytes,
    ) -> Result<String, &'static str> {
        let id = crate::util::random_hex(16)
            .map(|hex| format!("U{hex}"))
            .ok_or("random numbers are unavailable")?;
        let mut blobs = self.lock();
        Self::fits(&mut blobs, account, bytes.len())?;
        blobs.push(Blob {
            account: account.to_owned(),
            id: id.clone(),
            media_type: media_type.to_owned(),
            bytes,
            expires: Instant::now() + BLOB_LIFETIME,
        });
        Ok(id)
    }

    /// Type and bytes (a cheap shared handle) of `account`'s live blob `id`.
    pub(super) fn get(&self, account: &str, id: &str) -> Option<(String, Bytes)> {
        let now = Instant::now();
        self.lock()
            .iter()
            .find(|blob| blob.account == account && blob.id == id && blob.expires > now)
            .map(|blob| (blob.media_type.clone(), blob.bytes.clone()))
    }

    /// Forget `account`'s blob `id` (no-op for other ids).
    pub(super) fn remove(&self, account: &str, id: &str) {
        self.lock()
            .retain(|blob| !(blob.account == account && blob.id == id));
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
    let (address, _) = match state.sign_in(&headers, client_ip(client)).await {
        Ok(signed_in) => signed_in,
        Err(response) => return response,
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
    // A declared size that cannot fit is refused before the body is read.
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if let Some(size) = declared.filter(|size| *size <= MAX_SIZE_UPLOAD)
        && let Err(text) = state.blobs.room(&account, size)
    {
        return (StatusCode::TOO_MANY_REQUESTS, text).into_response();
    }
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
    match state.blobs.put(&account, &media_type, bytes) {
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
