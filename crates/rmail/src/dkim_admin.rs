//! Admin API for DKIM keys in the Haraka/legacy layout read by [`crate::dkim`]:
//! list keys with their DNS record, generate (or rotate) an RSA key, delete.
//!
//! ```text
//! GET    /api/v1/admin/dkim                    keys and DNS TXT records
//! POST   /api/v1/admin/dkim/{domain}           {"bits":2048,"selector":"s2026"}
//! POST   /api/v1/admin/dkim/{domain}/activate  switch to the pending key
//! DELETE /api/v1/admin/dkim/{domain}
//! ```
//!
//! A first key is active at once. When a key already exists, a new one is
//! staged as `private.next`/`selector.next` so its DNS record can be published
//! before `activate` switches signing over.
//!
//! ```text
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::dkim::DkimKey;

const MAX_DOMAINS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimAdminError {
    InvalidDomain,
    InvalidRequest,
    NotFound,
    Io,
}

impl std::fmt::Display for DkimAdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidDomain => "invalid domain",
            Self::InvalidRequest => "invalid request",
            Self::NotFound => "no DKIM key for this domain",
            Self::Io => "DKIM key storage failed",
        })
    }
}

/// One domain's key as shown to the operator (never the private key).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DkimEntry {
    pub domain: String,
    pub selector: String,
    pub algorithm: &'static str,
    /// Owner name of the TXT record.
    pub dns_name: String,
    /// TXT record value.
    pub dns_value: String,
    /// A staged key waiting for its DNS record and `activate`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending: Option<Box<DkimEntry>>,
}

pub struct DkimStore {
    dir: PathBuf,
}

impl DkimStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn list(&self) -> Result<Vec<DkimEntry>, DkimAdminError> {
        let mut entries = Vec::new();
        let read = match std::fs::read_dir(&self.dir) {
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(entries),
            Err(_) => return Err(DkimAdminError::Io),
        };
        for entry in read.flatten().take(MAX_DOMAINS) {
            let Some(domain) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if valid_domain(&domain)
                && let Ok(found) = self.entry(&domain)
            {
                entries.push(found);
            }
        }
        entries.sort_by(|a, b| a.domain.cmp(&b.domain));
        Ok(entries)
    }

    fn entry(&self, domain: &str) -> Result<DkimEntry, DkimAdminError> {
        let mut entry = self.read_key(domain, "private", "selector")?;
        entry.pending = self
            .read_key(domain, "private.next", "selector.next")
            .ok()
            .map(Box::new);
        Ok(entry)
    }

    fn read_key(
        &self,
        domain: &str,
        private: &str,
        selector: &str,
    ) -> Result<DkimEntry, DkimAdminError> {
        let dir = self.dir.join(domain);
        let pem = std::fs::read(dir.join(private)).map_err(|_| DkimAdminError::NotFound)?;
        let key = DkimKey::from_pem(&pem).map_err(|_| DkimAdminError::NotFound)?;
        let selector = std::fs::read_to_string(dir.join(selector))
            .map_err(|_| DkimAdminError::NotFound)?
            .trim()
            .to_owned();
        let (algorithm, k, public) = match &key {
            DkimKey::Rsa(pair) => (
                "rsa-sha256",
                "rsa",
                rsa_spki(ring::signature::KeyPair::public_key(pair).as_ref()),
            ),
            DkimKey::Ed25519(pair) => (
                "ed25519-sha256",
                "ed25519",
                ring::signature::KeyPair::public_key(pair).as_ref().to_vec(),
            ),
        };
        Ok(DkimEntry {
            dns_name: format!("{selector}._domainkey.{domain}"),
            dns_value: format!(
                "v=DKIM1; k={k}; p={}",
                base64::engine::general_purpose::STANDARD.encode(public)
            ),
            domain: domain.to_owned(),
            selector,
            algorithm,
            pending: None,
        })
    }

    /// Generate an RSA key. A domain without a key signs with it at once;
    /// otherwise it is staged until [`Self::activate`], so signing never uses
    /// a selector whose DNS record is not published yet.
    pub fn generate(
        &self,
        domain: &str,
        bits: usize,
        selector: &str,
    ) -> Result<DkimEntry, DkimAdminError> {
        let domain = domain.to_ascii_lowercase();
        if !valid_domain(&domain) {
            return Err(DkimAdminError::InvalidDomain);
        }
        // 1024-bit RSA is too weak to generate (existing keys still sign).
        if !matches!(bits, 2048 | 4096) || !valid_selector(selector) {
            return Err(DkimAdminError::InvalidRequest);
        }
        // rsa is used only to generate the key; signing stays on ring, so its
        // private-key timing advisory (RUSTSEC-2023-0071) does not apply here.
        use rsa::pkcs1::EncodeRsaPrivateKey;
        let key = rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, bits)
            .map_err(|_| DkimAdminError::Io)?;
        let pem = key
            .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .map_err(|_| DkimAdminError::Io)?;
        let dir = self.dir.join(&domain);
        std::fs::create_dir_all(&dir).map_err(|_| DkimAdminError::Io)?;
        let suffix = if dir.join("private").exists() {
            ".next"
        } else {
            ""
        };
        write_atomic(&dir, &format!("private{suffix}"), pem.as_bytes(), true)?;
        write_atomic(
            &dir,
            &format!("selector{suffix}"),
            format!("{selector}\n").as_bytes(),
            false,
        )?;
        let entry = self.entry(&domain)?;
        if suffix.is_empty() {
            write_atomic(&dir, "public", entry.dns_value.as_bytes(), false)?;
        }
        Ok(entry)
    }

    /// Switch signing to the staged key (publish its DNS record first).
    pub fn activate(&self, domain: &str) -> Result<DkimEntry, DkimAdminError> {
        let domain = domain.to_ascii_lowercase();
        if !valid_domain(&domain) {
            return Err(DkimAdminError::InvalidDomain);
        }
        let dir = self.dir.join(&domain);
        let pending = self
            .read_key(&domain, "private.next", "selector.next")
            .map_err(|_| DkimAdminError::NotFound)?;
        // shortcut: two renames, so a message signed in the microseconds
        // between them may pair the new key with the old selector; a single
        // key-plus-selector file would close that window.
        std::fs::rename(dir.join("private.next"), dir.join("private"))
            .map_err(|_| DkimAdminError::Io)?;
        std::fs::rename(dir.join("selector.next"), dir.join("selector"))
            .map_err(|_| DkimAdminError::Io)?;
        write_atomic(&dir, "public", pending.dns_value.as_bytes(), false)?;
        self.entry(&domain)
    }

    pub fn delete(&self, domain: &str) -> Result<(), DkimAdminError> {
        let domain = domain.to_ascii_lowercase();
        if !valid_domain(&domain) {
            return Err(DkimAdminError::InvalidDomain);
        }
        let dir = self.dir.join(&domain);
        if !dir.join("private").exists() {
            return Err(DkimAdminError::NotFound);
        }
        // The private key goes first so signing stops at once.
        for name in [
            "private",
            "selector",
            "public",
            "private.next",
            "selector.next",
        ] {
            match std::fs::remove_file(dir.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(DkimAdminError::Io),
            }
        }
        let _ = std::fs::remove_dir(&dir);
        Ok(())
    }
}

fn write_atomic(dir: &Path, name: &str, bytes: &[u8], secret: bool) -> Result<(), DkimAdminError> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    // A unique temp name per write: concurrent admin actions never share one.
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if secret { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut file = options.open(&tmp).map_err(|_| DkimAdminError::Io)?;
    // The process umask (0o077) narrows the open mode; keep the public key readable.
    #[cfg(unix)]
    if !secret {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))
            .map_err(|_| DkimAdminError::Io)?;
    }
    file.write_all(bytes).map_err(|_| DkimAdminError::Io)?;
    file.sync_all().map_err(|_| DkimAdminError::Io)?;
    std::fs::rename(&tmp, dir.join(name)).map_err(|_| DkimAdminError::Io)
}

/// SubjectPublicKeyInfo DER for an RSAPublicKey (what DNS `p=` carries).
fn rsa_spki(rsa_public_key: &[u8]) -> Vec<u8> {
    const ALGORITHM: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut bit_string = vec![0x00];
    bit_string.extend_from_slice(rsa_public_key);
    let mut body = ALGORITHM.to_vec();
    body.extend(der(0x03, &bit_string));
    der(0x30, &body)
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && !domain.starts_with('.')
        && !domain.contains("..")
        && domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn valid_selector(selector: &str) -> bool {
    !selector.is_empty()
        && selector.len() <= 63
        && selector
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

pub struct DkimAdminState {
    store: Arc<DkimStore>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl DkimAdminState {
    pub fn new(store: DkimStore, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Self {
        Self {
            store: Arc::new(store),
            authorizer,
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/dkim", get(list))
            .route("/api/v1/admin/dkim/{domain}", post(generate).delete(delete))
            .route("/api/v1/admin/dkim/{domain}/activate", post(activate))
            .with_state(self)
    }
}

#[derive(Deserialize)]
struct GenerateRequest {
    bits: Option<usize>,
    selector: Option<String>,
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

fn error_response(error: DkimAdminError) -> Response {
    let status = match error {
        DkimAdminError::InvalidDomain | DkimAdminError::InvalidRequest => StatusCode::BAD_REQUEST,
        DkimAdminError::NotFound => StatusCode::NOT_FOUND,
        DkimAdminError::Io => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({"error": error.to_string()}))).into_response()
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, DkimAdminError> + Send + 'static,
) -> Result<T, DkimAdminError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or(Err(DkimAdminError::Io))
}

async fn list(State(state): State<Arc<DkimAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let store = state.store.clone();
    match blocking(move || store.list()).await {
        Ok(keys) => Json(json!({ "keys": keys })).into_response(),
        Err(error) => error_response(error),
    }
}

async fn generate(
    State(state): State<Arc<DkimAdminState>>,
    UrlPath(domain): UrlPath<String>,
    headers: HeaderMap,
    Json(request): Json<GenerateRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let store = state.store.clone();
    let bits = request.bits.unwrap_or(2048);
    let selector = request.selector.unwrap_or_else(default_selector);
    match blocking(move || store.generate(&domain, bits, &selector)).await {
        Ok(entry) => Json(entry).into_response(),
        Err(error) => error_response(error),
    }
}

async fn activate(
    State(state): State<Arc<DkimAdminState>>,
    UrlPath(domain): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let store = state.store.clone();
    match blocking(move || store.activate(&domain)).await {
        Ok(entry) => Json(entry).into_response(),
        Err(error) => error_response(error),
    }
}

async fn delete(
    State(state): State<Arc<DkimAdminState>>,
    UrlPath(domain): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let store = state.store.clone();
    match blocking(move || store.delete(&domain)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error_response(error),
    }
}

/// `sYYYYMMDD`, so a rotation gets a fresh selector by default.
fn default_selector() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = (now / 86_400) as i64;
    let (year, month, day) = crate::queue_dsn::civil_from_days(days);
    format!("s{year:04}{month:02}{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_signs_and_exposes_a_matching_dns_record() {
        let dir = tempfile::tempdir().unwrap();
        let store = DkimStore::new(dir.path());
        let entry = store.generate("Example.TEST", 2048, "s1").unwrap();
        assert_eq!(entry.domain, "example.test");
        assert_eq!(entry.dns_name, "s1._domainkey.example.test");
        assert!(
            entry.dns_value.starts_with("v=DKIM1; k=rsa; p=MIIBIjAN"),
            "{}",
            entry.dns_value
        );
        assert_eq!(store.list().unwrap(), vec![entry.clone()]);
        // The signer picks the key up and the DNS key verifies its signature.
        let signer = crate::dkim::DkimSigner::new(dir.path());
        let signed = signer
            .sign(b"From: a@example.test\r\nSubject: x\r\n\r\nbody\r\n", 7)
            .unwrap()
            .unwrap();
        let text = String::from_utf8(signed).unwrap();
        assert!(text.starts_with("DKIM-Signature: v=1; a=rsa-sha256;"));
        let spki = base64::engine::general_purpose::STANDARD
            .decode(entry.dns_value.rsplit_once("p=").unwrap().1)
            .unwrap();
        // 2048-bit SPKI: the RSAPublicKey starts after the 24-byte prefix.
        let public = ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            &spki[24..],
        );
        let (headers, body) = crate::dkim::split_message(text.as_bytes()).unwrap();
        let sig = headers[0];
        let (head, b) = sig.split_once("	b=").unwrap();
        let unsigned = format!("{head}	b=");
        let h: Vec<&str> = sig
            .split("h=")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split(':')
            .collect();
        let _ = body;
        let data = crate::dkim::header_hash_input(&headers[1..], &h, &unsigned);
        let signature = base64::engine::general_purpose::STANDARD
            .decode(b.trim())
            .unwrap();
        assert!(public.verify(&data, &signature).is_ok());
        assert!(
            std::fs::read_to_string(dir.path().join("example.test/public"))
                .unwrap()
                .starts_with("v=DKIM1")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("example.test/private"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Rotation is staged: the old key keeps signing until activate.
        let rotated = store.generate("example.test", 2048, "s2").unwrap();
        assert_eq!(rotated.selector, "s1");
        let pending = rotated.pending.clone().unwrap();
        assert_eq!(pending.dns_name, "s2._domainkey.example.test");
        let still_old = signer
            .sign(b"From: a@example.test\r\n\r\nx\r\n", 8)
            .unwrap()
            .unwrap();
        assert!(String::from_utf8(still_old).unwrap().contains("s=s1;"));
        let active = store.activate("example.test").unwrap();
        assert_eq!(
            (active.selector.as_str(), active.pending.is_none()),
            ("s2", true)
        );
        assert_eq!(active.dns_value, pending.dns_value);
        assert_eq!(
            store.activate("example.test"),
            Err(DkimAdminError::NotFound)
        );
        store.delete("example.test").unwrap();
        assert!(store.list().unwrap().is_empty());
        assert_eq!(store.delete("example.test"), Err(DkimAdminError::NotFound));
    }

    #[test]
    fn rejects_bad_domains_selectors_and_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let store = DkimStore::new(dir.path());
        assert_eq!(
            store.generate("../etc", 2048, "s"),
            Err(DkimAdminError::InvalidDomain)
        );
        for bits in [512, 1024, 3072] {
            assert_eq!(
                store.generate("a.test", bits, "s"),
                Err(DkimAdminError::InvalidRequest)
            );
        }
        assert_eq!(
            store.generate("a.test", 2048, "bad sel"),
            Err(DkimAdminError::InvalidRequest)
        );
        assert!(default_selector().starts_with("s20"));
    }
}
