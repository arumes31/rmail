//! Authenticated TLS material upload with validation before any write.
//!
//! The operator posts a certificate, private key and optional chain. Bytes are
//! validated through [`rmail_tls`] (key match, chain and validity) before a
//! single file is touched, then each target is replaced atomically with a
//! private temporary file in the same directory. The running TLS listeners
//! re-read the configured files on their existing reload interval, so no
//! restart is needed once the write completes.
//!
//! Combined mode concatenates the leaf and chain into the certificate file and
//! is only accepted when no separate `chain_file` is configured.
//!
//! ```text
//! POST /api/v1/admin/tls
//! {"cert_pem":"...","key_pem":"...","chain_pem":"...","combined":false}
//! ```

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use rmail_config::TlsFiles;
use rmail_tls::MAX_PEM_FILE_BYTES;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;

pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsAdminLimits {
    pub max_pem_bytes: usize,
}

impl Default for TlsAdminLimits {
    fn default() -> Self {
        Self {
            max_pem_bytes: MAX_PEM_FILE_BYTES,
        }
    }
}

impl TlsAdminLimits {
    pub fn validate(self) -> Result<(), TlsAdminError> {
        if !(1..=MAX_PEM_FILE_BYTES).contains(&self.max_pem_bytes) {
            return Err(TlsAdminError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct TlsUploadRequest {
    pub cert_pem: String,
    pub key_pem: String,
    #[serde(default)]
    pub chain_pem: Option<String>,
    #[serde(default)]
    pub combined: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TlsUploadResult {
    pub fingerprint: String,
    pub files_written: usize,
    pub reload: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsAdminError {
    InvalidLimits,
    InvalidRequest,
    InvalidPem,
    InvalidLayout,
    Symlink,
    Io,
}

impl std::fmt::Display for TlsAdminError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid TLS upload limits",
            Self::InvalidRequest => "invalid TLS upload request",
            Self::InvalidPem => "TLS material was rejected",
            Self::InvalidLayout => "TLS upload does not match the configured layout",
            Self::Symlink => "TLS target is a symlink",
            Self::Io => "TLS material could not be written",
        })
    }
}

impl std::error::Error for TlsAdminError {}

pub struct TlsUploader {
    files: TlsFiles,
    limits: TlsAdminLimits,
    // Serializes uploads so two concurrent requests cannot leave the cert of
    // one next to the key of the other.
    write_lock: std::sync::Mutex<()>,
}

impl TlsUploader {
    pub fn new(files: TlsFiles, limits: TlsAdminLimits) -> Result<Self, TlsAdminError> {
        limits.validate()?;
        Ok(Self {
            files,
            limits,
            write_lock: std::sync::Mutex::new(()),
        })
    }

    /// Validate the complete material, then replace the configured files.
    pub fn apply(&self, request: &TlsUploadRequest) -> Result<TlsUploadResult, TlsAdminError> {
        let cert = request.cert_pem.as_bytes();
        let key = request.key_pem.as_bytes();
        let chain = request.chain_pem.as_deref().map(str::as_bytes);
        if [Some(cert), Some(key), chain]
            .into_iter()
            .flatten()
            .any(|bytes| bytes.is_empty() || bytes.len() > self.limits.max_pem_bytes)
        {
            return Err(TlsAdminError::InvalidRequest);
        }
        match (
            &request.chain_pem,
            self.files.chain_file.as_ref(),
            request.combined,
        ) {
            (Some(_), None, true) | (Some(_), Some(_), false) | (None, None, false) => {}
            (Some(_), None, false) => return Err(TlsAdminError::InvalidLayout),
            (Some(_), Some(_), true) => return Err(TlsAdminError::InvalidLayout),
            (None, Some(_), _) => return Err(TlsAdminError::InvalidLayout),
            (None, None, true) => return Err(TlsAdminError::InvalidLayout),
        }
        let validated = rmail_tls::validate_pem_with_policy(
            cert.to_vec(),
            key.to_vec(),
            chain.map(|bytes| bytes.to_vec()),
            &self.files.policy,
        )
        .map_err(|_| TlsAdminError::InvalidPem)?;
        let fingerprint = hex(&validated.fingerprint());

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut written = 0;
        let cert_bytes = match (request.combined, chain) {
            (true, Some(chain)) => {
                let mut combined = cert.to_vec();
                if !combined.ends_with(b"\n") {
                    combined.push(b'\n');
                }
                combined.extend_from_slice(chain);
                combined
            }
            _ => cert.to_vec(),
        };
        write_atomic(&self.files.cert_file, &cert_bytes, 0o644)?;
        written += 1;
        if let (Some(chain), Some(path)) = (chain, self.files.chain_file.as_ref()) {
            write_atomic(path, chain, 0o644)?;
            written += 1;
        }
        write_atomic(&self.files.key_file, key, 0o600)?;
        written += 1;
        Ok(TlsUploadResult {
            fingerprint,
            files_written: written,
            reload: "the running listeners reload within the configured TLS reload interval",
        })
    }
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), TlsAdminError> {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && metadata.file_type().is_symlink()
    {
        return Err(TlsAdminError::Symlink);
    }
    let parent = path.parent().ok_or(TlsAdminError::Io)?;
    if !parent.is_dir() {
        return Err(TlsAdminError::Io);
    }
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .ok_or(TlsAdminError::Io)?,
        std::process::id(),
        counter
    ));
    let _ = fs::remove_file(&temp);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(&temp).map_err(|_| TlsAdminError::Io)?;
    let outcome = (|| -> Result<(), TlsAdminError> {
        file.write_all(bytes).map_err(|_| TlsAdminError::Io)?;
        file.sync_all().map_err(|_| TlsAdminError::Io)?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp, fs::Permissions::from_mode(mode))
                .map_err(|_| TlsAdminError::Io)?;
        }
        fs::rename(&temp, path).map_err(|_| TlsAdminError::Io)?;
        sync_dir(parent);
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&temp);
    }
    outcome
}

#[cfg(unix)]
fn sync_dir(path: &Path) {
    if let Ok(directory) = File::open(path) {
        let _ = directory.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) {}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

pub struct TlsAdminState {
    uploader: Arc<TlsUploader>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl TlsAdminState {
    pub fn new(
        uploader: Arc<TlsUploader>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self {
            uploader,
            authorizer,
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/tls", post(upload))
            .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
            .with_state(self)
    }
}

async fn upload(
    State(state): State<Arc<TlsAdminState>>,
    headers: HeaderMap,
    Json(request): Json<TlsUploadRequest>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    let uploader = state.uploader.clone();
    match tokio::task::spawn_blocking(move || uploader.apply(&request)).await {
        Ok(Ok(result)) => Json(result).into_response(),
        Ok(Err(error)) => {
            let status = match error {
                TlsAdminError::InvalidLimits
                | TlsAdminError::InvalidRequest
                | TlsAdminError::InvalidPem
                | TlsAdminError::InvalidLayout => StatusCode::BAD_REQUEST,
                TlsAdminError::Symlink => StatusCode::CONFLICT,
                TlsAdminError::Io => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, Json(json!({"error": error.to_string()}))).into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "TLS upload task failed"})),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use axum::body::Body;
    use axum::http::{Request, header};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, SanType,
    };
    use std::net::{IpAddr, Ipv4Addr};
    use tower::ServiceExt;

    const TOKEN: &str = "rmail-admin-token-0123456789";

    struct Material {
        cert: String,
        key: String,
        chain: String,
    }

    fn material() -> Material {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "rmail tls upload CA");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params
            .distinguished_name
            .push(DnType::CommonName, "rmail tls upload leaf");
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let cert = params.signed_by(&key, &ca_issuer).unwrap();
        Material {
            cert: cert.pem(),
            key: key.serialize_pem(),
            chain: ca.pem(),
        }
    }

    fn tls_files(root: &Path, with_chain: bool) -> TlsFiles {
        TlsFiles {
            cert_file: root.join("cert.pem"),
            key_file: root.join("key.pem"),
            chain_file: with_chain.then(|| root.join("chain.pem")),
            policy: rmail_config::TlsPolicy::default(),
        }
    }

    fn make_uploader(files: TlsFiles) -> TlsUploader {
        TlsUploader::new(files, TlsAdminLimits::default()).unwrap()
    }

    #[test]
    fn writes_validated_material_atomically() {
        let directory = tempfile::tempdir().unwrap();
        let files = tls_files(directory.path(), true);
        let material = material();
        let uploader = make_uploader(files.clone());
        let result = uploader
            .apply(&TlsUploadRequest {
                cert_pem: material.cert.clone(),
                key_pem: material.key.clone(),
                chain_pem: Some(material.chain.clone()),
                combined: false,
            })
            .unwrap();
        assert_eq!(result.files_written, 3);
        assert_eq!(result.fingerprint.len(), 64);
        assert_eq!(fs::read_to_string(&files.cert_file).unwrap(), material.cert);
        assert_eq!(fs::read_to_string(&files.key_file).unwrap(), material.key);
        assert_eq!(
            fs::read_to_string(files.chain_file.as_ref().unwrap()).unwrap(),
            material.chain
        );
        // The running reload path accepts exactly what was written.
        rmail_tls::load_pem(&files).unwrap();
        let leftovers: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn combined_mode_concatenates_leaf_and_chain() {
        let directory = tempfile::tempdir().unwrap();
        let files = tls_files(directory.path(), false);
        let material = material();
        make_uploader(files.clone())
            .apply(&TlsUploadRequest {
                cert_pem: material.cert.clone(),
                key_pem: material.key.clone(),
                chain_pem: Some(material.chain.clone()),
                combined: true,
            })
            .unwrap();
        let written = fs::read_to_string(&files.cert_file).unwrap();
        assert_eq!(written.matches("BEGIN CERTIFICATE").count(), 2);
        rmail_tls::load_pem(&files).unwrap();
    }

    #[test]
    fn invalid_material_and_layouts_never_write() {
        let directory = tempfile::tempdir().unwrap();
        let files = tls_files(directory.path(), true);
        let material = material();
        let uploader = make_uploader(files.clone());
        let base = TlsUploadRequest {
            cert_pem: material.cert.clone(),
            key_pem: material.key.clone(),
            chain_pem: Some(material.chain.clone()),
            combined: false,
        };

        for request in [
            TlsUploadRequest {
                cert_pem: "not a certificate".into(),
                ..base.clone()
            },
            TlsUploadRequest {
                key_pem: material.cert.clone(),
                ..base.clone()
            },
        ] {
            assert_eq!(uploader.apply(&request), Err(TlsAdminError::InvalidPem));
        }
        assert_eq!(
            uploader.apply(&TlsUploadRequest {
                chain_pem: None,
                ..base.clone()
            }),
            Err(TlsAdminError::InvalidLayout)
        );
        assert_eq!(
            uploader.apply(&TlsUploadRequest {
                combined: true,
                ..base.clone()
            }),
            Err(TlsAdminError::InvalidLayout)
        );
        assert_eq!(
            uploader.apply(&TlsUploadRequest {
                cert_pem: "x".repeat(MAX_PEM_FILE_BYTES + 1),
                ..base.clone()
            }),
            Err(TlsAdminError::InvalidRequest)
        );
        let without_chain = tls_files(directory.path(), false);
        assert_eq!(
            make_uploader(without_chain).apply(&TlsUploadRequest {
                combined: false,
                ..base
            }),
            Err(TlsAdminError::InvalidLayout)
        );
        for path in [&files.cert_file, &files.key_file] {
            assert!(!path.exists());
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = directory.path().join("outside.pem");
            fs::write(&outside, &material.cert).unwrap();
            symlink(&outside, &files.cert_file).unwrap();
            assert_eq!(
                uploader.apply(&TlsUploadRequest {
                    cert_pem: material.cert.clone(),
                    key_pem: material.key.clone(),
                    chain_pem: Some(material.chain.clone()),
                    combined: false,
                }),
                Err(TlsAdminError::Symlink)
            );
        }
    }

    #[tokio::test]
    async fn route_requires_auth_and_reports_the_fingerprint() {
        let directory = tempfile::tempdir().unwrap();
        let files = tls_files(directory.path(), true);
        let material = material();
        let state = Arc::new(TlsAdminState::new(
            Arc::new(make_uploader(files.clone())),
            Arc::new(StaticToken::new(TOKEN).unwrap()),
        ));
        let router = state.router();
        let body = json!({
            "cert_pem": material.cert,
            "key_pem": material.key,
            "chain_pem": material.chain,
        })
        .to_string();
        let request = |token: Option<&str>| {
            let mut builder = Request::builder()
                .method("POST")
                .uri("/api/v1/admin/tls")
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(token) = token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            builder.body(Body::from(body.clone())).unwrap()
        };
        let response = router.clone().oneshot(request(None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!files.cert_file.exists());

        let response = router.oneshot(request(Some(TOKEN))).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["files_written"], 3);
        assert_eq!(value["fingerprint"].as_str().unwrap().len(), 64);
        rmail_tls::load_pem(&files).unwrap();
    }
}
