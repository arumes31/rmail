//! Optional rustls transport for local antispam sidecars.
//!
//! The lab stack still speaks cleartext HTTP on an `internal: true` network.
//! Production sidecars may terminate TLS in front of the classifier or LLM.
//! [`SidecarTls`] holds a prebuilt client configuration with a bounded PEM
//! loader: one to four root CA certificates, and optionally one client leaf
//! certificate (chain up to four) plus one unencrypted PKCS#8 private key.
//!
//! No certificate or key bytes are logged; `Debug` exposes only whether client
//! authentication is configured. PEM input is capped at 64 KiB, one base64
//! block at 24 KiB decoded, and malformed, mixed or encrypted material is
//! rejected with [`AntispamError::InvalidConfig`].

use std::sync::Arc;

use base64::Engine as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use super::AntispamError;

/// Hard cap for one complete PEM input.
const MAX_PEM_BYTES: usize = 64 * 1024;
/// Hard cap for decoded DER material in one block.
const MAX_BLOCK_BYTES: usize = 24 * 1024;
/// Hard cap for the base64 text of one block.
const MAX_ENCODED_BYTES: usize = 34 * 1024;
/// Largest accepted client certificate chain.
const MAX_CLIENT_CERTS: usize = 4;

/// A validated TLS client configuration for one or more sidecars.
#[derive(Clone)]
pub struct SidecarTls {
    config: Arc<ClientConfig>,
    client_auth: bool,
}

impl SidecarTls {
    /// Build a client configuration from bounded PEM inputs.
    ///
    /// `root_ca_pem` must contain one to four `CERTIFICATE` blocks. Client
    /// authentication is enabled only when both `client_cert_pem` and
    /// `client_key_pem` are present; the key must be one unencrypted PKCS#8
    /// `PRIVATE KEY` block.
    pub fn from_pem(
        root_ca_pem: &[u8],
        client_cert_pem: Option<&[u8]>,
        client_key_pem: Option<&[u8]>,
    ) -> Result<Self, AntispamError> {
        // The process default provider may already be installed; either state
        // is acceptable. `builder()` then uses the installed ring provider.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut roots = RootCertStore::empty();
        let root_blocks = pem_blocks(root_ca_pem)?;
        if root_blocks.is_empty() || root_blocks.len() > 4 {
            return Err(AntispamError::InvalidConfig);
        }
        for (label, der) in root_blocks {
            if label != "CERTIFICATE" {
                return Err(AntispamError::InvalidConfig);
            }
            roots
                .add(CertificateDer::from(der))
                .map_err(|_| AntispamError::InvalidConfig)?;
        }
        if roots.is_empty() {
            return Err(AntispamError::InvalidConfig);
        }

        let builder = ClientConfig::builder().with_root_certificates(roots);
        let (config, client_auth) = match (client_cert_pem, client_key_pem) {
            (None, None) => (builder.with_no_client_auth(), false),
            (Some(cert_pem), Some(key_pem)) => {
                let certs = client_certificates(cert_pem)?;
                let key = client_key(key_pem)?;
                (
                    builder
                        .with_client_auth_cert(certs, key)
                        .map_err(|_| AntispamError::InvalidConfig)?,
                    true,
                )
            }
            _ => return Err(AntispamError::InvalidConfig),
        };

        Ok(Self {
            config: Arc::new(config),
            client_auth,
        })
    }

    pub(crate) fn connector(&self) -> TlsConnector {
        TlsConnector::from(self.config.clone())
    }
}

impl std::fmt::Debug for SidecarTls {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SidecarTls")
            .field("client_auth", &self.client_auth)
            .finish()
    }
}

fn client_certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, AntispamError> {
    let blocks = pem_blocks(pem)?;
    if blocks.is_empty() || blocks.len() > MAX_CLIENT_CERTS {
        return Err(AntispamError::InvalidConfig);
    }
    let mut certificates = Vec::with_capacity(blocks.len());
    for (label, der) in blocks {
        if label != "CERTIFICATE" {
            return Err(AntispamError::InvalidConfig);
        }
        certificates.push(CertificateDer::from(der));
    }
    Ok(certificates)
}

fn client_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, AntispamError> {
    let blocks = pem_blocks(pem)?;
    if blocks.len() != 1 {
        return Err(AntispamError::InvalidConfig);
    }
    let (label, der) = blocks
        .into_iter()
        .next()
        .ok_or(AntispamError::InvalidConfig)?;
    if label != "PRIVATE KEY" {
        return Err(AntispamError::InvalidConfig);
    }
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
}

/// Parse bounded, unencrypted PEM blocks. Labels are restricted to uppercase
/// ASCII words so a mismatched `END` or an encrypted key is rejected before
/// base64 decoding.
fn pem_blocks(pem: &[u8]) -> Result<Vec<(String, Vec<u8>)>, AntispamError> {
    if pem.is_empty() || pem.len() > MAX_PEM_BYTES {
        return Err(AntispamError::InvalidConfig);
    }
    let text = std::str::from_utf8(pem).map_err(|_| AntispamError::InvalidConfig)?;
    let mut blocks = Vec::new();
    let mut label: Option<String> = None;
    let mut encoded = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(inner) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|rest| rest.strip_suffix("-----"))
        {
            if label.is_some() || !valid_label(inner) {
                return Err(AntispamError::InvalidConfig);
            }
            label = Some(inner.to_owned());
            encoded.clear();
            continue;
        }
        if let Some(inner) = line
            .strip_prefix("-----END ")
            .and_then(|rest| rest.strip_suffix("-----"))
        {
            let current = label.take().ok_or(AntispamError::InvalidConfig)?;
            if current != inner || encoded.is_empty() || encoded.len() > MAX_ENCODED_BYTES {
                return Err(AntispamError::InvalidConfig);
            }
            let der = base64::engine::general_purpose::STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| AntispamError::InvalidConfig)?;
            if der.is_empty() || der.len() > MAX_BLOCK_BYTES {
                return Err(AntispamError::InvalidConfig);
            }
            blocks.push((current, der));
            encoded.clear();
            continue;
        }
        if label.is_none()
            || encoded.len().saturating_add(line.len()) > MAX_ENCODED_BYTES
            || !line
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        {
            return Err(AntispamError::InvalidConfig);
        }
        encoded.push_str(line);
    }

    if label.is_some() {
        return Err(AntispamError::InvalidConfig);
    }
    Ok(blocks)
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b' ')
}
