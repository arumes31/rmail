//! Validated TLS material loaded from operator-owned files, without network access.

pub mod npm;

use mailtron_config::TlsFiles;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pemfile::Item;
use sha2::{Digest, Sha256};
use std::{
    fmt, fs,
    io::{Cursor, Read},
    path::Path,
    sync::Arc,
};
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

pub const MAX_PEM_FILE_BYTES: usize = 1024 * 1024;
const MAX_CERTIFICATES: usize = 32;

pub struct LoadedTls {
    pub server_config: Arc<rustls::ServerConfig>,
    pub fingerprint: [u8; 32],
}

/// Owned, immutable, validated PEM bytes. Intentionally does not implement Debug.
///
/// ```compile_fail
/// fn requires_debug<T: std::fmt::Debug>() {}
/// requires_debug::<mailtron_tls::ValidatedPem>();
/// ```
pub struct ValidatedPem {
    snapshot: Snapshot,
    loaded: LoadedTls,
}

impl ValidatedPem {
    pub fn cert_pem(&self) -> &[u8] {
        &self.snapshot.cert
    }
    pub fn key_pem(&self) -> &[u8] {
        &self.snapshot.key
    }
    pub fn chain_pem(&self) -> Option<&[u8]> {
        self.snapshot.chain.as_deref()
    }
    pub fn fingerprint(&self) -> [u8; 32] {
        self.loaded.fingerprint
    }
    pub fn into_loaded(self) -> LoadedTls {
        self.loaded
    }
}

/// Read the complete file set twice and retain the exact bytes that passed validation.
pub fn load_pem(files: &TlsFiles) -> Result<ValidatedPem, TlsError> {
    validate_snapshot(stable_snapshot(|| read_snapshot(files))?)
}

/// Validate owned bytes without reading or writing any files.
///
/// Fingerprints describe this exact byte layout, including PEM formatting.
pub fn validate_pem(
    cert: Vec<u8>,
    key: Vec<u8>,
    chain: Option<Vec<u8>>,
) -> Result<ValidatedPem, TlsError> {
    validate_snapshot(Snapshot { cert, key, chain })
}

/// Read NPM's three-file source set without modifying it.
///
/// All three files are required and included in both snapshot reads. Without a
/// separate chain destination, the certificate bytes contain the full chain.
/// The returned fingerprint describes the destination layout, not the source layout.
pub fn load_npm(source_dir: &Path, separate_chain: bool) -> Result<ValidatedPem, TlsError> {
    let material = load_pem(&TlsFiles {
        cert_file: source_dir.join("cert.pem"),
        key_file: source_dir.join("privkey.pem"),
        chain_file: Some(source_dir.join("fullchain.pem")),
    })?;
    let leaf = certificates(material.cert_pem())?;
    let fullchain = material.chain_pem().ok_or(TlsError::MissingCertificate)?;
    let chain = certificates(fullchain)?;
    if leaf.first() != chain.first() {
        return Err(TlsError::InvalidChain);
    }
    if separate_chain {
        return Ok(material);
    }
    let Snapshot { key, chain, .. } = material.snapshot;
    validate_pem(chain.ok_or(TlsError::MissingCertificate)?, key, None)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsError {
    FileRead,
    NotRegularFile,
    FileTooLarge,
    FilesChanged,
    InvalidPem,
    MissingCertificate,
    MissingPrivateKey,
    MultiplePrivateKeys,
    InvalidCertificate,
    InvalidValidity,
    InvalidChain,
    InvalidKeyOrMismatch,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TLS material rejected: {self:?}")
    }
}

impl std::error::Error for TlsError {}

/// Read the leaf certificate expiration from a PEM file without building a
/// TLS configuration. Used by the read-only monitoring surface.
pub fn certificate_not_after(path: &Path) -> Result<std::time::SystemTime, TlsError> {
    let pem = read_file(path)?;
    let certificates = certificates(&pem)?;
    let certificate = certificates.first().ok_or(TlsError::MissingCertificate)?;
    let (_, certificate) = X509Certificate::from_der(certificate.as_ref())
        .map_err(|_| TlsError::InvalidCertificate)?;
    let timestamp = certificate.validity().not_after.timestamp();
    if timestamp < 0 {
        return Err(TlsError::InvalidValidity);
    }
    std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(timestamp as u64))
        .ok_or(TlsError::InvalidValidity)
}

/// Read a stable complete snapshot and validate it before publishing a TLS configuration.
///
/// This checks the supplied chain, without requiring a public root or fetching issuers.
/// It does not replace client hostname/trust/revocation verification.
pub fn load(files: &TlsFiles) -> Result<LoadedTls, TlsError> {
    Ok(load_pem(files)?.into_loaded())
}

fn validate_snapshot(snapshot: Snapshot) -> Result<ValidatedPem, TlsError> {
    if [
        Some(&snapshot.cert),
        Some(&snapshot.key),
        snapshot.chain.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|bytes| bytes.len() > MAX_PEM_FILE_BYTES)
    {
        return Err(TlsError::FileTooLarge);
    }
    let mut certificates = certificates(&snapshot.cert)?;
    if certificates.is_empty() {
        return Err(TlsError::MissingCertificate);
    }
    if let Some(chain) = &snapshot.chain {
        let extra = self::certificates(chain)?;
        if extra.is_empty() {
            return Err(TlsError::MissingCertificate);
        }
        for certificate in extra {
            if !certificates.contains(&certificate) {
                certificates.push(certificate);
            }
        }
    }
    validate_chain(&certificates, ASN1Time::now())?;
    let key = private_key(&snapshot.key)?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| TlsError::InvalidKeyOrMismatch)?
    .with_no_client_auth()
    .with_single_cert(certificates, key)
    .map_err(|_| TlsError::InvalidKeyOrMismatch)?;
    let loaded = LoadedTls {
        server_config: Arc::new(config),
        fingerprint: snapshot.fingerprint(),
    };
    Ok(ValidatedPem { snapshot, loaded })
}

// Intentionally no Debug implementation: these buffers contain private key material.
#[derive(PartialEq, Eq)]
struct Snapshot {
    cert: Vec<u8>,
    key: Vec<u8>,
    chain: Option<Vec<u8>>,
}

impl Snapshot {
    fn fingerprint(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"mailtron-tls-snapshot-v1");
        for bytes in [Some(&self.cert), Some(&self.key), self.chain.as_ref()] {
            match bytes {
                Some(bytes) => {
                    hash.update([1]);
                    hash.update((bytes.len() as u64).to_be_bytes());
                    hash.update(bytes);
                }
                None => hash.update([0]),
            }
        }
        hash.finalize().into()
    }
}

fn stable_snapshot(
    mut read: impl FnMut() -> Result<Snapshot, TlsError>,
) -> Result<Snapshot, TlsError> {
    let first = read()?;
    let second = read()?;
    if first != second {
        return Err(TlsError::FilesChanged);
    }
    Ok(second)
}

fn read_snapshot(files: &TlsFiles) -> Result<Snapshot, TlsError> {
    let cert = read_file(&files.cert_file)?;
    let key = if files.key_file == files.cert_file {
        cert.clone()
    } else {
        read_file(&files.key_file)?
    };
    let chain = files.chain_file.as_deref().map(read_file).transpose()?;
    Ok(Snapshot { cert, key, chain })
}

fn read_file(path: &Path) -> Result<Vec<u8>, TlsError> {
    read_file_before_open(path, || {})
}

fn read_file_before_open(path: &Path, before_open: impl FnOnce()) -> Result<Vec<u8>, TlsError> {
    // Reject directories and FIFOs before open (opening a FIFO could block).
    let before = fs::metadata(path).map_err(|_| TlsError::FileRead)?;
    if !before.is_file() {
        return Err(TlsError::NotRegularFile);
    }
    if before.len() > MAX_PEM_FILE_BYTES as u64 {
        return Err(TlsError::FileTooLarge);
    }
    before_open();
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A path may become a FIFO after the metadata check. Never wait for its writer.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| TlsError::FileRead)?;
    let opened = file.metadata().map_err(|_| TlsError::FileRead)?;
    if !opened.is_file() {
        return Err(TlsError::NotRegularFile);
    }
    if opened.len() > MAX_PEM_FILE_BYTES as u64 {
        return Err(TlsError::FileTooLarge);
    }
    let mut bytes = Vec::new();
    file.take((MAX_PEM_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| TlsError::FileRead)?;
    if bytes.len() > MAX_PEM_FILE_BYTES {
        return Err(TlsError::FileTooLarge);
    }
    Ok(bytes)
}

fn certificates(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let mut certificates = Vec::new();
    for item in rustls_pemfile::read_all(&mut Cursor::new(bytes)) {
        if let Item::X509Certificate(certificate) = item.map_err(|_| TlsError::InvalidPem)? {
            if !certificates.contains(&certificate) {
                certificates.push(certificate);
            }
            if certificates.len() > MAX_CERTIFICATES {
                return Err(TlsError::InvalidChain);
            }
        }
    }
    Ok(certificates)
}

fn private_key(bytes: &[u8]) -> Result<PrivateKeyDer<'static>, TlsError> {
    let mut key = None;
    for item in rustls_pemfile::read_all(&mut Cursor::new(bytes)) {
        let candidate = match item.map_err(|_| TlsError::InvalidPem)? {
            Item::Pkcs1Key(key) => Some(PrivateKeyDer::Pkcs1(key)),
            Item::Pkcs8Key(key) => Some(PrivateKeyDer::Pkcs8(key)),
            Item::Sec1Key(key) => Some(PrivateKeyDer::Sec1(key)),
            _ => None,
        };
        if let Some(candidate) = candidate
            && key.replace(candidate).is_some()
        {
            return Err(TlsError::MultiplePrivateKeys);
        }
    }
    key.ok_or(TlsError::MissingPrivateKey)
}

fn validate_chain(certificates: &[CertificateDer<'_>], now: ASN1Time) -> Result<(), TlsError> {
    if certificates.len() > MAX_CERTIFICATES {
        return Err(TlsError::InvalidChain);
    }
    let parsed = certificates
        .iter()
        .map(|der| {
            let (remaining, certificate) = X509Certificate::from_der(der.as_ref())
                .map_err(|_| TlsError::InvalidCertificate)?;
            if !remaining.is_empty()
                || certificate.signature_algorithm != certificate.tbs_certificate.signature
            {
                return Err(TlsError::InvalidCertificate);
            }
            if !certificate.validity().is_valid_at(now) {
                return Err(TlsError::InvalidValidity);
            }
            if certificate
                .extended_key_usage()
                .map_err(|_| TlsError::InvalidCertificate)?
                .is_some_and(|usage| !usage.value.any && !usage.value.server_auth)
            {
                return Err(TlsError::InvalidCertificate);
            }
            Ok(certificate)
        })
        .collect::<Result<Vec<_>, _>>()?;
    for (index, pair) in parsed.windows(2).enumerate() {
        let (child, issuer) = (&pair[0], &pair[1]);
        let constraints = issuer
            .basic_constraints()
            .map_err(|_| TlsError::InvalidChain)?
            .ok_or(TlsError::InvalidChain)?;
        if child.issuer() != issuer.subject() || !constraints.value.ca {
            return Err(TlsError::InvalidChain);
        }
        // RFC 5280 excludes the leaf and self-issued intermediates from pathLenConstraint.
        let intermediates = parsed[1..index + 1]
            .iter()
            .filter(|certificate| certificate.subject() != certificate.issuer())
            .count();
        if constraints
            .value
            .path_len_constraint
            .is_some_and(|limit| intermediates > limit as usize)
        {
            return Err(TlsError::InvalidChain);
        }
        if issuer
            .key_usage()
            .map_err(|_| TlsError::InvalidChain)?
            .is_some_and(|usage| !usage.value.key_cert_sign())
        {
            return Err(TlsError::InvalidChain);
        }
        child
            .verify_signature(Some(issuer.public_key()))
            .map_err(|_| TlsError::InvalidChain)?;
    }
    // Omitted roots are allowed. If supplied and self-issued, verify that final signature too.
    if let Some(last) = parsed.last()
        && last.issuer() == last.subject()
    {
        last.verify_signature(None)
            .map_err(|_| TlsError::InvalidChain)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(key: u8) -> Snapshot {
        Snapshot {
            cert: vec![1],
            key: vec![key],
            chain: Some(vec![3]),
        }
    }

    #[test]
    fn changing_complete_snapshot_is_never_published() {
        let mut reads = [Ok(snapshot(2)), Ok(snapshot(4))].into_iter();
        assert_eq!(
            stable_snapshot(|| reads.next().unwrap()).err(),
            Some(TlsError::FilesChanged)
        );
    }

    #[test]
    fn lost_second_read_never_falls_back_to_first_snapshot() {
        let mut reads = [Ok(snapshot(2)), Err(TlsError::FileRead)].into_iter();
        assert_eq!(
            stable_snapshot(|| reads.next().unwrap()).err(),
            Some(TlsError::FileRead)
        );
    }

    #[cfg(unix)]
    #[test]
    fn replacement_with_fifo_between_metadata_and_open_cannot_block() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("certificate.pem");
        fs::write(&path, "synthetic").unwrap();
        let worker_path = path.clone();
        let (created_tx, created_rx) = std::sync::mpsc::channel();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = read_file_before_open(&worker_path, || {
                fs::remove_file(&worker_path).unwrap();
                assert!(
                    std::process::Command::new("mkfifo")
                        .arg(&worker_path)
                        .status()
                        .unwrap()
                        .success()
                );
                created_tx.send(()).unwrap();
            });
            result_tx.send(result.err()).unwrap();
        });
        created_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let result = result_rx.recv_timeout(std::time::Duration::from_secs(2));
        if result.is_err() {
            // Release the old blocking implementation before reporting the RED failure.
            drop(fs::OpenOptions::new().write(true).open(&path).unwrap());
            let _ = result_rx.recv_timeout(std::time::Duration::from_secs(2));
        }
        worker.join().unwrap();
        assert_eq!(result.unwrap(), Some(TlsError::NotRegularFile));
    }

    #[test]
    fn certificate_validity_boundaries_are_inclusive() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_before = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        params.not_after = time::OffsetDateTime::from_unix_timestamp(1_700_000_100).unwrap();
        let certificate = params.self_signed(&key).unwrap();
        for (timestamp, valid) in [
            (1_699_999_999, false),
            (1_700_000_000, true),
            (1_700_000_100, true),
            (1_700_000_101, false),
        ] {
            assert_eq!(
                validate_chain(
                    &[certificate.der().clone()],
                    ASN1Time::from_timestamp(timestamp).unwrap()
                )
                .is_ok(),
                valid
            );
        }
    }

    #[test]
    fn certificate_not_after_reads_the_leaf() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_after = time::OffsetDateTime::from_unix_timestamp(1_700_000_100).unwrap();
        let certificate = params.self_signed(&key).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cert.pem");
        fs::write(&path, certificate.pem()).unwrap();
        assert_eq!(
            certificate_not_after(&path)
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            1_700_000_100
        );
    }
}
