//! Validated TLS material loaded from operator-owned files, without network access.

pub mod npm;

use rmail_config::{TlsFiles, TlsMinVersion, TlsPolicy};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use std::{fmt, fs, io::Read, path::Path, sync::Arc};
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

pub const MAX_PEM_FILE_BYTES: usize = 1024 * 1024;
const MAX_CERTIFICATES: usize = 32;

mod cms;
pub use cms::{cms_sign, cms_sign_der, cms_signed_content};

pub struct LoadedTls {
    pub server_config: Arc<rustls::ServerConfig>,
    pub fingerprint: [u8; 32],
    /// The leaf certificate's expiry, for health of the served certificate.
    pub not_after: std::time::SystemTime,
}

/// Owned, immutable, validated PEM bytes. Intentionally does not implement Debug.
///
/// ```compile_fail
/// fn requires_debug<T: std::fmt::Debug>() {}
/// requires_debug::<rmail_tls::ValidatedPem>();
/// ```
pub struct ValidatedPem {
    snapshot: Snapshot,
    loaded: LoadedTls,
    /// Only ever true from [`load_allow_expired`].
    outside_validity: bool,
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
    validate_snapshot(
        stable_snapshot(|| read_snapshot(files))?,
        &files.policy,
        true,
    )
}

/// Like [`load`], but a certificate outside its validity period (expired or
/// not yet valid) is accepted; the flag says so. Every other check stays:
/// unreadable files, PEM and certificate parsing, the chain and the key match.
/// Startup uses it so an expired certificate degrades service instead of
/// stopping it; reloads stay strict so they never replace a valid certificate.
pub fn load_allow_expired(files: &TlsFiles) -> Result<(LoadedTls, bool), TlsError> {
    let material = validate_snapshot(
        stable_snapshot(|| read_snapshot(files))?,
        &files.policy,
        false,
    )?;
    let outside = material.outside_validity;
    Ok((material.into_loaded(), outside))
}

/// Validate owned bytes without reading or writing any files.
///
/// Fingerprints describe this exact byte layout, including PEM formatting.
pub fn validate_pem(
    cert: Vec<u8>,
    key: Vec<u8>,
    chain: Option<Vec<u8>>,
) -> Result<ValidatedPem, TlsError> {
    validate_pem_with_policy(cert, key, chain, &TlsPolicy::default())
}

/// Validate owned bytes under an explicit TLS policy.
pub fn validate_pem_with_policy(
    cert: Vec<u8>,
    key: Vec<u8>,
    chain: Option<Vec<u8>>,
    policy: &TlsPolicy,
) -> Result<ValidatedPem, TlsError> {
    validate_snapshot(Snapshot { cert, key, chain }, policy, true)
}

/// Read NPM's three-file source set without modifying it.
///
/// All three files are required and included in both snapshot reads. Without a
/// separate chain destination, the certificate bytes contain the full chain.
/// The returned fingerprint describes the destination layout, not the source layout.
pub fn load_npm(source_dir: &Path, separate_chain: bool) -> Result<ValidatedPem, TlsError> {
    load_npm_with_policy(source_dir, separate_chain, &TlsPolicy::default())
}

/// Like [`load_npm`], but the returned server configuration honors `policy`.
pub fn load_npm_with_policy(
    source_dir: &Path,
    separate_chain: bool,
    policy: &TlsPolicy,
) -> Result<ValidatedPem, TlsError> {
    let material = load_pem(&TlsFiles {
        cert_file: source_dir.join("cert.pem"),
        key_file: source_dir.join("privkey.pem"),
        chain_file: Some(source_dir.join("fullchain.pem")),
        policy: policy.clone(),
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
    validate_pem_with_policy(
        chain.ok_or(TlsError::MissingCertificate)?,
        key,
        None,
        policy,
    )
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
    InvalidPolicy,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TLS material rejected: {self:?}")
    }
}

impl std::error::Error for TlsError {}

/// Run `read` on the leaf certificate of a PEM file.
fn with_leaf<T>(
    path: &Path,
    read: impl FnOnce(&X509Certificate) -> Result<T, TlsError>,
) -> Result<T, TlsError> {
    let pem = read_file(path)?;
    let certificates = certificates(&pem)?;
    let certificate = certificates.first().ok_or(TlsError::MissingCertificate)?;
    let (_, certificate) = X509Certificate::from_der(certificate.as_ref())
        .map_err(|_| TlsError::InvalidCertificate)?;
    read(&certificate)
}

fn leaf_not_after(certificate: &X509Certificate) -> Result<std::time::SystemTime, TlsError> {
    let timestamp = certificate.validity().not_after.timestamp();
    if timestamp < 0 {
        return Err(TlsError::InvalidValidity);
    }
    std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(timestamp as u64))
        .ok_or(TlsError::InvalidValidity)
}

/// Read the leaf certificate expiration from a PEM file without building a
/// TLS configuration. Used by the read-only monitoring surface.
pub fn certificate_not_after(path: &Path) -> Result<std::time::SystemTime, TlsError> {
    with_leaf(path, leaf_not_after)
}

/// Expiration and DNS names from one read of the leaf certificate, so both
/// describe the same file version.
pub fn certificate_not_after_and_names(
    path: &Path,
) -> Result<(std::time::SystemTime, Vec<String>), TlsError> {
    with_leaf(path, |certificate| {
        Ok((leaf_not_after(certificate)?, leaf_dns_names(certificate)?))
    })
}

/// Read the leaf certificate's DNS subject alternative names (lowercase).
/// Used by ACME renewal to detect a domain-list change.
pub fn certificate_dns_names(path: &Path) -> Result<Vec<String>, TlsError> {
    with_leaf(path, leaf_dns_names)
}

fn leaf_dns_names(certificate: &X509Certificate) -> Result<Vec<String>, TlsError> {
    let names = certificate
        .subject_alternative_name()
        .map_err(|_| TlsError::InvalidCertificate)?
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    x509_parser::extensions::GeneralName::DNSName(dns) => {
                        Some(dns.to_ascii_lowercase())
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(names)
}

/// Read the leaf certificate's issuer distinguished name, for the admin
/// certificates page.
pub fn certificate_issuer(path: &Path) -> Result<String, TlsError> {
    let pem = read_file(path)?;
    let certificates = certificates(&pem)?;
    let certificate = certificates.first().ok_or(TlsError::MissingCertificate)?;
    let (_, certificate) = X509Certificate::from_der(certificate.as_ref())
        .map_err(|_| TlsError::InvalidCertificate)?;
    Ok(certificate.issuer().to_string())
}

/// Read a stable complete snapshot and validate it before publishing a TLS configuration.
///
/// This checks the supplied chain, without requiring a public root or fetching issuers.
/// It does not replace client hostname/trust/revocation verification.
pub fn load(files: &TlsFiles) -> Result<LoadedTls, TlsError> {
    Ok(load_pem(files)?.into_loaded())
}

fn validate_snapshot(
    snapshot: Snapshot,
    policy: &TlsPolicy,
    enforce_validity: bool,
) -> Result<ValidatedPem, TlsError> {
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
    let outside_validity = validate_chain(&certificates, ASN1Time::now(), enforce_validity)?;
    // validate_chain parsed every certificate, so the leaf parses here too.
    let not_after = X509Certificate::from_der(certificates[0].as_ref())
        .map_err(|_| TlsError::InvalidCertificate)
        .and_then(|(_, leaf)| leaf_not_after(&leaf))?;
    let key = private_key(&snapshot.key)?;
    let provider = provider_for(policy)?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions_for(policy))
        .map_err(|_| TlsError::InvalidPolicy)?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(|_| TlsError::InvalidKeyOrMismatch)?;
    let loaded = LoadedTls {
        server_config: Arc::new(config),
        fingerprint: snapshot.fingerprint(),
        not_after,
    };
    Ok(ValidatedPem {
        snapshot,
        loaded,
        outside_validity,
    })
}

const TLS12_AND_TLS13: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS12, &rustls::version::TLS13];
const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

fn versions_for(policy: &TlsPolicy) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match policy.min_version {
        TlsMinVersion::Tls12 => TLS12_AND_TLS13,
        TlsMinVersion::Tls13 => TLS13_ONLY,
    }
}

/// The crypto provider every TLS client and server of rmail uses.
/// aws-lc-rs offers the hybrid post-quantum key exchange X25519MLKEM768 first.
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Build the exact provider requested by the policy. An empty allowlist keeps
/// the aws-lc-rs provider's safe defaults; a non-empty allowlist must resolve to at
/// least one enabled suite, and every requested suite must be present. Unknown
/// or duplicated names and suites disabled by the minimum version fail closed.
fn provider_for(policy: &TlsPolicy) -> Result<rustls::crypto::CryptoProvider, TlsError> {
    let mut provider = crypto_provider();
    if policy.cipher_suites.is_empty() {
        return Ok(provider);
    }
    let mut selected = Vec::with_capacity(policy.cipher_suites.len());
    for name in &policy.cipher_suites {
        let suite = cipher_suite(name).ok_or(TlsError::InvalidPolicy)?;
        let supported = provider
            .cipher_suites
            .iter()
            .find(|candidate| candidate.suite() == suite)
            .copied()
            .ok_or(TlsError::InvalidPolicy)?;
        if policy.min_version == TlsMinVersion::Tls13
            && !std::ptr::eq(supported.version(), &rustls::version::TLS13)
        {
            return Err(TlsError::InvalidPolicy);
        }
        if selected
            .iter()
            .any(|candidate: &rustls::SupportedCipherSuite| candidate.suite() == suite)
        {
            return Err(TlsError::InvalidPolicy);
        }
        selected.push(supported);
    }
    if selected.is_empty() {
        return Err(TlsError::InvalidPolicy);
    }
    provider.cipher_suites = selected;
    Ok(provider)
}

/// Stable IANA names for the AEAD suites shipped by the aws-lc-rs provider.
fn cipher_suite(name: &str) -> Option<rustls::CipherSuite> {
    Some(match name {
        "TLS_AES_128_GCM_SHA256" => rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        "TLS_AES_256_GCM_SHA384" => rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        "TLS_CHACHA20_POLY1305_SHA256" => rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        }
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => {
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => {
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        }
        _ => return None,
    })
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
        hash.update(b"rmail-tls-snapshot-v1");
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
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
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

fn parse_pem_sections(bytes: &[u8]) -> Result<Vec<pem::Pem>, TlsError> {
    let begin_count = bytes.windows(11).filter(|w| *w == b"-----BEGIN ").count();
    let end_count = bytes.windows(9).filter(|w| *w == b"-----END ").count();
    if begin_count != end_count {
        return Err(TlsError::InvalidPem);
    }
    let sections = pem::parse_many(bytes).map_err(|_| TlsError::InvalidPem)?;
    if begin_count > 0 && sections.len() != begin_count {
        return Err(TlsError::InvalidPem);
    }
    Ok(sections)
}

fn certificates(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let mut certificates = Vec::new();
    let sections = parse_pem_sections(bytes)?;
    for item in sections {
        if item.tag() == "CERTIFICATE" {
            let certificate = CertificateDer::from(item.into_contents());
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
    let sections = parse_pem_sections(bytes)?;
    for item in sections {
        let candidate = match item.tag() {
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(item.into_contents().into())),
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(item.into_contents().into())),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(item.into_contents().into())),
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

/// Check the chain; with `enforce_validity` false a certificate outside its
/// validity period is reported (`Ok(true)`) instead of rejected.
fn validate_chain(
    certificates: &[CertificateDer<'_>],
    now: ASN1Time,
    enforce_validity: bool,
) -> Result<bool, TlsError> {
    if certificates.len() > MAX_CERTIFICATES {
        return Err(TlsError::InvalidChain);
    }
    let mut outside_validity = false;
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
                if enforce_validity {
                    return Err(TlsError::InvalidValidity);
                }
                outside_validity = true;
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
    Ok(outside_validity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_prefers_post_quantum_key_exchange() {
        let provider = crypto_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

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

    // Linux: rustix has no mknodat on Apple targets, and rmail ships for Linux.
    #[cfg(target_os = "linux")]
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
                // A system call, not a mkfifo process: a forked child holds copies
                // of the other tests' descriptors (and their flock locks) until exec.
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    &worker_path,
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::from_raw_mode(0o600),
                    0,
                )
                .unwrap();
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
                    ASN1Time::from_timestamp(timestamp).unwrap(),
                    true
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
        assert_eq!(certificate_dns_names(&path).unwrap(), vec!["localhost"]);
        assert!(certificate_issuer(&path).unwrap().contains("CN=rcgen"));
    }
}
