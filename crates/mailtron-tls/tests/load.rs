use mailtron_config::TlsFiles;
use mailtron_tls::{MAX_PEM_FILE_BYTES, TlsError, load};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use std::fs;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};

struct Fixture {
    _directory: TempDir,
    files: TlsFiles,
    leaf: String,
    key: String,
    root: String,
}

fn params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(vec![name.into()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.not_before = OffsetDateTime::now_utc() - Duration::days(1);
    params.not_after = OffsetDateTime::now_utc() + Duration::days(30);
    params
}

fn fixture_with_validity(before: OffsetDateTime, after: OffsetDateTime) -> Fixture {
    let mut root_params = params("Test Root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut leaf_params = params("localhost");
    leaf_params.not_before = before;
    leaf_params.not_after = after;
    fixture_from_params(root_params, leaf_params)
}

fn fixture_from_params(root_params: CertificateParams, leaf_params: CertificateParams) -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let root_key = KeyPair::generate().unwrap();
    let root = root_params.self_signed(&root_key).unwrap().pem();
    let issuer = Issuer::from_params(&root_params, &root_key);
    let key = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&key, &issuer).unwrap().pem();
    let key = key.serialize_pem();
    let files = TlsFiles {
        cert_file: directory.path().join("cert.pem"),
        key_file: directory.path().join("key.pem"),
        chain_file: Some(directory.path().join("chain.pem")),
    };
    fs::write(&files.cert_file, &leaf).unwrap();
    fs::write(&files.key_file, &key).unwrap();
    fs::write(files.chain_file.as_ref().unwrap(), &root).unwrap();
    Fixture {
        _directory: directory,
        files,
        leaf,
        key,
        root,
    }
}

fn fixture() -> Fixture {
    fixture_with_validity(
        OffsetDateTime::now_utc() - Duration::days(1),
        OffsetDateTime::now_utc() + Duration::days(10),
    )
}

fn error(fixture: &Fixture) -> TlsError {
    load(&fixture.files)
        .err()
        .expect("invalid TLS files accepted")
}

#[test]
fn loads_separate_files_and_shared_bundle_without_public_root_trust() {
    let mut fixture = fixture();
    let loaded = load(&fixture.files).unwrap();
    assert_ne!(loaded.fingerprint, [0; 32]);
    fixture.files.chain_file = None;
    fixture.files.key_file = fixture.files.cert_file.clone();
    fs::write(
        &fixture.files.cert_file,
        format!("{}{}{}", fixture.leaf, fixture.root, fixture.key),
    )
    .unwrap();
    assert!(load(&fixture.files).is_ok());
}

#[test]
fn duplicate_leaf_in_fullchain_is_deduplicated() {
    let fixture = fixture();
    fs::write(
        fixture.files.chain_file.as_ref().unwrap(),
        format!("{}{}", fixture.leaf, fixture.root),
    )
    .unwrap();
    assert!(load(&fixture.files).is_ok());
}

#[test]
fn rejects_unrelated_private_key_without_disclosing_material() {
    let fixture = fixture();
    fs::write(
        &fixture.files.key_file,
        KeyPair::generate().unwrap().serialize_pem(),
    )
    .unwrap();
    let error = error(&fixture);
    assert_eq!(error, TlsError::InvalidKeyOrMismatch);
    assert!(!format!("{error} {error:?}").contains("PRIVATE KEY"));
    assert!(!format!("{error} {error:?}").contains(&fixture.key));
}

#[test]
fn rejects_missing_nonregular_oversized_and_partial_files() {
    let fixture = fixture();
    fs::remove_file(&fixture.files.key_file).unwrap();
    assert_eq!(error(&fixture), TlsError::FileRead);
    fs::create_dir(&fixture.files.key_file).unwrap();
    assert_eq!(error(&fixture), TlsError::NotRegularFile);
    fs::remove_dir(&fixture.files.key_file).unwrap();
    fs::write(&fixture.files.key_file, vec![b'x'; MAX_PEM_FILE_BYTES + 1]).unwrap();
    assert_eq!(error(&fixture), TlsError::FileTooLarge);
    fs::write(
        &fixture.files.key_file,
        b"-----BEGIN PRIVATE KEY-----\nYWJj\n",
    )
    .unwrap();
    assert_eq!(error(&fixture), TlsError::InvalidPem);
}

#[test]
fn rejects_expired_and_not_yet_valid_leaf_certificates() {
    let now = OffsetDateTime::now_utc();
    for (before, after) in [
        (now - Duration::days(3), now - Duration::days(1)),
        (now + Duration::days(1), now + Duration::days(3)),
    ] {
        assert_eq!(
            error(&fixture_with_validity(before, after)),
            TlsError::InvalidValidity
        );
    }
}

#[test]
fn rejects_expired_issuer_and_non_ca_signer() {
    let mut root = params("Test Root");
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root.not_before = OffsetDateTime::now_utc() - Duration::days(30);
    root.not_after = OffsetDateTime::now_utc() - Duration::days(2);
    assert_eq!(
        error(&fixture_from_params(root, params("localhost"))),
        TlsError::InvalidValidity
    );
    let root = params("Test Root");
    assert_eq!(
        error(&fixture_from_params(root, params("localhost"))),
        TlsError::InvalidChain
    );
}

#[test]
fn rejects_unrelated_or_reversed_chain_and_invalid_signatures() {
    let fixture = fixture();
    let another = fixture_with_validity(
        OffsetDateTime::now_utc() - Duration::days(1),
        OffsetDateTime::now_utc() + Duration::days(10),
    );
    fs::write(fixture.files.chain_file.as_ref().unwrap(), &another.root).unwrap();
    assert_eq!(error(&fixture), TlsError::InvalidChain);
    fs::write(&fixture.files.cert_file, &fixture.root).unwrap();
    fs::write(fixture.files.chain_file.as_ref().unwrap(), &fixture.leaf).unwrap();
    assert_eq!(error(&fixture), TlsError::InvalidChain);
}

#[test]
fn detects_key_only_and_chain_only_content_changes() {
    let fixture = fixture();
    let before = load(&fixture.files).unwrap().fingerprint;
    fs::write(&fixture.files.key_file, format!("{}\n", fixture.key)).unwrap();
    let after_key = load(&fixture.files).unwrap().fingerprint;
    assert_ne!(before, after_key);
    fs::write(
        fixture.files.chain_file.as_ref().unwrap(),
        format!("{}\n", fixture.root),
    )
    .unwrap();
    let after_chain = load(&fixture.files).unwrap().fingerprint;
    assert_ne!(after_key, after_chain);
}

#[test]
fn rejects_missing_certificates_keys_and_multiple_private_keys() {
    let fixture = fixture();
    fs::write(&fixture.files.cert_file, "").unwrap();
    assert_eq!(error(&fixture), TlsError::MissingCertificate);
    fs::write(&fixture.files.cert_file, &fixture.leaf).unwrap();
    fs::write(&fixture.files.key_file, &fixture.leaf).unwrap();
    assert_eq!(error(&fixture), TlsError::MissingPrivateKey);
    fs::write(
        &fixture.files.key_file,
        format!("{}{}", fixture.key, fixture.key),
    )
    .unwrap();
    assert_eq!(error(&fixture), TlsError::MultiplePrivateKeys);
}

#[test]
fn supports_sec1_ec_private_keys() {
    use p256::pkcs8::DecodePrivateKey;
    let fixture = fixture();
    let key = p256::SecretKey::from_pkcs8_pem(&fixture.key).unwrap();
    fs::write(
        &fixture.files.key_file,
        key.to_sec1_pem(p256::pkcs8::LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    assert!(load(&fixture.files).is_ok());
}

#[test]
fn supports_pkcs1_rsa_private_keys() {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;
    let mut fixture = fixture();
    let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    // rcgen's ring backend imports PKCS8; the loader receives the PKCS1 export below.
    let der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        key.to_pkcs8_der().unwrap().as_bytes().to_vec().into(),
    );
    let signer = KeyPair::from_der_and_sign_algo(&der, &rcgen::PKCS_RSA_SHA256).unwrap();
    let certificate = params("localhost").self_signed(&signer).unwrap();
    fixture.files.chain_file = None;
    fs::write(&fixture.files.cert_file, certificate.pem()).unwrap();
    fs::write(
        &fixture.files.key_file,
        key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    assert!(load(&fixture.files).is_ok());
}

#[test]
fn renewed_issuer_changes_fingerprint_without_changing_leaf_or_key() {
    let fixture = fixture();
    let issuer_key = KeyPair::generate().unwrap();
    let mut issuer_params = params("Test Root");
    issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    issuer_params.serial_number = Some(1.into());
    let original = issuer_params.self_signed(&issuer_key).unwrap();
    let key = KeyPair::from_pem(&fixture.key).unwrap();
    let certificate = params("localhost")
        .signed_by(&key, &Issuer::from_params(&issuer_params, &issuer_key))
        .unwrap();
    fs::write(&fixture.files.cert_file, certificate.pem()).unwrap();
    fs::write(fixture.files.chain_file.as_ref().unwrap(), original.pem()).unwrap();
    let before = load(&fixture.files).unwrap().fingerprint;
    issuer_params.serial_number = Some(2.into());
    let renewed = issuer_params.self_signed(&issuer_key).unwrap();
    fs::write(fixture.files.chain_file.as_ref().unwrap(), renewed.pem()).unwrap();
    assert_ne!(before, load(&fixture.files).unwrap().fingerprint);
}

#[test]
fn malformed_der_certificate_and_empty_configured_chain_are_rejected() {
    let fixture = fixture();
    fs::write(
        &fixture.files.cert_file,
        "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    assert_eq!(error(&fixture), TlsError::InvalidCertificate);
    fs::write(&fixture.files.cert_file, &fixture.leaf).unwrap();
    fs::write(fixture.files.chain_file.as_ref().unwrap(), "").unwrap();
    assert_eq!(error(&fixture), TlsError::MissingCertificate);
}

#[test]
fn client_auth_only_certificate_is_rejected_for_a_server() {
    let mut root = params("Test Root");
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut leaf = params("localhost");
    leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    assert!(load(&fixture_from_params(root.clone(), leaf.clone()).files).is_ok());
    leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    assert_eq!(
        error(&fixture_from_params(root, leaf)),
        TlsError::InvalidCertificate
    );
}

#[test]
fn issuer_path_length_limits_are_enforced() {
    let fixture = fixture();
    let root_key = KeyPair::generate().unwrap();
    let mut root_params = params("Test Root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    let intermediate_key = KeyPair::generate().unwrap();
    let mut intermediate_params = params("Test Intermediate");
    intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let intermediate = intermediate_params
        .signed_by(
            &intermediate_key,
            &Issuer::from_params(&root_params, &root_key),
        )
        .unwrap();
    let leaf_key = KeyPair::from_pem(&fixture.key).unwrap();
    let leaf = params("localhost")
        .signed_by(
            &leaf_key,
            &Issuer::from_params(&intermediate_params, &intermediate_key),
        )
        .unwrap();
    fs::write(&fixture.files.cert_file, leaf.pem()).unwrap();
    let root = root_params.self_signed(&root_key).unwrap();
    fs::write(
        fixture.files.chain_file.as_ref().unwrap(),
        format!("{}{}", intermediate.pem(), root.pem()),
    )
    .unwrap();
    assert!(load(&fixture.files).is_ok());
    root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let constrained = root_params.self_signed(&root_key).unwrap();
    fs::write(
        fixture.files.chain_file.as_ref().unwrap(),
        format!("{}{}", intermediate.pem(), constrained.pem()),
    )
    .unwrap();
    assert_eq!(error(&fixture), TlsError::InvalidChain);
}

#[cfg(unix)]
#[test]
fn fifo_is_rejected_without_waiting_for_a_writer() {
    let fixture = fixture();
    fs::remove_file(&fixture.files.key_file).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fixture.files.key_file)
            .status()
            .unwrap()
            .success()
    );
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        sender.send(error(&fixture)).unwrap();
    });
    assert_eq!(
        receiver
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap(),
        TlsError::NotRegularFile
    );
}
