use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rmail_config::TlsFiles;
use rmail_tls::{MAX_PEM_FILE_BYTES, TlsError, load, load_npm, load_pem, validate_pem};
use std::{fs, path::Path};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};

struct Fixture {
    directory: TempDir,
    cert: Vec<u8>,
    key: Vec<u8>,
    fullchain: Vec<u8>,
    root_params: CertificateParams,
    root_key: KeyPair,
}

fn params(name: &str) -> CertificateParams {
    let mut result = CertificateParams::new(vec![name.into()]).unwrap();
    result.distinguished_name.push(DnType::CommonName, name);
    result.not_before = OffsetDateTime::now_utc() - Duration::days(1);
    result.not_after = OffsetDateTime::now_utc() + Duration::days(30);
    result
}

fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let mut root_params = params("Synthetic NPM Root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.serial_number = Some(1.into());
    let root_key = KeyPair::generate().unwrap();
    let root = root_params.self_signed(&root_key).unwrap();
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = params("localhost")
        .signed_by(&key, &Issuer::from_params(&root_params, &root_key))
        .unwrap();
    let cert = leaf.pem().into_bytes();
    let key = key.serialize_pem().into_bytes();
    let fullchain = [cert.clone(), root.pem().into_bytes()].concat();
    fs::write(directory.path().join("cert.pem"), &cert).unwrap();
    fs::write(directory.path().join("privkey.pem"), &key).unwrap();
    fs::write(directory.path().join("fullchain.pem"), &fullchain).unwrap();
    Fixture {
        directory,
        cert,
        key,
        fullchain,
        root_params,
        root_key,
    }
}

fn paths(root: &Path) -> TlsFiles {
    TlsFiles {
        cert_file: root.join("cert.pem"),
        key_file: root.join("privkey.pem"),
        chain_file: Some(root.join("fullchain.pem")),
        policy: rmail_config::TlsPolicy::default(),
    }
}

#[test]
fn owned_snapshot_survives_source_replacement_and_writes_exact_validated_bytes() {
    let fixture = fixture();
    let source = paths(fixture.directory.path());
    let material = load_pem(&source).unwrap();
    let expected_fingerprint = material.fingerprint();
    fs::write(&source.cert_file, b"invalid replacement").unwrap();
    fs::remove_file(&source.key_file).unwrap();
    assert_eq!(material.cert_pem(), fixture.cert);
    assert_eq!(material.key_pem(), fixture.key);
    assert_eq!(material.chain_pem(), Some(fixture.fullchain.as_slice()));
    let destination = tempfile::tempdir().unwrap();
    let target = paths(destination.path());
    fs::write(&target.cert_file, material.cert_pem()).unwrap();
    fs::write(&target.key_file, material.key_pem()).unwrap();
    fs::write(
        target.chain_file.as_ref().unwrap(),
        material.chain_pem().unwrap(),
    )
    .unwrap();
    assert_eq!(load(&target).unwrap().fingerprint, expected_fingerprint);
    assert_eq!(material.into_loaded().fingerprint, expected_fingerprint);
}

#[test]
fn validates_owned_buffers_and_preserves_existing_load_fingerprint() {
    let fixture = fixture();
    let material = validate_pem(
        fixture.cert.clone(),
        fixture.key.clone(),
        Some(fixture.fullchain.clone()),
    )
    .unwrap();
    assert_eq!(
        material.fingerprint(),
        load(&paths(fixture.directory.path())).unwrap().fingerprint
    );
    assert_eq!(material.cert_pem(), fixture.cert);
    assert_eq!(material.key_pem(), fixture.key);
    assert_eq!(material.chain_pem(), Some(fixture.fullchain.as_slice()));
}

#[test]
fn npm_layout_keeps_the_full_chain_with_and_without_separate_target() {
    let fixture = fixture();
    let separate = load_npm(fixture.directory.path(), true).unwrap();
    assert_eq!(separate.cert_pem(), fixture.cert);
    assert_eq!(separate.chain_pem(), Some(fixture.fullchain.as_slice()));
    let combined = load_npm(fixture.directory.path(), false).unwrap();
    assert_eq!(combined.cert_pem(), fixture.fullchain);
    assert_eq!(combined.key_pem(), fixture.key);
    assert!(combined.chain_pem().is_none());
    let target = validate_pem(fixture.fullchain.clone(), fixture.key.clone(), None).unwrap();
    assert_eq!(combined.fingerprint(), target.fingerprint());
    assert_ne!(separate.fingerprint(), combined.fingerprint());
    assert_eq!(
        fs::read(fixture.directory.path().join("cert.pem")).unwrap(),
        fixture.cert
    );
    assert_eq!(
        fs::read(fixture.directory.path().join("privkey.pem")).unwrap(),
        fixture.key
    );
    assert_eq!(
        fs::read(fixture.directory.path().join("fullchain.pem")).unwrap(),
        fixture.fullchain
    );
}

#[test]
fn npm_layout_applies_the_configured_tls_policy() {
    let fixture = fixture();
    // An invalid allowlist must be rejected, proving the policy reaches validation.
    let policy = rmail_config::TlsPolicy {
        min_version: rmail_config::TlsMinVersion::Tls13,
        cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()],
    };
    for separate in [true, false] {
        assert_eq!(
            rmail_tls::load_npm_with_policy(fixture.directory.path(), separate, &policy).err(),
            Some(TlsError::InvalidPolicy)
        );
    }
}

#[test]
fn npm_requires_all_three_source_files_even_without_chain_target() {
    let fixture = fixture();
    fs::remove_file(fixture.directory.path().join("fullchain.pem")).unwrap();
    assert_eq!(
        load_npm(fixture.directory.path(), false).err(),
        Some(TlsError::FileRead)
    );
}

#[test]
fn npm_rejects_valid_fullchain_whose_first_certificate_is_not_cert_leaf() {
    let fixture = fixture();
    let only_root = fixture
        .root_params
        .self_signed(&fixture.root_key)
        .unwrap()
        .pem();
    fs::write(fixture.directory.path().join("fullchain.pem"), only_root).unwrap();
    for separate in [false, true] {
        assert_eq!(
            load_npm(fixture.directory.path(), separate).err(),
            Some(TlsError::InvalidChain)
        );
    }
}

#[test]
fn npm_rejects_malformed_and_unrelated_fullchain() {
    let fixture = fixture();
    let chain_path = fixture.directory.path().join("fullchain.pem");
    fs::write(&chain_path, b"-----BEGIN CERTIFICATE-----\nYWJj\n").unwrap();
    assert_eq!(
        load_npm(fixture.directory.path(), false).err(),
        Some(TlsError::InvalidPem)
    );
    let other = self::fixture();
    fs::write(&chain_path, other.fullchain).unwrap();
    assert_eq!(
        load_npm(fixture.directory.path(), false).err(),
        Some(TlsError::InvalidChain)
    );
}

#[test]
fn npm_validates_source_cert_even_if_the_destination_uses_fullchain() {
    let fixture = fixture();
    fs::write(fixture.directory.path().join("cert.pem"), b"invalid").unwrap();
    assert_eq!(
        load_npm(fixture.directory.path(), false).err(),
        Some(TlsError::MissingCertificate)
    );
}

#[test]
fn chain_only_renewal_and_private_key_encoding_change_are_retained() {
    use p256::pkcs8::DecodePrivateKey;
    let mut fixture = fixture();
    let before = load_npm(fixture.directory.path(), false)
        .unwrap()
        .fingerprint();
    fixture.root_params.serial_number = Some(2.into());
    let renewed = fixture
        .root_params
        .self_signed(&fixture.root_key)
        .unwrap()
        .pem();
    let chain = [fixture.cert.clone(), renewed.into_bytes()].concat();
    fs::write(fixture.directory.path().join("fullchain.pem"), &chain).unwrap();
    let after_chain = load_npm(fixture.directory.path(), false).unwrap();
    assert_eq!(after_chain.cert_pem(), chain);
    assert_ne!(after_chain.fingerprint(), before);
    let key = p256::SecretKey::from_pkcs8_pem(std::str::from_utf8(&fixture.key).unwrap()).unwrap();
    let sec1 = key.to_sec1_pem(p256::pkcs8::LineEnding::LF).unwrap();
    fs::write(
        fixture.directory.path().join("privkey.pem"),
        sec1.as_bytes(),
    )
    .unwrap();
    let after_key = load_npm(fixture.directory.path(), false).unwrap();
    assert_eq!(after_key.key_pem(), sec1.as_bytes());
    assert_ne!(after_key.fingerprint(), after_chain.fingerprint());
}

#[test]
fn direct_validation_rejects_oversize_and_mismatched_keys_with_fixed_errors() {
    let fixture = fixture();
    assert_eq!(
        validate_pem(
            vec![b'x'; MAX_PEM_FILE_BYTES + 1],
            fixture.key.clone(),
            None
        )
        .err(),
        Some(TlsError::FileTooLarge)
    );
    let other_key = KeyPair::generate().unwrap().serialize_pem().into_bytes();
    let error = validate_pem(fixture.cert, other_key, Some(fixture.fullchain))
        .err()
        .unwrap();
    assert_eq!(error, TlsError::InvalidKeyOrMismatch);
    assert_eq!(
        format!("{error}"),
        "TLS material rejected: InvalidKeyOrMismatch"
    );
}

#[cfg(unix)]
#[test]
fn npm_directory_symlink_rotation_keeps_existing_owned_snapshot() {
    use std::os::unix::fs::symlink;
    let first = fixture();
    let second = fixture();
    let links = tempfile::tempdir().unwrap();
    let current = links.path().join("current");
    let next = links.path().join("next");
    symlink(first.directory.path(), &current).unwrap();
    let old = load_npm(&current, false).unwrap();
    symlink(second.directory.path(), &next).unwrap();
    fs::rename(&next, &current).unwrap();
    let new = load_npm(&current, false).unwrap();
    assert_eq!(old.cert_pem(), first.fullchain);
    assert_eq!(new.cert_pem(), second.fullchain);
    assert_ne!(old.fingerprint(), new.fingerprint());
}
