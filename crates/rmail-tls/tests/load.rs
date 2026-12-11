use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rmail_config::TlsFiles;
use rmail_tls::{MAX_PEM_FILE_BYTES, TlsError, load};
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
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = leaf_params.signed_by(&key, &issuer).unwrap().pem();
    let key = key.serialize_pem();
    let files = TlsFiles {
        cert_file: directory.path().join("cert.pem"),
        key_file: directory.path().join("key.pem"),
        chain_file: Some(directory.path().join("chain.pem")),

        policy: rmail_config::TlsPolicy::default(),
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
    let mut fixture = fixture();
    const CERT: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDCTCCAfGgAwIBAgIUT0JE1PqGQfuzBz+3v7S98/W8pcgwDQYJKoZIhvcNAQEL\n\
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTEwOTE1MTcwNVoXDTM2MTEw\n\
NjE1MTcwNVowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF\n\
AAOCAQ8AMIIBCgKCAQEAoZF0RuFrWOBIv/omE5Mk69JecnyxZonOSXw9CRsuLxyA\n\
CiIrQ2nD6jkvIGJjp/P801rqh82nqigXsUycSWOD8PoOAJ3lIHUzdqFohaFsLZ2h\n\
GAG8/xLfBTWBZttqXwmO9uAdl7bcsf8d9ih5cOVk5illGZx0EWF6W/aXJKLXX0eF\n\
DEMW9R/iACd1AO23LcBsrF6k7S4xA6rdB6YIElozi0GIFU/aJZgLFvn7I0TYSO/S\n\
U+YUiKZsCl7Fs5z3bo5zTN9u3NtJRCO6cvkLG7yHCfHavOENjyamwXLMRi0M3v+o\n\
PpOkeIaSp/ZDQfiMMOyxPgUnG9XByY3kXD6shFLdHQIDAQABo1MwUTAdBgNVHQ4E\n\
FgQUFIwnXJpTepK6Zg1j8pJy0syAZRcwHwYDVR0jBBgwFoAUFIwnXJpTepK6Zg1j\n\
8pJy0syAZRcwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAHKSq\n\
XxfD48NmT30QOQxetH7IAXeX70rF8TXcUxuffVWp2I0dM7QrzoXOXGSTdWKoBxf+\n\
hNBe64jhYOljKzjHq14c3LM61voXvvu1n4IaqNXsoS0ORWiGeHUWpRaGc+5pQjZg\n\
pGO/sge2SvD3shh3uz+3AfVQJ5evjihQqlO/JG3cQvlaJkRos3N8DYdpqD8L4qPa\n\
2utPUVepblzsIJp9bMvFtFxvEyi0ugHRWiAMXspyHuzT75KDfePWEp1JtVUEn7Hw\n\
DktaoThs5aQqD8I8vsG9G4YaaK055vCl1+9NIMzcZz0vqadZ46Puri9DcKzjESXb\n\
H2S2XQ9ck90SRRFgpQ==\n\
-----END CERTIFICATE-----\n";

    const KEY: &str = "\
-----BEGIN RSA PRIVATE KEY-----\n\
MIIEpAIBAAKCAQEAoZF0RuFrWOBIv/omE5Mk69JecnyxZonOSXw9CRsuLxyACiIr\n\
Q2nD6jkvIGJjp/P801rqh82nqigXsUycSWOD8PoOAJ3lIHUzdqFohaFsLZ2hGAG8\n\
/xLfBTWBZttqXwmO9uAdl7bcsf8d9ih5cOVk5illGZx0EWF6W/aXJKLXX0eFDEMW\n\
9R/iACd1AO23LcBsrF6k7S4xA6rdB6YIElozi0GIFU/aJZgLFvn7I0TYSO/SU+YU\n\
iKZsCl7Fs5z3bo5zTN9u3NtJRCO6cvkLG7yHCfHavOENjyamwXLMRi0M3v+oPpOk\n\
eIaSp/ZDQfiMMOyxPgUnG9XByY3kXD6shFLdHQIDAQABAoIBAAKm+cgswiTdha7f\n\
wzPrZJ3vFaLT04Zcjm4xY7/HBPKRXrQL4eGY67Y9cGhxL7Py8ucLT9yhLnaXcuVz\n\
swBsvvPmlEfupPNr88d87dN9Fg1c+uct0XWZ0InBhO7J0kyzbPfg2kuCcnavj+/Z\n\
s+imXgoois1+qSnHNl7VGkpn1pjsnmo560XIlCvnYpJnUy44UxnkF3ThpPwRoJAa\n\
M9+eQRv8hzWBTEx6zuWRr3exKkQJrWcYALB1NCvHCEf/feJNFdsYPoEqzVkfjOHL\n\
f6CBLyK5hRvSt61RUJddqlstqmkWfkUX466WzBtnkZ51l8hkmyfAdjHJgGG3PdUc\n\
HdkBrQcCgYEA4+dhq4TMcyLnEbMM+lVG/aAIrypaXtscHsJkF7ksZ0LtvSzkyihA\n\
1S2BZyCbC+bTBtbaWTvu3PMVauG+JCPiyBLqgeO3fm7VvPC7x4ek1iFDToaNbkHx\n\
/8TuUuEaJaHS3+jV/8gOdndA46WOrTDq7gGVIqU1NYI1TH7kvqPwkxMCgYEAtXyG\n\
9RZVvnbgsjJrKvfsQAAxoPnj1eAS2zTvIuCLf4Y+A0uaqRZXFNNmpLxvWcycZIIl\n\
C9E0QaQbiNE158P0pOCzJarRu9wcS8sK1goBK8FNipV4gVm9azd4IIQfLS1Vi9+t\n\
W3GnaqC0LZgUd4hXiLF7zxoss/cqYPjY42q1pQ8CgYEAl9HpxKLgt8qGd8n5WUI5\n\
2ncjkdz6+rmoD+2bVBptNBTn3t/rQahzGBAKZjLYVqNb7PBv4IYGZ3YfzGW5jsXB\n\
K1s+kWyrLjSTehw8W31HF8Zs2gDUcqDHn4UG5ntCOdOFcNfgx1X0HILw3TXKyCEQ\n\
P6EaQkwgGBc3flAB/eWkO7UCgYEAp/beOIo5RRNklceP466cmgcT53Ye5NyC1xnA\n\
kLjcomOtlQMt2nvwkDeu8ZvsOmHiBCtm+e7evDmTuiZWC3ASRV4orx3PClyGW6dJ\n\
GhscRlCa4T3Az4YshsRJi158NCWW3ONg4Bbp6QdeeiwcFRy8Vqhce6ov4UdJk4H7\n\
yU4DWwUCgYB8MwcAzBgMxq5uh8cQG9XebgpwvJNG11En0JuDAzhvOWlL3Xx/5y1S\n\
C2/5ly99yhPsQY6nyJOdN312rnoAWzJHCueabnuy5PkMBL2ISX0gnmvP1ZWi5WhJ\n\
NFr0Ol6OM9SVofnt3bim9qUcBhdnjk7FVL7Ud7L2wFv/bG079o5sqg==\n\
-----END RSA PRIVATE KEY-----\n";

    fixture.files.chain_file = None;
    fs::write(&fixture.files.cert_file, CERT.as_bytes()).unwrap();
    fs::write(&fixture.files.key_file, KEY.as_bytes()).unwrap();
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

#[test]
fn startup_loader_accepts_only_an_expired_validity_period() {
    let now = OffsetDateTime::now_utc();
    let expired = fixture_with_validity(now - Duration::days(30), now - Duration::days(1));
    assert_eq!(error(&expired), TlsError::InvalidValidity);
    let (_, outside) = rmail_tls::load_allow_expired(&expired.files).unwrap();
    assert!(outside);
    let (_, outside) = rmail_tls::load_allow_expired(&fixture().files).unwrap();
    assert!(!outside);
    // A key that does not belong to the certificate is still refused.
    fs::write(&expired.files.key_file, &fixture().key).unwrap();
    assert_eq!(
        rmail_tls::load_allow_expired(&expired.files).err(),
        Some(TlsError::InvalidKeyOrMismatch)
    );
    // So are a missing file and a file that is no certificate.
    fs::remove_file(&expired.files.key_file).unwrap();
    assert_eq!(
        rmail_tls::load_allow_expired(&expired.files).err(),
        Some(TlsError::FileRead)
    );
    fs::write(&expired.files.key_file, &expired.key).unwrap();
    fs::write(&expired.files.cert_file, b"not a certificate").unwrap();
    assert!(rmail_tls::load_allow_expired(&expired.files).is_err());
}
