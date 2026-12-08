//! End-to-end issuance against Pebble (the Let's Encrypt test CA) and
//! pebble-challtestsrv. Never points at a real CA or DNS provider.
//!
//! Required environment (ACME settings: doc/features.md, doc/operations.md):
//! - `ACME_TEST_DIRECTORY_URL`  e.g. `https://pebble:14000/dir`
//! - `ACME_TEST_CA_BUNDLE`      Pebble's `pebble.minica.pem`
//! - `ACME_TEST_DNS`            challtestsrv DNS as `IP:8053`
//! - `ACME_TEST_CHALLTESTSRV`   management API, e.g. `http://challtestsrv:8055`
//! - `ACME_TEST_HTTP_DOMAIN`    resolves (via challtestsrv) to this test host
//!
//! Run: `cargo test -p rmail --test acme_pebble -- --ignored --test-threads=1`

use std::path::Path;
use std::sync::Arc;

use rmail::acme::{AcmeManager, CheckOutcome};
use rmail_config::TlsFiles;
use rmail_config::acme::{AcmeChallenge, AcmeConfig, DnsProviderConfig};

fn env(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} is required for the Pebble test"))
}

fn files(root: &Path) -> TlsFiles {
    TlsFiles {
        cert_file: root.join("cert.pem"),
        key_file: root.join("key.pem"),
        chain_file: Some(root.join("chain.pem")),
        policy: rmail_config::TlsPolicy::default(),
    }
}

fn config(
    domains: Vec<String>,
    challenge: AcmeChallenge,
    provider: Option<DnsProviderConfig>,
) -> AcmeConfig {
    AcmeConfig {
        directory_url: env("ACME_TEST_DIRECTORY_URL"),
        email: Some("ops@rmail.test".into()),
        domains,
        challenge,
        http_bind: None,
        dns_provider: provider,
        dns_resolver: env("ACME_TEST_DNS")
            .parse()
            .expect("ACME_TEST_DNS must be IP:port"),
        propagation_timeout_secs: 60,
        renew_before_days: 8,
        account_key_file: None,
        ca_bundle: Some(env("ACME_TEST_CA_BUNDLE").into()),
    }
}

fn assert_written(files: &TlsFiles, domains: &[String]) {
    rmail_tls::load(files).expect("written certificate loads through rmail-tls");
    let mut names = rmail_tls::certificate_dns_names(&files.cert_file).unwrap();
    let mut want = domains.to_vec();
    names.sort();
    want.sort();
    assert_eq!(names, want);
    assert!(
        std::fs::read_to_string(files.chain_file.as_ref().unwrap())
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
}

#[tokio::test]
#[ignore = "needs Pebble + challtestsrv (see module docs)"]
async fn acme_pebble_http01_issues_and_reuses_account() {
    let directory = tempfile::tempdir().unwrap();
    let files = files(directory.path());
    let domains = vec![env("ACME_TEST_HTTP_DOMAIN")];
    let manager = AcmeManager::new(
        config(domains.clone(), AcmeChallenge::Http01, None),
        files.clone(),
        directory.path(),
    )
    .unwrap();
    // Pebble validates http-01 on port 5002.
    let listener = tokio::net::TcpListener::bind("0.0.0.0:5002").await.unwrap();
    let router = manager.tokens().router();
    let server = tokio::spawn(async move { axum::serve(listener, router).await });

    assert!(rmail::acme::bootstrap_placeholder(&files, &domains).unwrap());
    assert_eq!(manager.check(false).await.unwrap(), CheckOutcome::Issued);
    assert_written(&files, &domains);
    let account = directory.path().join("acme/account.json");
    let stored = std::fs::read(&account).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&account).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(manager.check(false).await.unwrap(), CheckOutcome::NotDue);
    // Forced renewal reuses the stored account.
    assert_eq!(manager.check(true).await.unwrap(), CheckOutcome::Issued);
    assert_eq!(std::fs::read(&account).unwrap(), stored);
    assert_written(&files, &domains);
    let status = manager.status_json();
    assert_eq!(status["last_result"], "issued");
    let days = status["days_remaining"].as_i64().unwrap();
    eprintln!("pebble certificate days remaining: {days}");
    assert!(days >= 7, "{days}");
    server.abort();
}

#[tokio::test]
#[ignore = "needs Pebble + challtestsrv (see module docs)"]
async fn acme_pebble_dns01_wildcard_via_exec_hook() {
    let directory = tempfile::tempdir().unwrap();
    let files = files(directory.path());
    let hook = directory.path().join("dns-hook.sh");
    let api = env("ACME_TEST_CHALLTESTSRV");
    // challtestsrv keeps TXT values per name; cleanup clears the name.
    std::fs::write(
        &hook,
        format!(
            "#!/bin/sh\nset -e\ncase \"$1\" in\n present) curl -sf -X POST -d \"{{\\\"host\\\":\\\"$2.\\\",\\\"value\\\":\\\"$3\\\"}}\" {api}/set-txt ;;\n cleanup) curl -sf -X POST -d \"{{\\\"host\\\":\\\"$2.\\\"}}\" {api}/clear-txt ;;\n *) exit 2 ;;\nesac\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let domains = vec!["dns.rmail.test".to_owned(), "*.dns.rmail.test".to_owned()];
    let manager: Arc<AcmeManager> = AcmeManager::new(
        config(
            domains.clone(),
            AcmeChallenge::Dns01,
            Some(DnsProviderConfig::Exec { path: hook }),
        ),
        files.clone(),
        directory.path(),
    )
    .unwrap();
    assert_eq!(manager.check(false).await.unwrap(), CheckOutcome::Issued);
    assert_written(&files, &domains);
}
