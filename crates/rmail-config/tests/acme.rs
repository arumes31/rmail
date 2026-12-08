use std::collections::HashMap;

use rmail_config::Config;
use rmail_config::acme::{AcmeChallenge, DnsProviderConfig, LETS_ENCRYPT_PRODUCTION, Secret};

fn parse(pairs: &[(&str, &str)]) -> Result<Config, rmail_config::ConfigError> {
    let mut env: HashMap<String, String> = [
        ("DATABASE_URL", "postgres://rmail@db/rmail"),
        ("TLS_CERT_FILE", "/data/ssl/cert.pem"),
        ("TLS_KEY_FILE", "/data/ssl/key.pem"),
        ("MAIL_HOSTNAME", "mail.example.com"),
        ("ACME_ENABLED", "true"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    for (key, value) in pairs {
        if value.is_empty() {
            env.remove(*key);
        } else {
            env.insert((*key).to_owned(), (*value).to_owned());
        }
    }
    Config::from_lookup(|key| env.get(key).cloned())
}

#[test]
fn acme_disabled_by_default_and_unread() {
    let config = parse(&[("ACME_ENABLED", ""), ("ACME_CHALLENGE", "bogus")]).unwrap();
    assert!(config.acme.is_none());
}

#[test]
fn acme_defaults() {
    let acme = parse(&[]).unwrap().acme.unwrap();
    assert_eq!(acme.directory_url, LETS_ENCRYPT_PRODUCTION);
    assert_eq!(acme.domains, ["mail.example.com"]);
    assert_eq!(acme.challenge, AcmeChallenge::Http01);
    assert_eq!(acme.renew_before_days, 30);
    assert_eq!(acme.dns_provider, None);
    assert_eq!(acme.account_key_file, None);
    assert_eq!(acme.dns_resolver.to_string(), "1.1.1.1:53");
}

#[test]
fn acme_domains_are_normalized_and_validated() {
    let acme = parse(&[(
        "ACME_DOMAINS",
        " Mail.Example.com , mx.example.com., mail.example.com",
    )])
    .unwrap()
    .acme
    .unwrap();
    assert_eq!(acme.domains, ["mail.example.com", "mx.example.com"]);
    for bad in [
        "localhost",
        ",",
        "a..b",
        "-x.example.com",
        "exa mple.com",
        "*.*.example.com",
    ] {
        assert_eq!(
            parse(&[("ACME_DOMAINS", bad)]).unwrap_err().field,
            "ACME_DOMAINS",
            "{bad}"
        );
    }
    let wildcard = parse(&[("ACME_DOMAINS", "*.example.com")]).unwrap_err();
    assert_eq!(wildcard.field, "ACME_DOMAINS");
}

#[test]
fn acme_requires_tls_target_and_rejects_npm() {
    let error = parse(&[("TLS_CERT_FILE", ""), ("TLS_KEY_FILE", "")]).unwrap_err();
    assert_eq!(error.field, "TLS_CERT_FILE");
    let error = parse(&[("TLS_KEY_FILE", "")]).unwrap_err();
    assert_eq!(error.field, "TLS_KEY_FILE");
    let error = parse(&[
        ("NPM_CERT_SYNC_ENABLED", "true"),
        ("NPM_CERT_SOURCE_DIR", "/npm/live/npm-1"),
    ])
    .unwrap_err();
    assert_eq!(error.field, "ACME_ENABLED");
    assert_eq!(
        parse(&[("ACME_ENABLED", "yes")]).unwrap_err().field,
        "ACME_ENABLED"
    );
}

#[test]
fn acme_directory_email_and_bounds() {
    assert_eq!(
        parse(&[("ACME_DIRECTORY_URL", "http://insecure/dir")])
            .unwrap_err()
            .field,
        "ACME_DIRECTORY_URL"
    );
    assert_eq!(
        parse(&[("ACME_EMAIL", "nobody")]).unwrap_err().field,
        "ACME_EMAIL"
    );
    assert_eq!(
        parse(&[("ACME_EMAIL", "a@x.org,b@x.org")])
            .unwrap_err()
            .field,
        "ACME_EMAIL"
    );
    assert_eq!(
        parse(&[("ACME_RENEW_BEFORE_DAYS", "0")]).unwrap_err().field,
        "ACME_RENEW_BEFORE_DAYS"
    );
    // Renewal must start before the 7-day expiry alert: 1..7 become 8 (they
    // were valid once, so they must not stop the server).
    for (value, days) in [("1", 8), ("7", 8), ("8", 8), ("60", 60)] {
        assert_eq!(
            parse(&[("ACME_RENEW_BEFORE_DAYS", value)])
                .unwrap()
                .acme
                .unwrap()
                .renew_before_days,
            days,
            "{value}"
        );
    }
    assert_eq!(
        parse(&[("ACME_RENEW_BEFORE_DAYS", "90")])
            .unwrap_err()
            .field,
        "ACME_RENEW_BEFORE_DAYS"
    );
    assert_eq!(
        parse(&[("ACME_DNS_PROPAGATION_TIMEOUT_SECS", "1")])
            .unwrap_err()
            .field,
        "ACME_DNS_PROPAGATION_TIMEOUT_SECS"
    );
    let acme = parse(&[
        ("ACME_EMAIL", "ops@example.com"),
        ("ACME_RENEW_BEFORE_DAYS", "20"),
        ("ACME_HTTP_BIND", "0.0.0.0:80"),
        ("ACME_ACCOUNT_KEY_FILE", "/data/acme/acct.json"),
        ("ACME_CA_BUNDLE", "/certs/pebble.pem"),
    ])
    .unwrap()
    .acme
    .unwrap();
    assert_eq!(acme.email.as_deref(), Some("ops@example.com"));
    assert_eq!(acme.renew_before_days, 20);
    assert_eq!(acme.http_bind.unwrap().port(), 80);
    assert!(acme.ca_bundle.is_some() && acme.account_key_file.is_some());
}

#[test]
fn acme_dns_providers_and_file_secrets() {
    let dns = |extra: &[(&str, &str)]| {
        let mut pairs = vec![
            ("ACME_CHALLENGE", "dns-01"),
            ("ACME_DOMAINS", "example.com,*.example.com"),
        ];
        pairs.extend_from_slice(extra);
        parse(&pairs)
    };
    assert_eq!(dns(&[]).unwrap_err().field, "ACME_DNS_PROVIDER");
    assert_eq!(
        dns(&[("ACME_DNS_PROVIDER", "cloudflare")])
            .unwrap_err()
            .field,
        "CLOUDFLARE_API_TOKEN"
    );
    let acme = dns(&[
        ("ACME_DNS_PROVIDER", "cloudflare"),
        ("CLOUDFLARE_API_TOKEN", " tok "),
    ])
    .unwrap()
    .acme
    .unwrap();
    assert_eq!(acme.domains, ["example.com", "*.example.com"]);
    let Some(DnsProviderConfig::Cloudflare { api_token }) = &acme.dns_provider else {
        panic!("cloudflare expected");
    };
    assert_eq!(api_token.resolve().unwrap(), "tok");
    // Debug output never contains the secret.
    let rendered = format!(
        "{:?}",
        parse(&[
            ("ACME_CHALLENGE", "dns-01"),
            ("ACME_DNS_PROVIDER", "cloudflare"),
            ("CLOUDFLARE_API_TOKEN", "very-secret-token")
        ])
        .unwrap()
    );
    assert!(!rendered.contains("very-secret-token"), "{rendered}");

    let directory = std::env::temp_dir().join(format!("rmail-acme-config-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let secret_file = directory.join("token");
    std::fs::write(&secret_file, "file-token\n").unwrap();
    let path = secret_file.to_str().unwrap();
    for (provider, field) in [
        ("hetzner", "HETZNER_DNS_API_TOKEN_FILE"),
        ("digitalocean", "DIGITALOCEAN_TOKEN_FILE"),
        ("desec", "DESEC_TOKEN_FILE"),
        ("cloudflare", "CLOUDFLARE_API_TOKEN_FILE"),
    ] {
        let acme = dns(&[("ACME_DNS_PROVIDER", provider), (field, path)])
            .unwrap()
            .acme
            .unwrap();
        let provider_config = acme.dns_provider.unwrap();
        assert_eq!(provider_config.name(), provider);
        let secret = match provider_config {
            DnsProviderConfig::Cloudflare { api_token }
            | DnsProviderConfig::Hetzner { api_token } => api_token,
            DnsProviderConfig::DigitalOcean { token } | DnsProviderConfig::Desec { token } => token,
            DnsProviderConfig::Exec { .. } => unreachable!(),
        };
        assert_eq!(secret, Secret::File(secret_file.clone()));
        assert_eq!(secret.resolve().unwrap(), "file-token");
    }
    assert_eq!(
        dns(&[
            ("ACME_DNS_PROVIDER", "desec"),
            ("DESEC_TOKEN", "x"),
            ("DESEC_TOKEN_FILE", path)
        ])
        .unwrap_err()
        .field,
        "DESEC_TOKEN"
    );
    assert!(Secret::File(directory.join("missing")).resolve().is_err());
    std::fs::write(&secret_file, "\n").unwrap();
    assert!(Secret::File(secret_file.clone()).resolve().is_err());

    assert_eq!(
        dns(&[
            ("ACME_DNS_PROVIDER", "exec"),
            ("ACME_DNS_EXEC", "relative/hook.sh")
        ])
        .unwrap_err()
        .field,
        "ACME_DNS_EXEC"
    );
    let acme = dns(&[
        ("ACME_DNS_PROVIDER", "exec"),
        ("ACME_DNS_EXEC", "/usr/local/bin/dns-hook"),
    ])
    .unwrap()
    .acme
    .unwrap();
    assert_eq!(acme.dns_provider.unwrap().name(), "exec");
    let _ = std::fs::remove_dir_all(&directory);
}
