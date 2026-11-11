use rmail_config::{Config, ConfigError};
use std::path::PathBuf;

fn invalid_os_value() -> std::ffi::OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![0xff])
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[0xd800])
    }
}

#[test]
fn invalid_os_configuration_cannot_silently_disable_tls_or_other_settings() {
    for invalid_key in [
        "TLS_CERT_FILE",
        "TLS_KEY_FILE",
        "TLS_CHAIN_FILE",
        "HTTP_BIND",
        "HEALTH_BIND",
        "SUBMISSION_BIND",
        "SMTPS_BIND",
        "SMTP_BIND",
        "IMAP_BIND",
        "IMAPS_BIND",
        "POP3_BIND",
        "POP3S_BIND",
        "SIEVE_BIND",
        "TLS_RELOAD_INTERVAL",
        "NPM_CERT_SYNC_ENABLED",
    ] {
        let result = Config::from_os_lookup(|key| {
            if key == invalid_key {
                Some(invalid_os_value())
            } else if key == "DATABASE_URL" {
                Some(DB.1.into())
            } else {
                None
            }
        });
        let error = result.expect_err("invalid OS value must never be treated as absent");
        assert_eq!(error.field, "environment");
        assert!(!format!("{error:?} {error}").contains("fake-secret"));
    }
}

#[test]
fn invalid_os_npm_settings_are_ignored_only_while_sync_is_disabled() {
    for enabled in [false, true] {
        let config = Config::from_os_lookup(|key| match key {
            "DATABASE_URL" => Some(DB.1.into()),
            "TLS_CERT_FILE" => Some("/ssl/cert".into()),
            "TLS_KEY_FILE" => Some("/ssl/key".into()),
            "NPM_CERT_SYNC_ENABLED" => Some(enabled.to_string().into()),
            "NPM_CERT_SOURCE_DIR" => {
                assert!(enabled, "disabled NPM source must not be queried");
                Some(invalid_os_value())
            }
            _ => None,
        });
        if enabled {
            assert_eq!(config.unwrap_err().field, "environment");
        } else {
            assert!(config.unwrap().npm_sync.is_none());
        }
    }
}

#[test]
fn valid_os_values_preserve_string_lookup_configuration() {
    let config = Config::from_os_lookup(|key| match key {
        "DATABASE_URL" => Some(DB.1.into()),
        "HTTP_BIND" => Some("[::1]:8090".into()),
        "TLS_CERT_FILE" => Some("/ssl/bundle".into()),
        "SUBMISSION_BIND" => Some("127.0.0.1:1587".into()),
        "SMTPS_BIND" => Some("[::1]:1465".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(config.database_url, DB.1);
    assert_eq!(config.http_bind.to_string(), "[::1]:8090");
    assert_eq!(
        config.submission_bind.unwrap().to_string(),
        "127.0.0.1:1587"
    );
    assert_eq!(config.smtps_bind.unwrap().to_string(), "[::1]:1465");
    let tls = config.tls.unwrap();
    assert_eq!(tls.cert_file, tls.key_file);
}

#[test]
fn health_listener_cannot_be_exposed_on_non_loopback_addresses() {
    for address in [
        "0.0.0.0:8081",
        "[::]:8081",
        "192.0.2.1:8081",
        "not-an-address",
    ] {
        let error =
            parse(&[DB, ("HEALTH_BIND", address)]).expect_err("health endpoint must stay local");
        assert_eq!(error.field, "HEALTH_BIND");
    }
}

fn parse(values: &[(&str, &str)]) -> Result<Config, ConfigError> {
    Config::from_lookup(|key| {
        values
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value.to_string())
    })
}

const DB: (&str, &str) = (
    "DATABASE_URL",
    "postgresql://rmail:fake-secret@database/rmail",
);

#[test]
fn standalone_defaults_require_no_rauth_npm_or_tls_dependency() {
    let config = parse(&[DB]).unwrap();
    assert_eq!(config.http_bind.to_string(), "127.0.0.1:8080");
    assert_eq!(config.database_url, DB.1);
    assert!(config.tls.is_none());
    assert!(config.npm_sync.is_none());
    assert!(config.submission_bind.is_none());
    assert!(config.smtps_bind.is_none());
    assert!(config.smtp_bind.is_none());
    assert!(config.imap_bind.is_none());
    assert!(config.imaps_bind.is_none());
    assert!(config.pop3_bind.is_none());
    assert!(config.pop3s_bind.is_none());
    assert!(config.sieve_bind.is_none());
    assert_eq!(config.tls_reload_interval_secs, 5);
}

#[test]
fn submission_listeners_are_explicit_and_use_external_tls() {
    for (submission, smtps) in [(true, false), (false, true), (true, true)] {
        let mut values = vec![DB, ("TLS_CERT_FILE", "/unmounted/mail.pem")];
        if submission {
            values.push(("SUBMISSION_BIND", "127.0.0.1:1587"));
        }
        if smtps {
            values.push(("SMTPS_BIND", "[::1]:1465"));
        }
        let config = parse(&values).unwrap();
        assert_eq!(
            config.submission_bind.map(|bind| bind.to_string()),
            submission.then(|| "127.0.0.1:1587".into())
        );
        assert_eq!(
            config.smtps_bind.map(|bind| bind.to_string()),
            smtps.then(|| "[::1]:1465".into())
        );
        assert!(config.npm_sync.is_none());
        let debug = format!("{config:?}");
        assert!(debug.contains("submission_bind") && debug.contains("smtps_bind"));
        assert!(!debug.contains("fake-secret"));
    }
    for field in ["SUBMISSION_BIND", "SMTPS_BIND"] {
        assert_eq!(
            parse(&[DB, (field, "127.0.0.1:1587")]).unwrap_err().field,
            "TLS_CERT_FILE"
        );
        for invalid in [
            "",
            " ",
            "\t",
            " 127.0.0.1:1587",
            "127.0.0.1:1587 ",
            "localhost:1587",
            "127.0.0.1",
            "127.0.0.1:65536",
        ] {
            assert_eq!(
                parse(&[
                    DB,
                    ("TLS_CERT_FILE", "/unmounted/mail.pem"),
                    (field, invalid)
                ])
                .unwrap_err()
                .field,
                field
            );
        }
    }
}

#[test]
fn active_listener_exact_collisions_are_rejected_but_ephemeral_ports_coexist() {
    let names = [
        "HTTP_BIND",
        "HEALTH_BIND",
        "SUBMISSION_BIND",
        "SMTPS_BIND",
        "SMTP_BIND",
        "IMAP_BIND",
        "IMAPS_BIND",
        "POP3_BIND",
        "POP3S_BIND",
        "SIEVE_BIND",
    ];
    for (index, first) in names.iter().enumerate() {
        for second in names.iter().skip(index + 1) {
            for address in ["127.0.0.1:1599", "[::1]:1599"] {
                let error = parse(&[
                    DB,
                    ("TLS_CERT_FILE", "/unmounted/mail.pem"),
                    (first, address),
                    (second, address),
                ])
                .unwrap_err();
                assert_eq!(error.field, *second);
            }
        }
    }
    assert!(
        parse(&[DB, ("HTTP_BIND", "127.0.0.1:8081")]).is_ok(),
        "health listener is disabled without TLS"
    );
    let all_ephemeral = parse(&[
        DB,
        ("TLS_CERT_FILE", "/unmounted/mail.pem"),
        ("HTTP_BIND", "127.0.0.1:0"),
        ("HEALTH_BIND", "127.0.0.1:0"),
        ("SUBMISSION_BIND", "127.0.0.1:0"),
        ("SMTPS_BIND", "127.0.0.1:0"),
    ]);
    assert!(all_ephemeral.is_ok());
    assert!(
        parse(&[
            DB,
            ("TLS_CERT_FILE", "/unmounted/mail.pem"),
            ("SUBMISSION_BIND", "127.0.0.1:1599"),
            ("SMTPS_BIND", "[::1]:1599")
        ])
        .is_ok(),
        "different concrete addresses are not exact collisions"
    );
}

#[test]
fn postgres_schemes_are_supported_but_other_or_empty_urls_are_rejected() {
    for url in ["postgres://localhost/mail", "postgresql:///mail"] {
        assert!(parse(&[("DATABASE_URL", url)]).is_ok());
    }
    for url in [
        "",
        "postgres://",
        "postgresql://",
        "sqlite://mail.db",
        "postgres://host/\nmail",
    ] {
        assert_eq!(
            parse(&[("DATABASE_URL", url)]).unwrap_err().field,
            "DATABASE_URL"
        );
    }
    assert_eq!(parse(&[]).unwrap_err().field, "DATABASE_URL");
}

#[test]
fn credentials_are_absent_from_debug_and_error_output() {
    let config = parse(&[DB]).unwrap();
    assert!(!format!("{config:?}").contains("fake-secret"));
    let error = parse(&[("DATABASE_URL", "bad://name:fake-secret@host/db")]).unwrap_err();
    assert!(!format!("{error} {error:?}").contains("fake-secret"));
}

#[test]
fn bind_accepts_ipv6_and_rejects_unresolved_names() {
    assert_eq!(
        parse(&[DB, ("HTTP_BIND", "[::1]:8090")])
            .unwrap()
            .http_bind
            .to_string(),
        "[::1]:8090"
    );
    assert_eq!(
        parse(&[DB, ("HTTP_BIND", "localhost:8090")])
            .unwrap_err()
            .field,
        "HTTP_BIND"
    );
}

#[test]
fn certificate_bundle_can_supply_its_own_key() {
    let config = parse(&[DB, ("TLS_CERT_FILE", "/unmounted/mail.pem")]).unwrap();
    let tls = config.tls.unwrap();
    assert_eq!(tls.cert_file, PathBuf::from("/unmounted/mail.pem"));
    assert_eq!(tls.key_file, tls.cert_file);
    assert!(
        parse(&[
            DB,
            ("TLS_CERT_FILE", "/ssl/bundle"),
            ("TLS_KEY_FILE", "/ssl/bundle")
        ])
        .is_ok()
    );
}

#[test]
fn separate_tls_files_need_no_existing_filesystem() {
    let tls = parse(&[
        DB,
        ("TLS_CERT_FILE", "/unmounted/cert.pem"),
        ("TLS_KEY_FILE", "/unmounted/key.pem"),
        ("TLS_CHAIN_FILE", "/unmounted/chain.pem"),
    ])
    .unwrap()
    .tls
    .unwrap();
    assert_eq!(tls.chain_file, Some(PathBuf::from("/unmounted/chain.pem")));
}

#[test]
fn incomplete_tls_or_chain_collisions_are_rejected() {
    for settings in [
        vec![DB, ("TLS_KEY_FILE", "/ssl/key")],
        vec![DB, ("TLS_CHAIN_FILE", "/ssl/chain")],
        vec![DB, ("TLS_CERT_FILE", "")],
        vec![DB, ("TLS_CERT_FILE", "/ssl/cert"), ("TLS_KEY_FILE", "")],
        vec![
            DB,
            ("TLS_CERT_FILE", "/ssl/cert"),
            ("TLS_CHAIN_FILE", "/ssl/cert"),
        ],
        vec![
            DB,
            ("TLS_CERT_FILE", "/ssl/cert"),
            ("TLS_KEY_FILE", "/ssl/key"),
            ("TLS_CHAIN_FILE", "/ssl/key"),
        ],
    ] {
        assert!(
            parse(&settings).is_err(),
            "invalid TLS config unexpectedly accepted"
        );
    }
}

#[test]
fn disabled_npm_sync_does_not_even_lookup_source_configuration() {
    let config = Config::from_lookup(|key| match key {
        "DATABASE_URL" => Some(DB.1.into()),
        "NPM_CERT_SYNC_ENABLED" => Some("false".into()),
        "NPM_CERT_SOURCE_DIR" | "NPM_CERT_SYNC_INTERVAL" => {
            panic!("disabled NPM configuration was read")
        }
        _ => None,
    })
    .unwrap();
    assert!(config.npm_sync.is_none());
}

#[test]
fn npm_flag_requires_explicit_lowercase_boolean() {
    for flag in ["1", "TRUE", "yes", "", "false "] {
        assert_eq!(
            parse(&[DB, ("NPM_CERT_SYNC_ENABLED", flag)])
                .unwrap_err()
                .field,
            "NPM_CERT_SYNC_ENABLED"
        );
    }
}

fn npm_settings() -> Vec<(&'static str, &'static str)> {
    vec![
        DB,
        ("NPM_CERT_SYNC_ENABLED", "true"),
        ("NPM_CERT_SOURCE_DIR", "/npm/source"),
        ("TLS_CERT_FILE", "/ssl/cert"),
        ("TLS_KEY_FILE", "/ssl/key"),
    ]
}

#[test]
fn npm_requires_source_and_separate_output_paths() {
    assert!(parse(&[DB, ("NPM_CERT_SYNC_ENABLED", "true")]).is_err());
    let settings = npm_settings();
    let config = parse(&settings).unwrap();
    assert_eq!(config.npm_sync.unwrap().interval_secs, 60);
    let without_source: Vec<_> = settings
        .iter()
        .copied()
        .filter(|(key, _)| *key != "NPM_CERT_SOURCE_DIR")
        .collect();
    assert!(parse(&without_source).is_err());
    assert!(
        parse(&[
            DB,
            ("NPM_CERT_SYNC_ENABLED", "true"),
            ("NPM_CERT_SOURCE_DIR", "/npm"),
            ("TLS_CERT_FILE", "/ssl/bundle")
        ])
        .is_err()
    );
}

#[test]
fn reload_and_copy_intervals_have_independent_bounds() {
    for value in ["1", "3600"] {
        assert_eq!(
            parse(&[DB, ("TLS_RELOAD_INTERVAL", value)])
                .unwrap()
                .tls_reload_interval_secs
                .to_string(),
            value
        );
    }
    for value in ["0", "3601", "-1", "1.5", "18446744073709551616"] {
        assert_eq!(
            parse(&[DB, ("TLS_RELOAD_INTERVAL", value)])
                .unwrap_err()
                .field,
            "TLS_RELOAD_INTERVAL"
        );
    }
    for value in ["1", "86400", "0", "86401", ""] {
        let mut settings = npm_settings();
        settings.push(("NPM_CERT_SYNC_INTERVAL", value));
        assert_eq!(parse(&settings).is_ok(), matches!(value, "1" | "86400"));
    }
}

#[test]
fn legacy_compatible_hostname_and_mode_have_safe_defaults() {
    let config = parse(&[DB]).unwrap();
    assert_eq!(config.mail_hostname, "localhost");
    assert_eq!(config.mode, "FREE");
    assert!(!config.monitoring.enabled);

    let config = parse(&[DB, ("MAIL_HOSTNAME", "mail.example.test"), ("MODE", "pro")]).unwrap();
    assert_eq!(config.mail_hostname, "mail.example.test");
    assert_eq!(config.mode, "PRO");

    for (field, value) in [
        ("MAIL_HOSTNAME", ""),
        ("MAIL_HOSTNAME", "mail example"),
        ("MAIL_HOSTNAME", "mail\n.example"),
        ("MODE", "ENTERPRISE"),
    ] {
        assert_eq!(parse(&[DB, (field, value)]).unwrap_err().field, field);
    }
}

#[test]
fn monitoring_is_opt_in_and_the_token_never_appears_in_debug_output() {
    let disabled = parse(&[DB, ("MONITORING_TOKEN", "ignored-when-disabled")]).unwrap();
    assert!(!disabled.monitoring.enabled);

    let enabled = parse(&[
        DB,
        ("MONITORING_ENABLED", "true"),
        ("MONITORING_TOKEN", "0123456789abcdef0123456789abcdef"),
    ])
    .unwrap();
    assert!(enabled.monitoring.enabled);
    assert!(!format!("{enabled:?}").contains("0123456789abcdef"));
    assert!(format!("{enabled:?}").contains("[REDACTED]"));

    for token in [
        "",
        "short",
        "with whitespace 0123456789abcdef",
        "line\nbreak0123456789abcdef",
    ] {
        assert_eq!(
            parse(&[
                DB,
                ("MONITORING_ENABLED", "true"),
                ("MONITORING_TOKEN", token),
            ])
            .unwrap_err()
            .field,
            "MONITORING_TOKEN"
        );
    }
    assert_eq!(
        parse(&[DB, ("MONITORING_ENABLED", "yes")])
            .unwrap_err()
            .field,
        "MONITORING_ENABLED"
    );
}

#[test]
fn legacy_image_environment_defaults_and_overrides_are_typed() {
    let config = parse(&[DB]).unwrap();
    assert_eq!(config.legacy, rmail_config::LegacyEnvironment::default());
    assert!(config.legacy.https);
    assert_eq!(config.legacy.http_port, 80);
    assert_eq!(config.legacy.https_port, 443);
    assert_eq!(config.legacy.app_env, "prod");
    assert!(!config.legacy.disable_clamav);

    let config = parse(&[
        DB,
        ("HTTPS", "OFF"),
        ("HTTP_PORT", "8080"),
        ("HTTPS_PORT", "8443"),
        ("APP_ENV", "dev"),
        ("TZ", "Europe/Vienna"),
        ("DISABLE_CLAMAV", "1"),
        ("DISABLE_RSPAMD", "true"),
        ("DISABLE_ROUNDCUBE", "0"),
        ("DISABLE_WEBMAIL_ADMIN_LINKS", "yes"),
        ("DOWNLOAD_CLAMAV_BOOTSTRAP", "1"),
        ("DEBUG", "1"),
        ("ELASTICSEARCH", "http://elasticsearch:9200"),
        ("REDIS_MAXMEMORY", "2gb"),
        ("REDIS_MAXMEMORY_POLICY", "allkeys-lru"),
    ])
    .unwrap();
    assert!(!config.legacy.https);
    assert_eq!(config.legacy.http_port, 8080);
    assert_eq!(config.legacy.https_port, 8443);
    assert_eq!(config.legacy.app_env, "dev");
    assert_eq!(config.legacy.timezone.as_deref(), Some("Europe/Vienna"));
    assert!(config.legacy.disable_clamav);
    assert!(config.legacy.disable_rspamd);
    assert!(!config.legacy.disable_roundcube);
    assert!(config.legacy.disable_webmail_admin_links);
    assert!(config.legacy.download_clamav_bootstrap);
    assert!(config.legacy.debug);
    assert_eq!(
        config.legacy.elasticsearch.as_deref(),
        Some("http://elasticsearch:9200")
    );
    assert_eq!(config.legacy.redis_maxmemory.as_deref(), Some("2gb"));
    assert_eq!(
        config.legacy.redis_maxmemory_policy.as_deref(),
        Some("allkeys-lru")
    );
    let debug = format!("{config:?}");
    assert!(!debug.contains("http://elasticsearch:9200"));
    assert!(!debug.contains("2gb"));
}

#[test]
fn legacy_image_flags_use_an_explicit_truth_table_and_reject_bad_ports() {
    for (value, expected) in [
        ("", false),
        ("0", false),
        ("false", false),
        ("no", false),
        ("off", false),
        ("1", true),
        ("true", true),
        ("yes", true),
        ("anything", true),
    ] {
        let config = parse(&[DB, ("DISABLE_CLAMAV", value)]).unwrap();
        assert_eq!(config.legacy.disable_clamav, expected, "value={value}");
    }
    for field in ["HTTP_PORT", "HTTPS_PORT"] {
        for value in ["0", "65536", "abc", "-1", "1.5"] {
            assert_eq!(parse(&[DB, (field, value)]).unwrap_err().field, field);
        }
    }
    for field in ["TZ", "ELASTICSEARCH", "REDIS_MAXMEMORY"] {
        assert_eq!(
            parse(&[DB, (field, "bad\nvalue")]).unwrap_err().field,
            field
        );
    }
    assert_eq!(
        parse(&[DB, ("APP_ENV", "bad value")]).unwrap_err().field,
        "APP_ENV"
    );
}

#[test]
fn npm_copy_targets_cannot_alias_each_other_or_overwrite_the_source() {
    for (cert, key, source) in [
        ("/ssl/cert", "/ssl/nested/../cert", "/npm"),
        ("/npm/cert.pem", "/ssl/key", "/npm"),
        ("/ssl/cert", "/npm/privkey.pem", "/npm"),
        ("/ssl/../npm/cert.pem", "/ssl/key", "/npm"),
    ] {
        assert!(
            parse(&[
                DB,
                ("NPM_CERT_SYNC_ENABLED", "true"),
                ("NPM_CERT_SOURCE_DIR", source),
                ("TLS_CERT_FILE", cert),
                ("TLS_KEY_FILE", key),
            ])
            .is_err(),
            "copy target alias accepted"
        );
    }
}

#[test]
fn relay_networks_defaults_to_loopback_and_parses_cidrs() {
    use std::net::{IpAddr, Ipv4Addr};
    let config = parse(&[DB]).unwrap();
    assert!(
        config
            .relay_acl
            .contains(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
    assert!(
        !config
            .relay_acl
            .contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );

    let custom = parse(&[DB, ("RELAY_NETWORKS", "10.0.0.0/8, 192.168.1.0/24")]).unwrap();
    assert!(
        custom
            .relay_acl
            .contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
    );
    assert!(
        custom
            .relay_acl
            .contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)))
    );
    assert!(
        !custom
            .relay_acl
            .contains(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)))
    );

    assert!(
        !custom
            .http_trusted_proxies
            .contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
        "relay permission must not imply proxy trust"
    );
    let proxies = parse(&[DB, ("HTTP_TRUSTED_PROXIES", "172.18.0.0/16")]).unwrap();
    assert!(
        proxies
            .http_trusted_proxies
            .contains(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 5)))
    );

    let err = parse(&[DB, ("RELAY_NETWORKS", "invalid-ip/24")]).unwrap_err();
    assert_eq!(err.field, "RELAY_NETWORKS");
}

#[test]
fn tls_policy_defaults_to_tls12_with_provider_cipher_suites() {
    let config = parse(&[DB, ("TLS_CERT_FILE", "/ssl/cert")]).unwrap();
    let tls = config.tls.unwrap();
    assert_eq!(tls.policy.min_version, rmail_config::TlsMinVersion::Tls12);
    assert!(tls.policy.cipher_suites.is_empty());
    assert_eq!(tls.policy.min_version.as_str(), "1.2");
}

#[test]
fn tls_policy_parses_min_version_and_exact_cipher_allowlist() {
    let config = parse(&[
        DB,
        ("TLS_CERT_FILE", "/ssl/cert"),
        ("TLS_MIN_VERSION", "TLSv1.3"),
        (
            "TLS_CIPHER_SUITES",
            "TLS_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        ),
    ])
    .unwrap();
    let tls = config.tls.unwrap();
    assert_eq!(tls.policy.min_version, rmail_config::TlsMinVersion::Tls13);
    assert_eq!(
        tls.policy.cipher_suites,
        vec![
            "TLS_AES_256_GCM_SHA384".to_owned(),
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_owned()
        ]
    );
}

#[test]
fn invalid_tls_policy_is_rejected_fail_closed() {
    for (field, value) in [
        ("TLS_MIN_VERSION", "1.1"),
        ("TLS_MIN_VERSION", ""),
        ("TLS_MIN_VERSION", "TLSv1.4"),
        ("TLS_CIPHER_SUITES", ""),
        ("TLS_CIPHER_SUITES", " "),
        (
            "TLS_CIPHER_SUITES",
            "TLS_AES_256_GCM_SHA384,,TLS_AES_128_GCM_SHA256",
        ),
        (
            "TLS_CIPHER_SUITES",
            "TLS_AES_256_GCM_SHA384,TLS_AES_256_GCM_SHA384",
        ),
        ("TLS_CIPHER_SUITES", "TLS AES 256"),
        ("TLS_CIPHER_SUITES", "TLS_AES_256_GCM_SHA384!"),
    ] {
        let error = parse(&[DB, ("TLS_CERT_FILE", "/ssl/cert"), (field, value)]).unwrap_err();
        assert_eq!(error.field, field, "unexpected field for {value:?}");
    }
    let oversized = "A".repeat(65);
    let error = parse(&[
        DB,
        ("TLS_CERT_FILE", "/ssl/cert"),
        ("TLS_CIPHER_SUITES", &oversized),
    ])
    .unwrap_err();
    assert_eq!(error.field, "TLS_CIPHER_SUITES");
}

#[test]
fn auth_require_tls_defaults_on_and_can_be_disabled_explicitly() {
    assert!(parse(&[DB]).unwrap().auth_require_tls);
    assert!(
        parse(&[DB, ("AUTH_REQUIRE_TLS", "true")])
            .unwrap()
            .auth_require_tls
    );
    assert!(
        !parse(&[DB, ("AUTH_REQUIRE_TLS", "false")])
            .unwrap()
            .auth_require_tls
    );
    assert_eq!(
        parse(&[DB, ("AUTH_REQUIRE_TLS", "yes")]).unwrap_err().field,
        "AUTH_REQUIRE_TLS"
    );
}

#[test]
fn heartbeat_is_off_by_default_and_uses_operator_url() {
    let config = parse(&[DB]).unwrap();
    assert!(config.heartbeat.is_none());
    assert!(!format!("{config:?}").contains("HEARTBEAT_URL"));

    let config = parse(&[
        DB,
        ("HEARTBEAT_URL", "https://hc.example.test/ping/abc?token=x"),
        ("HEARTBEAT_INTERVAL", "30"),
    ])
    .unwrap();
    let heartbeat = config.heartbeat.unwrap();
    assert_eq!(heartbeat.url, "https://hc.example.test/ping/abc?token=x");
    assert_eq!(heartbeat.interval_secs, 30);

    let config = parse(&[DB, ("HEARTBEAT_URL", "http://127.0.0.1:9000/ping")]).unwrap();
    assert_eq!(config.heartbeat.unwrap().interval_secs, 60);
}

#[test]
fn invalid_heartbeat_configuration_is_rejected() {
    for url in [
        "",
        "ftp://example.test/ping",
        "https://user:pass@example.test/ping",
        "https://example.test/ping#fragment",
        "https://example.test/ping with space",
    ] {
        assert_eq!(
            parse(&[DB, ("HEARTBEAT_URL", url)]).unwrap_err().field,
            "HEARTBEAT_URL",
            "{url}"
        );
    }
    for interval in ["0", "9", "86401", "-1", "1.5"] {
        assert_eq!(
            parse(&[
                DB,
                ("HEARTBEAT_URL", "https://example.test/ping"),
                ("HEARTBEAT_INTERVAL", interval),
            ])
            .unwrap_err()
            .field,
            "HEARTBEAT_INTERVAL",
            "{interval}"
        );
    }
}

#[test]
fn cleaning_is_off_by_default_and_parses_explicit_policy() {
    assert!(parse(&[DB]).unwrap().cleaning.is_none());
    assert!(
        parse(&[DB, ("CLEANING_ENABLED", "false")])
            .unwrap()
            .cleaning
            .is_none()
    );
    let config = parse(&[
        DB,
        ("CLEANING_ENABLED", "true"),
        ("CLEANING_INTERVAL", "120"),
        ("CLEANING_LOG_RETENTION_DAYS", "45"),
        ("CLEANING_ROTATED_RETENTION_DAYS", "7"),
    ])
    .unwrap();
    let cleaning = config.cleaning.unwrap();
    assert_eq!(cleaning.interval_secs, 120);
    assert_eq!(cleaning.log_retention_days, 45);
    assert_eq!(cleaning.rotated_retention_days, 7);

    let defaults = parse(&[DB, ("CLEANING_ENABLED", "true")])
        .unwrap()
        .cleaning
        .unwrap();
    assert_eq!(defaults.interval_secs, 3600);
    assert_eq!(defaults.log_retention_days, 30);
    assert_eq!(defaults.rotated_retention_days, 14);
}

#[test]
fn invalid_cleaning_configuration_is_rejected() {
    assert_eq!(
        parse(&[DB, ("CLEANING_ENABLED", "yes")]).unwrap_err().field,
        "CLEANING_ENABLED"
    );
    for interval in ["0", "59", "86401", "-1"] {
        assert_eq!(
            parse(&[
                DB,
                ("CLEANING_ENABLED", "true"),
                ("CLEANING_INTERVAL", interval),
            ])
            .unwrap_err()
            .field,
            "CLEANING_INTERVAL",
            "{interval}"
        );
    }
    for field in [
        "CLEANING_LOG_RETENTION_DAYS",
        "CLEANING_ROTATED_RETENTION_DAYS",
    ] {
        for value in ["0", "3651", "-1", "1.5"] {
            assert_eq!(
                parse(&[DB, ("CLEANING_ENABLED", "true"), (field, value),])
                    .unwrap_err()
                    .field,
                field,
                "{field}={value}"
            );
        }
    }
}

#[test]
fn cleaning_rotation_defaults_and_bounds_are_explicit() {
    let cleaning = parse(&[DB, ("CLEANING_ENABLED", "true")])
        .unwrap()
        .cleaning
        .unwrap();
    assert_eq!(cleaning.log_max_bytes, 10 * 1024 * 1024);
    assert_eq!(cleaning.log_max_age_days, 7);
    assert_eq!(cleaning.log_generations, 5);

    let custom = parse(&[
        DB,
        ("CLEANING_ENABLED", "true"),
        ("CLEANING_LOG_MAX_BYTES", "0"),
        ("CLEANING_LOG_MAX_AGE_DAYS", "0"),
        ("CLEANING_LOG_GENERATIONS", "2"),
    ])
    .unwrap()
    .cleaning
    .unwrap();
    assert_eq!(custom.log_max_bytes, 0);
    assert_eq!(custom.log_max_age_days, 0);
    assert_eq!(custom.log_generations, 2);

    for (field, value) in [
        ("CLEANING_LOG_MAX_BYTES", "1073741825"),
        ("CLEANING_LOG_MAX_BYTES", "-1"),
        ("CLEANING_LOG_MAX_AGE_DAYS", "3651"),
        ("CLEANING_LOG_GENERATIONS", "0"),
        ("CLEANING_LOG_GENERATIONS", "21"),
    ] {
        assert_eq!(
            parse(&[DB, ("CLEANING_ENABLED", "true"), (field, value),])
                .unwrap_err()
                .field,
            field,
            "{field}={value}"
        );
    }
}

#[test]
fn quarantine_maintenance_requires_an_explicit_migrator_url() {
    assert!(parse(&[DB]).unwrap().quarantine_maintenance.is_none());

    let config = parse(&[
        DB,
        (
            "QUARANTINE_MAINTENANCE_URL",
            "postgresql://rmail_migrator:secret@db/rmail",
        ),
    ])
    .unwrap();
    let maintenance = config.quarantine_maintenance.as_ref().unwrap();
    assert_eq!(maintenance.interval_secs, 3600);
    assert_eq!(maintenance.max_expire, 32);
    assert_eq!(maintenance.max_purge, 32);
    assert_eq!(maintenance.tombstone_age_days, 7);
    let debug = format!("{config:?}");
    assert!(!debug.contains("secret"), "{debug}");

    let custom = parse(&[
        DB,
        ("QUARANTINE_MAINTENANCE_URL", "postgres://db/rmail"),
        ("QUARANTINE_MAINTENANCE_INTERVAL", "120"),
        ("QUARANTINE_MAINTENANCE_MAX_EXPIRE", "8"),
        ("QUARANTINE_MAINTENANCE_MAX_PURGE", "9"),
        ("QUARANTINE_TOMBSTONE_AGE_DAYS", "3"),
    ])
    .unwrap()
    .quarantine_maintenance
    .unwrap();
    assert_eq!(custom.interval_secs, 120);
    assert_eq!(custom.max_expire, 8);
    assert_eq!(custom.max_purge, 9);
    assert_eq!(custom.tombstone_age_days, 3);
}

#[test]
fn invalid_quarantine_maintenance_configuration_is_rejected() {
    for url in [
        "",
        "postgresql://",
        "sqlite://db",
        "postgresql://db/rmail with space",
    ] {
        assert_eq!(
            parse(&[DB, ("QUARANTINE_MAINTENANCE_URL", url)])
                .unwrap_err()
                .field,
            "QUARANTINE_MAINTENANCE_URL",
            "{url}"
        );
    }
    for (field, value) in [
        ("QUARANTINE_MAINTENANCE_INTERVAL", "59"),
        ("QUARANTINE_MAINTENANCE_INTERVAL", "86401"),
        ("QUARANTINE_MAINTENANCE_MAX_EXPIRE", "0"),
        ("QUARANTINE_MAINTENANCE_MAX_EXPIRE", "129"),
        ("QUARANTINE_MAINTENANCE_MAX_PURGE", "0"),
        ("QUARANTINE_MAINTENANCE_MAX_PURGE", "129"),
        ("QUARANTINE_TOMBSTONE_AGE_DAYS", "0"),
        ("QUARANTINE_TOMBSTONE_AGE_DAYS", "3651"),
    ] {
        assert_eq!(
            parse(&[
                DB,
                ("QUARANTINE_MAINTENANCE_URL", "postgresql://db/rmail"),
                (field, value),
            ])
            .unwrap_err()
            .field,
            field,
            "{field}={value}"
        );
    }
}

#[test]
fn dovecot_passdb_config_is_optional_validated_and_redacted() {
    let config = parse(&[DB]).unwrap();
    assert!(config.dovecot_database_url.is_none());
    assert!(config.auth_default_domain.is_none());

    let config = parse(&[
        DB,
        (
            "DOVECOT_DATABASE_URL",
            "postgresql://rmail_dovecot:secret@db/rmail",
        ),
        ("AUTH_DEFAULT_DOMAIN", "Example.TEST."),
    ])
    .unwrap();
    assert_eq!(
        config.dovecot_database_url.as_deref(),
        Some("postgresql://rmail_dovecot:secret@db/rmail")
    );
    assert_eq!(config.auth_default_domain.as_deref(), Some("example.test"));
    let debug = format!("{config:?}");
    assert!(!debug.contains("secret"), "{debug}");
    assert!(debug.contains("example.test"), "{debug}");

    for (field, value) in [
        ("DOVECOT_DATABASE_URL", ""),
        ("DOVECOT_DATABASE_URL", "sqlite://db"),
        ("DOVECOT_DATABASE_URL", "postgresql://db/rmail with space"),
        ("AUTH_DEFAULT_DOMAIN", "bad domain"),
        ("AUTH_DEFAULT_DOMAIN", "-bad.test"),
        ("AUTH_DEFAULT_DOMAIN", "a..b"),
    ] {
        assert_eq!(
            parse(&[DB, (field, value)]).unwrap_err().field,
            field,
            "{field}={value}"
        );
    }
}

#[test]
fn lmtp_bind_is_optional_and_must_be_unique() {
    let config = parse(&[DB]).unwrap();
    assert!(config.lmtp_bind.is_none());

    let config = parse(&[DB, ("LMTP_BIND", "127.0.0.1:10024")]).unwrap();
    assert_eq!(config.lmtp_bind, Some("127.0.0.1:10024".parse().unwrap()));
    assert!(format!("{config:?}").contains("lmtp_bind"));

    assert_eq!(
        parse(&[
            DB,
            ("LMTP_BIND", "127.0.0.1:2525"),
            ("IMAP_BIND", "127.0.0.1:2525"),
        ])
        .unwrap_err()
        .field,
        "LMTP_BIND"
    );
    assert_eq!(
        parse(&[DB, ("LMTP_BIND", "not-an-address")])
            .unwrap_err()
            .field,
        "LMTP_BIND"
    );
}
