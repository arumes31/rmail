use mailtron_config::{Config, ConfigError};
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
    "postgresql://mailtron:fake-secret@database/mailtron",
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
    let names = ["HTTP_BIND", "HEALTH_BIND", "SUBMISSION_BIND", "SMTPS_BIND"];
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
