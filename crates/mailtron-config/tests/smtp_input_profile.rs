//! Explicit operator parser settings, never inferred Legacy relaying or defaults.
use mailtron_config::{Config, ConfigError, SmtpAddressProfile, SmtpInputProfile};
use std::ffi::OsString;

const DATABASE: (&str, &str) = (
    "DATABASE_URL",
    "postgresql://mailtron:fake-secret@database/mailtron",
);
const PROFILE: (&str, &str) = ("SMTP_INPUT_PROFILE", "haraka-3.3.5");
const OPTIONS: [(&str, &str); 4] = [
    ("SMTP_RFC1869_STRICT", "true"),
    ("SMTP_ADDRESS_PROFILE", "strict"),
    ("SMTP_MAX_MESSAGE_BYTES", "0"),
    ("SMTP_COMMAND_LINE_BYTES", "512"),
];

fn valid_values() -> Vec<(&'static str, &'static str)> {
    [vec![DATABASE, PROFILE], OPTIONS.to_vec()].concat()
}

fn parse(values: &[(&str, &str)]) -> Result<Config, ConfigError> {
    Config::from_lookup(|key| {
        values
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| (*value).to_owned())
    })
}

fn replace<'a>(values: &mut Vec<(&'a str, &'a str)>, key: &'a str, value: &'a str) {
    values.retain(|(name, _)| *name != key);
    values.push((key, value));
}

fn invalid_os_value() -> OsString {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[0xd800])
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![0xff])
    }
}

#[test]
fn unset_profile_preserves_standalone_config_and_never_reads_input_options() {
    let config = Config::from_lookup(|key| {
        assert!(
            !OPTIONS.iter().any(|(name, _)| *name == key),
            "disabled input option must remain unread: {key}"
        );
        (key == DATABASE.0).then(|| DATABASE.1.to_owned())
    })
    .expect("standalone defaults without input profile");
    assert_eq!(config.smtp_input, None);
    assert!(config.submission_bind.is_none());
    assert!(config.smtps_bind.is_none());
    assert!(config.tls.is_none());
    assert!(config.npm_sync.is_none());
    let invalid_options: Vec<_> = std::iter::once(DATABASE)
        .chain(OPTIONS.iter().map(|(key, _)| (*key, "not-a-valid-value")))
        .collect();
    assert_eq!(parse(&invalid_options).unwrap().smtp_input, None);
}

#[test]
fn active_profile_has_no_silent_parser_or_size_defaults() {
    for (missing, _) in OPTIONS {
        let mut values = valid_values();
        values.retain(|(key, _)| *key != missing);
        assert_eq!(parse(&values).unwrap_err().field, missing);
    }
    let config = parse(&valid_values()).expect("explicit known input profile");
    let expected = SmtpInputProfile {
        rfc1869_strict: true,
        address_profile: SmtpAddressProfile::Strict,
        max_message_bytes: 0,
        max_command_bytes: 512,
    };
    let copied = expected;
    assert_eq!(expected, copied);
    assert_eq!(config.smtp_input, Some(expected));
    // A configured parser alone requires no listener, TLS, rauth or NPM service.
    assert!(config.submission_bind.is_none() && config.smtps_bind.is_none());
    assert!(config.tls.is_none() && config.npm_sync.is_none());
}

#[test]
fn all_explicit_strictness_address_and_numeric_boundary_choices_are_preserved() {
    for (strict_value, strict) in [("true", true), ("false", false)] {
        for (address_value, address) in [
            ("strict", SmtpAddressProfile::Strict),
            ("postel", SmtpAddressProfile::Postel),
        ] {
            for (size_value, size) in [("0", 0), ("9007199254740991", 9_007_199_254_740_991)] {
                for (line_value, line) in [("2", 2), ("65536", 65_536)] {
                    let values = [
                        DATABASE,
                        PROFILE,
                        ("SMTP_RFC1869_STRICT", strict_value),
                        ("SMTP_ADDRESS_PROFILE", address_value),
                        ("SMTP_MAX_MESSAGE_BYTES", size_value),
                        ("SMTP_COMMAND_LINE_BYTES", line_value),
                    ];
                    let actual = parse(&values)
                        .unwrap()
                        .smtp_input
                        .expect("explicit input profile");
                    assert_eq!(
                        actual,
                        SmtpInputProfile {
                            rfc1869_strict: strict,
                            address_profile: address,
                            max_message_bytes: size,
                            max_command_bytes: line,
                        }
                    );
                }
            }
        }
    }
}

#[test]
fn unknown_or_nonexact_profile_fails_before_reading_dependent_values() {
    for invalid in [
        "",
        " ",
        "haraka",
        "haraka-3.3.4",
        "Haraka-3.3.5",
        "haraka-3.3.5 ",
        " haraka-3.3.5",
        "haraka-3.3.5\n",
        "future-profile",
    ] {
        let result = Config::from_lookup(|key| {
            assert!(
                !OPTIONS.iter().any(|(name, _)| *name == key),
                "unknown profile must not consume dependent settings"
            );
            match key {
                "DATABASE_URL" => Some(DATABASE.1.to_owned()),
                "SMTP_INPUT_PROFILE" => Some(invalid.to_owned()),
                _ => None,
            }
        });
        assert_eq!(result.unwrap_err().field, "SMTP_INPUT_PROFILE");
    }
}

#[test]
fn bool_and_address_modes_are_exact_and_report_their_own_fields() {
    for invalid in [
        "", "1", "0", "True", "FALSE", "yes", "on", " true", "false ", "true\n", "postel",
    ] {
        let mut values = valid_values();
        replace(&mut values, "SMTP_RFC1869_STRICT", invalid);
        assert_eq!(parse(&values).unwrap_err().field, "SMTP_RFC1869_STRICT");
    }
    for invalid in [
        "", "Strict", "LEGACYL", "true", "false", "strict ", " postel", "postel\n", "unknown",
    ] {
        let mut values = valid_values();
        replace(&mut values, "SMTP_ADDRESS_PROFILE", invalid);
        assert_eq!(parse(&values).unwrap_err().field, "SMTP_ADDRESS_PROFILE");
    }
}

#[test]
fn message_limit_requires_canonical_unsigned_decimal_within_js_exact_integer_range() {
    for invalid in [
        "",
        " ",
        "00",
        "01",
        "000512",
        "+1",
        "-0",
        "-1",
        "1.0",
        "1e3",
        "0x10",
        "0b10",
        "1_000",
        "NaN",
        "Infinity",
        " 1",
        "1 ",
        "1\n",
        "1\r\n",
        "１",
        "١",
        "9007199254740992",
        "18446744073709551615",
        "18446744073709551616",
    ] {
        let mut values = valid_values();
        replace(&mut values, "SMTP_MAX_MESSAGE_BYTES", invalid);
        assert_eq!(parse(&values).unwrap_err().field, "SMTP_MAX_MESSAGE_BYTES");
    }
    for value in ["1", "512", "65536", "9007199254740990"] {
        let mut values = valid_values();
        replace(&mut values, "SMTP_MAX_MESSAGE_BYTES", value);
        assert_eq!(
            parse(&values)
                .unwrap()
                .smtp_input
                .unwrap()
                .max_message_bytes,
            value.parse::<u64>().unwrap()
        );
    }
}

#[test]
fn command_limit_is_canonical_decimal_and_counts_crlf_within_two_to_65536() {
    for invalid in [
        "",
        "0",
        "1",
        "00",
        "02",
        "000512",
        "+2",
        "-2",
        "2.0",
        "2e1",
        "0x200",
        "512_0",
        " 512",
        "512 ",
        "512\n",
        "５１２",
        "٥١٢",
        "65537",
        "9007199254740991",
        "18446744073709551616",
    ] {
        let mut values = valid_values();
        replace(&mut values, "SMTP_COMMAND_LINE_BYTES", invalid);
        assert_eq!(parse(&values).unwrap_err().field, "SMTP_COMMAND_LINE_BYTES");
    }
    for value in ["3", "511", "512", "513", "65535"] {
        let mut values = valid_values();
        replace(&mut values, "SMTP_COMMAND_LINE_BYTES", value);
        assert_eq!(
            parse(&values)
                .unwrap()
                .smtp_input
                .unwrap()
                .max_command_bytes,
            value.parse::<usize>().unwrap()
        );
    }
}

#[test]
fn invalid_unicode_is_rejected_only_for_consumed_input_settings() {
    for invalid_key in
        std::iter::once("SMTP_INPUT_PROFILE").chain(OPTIONS.iter().map(|(key, _)| *key))
    {
        let values = valid_values();
        let result = Config::from_os_lookup(|key| {
            if key == invalid_key {
                Some(invalid_os_value())
            } else {
                values
                    .iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| OsString::from(*value))
            }
        });
        assert_eq!(result.unwrap_err().field, "environment");
    }
    let config = Config::from_os_lookup(|key| {
        if OPTIONS.iter().any(|(name, _)| *name == key) {
            panic!("inactive option must not be consumed");
        }
        (key == "DATABASE_URL").then(|| OsString::from(DATABASE.1))
    })
    .unwrap();
    assert_eq!(config.smtp_input, None);
    // A lookup containing unusable OS strings is harmless while profile is absent.
    let config = Config::from_os_lookup(|key| {
        if OPTIONS.iter().any(|(name, _)| *name == key) {
            Some(invalid_os_value())
        } else if key == "DATABASE_URL" {
            Some(OsString::from(DATABASE.1))
        } else {
            None
        }
    })
    .unwrap();
    assert_eq!(config.smtp_input, None);
}

#[test]
fn profile_is_independent_of_listener_selection_and_diagnostics_keep_database_secret_private() {
    for (submission, smtps) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut values = valid_values();
        if submission || smtps {
            values.push(("TLS_CERT_FILE", "/unmounted/synthetic.pem"));
        }
        if submission {
            values.push(("SUBMISSION_BIND", "127.0.0.1:1587"));
        }
        if smtps {
            values.push(("SMTPS_BIND", "127.0.0.1:1465"));
        }
        let config = parse(&values).unwrap();
        assert!(config.smtp_input.is_some());
        assert_eq!(config.submission_bind.is_some(), submission);
        assert_eq!(config.smtps_bind.is_some(), smtps);
        assert!(!format!("{config:?}").contains("fake-secret"));
    }
    let marker = "synthetic-private-invalid-number";
    let mut values = valid_values();
    replace(&mut values, "SMTP_MAX_MESSAGE_BYTES", marker);
    let error = parse(&values).unwrap_err();
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains(marker));
    assert!(!rendered.contains("fake-secret"));
}
