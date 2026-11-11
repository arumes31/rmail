//! Integration tests for the bounded SRS0/SRS1 implementation.
//!
//! Reference addresses were generated independently with Python's `hmac`,
//! `hashlib` and `base64` modules using the libsrs2/Mail::SRS algorithm:
//! ASCII-lowercase each hash input, concatenate without separators, HMAC-SHA1
//! and take the first four standard-base64 characters. The timestamp is
//! `floor(unix_seconds / 86400) mod 1024` as two uppercase base32 characters.

use rmail::srs::{
    self, MAX_ADDRESS_BYTES, MAX_DOMAIN_BYTES, MAX_HASH_LENGTH, MAX_SECRET_BYTES, Srs, SrsConfig,
    SrsError, SrsKind,
};

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const SECOND_SECRET: &str = "fedcba9876543210fedcba9876543210";
const NOW: u64 = 1_700_000_000;
const DAY: u64 = 86_400;
const ALIAS: &str = "mx.forward.example";

fn engine() -> Srs {
    Srs::new(SECRET).expect("test secret is valid")
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from_digit(u32::from(byte >> 4), 16).unwrap());
        output.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap());
    }
    output
}

#[test]
fn forward_srs0_matches_independent_reference_vector() {
    let forwarded = engine()
        .forward("alice@example.com", ALIAS, NOW)
        .expect("forward");

    assert_eq!(
        forwarded.address,
        "SRS0=OLIT=G3=example.com=alice@mx.forward.example"
    );
    assert_eq!(forwarded.kind, SrsKind::Srs0);
    assert_eq!(forwarded.timestamp_days, Some(219));
    assert_eq!(forwarded.timestamp_token.as_deref(), Some("G3"));
    assert_eq!(forwarded.short_hash, "OLIT");
    assert_eq!(srs::timestamp_token(NOW), "G3");
    assert_eq!(srs::day_slot(NOW), 219);
}

#[test]
fn forward_reverse_round_trip_preserves_local_and_domain() {
    let srs = engine();
    let sender = "Alice.Smith+tag@Example.COM";
    let forwarded = srs.forward(sender, ALIAS, NOW).expect("forward");

    assert!(forwarded.address.starts_with("SRS0="));
    assert!(forwarded.address.contains("=Example.COM=Alice.Smith+tag@"));

    let reversed = srs.reverse(&forwarded.address, NOW).expect("reverse");
    assert_eq!(reversed.address, sender);
    assert_eq!(reversed.kind, SrsKind::Srs0);
    assert_eq!(reversed.timestamp_days, Some(219));
    assert_eq!(reversed.age_days, Some(0));
    assert_eq!(reversed.short_hash, forwarded.short_hash);
}

#[test]
fn srs1_wraps_srs0_and_reverses_one_hop() {
    let srs = engine();
    let first = srs
        .forward("alice@example.com", ALIAS, NOW)
        .expect("first hop");
    let second = srs.forward(&first.address, ALIAS, NOW).expect("second hop");

    assert_eq!(second.kind, SrsKind::Srs1);
    assert_eq!(
        second.address,
        "SRS1=/qD6=mx.forward.example==OLIT=G3=example.com=alice@mx.forward.example"
    );
    assert_eq!(second.short_hash, "/qD6");
    assert_eq!(second.timestamp_days, None);
    assert_eq!(second.timestamp_token, None);

    let reversed = srs.reverse(&second.address, NOW).expect("reverse SRS1");
    assert_eq!(reversed.address, first.address);
    assert_eq!(reversed.kind, SrsKind::Srs1);
    assert_eq!(reversed.timestamp_days, None);
    assert_eq!(reversed.age_days, None);
    assert_eq!(reversed.short_hash, "/qD6");

    let original = srs
        .reverse(&reversed.address, NOW)
        .expect("reverse SRS0 after SRS1");
    assert_eq!(original.address, "alice@example.com");
}

#[test]
fn srs1_flattens_a_prior_srs1_with_the_new_secret() {
    let first_hop = engine()
        .forward("alice@example.com", ALIAS, NOW)
        .expect("first hop");
    let second_hop = engine()
        .forward(&first_hop.address, ALIAS, NOW)
        .expect("second hop");

    let second_forwarder = Srs::new(SECOND_SECRET).expect("second secret");
    let third_hop = second_forwarder
        .forward(&second_hop.address, "mx2.forward.example", NOW)
        .expect("third hop");

    assert_eq!(third_hop.kind, SrsKind::Srs1);
    assert_eq!(
        third_hop.address,
        "SRS1=t0+q=mx.forward.example==OLIT=G3=example.com=alice@mx2.forward.example"
    );

    let reversed = second_forwarder
        .reverse(&third_hop.address, NOW)
        .expect("reverse third hop");
    assert_eq!(reversed.address, first_hop.address);
    assert_eq!(reversed.kind, SrsKind::Srs1);
}

#[test]
fn srs1_reversal_does_not_apply_an_timestamp_window() {
    let srs = engine();
    let first = srs
        .forward("alice@example.com", ALIAS, NOW)
        .expect("first hop");
    let second = srs.forward(&first.address, ALIAS, NOW).expect("second hop");

    // SRS1 carries no timestamp. Reversing it a decade later must still yield
    // the prior hop's SRS0 address.
    let reversed = srs
        .reverse(&second.address, NOW + 10 * 365 * DAY)
        .expect("SRS1 has no timestamp");
    assert_eq!(reversed.address, first.address);
}

#[test]
fn maximal_srs0_wrap_stays_reversible_within_bounds() {
    let srs = engine();
    let domain = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63)
    );
    assert_eq!(domain.len(), 255);
    let local = "l".repeat(64);
    let inner = format!("SRS0={}=G3={domain}={local}@{domain}", "A".repeat(16));

    let wrapped = srs
        .forward(&inner, ALIAS, NOW)
        .expect("maximal SRS0 can be wrapped");
    assert_eq!(wrapped.kind, SrsKind::Srs1);
    assert!(wrapped.address.len() <= MAX_ADDRESS_BYTES);

    let reversed = srs
        .reverse(&wrapped.address, NOW)
        .expect("wrapped maximal address is reversible");
    assert_eq!(reversed.address, inner);
    assert_eq!(reversed.kind, SrsKind::Srs1);
}

#[test]
fn timestamp_boundaries_are_inclusive() {
    let srs = engine();
    let forwarded = srs
        .forward("alice@example.com", ALIAS, NOW)
        .expect("forward");

    let at_limit = srs
        .reverse(&forwarded.address, NOW + 21 * DAY)
        .expect("age 21 is accepted");
    assert_eq!(at_limit.age_days, Some(21));

    let expired = srs
        .reverse(&forwarded.address, NOW + 22 * DAY - 1)
        .expect_err("age 22 is rejected");
    assert_eq!(
        expired,
        SrsError::TimestampOutOfWindow {
            age_days: 22,
            max_age_days: 21,
        }
    );
}

#[test]
fn zero_day_window_accepts_only_the_current_day() {
    let srs = Srs::with_config(
        SECRET,
        SrsConfig {
            max_age_days: 0,
            ..SrsConfig::default()
        },
    )
    .expect("config");

    let forwarded = srs
        .forward("alice@example.com", ALIAS, NOW)
        .expect("forward");
    assert_eq!(
        srs.reverse(&forwarded.address, NOW)
            .expect("same day")
            .age_days,
        Some(0)
    );
    assert_eq!(
        srs.reverse(&forwarded.address, NOW + DAY)
            .expect_err("next day"),
        SrsError::TimestampOutOfWindow {
            age_days: 1,
            max_age_days: 0,
        }
    );
}

#[test]
fn future_timestamps_are_outside_the_window() {
    let srs = engine();
    let forwarded = srs
        .forward("alice@example.com", ALIAS, NOW)
        .expect("forward");

    // The address was stamped for day 219; treat "now" as the previous day.
    // The ring normalizes this to an age of 1023 days, which is rejected.
    let error = srs
        .reverse(&forwarded.address, NOW - DAY)
        .expect_err("future timestamp");
    assert_eq!(
        error,
        SrsError::TimestampOutOfWindow {
            age_days: 1023,
            max_age_days: 21,
        }
    );
}

#[test]
fn expired_timestamp_is_rejected() {
    let srs = engine();
    let forwarded = srs
        .forward("alice@example.com", ALIAS, NOW)
        .expect("forward");

    assert_eq!(
        srs.reverse(&forwarded.address, NOW + 30 * DAY)
            .expect_err("expired"),
        SrsError::TimestampOutOfWindow {
            age_days: 30,
            max_age_days: 21,
        }
    );
}

#[test]
fn wrong_secret_is_rejected() {
    let forwarded = engine()
        .forward("alice@example.com", ALIAS, NOW)
        .expect("forward");
    let other = Srs::new(SECOND_SECRET).expect("valid other secret");

    assert_eq!(
        other
            .reverse(&forwarded.address, NOW)
            .expect_err("wrong secret"),
        SrsError::HashMismatch
    );
}

#[test]
fn tampered_hash_and_local_part_are_rejected() {
    let srs = engine();
    let forwarded = srs
        .forward("alice@example.com", ALIAS, NOW)
        .expect("forward");

    let tampered_hash = forwarded.address.replacen("SRS0=OLIT", "SRS0=PMIT", 1);
    assert_eq!(
        srs.reverse(&tampered_hash, NOW).expect_err("tampered hash"),
        SrsError::HashMismatch
    );

    let tampered_local = forwarded.address.replacen("=alice@", "=alicf@", 1);
    assert_eq!(
        srs.reverse(&tampered_local, NOW)
            .expect_err("tampered local part"),
        SrsError::HashMismatch
    );

    let tampered_domain = forwarded
        .address
        .replacen("=example.com=", "=example.net=", 1);
    assert_eq!(
        srs.reverse(&tampered_domain, NOW)
            .expect_err("tampered domain"),
        SrsError::HashMismatch
    );
}

#[test]
fn verification_is_case_insensitive_but_preserves_original_case() {
    let srs = engine();
    let forwarded = srs
        .forward("Alice@Example.COM", ALIAS, NOW)
        .expect("forward");

    // The original address is reproduced with its exact local-part and domain
    // case when the wire fields retain that case.
    assert_eq!(
        srs.reverse(&forwarded.address, NOW)
            .expect("exact case")
            .address,
        "Alice@Example.COM"
    );

    // Tags, timestamp, hash and domain are matched case-insensitively. The
    // recovered local part is exactly the one carried in the address.
    let smashed =
        forwarded
            .address
            .replacen("SRS0=OLIT=G3=Example.COM", "srs0=olit=g3=example.com", 1);
    let reversed = srs.reverse(&smashed, NOW).expect("case-smashed wire form");
    assert_eq!(reversed.address, "Alice@example.com");
    assert_eq!(reversed.short_hash, "olit");
}

#[test]
fn secret_rotation_accepts_old_and_new_addresses() {
    let mut srs = Srs::new(SECRET).expect("primary secret");
    let old = srs
        .forward("alice@example.com", ALIAS, NOW)
        .expect("old address");

    srs.add_secret(SECOND_SECRET).expect("rotation secret");
    assert_eq!(srs.secret_count(), 2);
    assert_eq!(
        srs.reverse(&old.address, NOW).expect("old secret").address,
        "alice@example.com"
    );

    // New addresses still use the first (primary) secret.
    let new = srs
        .forward("bob@example.com", ALIAS, NOW)
        .expect("new address");
    let second_only = Srs::new(SECOND_SECRET).expect("second secret only");
    assert_eq!(
        second_only
            .reverse(&new.address, NOW)
            .expect_err("new address is primary-signed"),
        SrsError::HashMismatch
    );
    assert!(srs.reverse(&new.address, NOW).is_ok());
}

#[test]
fn multiple_secrets_can_be_supplied_up_front() {
    let srs = Srs::with_secrets([SECRET, SECOND_SECRET], SrsConfig::default()).expect("secrets");
    assert_eq!(srs.secret_count(), 2);

    let first = Srs::new(SECRET)
        .expect("first")
        .forward("a@example.com", ALIAS, NOW)
        .expect("first address");
    let second = Srs::new(SECOND_SECRET)
        .expect("second")
        .forward("b@example.com", ALIAS, NOW)
        .expect("second address");

    assert!(srs.reverse(&first.address, NOW).is_ok());
    assert!(srs.reverse(&second.address, NOW).is_ok());
}

#[test]
fn longer_hashes_and_short_prefix_compatibility() {
    let srs = Srs::with_config(
        SECRET,
        SrsConfig {
            hash_length: 8,
            hash_min: 4,
            ..SrsConfig::default()
        },
    )
    .expect("hash config");

    let forwarded = srs
        .forward("alice@example.com", ALIAS, NOW)
        .expect("forward");
    let wire_hash = forwarded
        .address
        .split('=')
        .nth(1)
        .expect("hash field")
        .to_string();
    assert_eq!(wire_hash.len(), MAX_HASH_LENGTH.min(8));
    assert_eq!(forwarded.short_hash, wire_hash);

    // The full configured hash verifies.
    assert_eq!(
        srs.reverse(&forwarded.address, NOW)
            .expect("full hash")
            .address,
        "alice@example.com"
    );

    // A four-character prefix is accepted because hash_min is four, matching
    // libsrs2's short-hash compatibility behavior.
    let short = forwarded.address.replacen(&wire_hash, &wire_hash[..4], 1);
    assert_eq!(
        srs.reverse(&short, NOW).expect("short hash").address,
        "alice@example.com"
    );

    // Three characters are below hash_min and are structurally invalid.
    let too_short = forwarded.address.replacen(&wire_hash, &wire_hash[..3], 1);
    assert_eq!(
        srs.reverse(&too_short, NOW).expect_err("too short"),
        SrsError::InvalidHashToken
    );
}

#[test]
fn malformed_addresses_are_rejected() {
    let srs = engine();
    let cases = [
        ("", SrsError::AddressEmpty),
        ("alice", SrsError::AddressMissingAt),
        ("a@b@c", SrsError::AddressMultipleAt),
        ("@example.com", SrsError::EmptyLocalPart),
        ("alice@", SrsError::EmptyDomain),
        ("ali ce@example.com", SrsError::AddressNotAscii),
        ("alice@exa mple.com", SrsError::AddressNotAscii),
        ("alice@-example.com", SrsError::DomainInvalid),
        ("alice@example-.com", SrsError::DomainInvalid),
        ("alice@example..com", SrsError::DomainInvalid),
        ("alice@example.com.", SrsError::DomainInvalid),
        (".alice@example.com", SrsError::LocalPartInvalid),
        ("alice.@example.com", SrsError::LocalPartInvalid),
        ("a..b@example.com", SrsError::LocalPartInvalid),
        ("\"alice\"@example.com", SrsError::LocalPartInvalid),
        ("alice(comment)@example.com", SrsError::LocalPartInvalid),
        ("ü@example.com", SrsError::AddressNotAscii),
        ("<alice@example.com>", SrsError::DomainInvalid),
    ];

    for (input, expected) in cases {
        assert_eq!(
            srs.forward(input, ALIAS, NOW)
                .expect_err("malformed sender"),
            expected,
            "input: {input:?}"
        );
    }
}

#[test]
fn malformed_srs_addresses_are_rejected() {
    let srs = engine();
    let cases = [
        (
            "SRS0=OLIT=G3=example.com@mx.forward.example",
            SrsError::MalformedSrs0,
        ),
        (
            "SRS0=OLIT=G3=example.com=@mx.forward.example",
            SrsError::MalformedSrs0,
        ),
        (
            "SRS0=OLIT=A8=example.com=alice@mx.forward.example",
            SrsError::BadTimestamp,
        ),
        (
            "SRS0=OLI!=G3=example.com=alice@mx.forward.example",
            SrsError::InvalidHashToken,
        ),
        ("SRS0=OLIT=G3=example.com=alice", SrsError::AddressMissingAt),
        (
            "SRS1=A1k7=example.com@mx.forward.example",
            SrsError::MalformedSrs1,
        ),
        (
            "SRS1=A1k7=example.com=OLIT=G3=example.com=alice@mx.forward.example",
            SrsError::MalformedSrs1,
        ),
        (
            "SRS2=OLIT=G3=example.com=alice@mx.forward.example",
            SrsError::NotSrsAddress,
        ),
        (
            "SRS0+OLIT+G3+example.com+alice@mx.forward.example",
            SrsError::NotSrsAddress,
        ),
    ];

    for (input, expected) in cases {
        assert_eq!(
            srs.reverse(input, NOW).expect_err("malformed SRS address"),
            expected,
            "input: {input:?}"
        );
    }
}

#[test]
fn long_inputs_are_bounded() {
    let srs = engine();

    let huge = "a".repeat(MAX_ADDRESS_BYTES + 1);
    assert_eq!(
        srs.forward(&huge, ALIAS, NOW).expect_err("huge input"),
        SrsError::AddressTooLong {
            len: MAX_ADDRESS_BYTES + 1,
        }
    );

    let long_local = format!("{}@example.com", "a".repeat(65));
    assert_eq!(
        srs.forward(&long_local, ALIAS, NOW)
            .expect_err("long local part"),
        SrsError::LocalPartTooLong { len: 65 }
    );

    let long_domain = format!("alice@{}", "a".repeat(MAX_DOMAIN_BYTES + 1));
    assert_eq!(
        srs.forward(&long_domain, ALIAS, NOW)
            .expect_err("long domain"),
        SrsError::DomainTooLong {
            len: MAX_DOMAIN_BYTES + 1,
        }
    );

    let long_alias = "a".repeat(MAX_DOMAIN_BYTES + 1);
    assert_eq!(
        srs.forward("alice@example.com", &long_alias, NOW)
            .expect_err("long alias"),
        SrsError::InvalidAliasDomain
    );

    assert_eq!(
        srs.forward("alice@example.com", "user@example.com", NOW)
            .expect_err("alias with @"),
        SrsError::InvalidAliasDomain
    );
}

#[test]
fn secret_bounds_are_enforced() {
    assert_eq!(
        Srs::new("").expect_err("empty secret"),
        SrsError::SecretLength { len: 0 }
    );
    assert_eq!(
        Srs::new(&"s".repeat(15)).expect_err("short secret"),
        SrsError::SecretLength { len: 15 }
    );
    assert_eq!(
        Srs::new(&"s".repeat(MAX_SECRET_BYTES + 1)).expect_err("long secret"),
        SrsError::SecretLength {
            len: MAX_SECRET_BYTES + 1,
        }
    );
    assert_eq!(
        Srs::with_secrets(std::iter::empty::<&str>(), SrsConfig::default())
            .expect_err("no secrets"),
        SrsError::NoSecrets
    );
    let too_many = vec![SECRET; 9];
    assert_eq!(
        Srs::with_secrets(too_many, SrsConfig::default()).expect_err("too many secrets"),
        SrsError::TooManySecrets
    );

    let mut srs = engine();
    assert_eq!(
        srs.add_secret("short").expect_err("short rotation secret"),
        SrsError::SecretLength { len: 5 }
    );
}

#[test]
fn configuration_bounds_are_enforced() {
    assert_eq!(
        Srs::with_config(
            SECRET,
            SrsConfig {
                max_age_days: 366,
                ..SrsConfig::default()
            },
        )
        .expect_err("max age"),
        SrsError::InvalidMaxAge { days: 366 }
    );
    assert_eq!(
        Srs::with_config(
            SECRET,
            SrsConfig {
                hash_length: 3,
                hash_min: 3,
                ..SrsConfig::default()
            },
        )
        .expect_err("short hash"),
        SrsError::InvalidHashLength { length: 3 }
    );
    assert_eq!(
        Srs::with_config(
            SECRET,
            SrsConfig {
                hash_length: MAX_HASH_LENGTH + 1,
                hash_min: 4,
                ..SrsConfig::default()
            },
        )
        .expect_err("long hash"),
        SrsError::InvalidHashLength {
            length: MAX_HASH_LENGTH + 1,
        }
    );
    assert_eq!(
        Srs::with_config(
            SECRET,
            SrsConfig {
                hash_length: 8,
                hash_min: 3,
                ..SrsConfig::default()
            },
        )
        .expect_err("hash min below floor"),
        SrsError::InvalidHashMin {
            minimum: 3,
            hash_length: 8,
        }
    );
    assert_eq!(
        Srs::with_config(
            SECRET,
            SrsConfig {
                hash_length: 4,
                hash_min: 5,
                ..SrsConfig::default()
            },
        )
        .expect_err("hash min above length"),
        SrsError::InvalidHashMin {
            minimum: 5,
            hash_length: 4,
        }
    );
    assert!(
        Srs::with_config(
            SECRET,
            SrsConfig {
                max_age_days: 365,
                ..SrsConfig::default()
            },
        )
        .is_ok()
    );
}

#[test]
fn detects_structurally_valid_srs_addresses() {
    let srs = engine();
    let first = srs
        .forward("alice@example.com", ALIAS, NOW)
        .expect("forward");
    let second = srs.forward(&first.address, ALIAS, NOW).expect("wrap");

    assert!(srs::is_srs_address(&first.address));
    assert!(srs::is_srs_address(&second.address));
    assert!(srs::is_srs_address(&first.address.to_ascii_lowercase()));
    assert!(!srs::is_srs_address("alice@example.com"));
    assert!(!srs::is_srs_address("SRS0=OLIT=G3=example.com=alice"));
    assert!(!srs::is_srs_address("SRS0=bad@example.com"));
}

#[test]
fn hmac_sha1_known_vectors() {
    // RFC 2202 test cases 1-5.
    assert_eq!(
        hex(&srs::hmac_sha1(&[0x0b; 20], b"Hi There")),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
    assert_eq!(
        hex(&srs::hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
    assert_eq!(
        hex(&srs::hmac_sha1(&[0xaa; 20], &[0xdd; 50])),
        "125d7342b9ac11cd91a39af48aa17b4f63f175d3"
    );
    assert_eq!(
        hex(&srs::hmac_sha1(&[0x0c; 20], b"Test With Truncation")),
        "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"
    );
    assert_eq!(
        hex(&srs::hmac_sha1(
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "aa4ae5e15272d00e95705637ce8a3b55ed402112"
    );
}

#[test]
fn sha1_known_vectors() {
    assert_eq!(
        hex(&srs::sha1_digest(b"")),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
        hex(&srs::sha1_digest(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex(&srs::sha1_digest(
            b"The quick brown fox jumps over the lazy dog"
        )),
        "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
    );
}

#[test]
fn timestamp_tokens_round_trip_at_slot_boundaries() {
    for slot in [0, 1, 31, 32, 219, 1022, 1023] {
        let token = srs::encode_timestamp_slot(slot);
        assert_eq!(token.len(), 2);
        assert_eq!(srs::decode_timestamp(&token).expect("decode"), slot);
        assert_eq!(
            srs::decode_timestamp(&token.to_ascii_lowercase()).expect("case-insensitive decode"),
            slot
        );
    }
    assert_eq!(srs::encode_timestamp_slot(1024), "AA");
    assert_eq!(
        srs::decode_timestamp("A8").expect_err("not base32"),
        SrsError::BadTimestamp
    );
}
