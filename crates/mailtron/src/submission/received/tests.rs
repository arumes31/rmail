use super::*;
use crate::{
    attachment_primitives::CalendarFields,
    envelope_address::{EnvelopeProfile, parse_envelope},
};

fn context<'a>(mail: &'a crate::envelope_address::EnvelopeAddress) -> ReceivedObservation<'a> {
    ReceivedObservation {
        greeting: "client.example.invalid",
        esmtp: true,
        authenticated: true,
        peer_ip: "192.0.2.15".parse().unwrap(),
        cipher: Some("TLS_AES_256_GCM_SHA384"),
        transaction_id: "A1B2C3D4-1234-4ABC-8123-123456789ABC.2",
        mail,
        calendar: CalendarFields {
            year: 2026,
            month: 10,
            day: 25,
            dow: 0,
            hour: 2,
            minute: 30,
            second: 5,
            offset_minutes: -60,
        },
    }
}

#[test]
fn source_received_uses_real_observation_fields_and_exact_folding() {
    let settings = ReceivedSettings::new(
        "mx.example.invalid",
        "Mailtron",
        "Europe/Vienna",
        true,
        4096,
    )
    .unwrap();
    let mail = parse_envelope("<a@example.invalid>", EnvelopeProfile::Strict).unwrap();
    let text = format_received(&settings, context(&mail)).unwrap();
    assert_eq!(
        text,
        "Received: from client.example.invalid ([192.0.2.15])\r\n\tby mx.example.invalid (Mailtron) with ESMTPSA id A1B2C3D4-1234-4ABC-8123-123456789ABC.2\r\n\tenvelope-from <a@example.invalid>\r\n\ttls TLS_AES_256_GCM_SHA384 (authenticated bits=0);\r\n\tSun, 25 Oct 2026 02:30:05 +0100\r\n"
    );
}

#[test]
fn received_helo_null_reverse_path_and_mapped_peer_stay_distinct() {
    let settings =
        ReceivedSettings::new("mx.example.invalid", "Mailtron", "UTC", true, 4096).unwrap();
    let mail = parse_envelope("<>", EnvelopeProfile::Strict).unwrap();
    let mut value = context(&mail);
    value.esmtp = false;
    value.authenticated = false;
    value.cipher = None;
    value.peer_ip = "::ffff:192.0.2.15".parse().unwrap();
    value.calendar.offset_minutes = 0;
    let text = format_received(&settings, value).unwrap();
    assert!(text.contains("([::ffff:192.0.2.15])\r\n"));
    assert!(text.contains(" with SMTP id "));
    assert!(text.contains("envelope-from <>;\r\n"));
    assert!(text.ends_with(" +0000\r\n"));
    assert!(!text.contains("authenticated"));
    assert!(!text.contains("tls "));
}

#[test]
fn received_configuration_and_reflected_values_cannot_inject_headers() {
    for host in ["", "mx\r\nX: y", "mx\0"] {
        assert!(ReceivedSettings::new(host, "Mailtron", "UTC", true, 4096).is_err());
    }
    let settings =
        ReceivedSettings::new("mx.example.invalid", "Mailtron", "UTC", true, 4096).unwrap();
    let mail = parse_envelope("<a@example.invalid>", EnvelopeProfile::Strict).unwrap();
    let mut value = context(&mail);
    value.greeting = "peer\r\nX: y";
    assert!(format_received(&settings, value).is_err());
    let mut value = context(&mail);
    value.transaction_id = "id\n";
    assert!(format_received(&settings, value).is_err());
    let mut value = context(&mail);
    value.calendar.month = 13;
    assert!(format_received(&settings, value).is_err());
    let settings =
        ReceivedSettings::new("mx.example.invalid", "Mailtron", "UTC", true, 128).unwrap();
    assert!(format_received(&settings, context(&mail)).is_err());
}

#[test]
fn received_calendar_has_correct_western_and_fractional_hour_offsets() {
    let settings =
        ReceivedSettings::new("mx.example.invalid", "Mailtron", "Asia/Kolkata", true, 4096)
            .unwrap();
    let mail = parse_envelope("<a@example.invalid>", EnvelopeProfile::Strict).unwrap();
    let mut value = context(&mail);
    value.calendar.offset_minutes = -330;
    assert!(
        format_received(&settings, value)
            .unwrap()
            .ends_with(" +0530\r\n")
    );
    let mut value = context(&mail);
    value.calendar.offset_minutes = 210;
    assert!(
        format_received(&settings, value)
            .unwrap()
            .ends_with(" -0330\r\n")
    );
}

#[test]
fn source_received_preserves_original_ascii_domain_case() {
    let settings =
        ReceivedSettings::new("mx.example.invalid", "Mailtron", "UTC", true, 4096).unwrap();
    let mail = parse_envelope("<sender@EXAMPLE.invalid>", EnvelopeProfile::Strict).unwrap();
    assert_eq!(
        mail.host(),
        "example.invalid",
        "actual parser has a distinct normalized lookup host"
    );
    let received = format_received(&settings, context(&mail)).unwrap();
    assert!(
        received.contains("\r\n\tenvelope-from <sender@EXAMPLE.invalid>\r\n"),
        "Source received_line calls Address.format() without the use_punycode argument"
    );
    assert!(!received.contains("envelope-from <sender@example.invalid>"));
}

#[test]
fn source_received_preserves_original_idn_domain_instead_of_ace_lookup_host() {
    let settings =
        ReceivedSettings::new("mx.example.invalid", "Mailtron", "UTC", true, 4096).unwrap();
    let mail = parse_envelope("<sender@bücher.example>", EnvelopeProfile::Strict).unwrap();
    assert!(
        mail.host().is_ascii() && mail.host().starts_with("xn--"),
        "actual parser retains an ACE lookup host separately from the original domain"
    );
    let received = format_received(&settings, context(&mail)).unwrap();
    assert!(
        received.contains("\r\n\tenvelope-from <sender@bücher.example>\r\n"),
        "Source Address.format() uses original_host for the Received envelope-from observation"
    );
    assert!(!received.contains(&format!("envelope-from <sender@{}>", mail.host())));
}
