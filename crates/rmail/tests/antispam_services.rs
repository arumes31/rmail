//! MX content filter against real rspamd and ClamAV containers (lab compose
//! images). Proves the wiring: clean mail passes with a score, GTUBE is
//! rejected by rspamd, EICAR by ClamAV, and the controller accepts learning.
//! Run with `RMAIL_TEST_RSPAMD_HOST` / `RMAIL_TEST_CLAMAV_HOST` set.

const CLEAN: &[u8] = b"From: Anna <anna@example.org>\r\n\
To: bob@example.test\r\n\
Subject: Lunch on Thursday\r\n\
Message-ID: <lunch-1@example.org>\r\n\
Date: Thu, 12 Nov 2026 10:00:00 +0000\r\n\
\r\n\
Hi Bob, are we still meeting for lunch on Thursday at the usual place near\r\n\
the station? I can bring the printed project plan and the budget numbers we\r\n\
talked about last week, so we can go through them together afterwards.\r\n";

const GTUBE: &[u8] = b"From: a@example.org\r\nTo: bob@example.test\r\nSubject: test\r\n\r\n\
XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X\r\n";

const EICAR: &[u8] = br"From: a@example.org
To: bob@example.test
Subject: eicar

X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires the lab rspamd and clamav containers"]
async fn scanners_reject_test_patterns_and_accept_learning() {
    let rspamd = std::env::var("RMAIL_TEST_RSPAMD_HOST").expect("rspamd host");
    let clamav = std::env::var("RMAIL_TEST_CLAMAV_HOST").expect("clamav host");
    let filter = rmail::mx::ContentFilter::from_lookup(|key| match key {
        "RSPAMD_HOST" => Some(rspamd.clone()),
        "CLAMAV_HOST" => Some(clamav.clone()),
        _ => None,
    })
    .unwrap();
    let check = |message: &'static [u8]| {
        filter.check(
            message,
            Some("anna@example.org"),
            &["bob@example.test"],
            Some("mx.example.org"),
            Some("192.0.2.10".parse().unwrap()),
            false,
        )
    };

    let clean = check(CLEAN).await.expect("clean mail is accepted");
    assert!(
        clean.headers.contains("X-Spam-Score: "),
        "{}",
        clean.headers
    );
    assert!(!clean.quarantine);

    let spam = check(GTUBE).await.expect_err("GTUBE is refused");
    assert_eq!(spam.code, 554, "{spam:?}");

    let virus = check(EICAR).await.expect_err("EICAR is refused");
    assert_eq!(virus.code, 554, "{virus:?}");
    assert!(virus.text.contains("virus"), "{virus:?}");

    let controller = rmail::rspamd::RspamdClient::new(rmail::rspamd::RspamdConfig {
        host: rspamd.clone(),
        port: 11_334,
        ..Default::default()
    })
    .unwrap();
    controller
        .learn(CLEAN, false, None)
        .await
        .expect("controller accepts ham");
}
