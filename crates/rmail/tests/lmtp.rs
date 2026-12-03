//! Integration tests for the bounded LMTP session and in-memory sink.
//! The session is driven with byte slices; no listener, queue or Dovecot
//! delivery is involved.

use rmail::lmtp::{Config, ConfigError, Failure, InMemorySink, Limits, Session};

fn sink(users: &[&str]) -> InMemorySink {
    InMemorySink::new(users.iter().map(|user| (*user).to_owned()))
}

fn session_with(users: &[&str], limits: Limits) -> Session<InMemorySink> {
    Session::new(
        Config {
            hostname: "mx.test".to_owned(),
            limits,
            ..Config::new("mx.test")
        },
        sink(users),
    )
    .expect("valid test policy")
}

fn test_session() -> Session<InMemorySink> {
    session_with(&["alice@example.com"], Limits::default())
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("protocol replies are ASCII in these tests")
}

fn feed(session: &mut Session<InMemorySink>, input: &str) -> String {
    text(session.feed(input.as_bytes()))
}

#[test]
fn invalid_configuration_is_rejected() {
    assert!(matches!(
        Session::new(
            Config {
                hostname: String::new(),
                limits: Limits::default(),
                ..Config::new("mx.test")
            },
            sink(&[]),
        ),
        Err(ConfigError::InvalidHostname)
    ));
    assert!(matches!(
        Session::new(
            Config {
                hostname: "mx.test".to_owned(),
                limits: Limits {
                    max_recipients: 0,
                    ..Limits::default()
                },
                ..Config::new("mx.test")
            },
            sink(&[]),
        ),
        Err(ConfigError::InvalidLimits)
    ));
}

#[test]
fn greeting_lhlo_and_quit() {
    let mut session = test_session();
    assert_eq!(text(session.greeting()), "220 mx.test LMTP ready\r\n");
    assert_eq!(
        feed(&mut session, "LHLO client.test\r\n"),
        concat!(
            "250-mx.test\r\n",
            "250-PIPELINING\r\n",
            "250-ENHANCEDSTATUSCODES\r\n",
            "250-8BITMIME\r\n",
            "250 SIZE 52428800\r\n",
        )
    );
    assert_eq!(
        feed(&mut session, "QUIT\r\n"),
        "221 2.0.0 mx.test closing connection\r\n"
    );
    assert!(session.is_closed());
    assert_eq!(feed(&mut session, "NOOP\r\n"), "");
}

#[test]
fn single_recipient_delivery_and_dot_unstuffing() {
    let mut session = test_session();
    feed(&mut session, "LHLO client.test\r\n");
    assert_eq!(
        feed(&mut session, "MAIL FROM:<sender@example.com>\r\n"),
        "250 2.1.0 Ok\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "250 2.1.5 Ok\r\n"
    );
    assert_eq!(
        feed(&mut session, "DATA\r\n"),
        "354 Start mail input; end with <CRLF>.<CRLF>\r\n"
    );
    let data = b"Subject: test\r\n\r\n..leading dot\r\nplain\r\n.\r\n";
    assert_eq!(
        text(session.feed(data)),
        "250 2.1.5 <alice@example.com> Ok\r\n"
    );
    let delivered = session.sink().delivered();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].recipient, "alice@example.com");
    assert_eq!(
        delivered[0].content,
        b"Subject: test\r\n\r\n.leading dot\r\nplain\r\n"
    );
    // The transaction is closed after the final dot.
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "503 5.5.1 Need MAIL before RCPT\r\n"
    );
}

#[test]
fn partial_recipient_failures_after_data() {
    let mut sink = sink(&["alice@example.com", "bob@example.com"]);
    sink.fail_delivery(
        "bob@example.com",
        Failure::temporary("4.2.0", "Mailbox full"),
    );
    let mut session = Session::new(Config::new("mx.test"), sink).expect("valid test policy");
    feed(&mut session, "LHLO client.test\r\n");
    feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "250 2.1.5 Ok\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<nobody@example.com>\r\n"),
        "550 5.1.1 <nobody@example.com> No such user here\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<bob@example.com>\r\n"),
        "250 2.1.5 Ok\r\n"
    );
    feed(&mut session, "DATA\r\n");
    assert_eq!(
        text(session.feed(b"hello\r\n.\r\n")),
        concat!(
            "250 2.1.5 <alice@example.com> Ok\r\n",
            "451 4.2.0 <bob@example.com> Mailbox full\r\n",
        )
    );
    let delivered = session.sink().delivered();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].recipient, "alice@example.com");
    assert_eq!(delivered[0].content, b"hello\r\n");
}

#[test]
fn recipient_limit_counts_only_accepted_recipients() {
    let limits = Limits {
        max_recipients: 2,
        ..Limits::default()
    };
    let mut session = session_with(
        &["alice@example.com", "bob@example.com", "carol@example.com"],
        limits,
    );
    feed(&mut session, "LHLO client.test\r\n");
    feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
    assert_eq!(
        feed(&mut session, "RCPT TO:<nobody@example.com>\r\n"),
        "550 5.1.1 <nobody@example.com> No such user here\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "250 2.1.5 Ok\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<bob@example.com>\r\n"),
        "250 2.1.5 Ok\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<carol@example.com>\r\n"),
        "452 4.5.3 Too many recipients\r\n"
    );
    feed(&mut session, "DATA\r\n");
    assert_eq!(
        text(session.feed(b"x\r\n.\r\n")),
        concat!(
            "250 2.1.5 <alice@example.com> Ok\r\n",
            "250 2.1.5 <bob@example.com> Ok\r\n",
        )
    );
}

#[test]
fn message_and_line_limits_reject_without_delivery() {
    let limits = Limits {
        max_message_bytes: 64,
        max_line_bytes: 16,
        ..Limits::default()
    };
    let mut session = session_with(&["alice@example.com"], limits);
    feed(&mut session, "LHLO client.test\r\n");

    assert_eq!(
        feed(&mut session, "MAIL FROM:<sender@example.com> SIZE=65\r\n"),
        "552 5.3.4 Message size exceeds fixed maximum message size\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "503 5.5.1 Need MAIL before RCPT\r\n"
    );

    feed(&mut session, "MAIL FROM:<sender@example.com> SIZE=64\r\n");
    feed(&mut session, "RCPT TO:<alice@example.com>\r\n");
    feed(&mut session, "DATA\r\n");
    let mut too_large = Vec::new();
    for _ in 0..4 {
        too_large.extend_from_slice(b"1234567890123456\r\n");
    }
    too_large.extend_from_slice(b".\r\n");
    assert_eq!(
        text(session.feed(&too_large)),
        "552 5.3.4 <alice@example.com> Message size exceeds fixed maximum message size\r\n"
    );
    assert!(session.sink().delivered().is_empty());

    // A new transaction is required after the rejected DATA.
    feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
    feed(&mut session, "RCPT TO:<alice@example.com>\r\n");
    feed(&mut session, "DATA\r\n");
    assert_eq!(
        text(session.feed(b"12345678901234567\r\n.\r\n")),
        "550 5.5.2 <alice@example.com> Message line too long\r\n"
    );
    assert!(session.sink().delivered().is_empty());

    // Exactly the configured line and message size is accepted.
    feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
    feed(&mut session, "RCPT TO:<alice@example.com>\r\n");
    feed(&mut session, "DATA\r\n");
    assert_eq!(
        text(session.feed(b"1234567890123456\r\n.\r\n")),
        "250 2.1.5 <alice@example.com> Ok\r\n"
    );
    assert_eq!(
        session.sink().delivered()[0].content,
        b"1234567890123456\r\n"
    );
}

#[test]
fn malformed_paths_and_command_framing() {
    let mut session = test_session();
    assert_eq!(
        feed(&mut session, "MAIL FROM:<sender@example.com>\r\n"),
        "503 5.5.1 Send LHLO first\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "503 5.5.1 Send LHLO first\r\n"
    );
    assert_eq!(
        feed(&mut session, "DATA\r\n"),
        "503 5.5.1 Send LHLO first\r\n"
    );
    assert_eq!(feed(&mut session, "NOOP\r\n"), "250 2.0.0 Ok\r\n");

    feed(&mut session, "LHLO client.test\r\n");
    assert_eq!(
        feed(&mut session, "MAIL FROM:sender@example.com\r\n"),
        "501 5.5.4 Syntax error in parameters or arguments\r\n"
    );
    assert_eq!(
        feed(&mut session, "MAIL FROM:<bad address>\r\n"),
        "501 5.5.4 Syntax error in parameters or arguments\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "503 5.5.1 Need MAIL before RCPT\r\n"
    );
    assert_eq!(
        feed(&mut session, "DATA\r\n"),
        "503 5.5.1 Need MAIL before DATA\r\n"
    );
    assert_eq!(
        feed(&mut session, "MAIL FROM:<sender@example.com> BOGUS=1\r\n"),
        "555 5.5.4 Unsupported option\r\n"
    );
    assert_eq!(feed(&mut session, "MAIL FROM:<>\r\n"), "250 2.1.0 Ok\r\n");
    assert_eq!(
        feed(&mut session, "MAIL FROM:<other@example.com>\r\n"),
        "503 5.5.1 Nested MAIL command\r\n"
    );
    assert_eq!(
        feed(
            &mut session,
            "RCPT TO:<alice@example.com> NOTIFY=SUCCESS\r\n"
        ),
        "555 5.5.4 Unsupported option\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "250 2.1.5 Ok\r\n"
    );
    assert_eq!(
        feed(&mut session, "FROBNICATE\r\n"),
        "500 5.5.1 Command unrecognized\r\n"
    );
    assert_eq!(
        feed(&mut session, "HELO client.test\r\n"),
        "500 5.5.1 This service requires LHLO\r\n"
    );
    assert_eq!(
        feed(&mut session, "\r\n"),
        "500 5.5.1 Command unrecognized\r\n"
    );

    let mut rejected = session_with(&[], Limits::default());
    feed(&mut rejected, "LHLO client.test\r\n");
    feed(&mut rejected, "MAIL FROM:<sender@example.com>\r\n");
    assert_eq!(
        feed(&mut rejected, "RCPT TO:<nobody@example.com>\r\n"),
        "550 5.1.1 <nobody@example.com> No such user here\r\n"
    );
    assert_eq!(
        feed(&mut rejected, "DATA\r\n"),
        "503 5.5.1 No valid recipients\r\n"
    );

    let mut bare_lf = test_session();
    assert_eq!(
        feed(&mut bare_lf, "NOOP\n"),
        "500 5.5.2 Bare LF in command line.\r\n"
    );
    assert!(bare_lf.is_closed());

    let mut overlong = session_with(
        &["alice@example.com"],
        Limits {
            max_command_line_bytes: 16,
            ..Limits::default()
        },
    );
    assert_eq!(
        feed(&mut overlong, "AAAAAAAAAAAAAAAAA\r\n"),
        "500 5.5.2 Command line too long.\r\n"
    );
    assert!(overlong.is_closed());
}

#[test]
fn rset_and_lhlo_reset_the_transaction() {
    let mut session = test_session();
    assert_eq!(feed(&mut session, "RSET\r\n"), "250 2.0.0 Ok\r\n");
    feed(&mut session, "LHLO client.test\r\n");
    feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
    feed(&mut session, "RCPT TO:<alice@example.com>\r\n");
    assert_eq!(feed(&mut session, "RSET\r\n"), "250 2.0.0 Ok\r\n");
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "503 5.5.1 Need MAIL before RCPT\r\n"
    );
    feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
    feed(&mut session, "RCPT TO:<alice@example.com>\r\n");
    feed(&mut session, "LHLO client.test\r\n");
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "503 5.5.1 Need MAIL before RCPT\r\n"
    );
}

#[test]
fn feed_is_chunk_boundary_independent() {
    let mut session = test_session();
    let conversation = concat!(
        "LHLO client.test\r\n",
        "MAIL FROM:<sender@example.com>\r\n",
        "RCPT TO:<alice@example.com>\r\n",
        "DATA\r\n",
        "Subject: chunked\r\n",
        "..dot\r\n",
        ".\r\n",
        "QUIT\r\n",
    );
    let mut output = Vec::new();
    for byte in conversation.as_bytes() {
        output.extend(session.feed(std::slice::from_ref(byte)));
    }
    let output = text(output);
    assert!(output.contains("250-mx.test\r\n"));
    assert!(output.contains("250 2.1.0 Ok\r\n"));
    assert!(output.contains("250 2.1.5 Ok\r\n"));
    assert!(output.contains("354 Start mail input; end with <CRLF>.<CRLF>\r\n"));
    assert!(output.contains("250 2.1.5 <alice@example.com> Ok\r\n"));
    assert!(output.contains("221 2.0.0 mx.test closing connection\r\n"));
    assert!(session.is_closed());
    assert_eq!(
        session.sink().delivered()[0].content,
        b"Subject: chunked\r\n.dot\r\n"
    );
}

#[test]
fn bare_line_endings_in_data_reject_the_message() {
    let mut session = test_session();
    feed(&mut session, "LHLO client.test\r\n");
    feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
    feed(&mut session, "RCPT TO:<alice@example.com>\r\n");
    feed(&mut session, "DATA\r\n");
    assert_eq!(
        text(session.feed(b"hello\n.\r\n")),
        "550 5.5.2 <alice@example.com> Message content contains bare CR or LF\r\n"
    );
    assert!(session.sink().delivered().is_empty());
}

#[test]
fn bare_line_ending_dot_closes_instead_of_reading_a_smuggled_transaction() {
    for terminator in ["\n.\r\n", "\r\n.\n"] {
        for config in [Config::new("mx.test"), Config::smtp("mx.test", false)] {
            let smtp = config.smtp;
            let mut session = Session::new(config, sink(&["alice@example.com"])).unwrap();
            feed(
                &mut session,
                if smtp {
                    "EHLO c.test\r\n"
                } else {
                    "LHLO c.test\r\n"
                },
            );
            feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
            feed(&mut session, "RCPT TO:<alice@example.com>\r\n");
            feed(&mut session, "DATA\r\n");
            let reply = feed(
                &mut session,
                &format!(
                    "hello{terminator}MAIL FROM:<evil@example.com>\r\nRCPT TO:<alice@example.com>\r\nDATA\r\nsmuggled\r\n.\r\n"
                ),
            );
            assert!(reply.starts_with("550 5.5.2 "), "{reply}");
            assert_eq!(reply.matches("\r\n").count(), 1, "{reply}");
            assert!(session.is_closed());
            assert!(session.sink().delivered().is_empty());
        }
    }
}

#[test]
fn one_reply_per_rcpt_including_duplicates() {
    let mut sink = sink(&["alice@example.com", "bob@example.com"]);
    sink.fail_delivery(
        "bob@example.com",
        Failure::temporary("4.2.0", "Mailbox full"),
    );
    let mut session = Session::new(Config::new("mx.test"), sink).expect("valid test policy");
    feed(&mut session, "LHLO client.test\r\n");
    feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
    for recipient in ["alice@example.com", "bob@example.com", "alice@example.com"] {
        assert_eq!(
            feed(&mut session, &format!("RCPT TO:<{recipient}>\r\n")),
            "250 2.1.5 Ok\r\n"
        );
    }
    feed(&mut session, "DATA\r\n");
    assert_eq!(
        text(session.feed(b"hello\r\n.\r\n")),
        concat!(
            "250 2.1.5 <alice@example.com> Ok\r\n",
            "451 4.2.0 <bob@example.com> Mailbox full\r\n",
            "250 2.1.5 <alice@example.com> Ok\r\n",
        )
    );
    let delivered = session.sink().delivered();
    assert_eq!(delivered.len(), 2);
    assert!(
        delivered
            .iter()
            .all(|message| message.recipient == "alice@example.com")
    );
}

#[test]
fn message_level_failure_returns_one_reply_per_recipient() {
    let limits = Limits {
        max_message_bytes: 8,
        ..Limits::default()
    };
    let mut session = session_with(&["alice@example.com", "bob@example.com"], limits);
    feed(&mut session, "LHLO client.test\r\n");
    feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
    feed(&mut session, "RCPT TO:<alice@example.com>\r\n");
    feed(&mut session, "RCPT TO:<bob@example.com>\r\n");
    feed(&mut session, "DATA\r\n");
    assert_eq!(
        text(session.feed(b"0123456789\r\n.\r\n")),
        concat!(
            "552 5.3.4 <alice@example.com> Message size exceeds fixed maximum message size\r\n",
            "552 5.3.4 <bob@example.com> Message size exceeds fixed maximum message size\r\n",
        )
    );
    assert!(session.sink().delivered().is_empty());
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "503 5.5.1 Need MAIL before RCPT\r\n"
    );
}

#[test]
fn local_only_and_null_paths_are_bounded_subset() {
    let mut session = session_with(&["postmaster"], Limits::default());
    feed(&mut session, "LHLO client.test\r\n");
    assert_eq!(feed(&mut session, "MAIL FROM:<>\r\n"), "250 2.1.0 Ok\r\n");
    assert_eq!(
        feed(&mut session, "RCPT TO:<postmaster>\r\n"),
        "250 2.1.5 Ok\r\n"
    );
    feed(&mut session, "DATA\r\n");
    assert_eq!(
        text(session.feed(b".\r\n")),
        "250 2.1.5 <postmaster> Ok\r\n"
    );
    assert_eq!(session.sink().delivered()[0].content, b"");
}

#[test]
fn body_parameter_and_unknown_size_values_are_not_silently_accepted() {
    let mut session = test_session();
    feed(&mut session, "LHLO client.test\r\n");
    assert_eq!(
        feed(
            &mut session,
            "MAIL FROM:<sender@example.com> BODY=8BITMIME\r\n"
        ),
        "250 2.1.0 Ok\r\n"
    );
    assert_eq!(
        feed(&mut session, "RCPT TO:<alice@example.com>\r\n"),
        "250 2.1.5 Ok\r\n"
    );
    feed(&mut session, "RSET\r\n");
    assert_eq!(
        feed(
            &mut session,
            "MAIL FROM:<sender@example.com> BODY=BINARYMIME\r\n"
        ),
        "555 5.5.4 Unsupported option\r\n"
    );
    assert_eq!(
        feed(&mut session, "MAIL FROM:<sender@example.com> SIZE=abc\r\n"),
        "501 5.5.4 Syntax error in parameters or arguments\r\n"
    );
}

#[test]
fn delivery_outcomes_are_recorded_in_service_stats() {
    use rmail::dovecot_stats::{Counter, DovecotStats, Service};
    use std::sync::Arc;

    let stats = Arc::new(DovecotStats::new());
    let mut sink = sink(&["alice@example.com", "bob@example.com", "carol@example.com"]);
    sink.fail_delivery(
        "bob@example.com",
        Failure::temporary("4.2.0", "Mailbox full"),
    );
    sink.fail_delivery(
        "carol@example.com",
        Failure::permanent("5.1.1", "No such user here"),
    );
    let mut session = Session::new(Config::new("mx.test"), sink)
        .expect("valid test policy")
        .with_stats(stats.clone());
    feed(&mut session, "LHLO client.test\r\n");
    feed(&mut session, "MAIL FROM:<sender@example.com>\r\n");
    for recipient in ["alice@example.com", "bob@example.com", "carol@example.com"] {
        assert_eq!(
            feed(&mut session, &format!("RCPT TO:<{recipient}>\r\n")),
            "250 2.1.5 Ok\r\n"
        );
    }
    feed(&mut session, "DATA\r\n");
    let response = text(session.feed(b"hello\r\n.\r\n"));
    assert!(
        response.contains("250 2.1.5 <alice@example.com> Ok"),
        "{response}"
    );
    assert!(
        response.contains("451 4.2.0 <bob@example.com>"),
        "{response}"
    );
    assert!(
        response.contains("550 5.1.1 <carol@example.com>"),
        "{response}"
    );
    assert_eq!(stats.get(Service::Lmtp, Counter::Delivered), 1);
    assert_eq!(stats.get(Service::Lmtp, Counter::Deferred), 1);
    assert_eq!(stats.get(Service::Lmtp, Counter::Rejected), 1);
}

#[cfg(unix)]
#[test]
fn mail_is_refused_while_the_data_volume_is_below_its_reserve() {
    let dir = tempfile::tempdir().unwrap();
    let session_for = |reserve: u64| {
        Session::new(
            Config {
                storage_reserve: Some((dir.path().to_path_buf(), reserve)),
                ..Config::new("mx.test")
            },
            sink(&["alice@example.com"]),
        )
        .unwrap()
    };
    let mut full = session_for(u64::MAX);
    feed(&mut full, "LHLO client.test\r\n");
    assert_eq!(
        feed(&mut full, "MAIL FROM:<sender@example.org>\r\n"),
        "452 4.3.1 Insufficient system storage\r\n"
    );
    let mut roomy = session_for(0);
    feed(&mut roomy, "LHLO client.test\r\n");
    assert_eq!(
        feed(&mut roomy, "MAIL FROM:<sender@example.org>\r\n"),
        "250 2.1.0 Ok\r\n"
    );
}
