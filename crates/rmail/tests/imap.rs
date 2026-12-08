//! Integration tests for the bounded IMAP4rev1 protocol foundation.
//!
//! These tests drive [`ImapSession`] with raw client bytes and inspect the
//! complete response units. They do not open sockets or claim to test a live
//! IMAP listener, TLS, or database-backed storage.

use rmail::imap::{
    AuthenticatedUser, DeferredLoginResult, ImapLimits, ImapSession, InMemoryAuthenticator,
    InMemoryMailbox, SessionState,
};

type Session = ImapSession<InMemoryMailbox, InMemoryAuthenticator>;

const DATE: &str = "07-Feb-2024 12:00:00 +0000";

fn raw_message(subject: &str, body: &str) -> Vec<u8> {
    format!(
        "From: Alice <alice@example.test>\r\n\
         To: Bob <bob@example.test>\r\n\
         Subject: {subject}\r\n\
         Date: Wed, 07 Feb 2024 12:00:00 +0000\r\n\
         Message-ID: <fixture@example.test>\r\n\
         \r\n\
         {body}"
    )
    .into_bytes()
}

fn mailbox() -> InMemoryMailbox {
    let mut mailbox = InMemoryMailbox::new();
    assert!(mailbox.add_mailbox("INBOX"));
    assert!(mailbox.add_mailbox("Archive"));
    assert!(mailbox.add_mailbox("Projects/Alpha"));
    assert!(mailbox.subscribe("INBOX"));
    assert!(mailbox.subscribe("Archive"));
    assert_eq!(
        mailbox.add_message(
            "INBOX",
            &["\\Seen"],
            DATE,
            raw_message(
                "Welcome to rmail",
                "First body line.\r\nSecond body line.\r\n"
            )
        ),
        Some(1)
    );
    assert_eq!(
        mailbox.add_message(
            "INBOX",
            &[],
            DATE,
            raw_message("Quarterly report", "Numbers.\r\n")
        ),
        Some(2)
    );
    assert_eq!(
        mailbox.add_message(
            "INBOX",
            &["\\Seen", "\\Flagged"],
            DATE,
            raw_message("Welcome again", "Third body.\r\n")
        ),
        Some(3)
    );
    assert_eq!(
        mailbox.add_message(
            "INBOX",
            &["\\Seen"],
            DATE,
            raw_message("Archived note", "Fourth body.\r\n")
        ),
        Some(4)
    );
    assert_eq!(
        mailbox.add_message(
            "Archive",
            &["\\Seen"],
            DATE,
            raw_message("Old mail", "Archive body.\r\n")
        ),
        Some(1)
    );
    mailbox
}

fn authenticator() -> InMemoryAuthenticator {
    let mut authenticator = InMemoryAuthenticator::new();
    assert!(authenticator.add_user("alice", b"secret".to_vec()));
    authenticator
}

fn session_with(limits: ImapLimits) -> Session {
    ImapSession::new(mailbox(), authenticator(), limits).expect("valid test limits")
}

fn session() -> Session {
    session_with(ImapLimits::default())
}

fn reply(session: &mut Session, input: &str) -> String {
    session
        .receive(input.as_bytes())
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect()
}

fn login(session: &mut Session) {
    let response = reply(session, "l1 LOGIN alice secret\r\n");
    assert!(response.contains("l1 OK LOGIN completed"), "{response}");
    assert_eq!(session.state(), SessionState::Authenticated);
}

fn select_inbox(session: &mut Session) {
    let response = reply(session, "s1 SELECT INBOX\r\n");
    assert!(response.contains("* 4 EXISTS"), "{response}");
    assert!(
        response.contains("[READ-WRITE] SELECT completed"),
        "{response}"
    );
    assert_eq!(session.state(), SessionState::Selected);
}

#[test]
fn normal_flow_capability_login_list_status_select_logout() {
    let mut session = session();
    let greeting = String::from_utf8(session.greeting()).expect("greeting is ASCII");
    assert!(
        greeting.starts_with("* OK [CAPABILITY IMAP4rev1 IMAP4rev2 AUTH=PLAIN SASL-IR LITERAL+]"),
        "{greeting}"
    );
    assert_eq!(session.state(), SessionState::NotAuthenticated);

    let response = reply(&mut session, "a1 CAPABILITY\r\n");
    assert!(response.contains("* CAPABILITY IMAP4rev1 IMAP4rev2 AUTH=PLAIN SASL-IR LITERAL+\r\n"));
    assert!(response.contains("a1 OK CAPABILITY completed\r\n"));
    assert_eq!(session.state(), SessionState::NotAuthenticated);

    let response = reply(&mut session, "a2 NOOP\r\n");
    assert!(response.contains("a2 OK NOOP completed\r\n"));

    let response = reply(&mut session, "a3 LOGIN alice wrong\r\n");
    assert!(
        response.contains("a3 NO [AUTHENTICATIONFAILED] Authentication failed\r\n"),
        "{response}"
    );
    assert_eq!(session.state(), SessionState::NotAuthenticated);

    let response = reply(&mut session, "a4 LOGIN alice secret\r\n");
    assert!(response.contains("a4 OK LOGIN completed\r\n"), "{response}");
    assert_eq!(session.state(), SessionState::Authenticated);
    assert_eq!(session.authenticated_user(), Some("alice"));

    let response = reply(&mut session, "a5 CAPABILITY\r\n");
    assert!(
        response.contains("* CAPABILITY IMAP4rev1 IMAP4rev2 MOVE IDLE UIDPLUS NAMESPACE"),
        "{response}"
    );
    assert!(!response.contains("AUTH=PLAIN"));

    let response = reply(&mut session, "a6 LIST \"\" \"*\"\r\n");
    assert!(
        response.contains("* LIST (\\Archive \\HasNoChildren) \"/\" \"Archive\"\r\n"),
        "{response}"
    );
    assert!(
        response.contains("* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n"),
        "{response}"
    );
    assert!(
        response.contains("* LIST (\\HasNoChildren) \"/\" \"Projects/Alpha\"\r\n"),
        "{response}"
    );
    assert!(response.contains("a6 OK LIST completed\r\n"), "{response}");

    // `%` must not cross the hierarchy delimiter.
    let response = reply(&mut session, "a7 LIST \"\" \"%\"\r\n");
    assert!(response.contains("\"Archive\""), "{response}");
    assert!(response.contains("\"INBOX\""), "{response}");
    assert!(!response.contains("Projects/Alpha"), "{response}");

    // An empty pattern asks for the delimiter (Outlook's first command).
    let response = reply(&mut session, "a7d LIST \"\" \"\"\r\n");
    assert_eq!(
        response,
        "* LIST (\\Noselect) \"/\" \"\"\r\na7d OK LIST completed\r\n"
    );
    let response = reply(&mut session, "a7e LIST \"Projects/Alpha\" \"\"\r\n");
    assert!(
        response.starts_with("* LIST (\\Noselect) \"/\" \"Projects/\"\r\n"),
        "{response}"
    );

    // Extended LIST: an empty pattern matches nothing (RFC 5258 3).
    let response = reply(&mut session, "a7f LIST () \"\" \"\"\r\n");
    assert_eq!(response, "a7f OK LIST completed\r\n");

    let response = reply(&mut session, "a8 LSUB \"\" \"*\"\r\n");
    assert!(
        response.contains("* LSUB () \"/\" \"Archive\"\r\n"),
        "{response}"
    );
    assert!(
        response.contains("* LSUB () \"/\" \"INBOX\"\r\n"),
        "{response}"
    );
    assert!(!response.contains("Projects/Alpha"), "{response}");

    let response = reply(
        &mut session,
        "a9 STATUS INBOX (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN)\r\n",
    );
    assert!(
        response.contains(
            "* STATUS \"INBOX\" (MESSAGES 4 RECENT 0 UIDNEXT 5 UIDVALIDITY 1 UNSEEN 1)\r\n"
        ),
        "{response}"
    );
    assert!(
        response.contains("a9 OK STATUS completed\r\n"),
        "{response}"
    );

    // INBOX is case-insensitive.
    let response = reply(&mut session, "a10 SELECT inbox\r\n");
    assert!(response.contains("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)"));
    assert!(response.contains("* 4 EXISTS\r\n"), "{response}");
    assert!(response.contains("* 0 RECENT\r\n"), "{response}");
    assert!(response.contains("* OK [UIDVALIDITY 1]"), "{response}");
    assert!(response.contains("* OK [UIDNEXT 5]"), "{response}");
    assert!(
        response.contains("[READ-WRITE] SELECT completed"),
        "{response}"
    );
    assert_eq!(session.state(), SessionState::Selected);

    // A failed re-select closes the current selection (RFC 3501 6.3.1).
    let response = reply(&mut session, "a11 EXAMINE Missing\r\n");
    assert!(
        response.contains("a11 NO [NONEXISTENT] Mailbox does not exist\r\n"),
        "{response}"
    );
    assert_eq!(session.state(), SessionState::Authenticated);

    let response = reply(&mut session, "a12 LOGOUT\r\n");
    assert!(response.contains("* BYE Logging out\r\n"), "{response}");
    assert!(
        response.contains("a12 OK LOGOUT completed\r\n"),
        "{response}"
    );
    assert_eq!(session.state(), SessionState::Logout);

    assert!(reply(&mut session, "a13 NOOP\r\n").is_empty());
}

#[test]
fn literals_sync_and_non_sync_are_bounded_and_sliced_correctly() {
    let mut session = session();

    let response = reply(&mut session, "b1 LOGIN {5}\r\n");
    assert_eq!(response, "+ Ready for literal data\r\n");
    assert_eq!(session.state(), SessionState::NotAuthenticated);

    let response = reply(&mut session, "alice {6}\r\n");
    assert_eq!(response, "+ Ready for literal data\r\n");

    let response = reply(&mut session, "secret\r\n");
    assert!(response.contains("b1 OK LOGIN completed"), "{response}");
    assert_eq!(session.state(), SessionState::Authenticated);

    let response = reply(&mut session, "b2 SELECT {5}\r\n");
    assert_eq!(response, "+ Ready for literal data\r\n");
    let response = reply(&mut session, "INBOX\r\n");
    assert!(
        response.contains("b2 OK [READ-WRITE] SELECT completed"),
        "{response}"
    );

    // A literal search string.
    let response = reply(&mut session, "b3 SEARCH HEADER Subject {7}\r\nWelcome\r\n");
    assert!(response.contains("* SEARCH 1 3\r\n"), "{response}");
    assert!(response.contains("b3 OK SEARCH completed"), "{response}");

    // LITERAL+ (non-synchronizing) needs no continuation.
    let mut plus = session_with(ImapLimits::default());
    let response = reply(&mut plus, "c1 LOGIN {5+}\r\nalice {6+}\r\nsecret\r\n");
    assert!(!response.contains("+ "), "{response}");
    assert!(response.contains("c1 OK LOGIN completed"), "{response}");

    // An over-limit synchronizing literal is refused without a continuation,
    // so the client never sends it (RFC 3501 section 7.5): the next bytes are
    // a new command and must not be swallowed.
    let limits = ImapLimits {
        max_command_line_bytes: 128,
        max_command_bytes: 1_024,
        max_literal_bytes: 16,
        ..ImapLimits::default()
    };
    let mut small = session_with(limits);
    let response = reply(&mut small, "d1 LOGIN {100}\r\n");
    assert_eq!(response, "d1 BAD Literal too large\r\n");
    let response = reply(&mut small, "e1 NOOP\r\n");
    assert!(response.contains("e1 OK NOOP completed\r\n"), "{response}");
}

#[test]
fn refused_non_sync_literal_is_discarded_or_closes_the_connection() {
    let limits = ImapLimits {
        max_command_line_bytes: 128,
        max_command_bytes: 1_024,
        max_literal_bytes: 16,
        ..ImapLimits::default()
    };
    // A non-synchronizing payload is already in flight; within the command
    // budget it is skipped and the stream recovers.
    let mut small = session_with(limits);
    let payload = "x".repeat(100);
    let response = reply(
        &mut small,
        &format!("d2 LOGIN {{100+}}\r\n{payload}\r\ne2 NOOP\r\n"),
    );
    assert!(
        response.contains("d2 BAD Literal too large\r\n"),
        "{response}"
    );
    assert!(response.contains("e2 OK NOOP completed\r\n"), "{response}");

    // A huge one is not drained: the server says BYE and closes.
    let mut small = session_with(limits);
    let response = reply(&mut small, "d3 LOGIN {5000+}\r\nxxxx");
    assert!(
        response.contains("d3 BAD Literal too large\r\n"),
        "{response}"
    );
    assert!(response.contains("* BYE "), "{response}");
    assert_eq!(small.state(), SessionState::Logout);
}

#[test]
fn malformed_commands_are_rejected_without_panicking_or_losing_recovery() {
    let mut session = session();

    assert!(reply(&mut session, "\r\n").contains("* BAD Empty command\r\n"));
    assert!(reply(&mut session, "+ NOOP\r\n").contains("* BAD Invalid tag\r\n"));
    assert!(reply(&mut session, "x1 FROB\r\n").contains("x1 BAD Unknown command\r\n"));
    assert!(reply(&mut session, "x2 LOGIN alice\r\n").contains("x2 BAD Invalid arguments\r\n"));
    assert!(
        reply(&mut session, "x3 LOGIN \"alice secret\r\n")
            .contains("x3 BAD Unterminated quoted string\r\n")
    );
    assert!(reply(&mut session, "x4 NOOP\n").contains("* BAD Expected CRLF\r\n"));
    assert!(
        reply(&mut session, "x5 FETCH 1: (FLAGS)\r\n")
            .contains("x5 BAD Invalid sequence number\r\n")
    );
    assert!(
        reply(&mut session, "x6 FETCH 1 (BOGUS)\r\n").contains("x6 BAD Unsupported fetch item\r\n")
    );
    assert!(reply(&mut session, "x7 LOGIN {abc}\r\n").contains("x7 BAD Invalid literal size\r\n"));
    assert!(
        reply(&mut session, "x8 LOGIN {99999999999999999999}\r\n")
            .contains("x8 BAD Invalid literal size\r\n")
    );
    assert!(reply(&mut session, "x9 NOOP\rX\r\n").contains("x9 BAD Invalid atom character\r\n"));

    // The session remains usable after every rejection.
    assert!(reply(&mut session, "x10 NOOP\r\n").contains("x10 OK NOOP completed\r\n"));

    // An overlong line is rejected, and the next command is still parsed.
    let limits = ImapLimits {
        max_command_line_bytes: 64,
        ..ImapLimits::default()
    };
    let mut small = session_with(limits);
    let overlong = format!("y1 NOOP {}\r\n", "a".repeat(100));
    let response = reply(&mut small, &overlong);
    assert!(
        response.contains("* BAD Command line too long\r\n"),
        "{response}"
    );
    let response = reply(&mut small, "y2 NOOP\r\n");
    assert!(response.contains("y2 OK NOOP completed\r\n"), "{response}");
}

#[test]
fn commands_are_rejected_in_the_wrong_state() {
    let mut session = session();

    for (tag, command) in [
        ("w1", "FETCH 1 (FLAGS)"),
        ("w2", "STORE 1 +FLAGS (\\Deleted)"),
        ("w3", "EXPUNGE"),
        ("w4", "CLOSE"),
        ("w5", "SEARCH ALL"),
        ("w6", "UID FETCH 1 (UID)"),
        ("w7", "SELECT INBOX"),
        ("w8", "LIST \"\" \"*\""),
    ] {
        let response = reply(&mut session, &format!("{tag} {command}\r\n"));
        assert!(
            response.contains(&format!("{tag} BAD Command not valid in this state")),
            "{tag} {command}: {response}"
        );
    }

    login(&mut session);
    for (tag, command) in [
        ("v1", "FETCH 1 (FLAGS)"),
        ("v2", "STORE 1 +FLAGS (\\Deleted)"),
        ("v3", "EXPUNGE"),
        ("v4", "CLOSE"),
        ("v5", "SEARCH ALL"),
        ("v6", "UID SEARCH ALL"),
    ] {
        let response = reply(&mut session, &format!("{tag} {command}\r\n"));
        assert!(
            response.contains(&format!("{tag} BAD Command not valid in this state")),
            "{tag} {command}: {response}"
        );
    }

    let response = reply(&mut session, "v7 LOGIN alice secret\r\n");
    assert!(
        response.contains("v7 BAD Command not valid in this state"),
        "{response}"
    );
    let response = reply(&mut session, "v8 AUTHENTICATE PLAIN\r\n");
    assert!(
        response.contains("v8 BAD Command not valid in this state"),
        "{response}"
    );

    select_inbox(&mut session);
    let response = reply(&mut session, "v9 LOGIN alice secret\r\n");
    assert!(
        response.contains("v9 BAD Command not valid in this state"),
        "{response}"
    );

    let response = reply(&mut session, "v10 LOGOUT\r\n");
    assert!(response.contains("v10 OK LOGOUT completed"));
    assert_eq!(session.state(), SessionState::Logout);
    assert!(reply(&mut session, "v11 NOOP\r\n").is_empty());
}

#[test]
fn fetch_supports_sequence_slicing_partial_sections_and_uid_consistency() {
    let mut session = session();
    login(&mut session);
    select_inbox(&mut session);

    let welcome = raw_message(
        "Welcome to rmail",
        "First body line.\r\nSecond body line.\r\n",
    );
    let response = reply(
        &mut session,
        "f1 FETCH 1 (UID FLAGS RFC822.SIZE INTERNALDATE)\r\n",
    );
    assert!(
        response.contains(&format!(
            "* 1 FETCH (UID 1 FLAGS (\\Seen) RFC822.SIZE {} INTERNALDATE \"{DATE}\")\r\n",
            welcome.len()
        )),
        "{response}"
    );

    let response = reply(
        &mut session,
        "f2 FETCH 1 BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]\r\n",
    );
    assert!(
        response.contains("BODY[HEADER.FIELDS (FROM SUBJECT)] {"),
        "{response}"
    );
    assert!(response.contains("From: Alice <alice@example.test>\r\n"));
    assert!(response.contains("Subject: Welcome to rmail\r\n"));
    assert!(!response.contains("To: Bob"));

    let response = reply(
        &mut session,
        "f3 FETCH 3 BODY.PEEK[HEADER.FIELDS.NOT (FROM TO)]\r\n",
    );
    assert!(
        response.contains("Subject: Welcome again\r\n"),
        "{response}"
    );
    assert!(response.contains("Date: Wed, 07 Feb 2024"), "{response}");
    assert!(!response.contains("From: Alice"), "{response}");

    // PEEK must not set \Seen; a normal BODY[] must.
    let response = reply(&mut session, "f4 FETCH 2 BODY.PEEK[HEADER]\r\n");
    assert!(response.contains("BODY[HEADER] {"), "{response}");
    assert!(
        response.contains("Subject: Quarterly report\r\n"),
        "{response}"
    );
    let response = reply(&mut session, "f5 FETCH 2 FLAGS\r\n");
    assert!(response.contains("* 2 FETCH (FLAGS ())\r\n"), "{response}");

    let response = reply(&mut session, "f6 FETCH 2 BODY[]\r\n");
    assert!(response.contains("BODY[] {"), "{response}");
    let response = reply(&mut session, "f7 FETCH 2 FLAGS\r\n");
    assert!(
        response.contains("* 2 FETCH (FLAGS (\\Seen))\r\n"),
        "{response}"
    );

    // Partial fetch returns the requested byte range and echoes <origin>.
    let response = reply(&mut session, "f8 FETCH 1 BODY.PEEK[]<0.10>\r\n");
    assert!(
        response.contains("BODY[]<0> {10}\r\nFrom: Alic"),
        "{response}"
    );
    let response = reply(&mut session, "f9 FETCH 1 BODY.PEEK[]<10.5>\r\n");
    assert!(response.contains("BODY[]<10> {5}\r\ne <al"), "{response}");
    let response = reply(&mut session, "f10 FETCH 1 BODY.PEEK[]<0.0>\r\n");
    assert!(response.contains("BODY[]<0> {0}\r\n"), "{response}");
    // Offsets beyond the message yield an empty literal, not a panic.
    let response = reply(&mut session, "f11 FETCH 1 BODY.PEEK[]<999999.10>\r\n");
    assert!(response.contains("BODY[]<999999> {0}\r\n"), "{response}");

    // Sequence-set slicing, wildcard and reversed ranges.
    let response = reply(&mut session, "f12 FETCH 2:3 (UID)\r\n");
    assert!(response.contains("* 2 FETCH (UID 2)\r\n"), "{response}");
    assert!(response.contains("* 3 FETCH (UID 3)\r\n"), "{response}");
    assert!(!response.contains("* 1 FETCH"), "{response}");

    let response = reply(&mut session, "f13 FETCH * (UID)\r\n");
    assert!(response.contains("* 4 FETCH (UID 4)\r\n"), "{response}");
    assert!(!response.contains("* 1 FETCH"), "{response}");

    let response = reply(&mut session, "f14 FETCH 1,3 (UID)\r\n");
    assert!(response.contains("* 1 FETCH (UID 1)\r\n"), "{response}");
    assert!(response.contains("* 3 FETCH (UID 3)\r\n"), "{response}");
    assert!(!response.contains("* 2 FETCH"), "{response}");

    let response = reply(&mut session, "f15 FETCH 4:2 (UID)\r\n");
    for sequence in 2..=4 {
        assert!(
            response.contains(&format!("* {sequence} FETCH (UID {sequence})\r\n")),
            "{response}"
        );
    }

    // UID variants must target UIDs and always include the implicit UID item.
    let response = reply(&mut session, "f16 UID FETCH 2 (FLAGS)\r\n");
    assert!(
        response.contains("* 2 FETCH (UID 2 FLAGS (\\Seen))\r\n"),
        "{response}"
    );

    let response = reply(
        &mut session,
        "f16b UID FETCH 1 BODY.PEEK[HEADER.FIELDS (SUBJECT)]\r\n",
    );
    assert!(
        response.contains("* 1 FETCH (UID 1 BODY[HEADER.FIELDS (SUBJECT)] {"),
        "{response}"
    );
    assert!(
        response.contains("Subject: Welcome to rmail\r\n"),
        "{response}"
    );

    let response = reply(&mut session, "f17 UID FETCH 1:* (UID)\r\n");
    for sequence in 1..=4 {
        assert!(
            response.contains(&format!("* {sequence} FETCH (UID {sequence})\r\n")),
            "{response}"
        );
    }

    let response = reply(&mut session, "f18 UID FETCH 99 (UID)\r\n");
    assert!(!response.contains("FETCH ("), "{response}");
    assert!(response.contains("f18 OK FETCH completed"), "{response}");

    // STORE responses use sequence numbers; UID STORE responses include UID.
    let response = reply(&mut session, "f19 STORE 1 +FLAGS (\\Deleted)\r\n");
    assert!(
        response.contains("* 1 FETCH (FLAGS (\\Seen \\Deleted))\r\n"),
        "{response}"
    );
    let response = reply(&mut session, "f20 UID STORE 3 +FLAGS (\\Deleted)\r\n");
    assert!(
        response.contains("* 3 FETCH (UID 3 FLAGS (\\Seen \\Flagged \\Deleted))\r\n"),
        "{response}"
    );
}

#[test]
fn expunge_reports_renumbered_sequences_and_preserves_uids() {
    let mut session = session();
    login(&mut session);
    select_inbox(&mut session);

    let response = reply(
        &mut session,
        "e1 UID STORE 2,4 +FLAGS.SILENT (\\Deleted)\r\n",
    );
    assert!(response.contains("e1 OK STORE completed"), "{response}");

    let response = reply(&mut session, "e2 EXPUNGE\r\n");
    assert!(response.contains("* 2 EXPUNGE\r\n"), "{response}");
    assert!(response.contains("* 3 EXPUNGE\r\n"), "{response}");
    assert!(response.contains("e2 OK EXPUNGE completed"), "{response}");

    let response = reply(&mut session, "e3 FETCH 1:* (UID)\r\n");
    assert!(response.contains("* 1 FETCH (UID 1)\r\n"), "{response}");
    assert!(response.contains("* 2 FETCH (UID 3)\r\n"), "{response}");
    assert!(!response.contains("UID 2"), "{response}");
    assert!(!response.contains("UID 4"), "{response}");

    // UIDs survive expunge and still address the same message by new sequence.
    let response = reply(&mut session, "e4 UID FETCH 3 (RFC822.SIZE)\r\n");
    assert!(
        response.contains("* 2 FETCH (UID 3 RFC822.SIZE "),
        "{response}"
    );
    let response = reply(&mut session, "e5 UID FETCH 2 (UID)\r\n");
    assert!(!response.contains("FETCH ("), "{response}");

    // UID STORE identifies by UID and echoes the UID.
    let response = reply(&mut session, "e6 UID STORE 3 +FLAGS (\\Deleted)\r\n");
    assert!(
        response.contains("* 2 FETCH (UID 3 FLAGS (\\Seen \\Flagged \\Deleted))\r\n"),
        "{response}"
    );
    // UID EXPUNGE outside the set is a no-op.
    let response = reply(&mut session, "e7 UID EXPUNGE 1:2\r\n");
    assert!(!response.contains("* 2 EXPUNGE"), "{response}");
    assert!(response.contains("e7 OK EXPUNGE completed"), "{response}");
    // UID EXPUNGE inside the set removes only that message.
    let response = reply(&mut session, "e8 UID EXPUNGE 3\r\n");
    assert!(response.contains("* 2 EXPUNGE\r\n"), "{response}");
    assert!(response.contains("e8 OK EXPUNGE completed"), "{response}");

    let response = reply(&mut session, "e9 FETCH 1:* (UID)\r\n");
    assert!(response.contains("* 1 FETCH (UID 1)\r\n"), "{response}");
    assert!(!response.contains("* 2 FETCH"), "{response}");

    // CLOSE expunges silently and returns to the authenticated state.
    let response = reply(
        &mut session,
        "e10 UID STORE 1 +FLAGS.SILENT (\\Deleted)\r\n",
    );
    assert!(response.contains("e10 OK STORE completed"), "{response}");
    let response = reply(&mut session, "e11 CLOSE\r\n");
    assert!(!response.contains("EXPUNGE"), "{response}");
    assert!(response.contains("e11 OK CLOSE completed"), "{response}");
    assert_eq!(session.state(), SessionState::Authenticated);

    let response = reply(&mut session, "e12 SELECT INBOX\r\n");
    assert!(response.contains("* 0 EXISTS\r\n"), "{response}");
}

#[test]
fn store_search_and_read_only_semantics() {
    let mut session = session();
    login(&mut session);
    select_inbox(&mut session);

    let response = reply(&mut session, "q1 STORE 1 FLAGS (\\Flagged)\r\n");
    assert!(
        response.contains("* 1 FETCH (FLAGS (\\Flagged))\r\n"),
        "{response}"
    );
    let response = reply(&mut session, "q2 FETCH 1 FLAGS\r\n");
    assert!(
        response.contains("* 1 FETCH (FLAGS (\\Flagged))\r\n"),
        "{response}"
    );

    let response = reply(&mut session, "q3 STORE 1 +FLAGS (\\Deleted)\r\n");
    assert!(
        response.contains("* 1 FETCH (FLAGS (\\Flagged \\Deleted))\r\n"),
        "{response}"
    );
    let response = reply(&mut session, "q4 STORE 1 -FLAGS (\\Flagged)\r\n");
    assert!(
        response.contains("* 1 FETCH (FLAGS (\\Deleted))\r\n"),
        "{response}"
    );

    let response = reply(&mut session, "q5 STORE 1 FLAGS.SILENT (\\Seen)\r\n");
    assert!(!response.contains("FETCH ("), "{response}");
    let response = reply(&mut session, "q6 FETCH 1 FLAGS\r\n");
    assert!(
        response.contains("* 1 FETCH (FLAGS (\\Seen))\r\n"),
        "{response}"
    );

    assert!(
        reply(&mut session, "q7 STORE 1 +FLAGS (\\Recent)\r\n").contains("q7 BAD Invalid flag\r\n")
    );
    assert!(
        reply(&mut session, "q8 STORE 1 +FLAGS \\Seen\r\n")
            .contains("q8 BAD Invalid arguments\r\n")
    );

    // SEARCH: flags, sequence sets, UID sets, headers, NOT/OR and groups.
    assert!(reply(&mut session, "r1 SEARCH ALL\r\n").contains("* SEARCH 1 2 3 4\r\n"));
    assert!(reply(&mut session, "r2 SEARCH UNSEEN\r\n").contains("* SEARCH 2\r\n"));
    assert!(
        reply(&mut session, "r3 SEARCH HEADER Subject Welcome\r\n").contains("* SEARCH 1 3\r\n")
    );
    assert!(
        reply(&mut session, "r4 SEARCH HEADER Subject welcome\r\n").contains("* SEARCH 1 3\r\n")
    );
    assert!(reply(&mut session, "r5 SEARCH NOT SEEN\r\n").contains("* SEARCH 2\r\n"));
    assert!(reply(&mut session, "r6 SEARCH OR UNSEEN FLAGGED\r\n").contains("* SEARCH 2 3\r\n"));
    assert!(reply(&mut session, "r7 SEARCH (SEEN FLAGGED)\r\n").contains("* SEARCH 3\r\n"));
    assert!(reply(&mut session, "r8 SEARCH UID 2:3\r\n").contains("* SEARCH 2 3\r\n"));
    assert!(reply(&mut session, "r9 SEARCH 3:4\r\n").contains("* SEARCH 3 4\r\n"));
    assert!(reply(&mut session, "r10 SEARCH DELETED\r\n").contains("* SEARCH\r\n"));
    assert!(reply(&mut session, "r11 UID SEARCH UNSEEN\r\n").contains("* SEARCH 2\r\n"));
    assert!(reply(&mut session, "r12 UID SEARCH UID 2:3\r\n").contains("* SEARCH 2 3\r\n"));
    assert!(
        reply(&mut session, "r13 SEARCH CHARSET UTF-8 ALL\r\n").contains("* SEARCH 1 2 3 4\r\n")
    );
    assert!(
        reply(&mut session, "r14 SEARCH CHARSET ISO-8859-1 ALL\r\n")
            .contains("r14 NO [BADCHARSET (US-ASCII UTF-8)] Unsupported charset\r\n")
    );
    assert!(
        reply(&mut session, "r15 SEARCH X-UNKNOWN\r\n")
            .contains("r15 BAD Unsupported search key\r\n")
    );
    // RFC 3501 header shorthands, body/text, dates, sizes and keywords.
    for (command, expected) in [
        ("s1 SEARCH SUBJECT welcome\r\n", "* SEARCH 1 3\r\n"),
        (
            "s2 SEARCH FROM alice@example.test\r\n",
            "* SEARCH 1 2 3 4\r\n",
        ),
        ("s3 SEARCH TO nobody\r\n", "* SEARCH\r\n"),
        ("s4 SEARCH BODY \"second body\"\r\n", "* SEARCH 1\r\n"),
        ("s5 SEARCH TEXT quarterly\r\n", "* SEARCH 2\r\n"),
        ("s6 SEARCH BODY quarterly\r\n", "* SEARCH\r\n"),
        ("s7 SEARCH SINCE 7-Feb-2024\r\n", "* SEARCH 1 2 3 4\r\n"),
        ("s8 SEARCH BEFORE 7-Feb-2024\r\n", "* SEARCH\r\n"),
        ("s9 SEARCH ON 07-Feb-2024\r\n", "* SEARCH 1 2 3 4\r\n"),
        ("s10 SEARCH SENTSINCE 8-Feb-2024\r\n", "* SEARCH\r\n"),
        (
            "s11 SEARCH SENTBEFORE 1-Mar-2024\r\n",
            "* SEARCH 1 2 3 4\r\n",
        ),
        ("s12 SEARCH LARGER 1000000\r\n", "* SEARCH\r\n"),
        (
            "s13 SEARCH SMALLER 1000000 SUBJECT archived\r\n",
            "* SEARCH 4\r\n",
        ),
        ("s14 SEARCH OLD\r\n", "* SEARCH 1 2 3 4\r\n"),
        ("s15 SEARCH NEW\r\n", "* SEARCH\r\n"),
        ("s16 SEARCH KEYWORD $Label1\r\n", "* SEARCH\r\n"),
        ("s17 SEARCH UNKEYWORD $Label1\r\n", "* SEARCH 1 2 3 4\r\n"),
    ] {
        let response = reply(&mut session, command);
        assert!(response.contains(expected), "{command}: {response}");
    }
    assert!(
        reply(&mut session, "s18 SEARCH SINCE 31-Foo-2024\r\n")
            .contains("s18 BAD Invalid search date\r\n")
    );

    // EXAMINE is read-only even though it enters the Selected state.
    let response = reply(&mut session, "r16 EXAMINE INBOX\r\n");
    assert!(
        response.contains("[READ-ONLY] EXAMINE completed"),
        "{response}"
    );
    assert_eq!(session.state(), SessionState::Selected);
    assert!(
        reply(&mut session, "r17 STORE 1 +FLAGS (\\Deleted)\r\n")
            .contains("r17 NO [READ-ONLY] Mailbox is read-only\r\n")
    );
    assert!(
        reply(&mut session, "r18 EXPUNGE\r\n")
            .contains("r18 NO [READ-ONLY] Mailbox is read-only\r\n")
    );
}

#[test]
fn authenticate_plain_and_authentication_failure_bounds() {
    let mut session = session();
    let response = reply(&mut session, "a1 AUTHENTICATE PLAIN\r\n");
    assert_eq!(response, "+ \r\n");
    let response = reply(&mut session, "AGFsaWNlAHNlY3JldA==\r\n");
    assert!(
        response.contains("a1 OK AUTHENTICATE completed"),
        "{response}"
    );
    assert_eq!(session.state(), SessionState::Authenticated);
    assert_eq!(session.authenticated_user(), Some("alice"));

    // Initial response form.
    let mut initial = session_with(ImapLimits::default());
    let response = reply(
        &mut initial,
        "b1 AUTHENTICATE PLAIN AGFsaWNlAHNlY3JldA==\r\n",
    );
    assert!(
        response.contains("b1 OK AUTHENTICATE completed"),
        "{response}"
    );

    // Cancellation leaves the session unauthenticated and usable.
    let mut cancel = session_with(ImapLimits::default());
    assert_eq!(reply(&mut cancel, "c1 AUTHENTICATE PLAIN\r\n"), "+ \r\n");
    let response = reply(&mut cancel, "*\r\n");
    assert!(
        response.contains("c1 BAD Authentication cancelled\r\n"),
        "{response}"
    );
    assert_eq!(cancel.state(), SessionState::NotAuthenticated);

    // Wrong credentials, malformed base64, unsupported mechanism, bad authzid.
    let mut wrong = session_with(ImapLimits::default());
    assert!(
        reply(&mut wrong, "d1 AUTHENTICATE PLAIN AGFsaWNlAHdyb25n\r\n")
            .contains("d1 NO [AUTHENTICATIONFAILED] Authentication failed\r\n")
    );
    let mut bad = session_with(ImapLimits::default());
    assert!(
        reply(&mut bad, "e1 AUTHENTICATE PLAIN !!!\r\n")
            .contains("e1 BAD Invalid authentication response\r\n")
    );
    let mut unsupported = session_with(ImapLimits::default());
    assert!(
        reply(&mut unsupported, "f1 AUTHENTICATE LOGIN\r\n")
            .contains("f1 NO [UNAVAILABLE] Unsupported authentication mechanism\r\n")
    );
    let mut authzid = session_with(ImapLimits::default());
    assert!(
        reply(
            &mut authzid,
            "g1 AUTHENTICATE PLAIN Ym9iAGFsaWNlAHNlY3JldA==\r\n"
        )
        .contains("g1 NO [AUTHENTICATIONFAILED] Authentication failed\r\n")
    );

    // A bounded number of failures terminates the session.
    let limits = ImapLimits {
        max_auth_failures: 2,
        ..ImapLimits::default()
    };
    let mut bounded = session_with(limits);
    assert!(
        reply(&mut bounded, "h1 LOGIN alice wrong\r\n")
            .contains("h1 NO [AUTHENTICATIONFAILED] Authentication failed\r\n")
    );
    let response = reply(&mut bounded, "h2 LOGIN alice wrong\r\n");
    assert!(
        response.contains("* BYE Too many failed authentication attempts\r\n"),
        "{response}"
    );
    assert!(
        response.contains("h2 NO [UNAVAILABLE] Too many failed authentication attempts\r\n"),
        "{response}"
    );
    assert_eq!(bounded.state(), SessionState::Logout);
}

#[test]
fn mailbox_message_fetch_and_response_limits_are_enforced() {
    // LIST result count.
    let limits = ImapLimits {
        max_mailboxes: 1,
        ..ImapLimits::default()
    };
    let mut limited = session_with(limits);
    login(&mut limited);
    assert!(
        reply(&mut limited, "m1 LIST \"\" \"*\"\r\n")
            .contains("m1 NO [LIMIT] Too many mailboxes\r\n")
    );

    // Selected mailbox message count.
    let limits = ImapLimits {
        max_messages: 2,
        ..ImapLimits::default()
    };
    let mut limited = session_with(limits);
    login(&mut limited);
    assert!(
        reply(&mut limited, "m2 SELECT INBOX\r\n")
            .contains("m2 NO [LIMIT] Mailbox has too many messages\r\n")
    );
    assert_eq!(limited.state(), SessionState::Authenticated);

    // Fetch item list.
    let limits = ImapLimits {
        max_fetch_items: 2,
        ..ImapLimits::default()
    };
    let mut limited = session_with(limits);
    login(&mut limited);
    let response = reply(&mut limited, "m3 SELECT INBOX\r\n");
    assert!(response.contains("* 4 EXISTS"), "{response}");
    assert!(
        reply(&mut limited, "m4 FETCH 1 (FLAGS UID RFC822.SIZE)\r\n")
            .contains("m4 BAD Too many fetch items\r\n")
    );

    // Response byte budget: the first message fits, the second would exceed it.
    let limits = ImapLimits {
        max_response_bytes: 320,
        ..ImapLimits::default()
    };
    let mut limited = session_with(limits);
    login(&mut limited);
    let response = reply(&mut limited, "m5 SELECT INBOX\r\n");
    assert!(
        response.contains("[READ-WRITE] SELECT completed"),
        "{response}"
    );
    // Over the budget the FETCH continues in pieces (Outlook fetches dozens
    // of whole messages in one command); each piece stays bounded.
    let mut response = reply(&mut limited, "m6 FETCH 1:* BODY[]\r\n");
    assert!(!response.contains("m6 "), "{response}");
    let mut pieces = 1;
    while limited.take_output_paused() {
        let piece = reply(&mut limited, "");
        assert!(piece.len() < 2_048, "unbounded piece: {}", piece.len());
        response.push_str(&piece);
        pieces += 1;
    }
    assert!(pieces > 1, "{response}");
    for n in 1..=4 {
        assert!(response.contains(&format!("* {n} FETCH (")), "{response}");
    }
    assert!(
        response.ends_with("m6 OK FETCH completed\r\n"),
        "{response}"
    );

    // One raw message bigger than the configured message bound is refused.
    let limits = ImapLimits {
        max_message_bytes: 64,
        ..ImapLimits::default()
    };
    let mut limited = session_with(limits);
    login(&mut limited);
    let response = reply(&mut limited, "m7 SELECT INBOX\r\n");
    assert!(response.contains("* 4 EXISTS"), "{response}");
    assert!(
        reply(&mut limited, "m8 FETCH 1 BODY[]\r\n")
            .contains("m8 NO [LIMIT] Message exceeds limit\r\n")
    );

    // Search term budget.
    let limits = ImapLimits {
        max_search_terms: 2,
        ..ImapLimits::default()
    };
    let mut limited = session_with(limits);
    login(&mut limited);
    let response = reply(&mut limited, "m9 SELECT INBOX\r\n");
    assert!(response.contains("* 4 EXISTS"), "{response}");
    assert!(
        reply(&mut limited, "m10 SEARCH SEEN UNSEEN FLAGGED\r\n")
            .contains("m10 BAD Too many search terms\r\n")
    );

    // Invalid policy is rejected before a session exists.
    let invalid = ImapLimits {
        max_command_line_bytes: 0,
        ..ImapLimits::default()
    };
    assert!(
        ImapSession::new(mailbox(), authenticator(), invalid).is_err(),
        "zero line limit must be rejected"
    );
}

fn test_tls_config() -> std::sync::Arc<rustls::ServerConfig> {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    std::sync::Arc::new(server_config)
}

#[tokio::test]
async fn live_imap_server_greets_and_responds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (_tls_tx, tls_rx) = tokio::sync::watch::channel(test_tls_config());

    let server_handle = tokio::spawn(rmail::imap::serve(
        listener, false, false, None, None, None, None, None, None, tls_rx, None, None, None,
        stop_rx,
    ));

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = client.read(&mut buf).await.unwrap();
    let greeting = String::from_utf8_lossy(&buf[..n]);
    assert!(greeting.starts_with("* OK [CAPABILITY"), "{greeting}");

    client.write_all(b"a1 NOOP\r\n").await.unwrap();
    let n = client.read(&mut buf).await.unwrap();
    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(response.contains("a1 OK NOOP completed"), "{response}");

    client.write_all(b"a2 LOGOUT\r\n").await.unwrap();
    let n = client.read(&mut buf).await.unwrap();
    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(response.contains("a2 OK LOGOUT completed"), "{response}");

    stop_tx.send_replace(true);
    let _ = server_handle.await;
}

#[test]
fn cleartext_auth_is_rejected_when_tls_is_required() {
    let mut cleartext = session().with_tls_policy(false, true);
    let greeting = String::from_utf8(cleartext.greeting()).expect("greeting");
    assert!(!greeting.contains("AUTH=PLAIN"), "{greeting}");

    let response = reply(&mut cleartext, "t1 LOGIN alice secret\r\n");
    assert!(
        response.contains("t1 NO [PRIVACYREQUIRED] TLS required"),
        "{response}"
    );
    assert_eq!(cleartext.state(), SessionState::NotAuthenticated);

    let response = reply(
        &mut cleartext,
        "t2 AUTHENTICATE PLAIN AGFsaWNlAHNlY3JldA==\r\n",
    );
    assert!(
        response.contains("t2 NO [PRIVACYREQUIRED] TLS required"),
        "{response}"
    );
    assert_eq!(cleartext.state(), SessionState::NotAuthenticated);

    let capability = reply(&mut cleartext, "t3 CAPABILITY\r\n");
    assert!(capability.contains("IMAP4rev1"), "{capability}");
    assert!(!capability.contains("AUTH=PLAIN"), "{capability}");

    let mut secure = session().with_tls_policy(true, true);
    let response = reply(&mut secure, "t4 LOGIN alice secret\r\n");
    assert!(response.contains("t4 OK LOGIN completed"), "{response}");
    assert_eq!(secure.state(), SessionState::Authenticated);
}

#[test]
fn starttls_is_advertised_and_upgrades_the_session() {
    let mut session = session().with_tls_policy(false, true).with_starttls(true);
    let greeting = String::from_utf8(session.greeting()).expect("greeting");
    assert!(greeting.contains("STARTTLS"), "{greeting}");
    assert!(!greeting.contains("AUTH=PLAIN"), "{greeting}");

    let response = reply(&mut session, "s1 STARTTLS\r\n");
    assert!(
        response.contains("s1 OK Begin TLS negotiation now"),
        "{response}"
    );
    assert!(session.take_starttls());
    assert!(!session.take_starttls(), "the upgrade signal is one-shot");

    session.tls_established();
    let capability = reply(&mut session, "s2 CAPABILITY\r\n");
    assert!(!capability.contains("STARTTLS"), "{capability}");
    assert!(capability.contains("AUTH=PLAIN"), "{capability}");
    let response = reply(&mut session, "s3 LOGIN alice secret\r\n");
    assert!(response.contains("s3 OK LOGIN completed"), "{response}");
}

fn test_tls_material() -> (
    std::sync::Arc<rustls::ServerConfig>,
    rustls::pki_types::CertificateDer<'static>,
) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    (std::sync::Arc::new(server_config), cert.der().clone())
}

async fn read_until<S>(stream: &mut S, needle: &str) -> String
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    for _ in 0..8192 {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => break,
            Ok(_) => buf.push(byte[0]),
        }
        if buf
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
        {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn live_imap_starttls_upgrades_and_reports_secure_capabilities() {
    use tokio::io::AsyncWriteExt;

    let (server_config, cert) = test_tls_material();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (_tls_tx, tls_rx) = tokio::sync::watch::channel(server_config);

    let server_handle = tokio::spawn(rmail::imap::serve(
        listener, false, true, None, None, None, None, None, None, tls_rx, None, None, None,
        stop_rx,
    ));

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let greeting = read_until(&mut client, "\r\n").await;
    assert!(greeting.contains("STARTTLS"), "{greeting}");
    assert!(!greeting.contains("AUTH=PLAIN"), "{greeting}");

    client.write_all(b"a1 STARTTLS\r\n").await.unwrap();
    let response = read_until(&mut client, "\r\n").await;
    assert!(
        response.contains("a1 OK Begin TLS negotiation now"),
        "{response}"
    );

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client_config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_config));
    let mut tls = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            client,
        )
        .await
        .expect("STARTTLS handshake");

    tls.write_all(b"a2 CAPABILITY\r\n").await.unwrap();
    let response = read_until(&mut tls, "a2 OK").await;
    assert!(response.contains("AUTH=PLAIN"), "{response}");
    assert!(!response.contains("STARTTLS"), "{response}");

    stop_tx.send_replace(true);
    let _ = server_handle.await;
}

#[test]
fn login_outcomes_are_recorded_in_service_stats() {
    use rmail::dovecot_stats::{Counter, DovecotStats, Service};
    use std::sync::Arc;

    let stats = Arc::new(DovecotStats::new());
    let mut success = session().with_stats(stats.clone());
    login(&mut success);
    assert_eq!(stats.get(Service::Imap, Counter::Logins), 1);
    assert_eq!(stats.get(Service::Imap, Counter::AuthSuccess), 1);
    assert_eq!(stats.get(Service::Imap, Counter::AuthFailure), 0);

    let mut failed = session().with_stats(stats.clone());
    let response = reply(&mut failed, "f1 LOGIN alice wrong\r\n");
    assert!(
        response.contains("f1 NO [AUTHENTICATIONFAILED]"),
        "{response}"
    );
    assert_eq!(stats.get(Service::Imap, Counter::Logins), 2);
    assert_eq!(stats.get(Service::Imap, Counter::AuthSuccess), 1);
    assert_eq!(stats.get(Service::Imap, Counter::AuthFailure), 1);
}

#[test]
fn deferred_login_surfaces_credentials_and_completes() {
    let mut first = session()
        .with_tls_policy(true, true)
        .with_deferred_auth(true);
    let response = reply(&mut first, "d1 LOGIN alice secret\r\n");
    assert_eq!(response, "");
    let login = first.take_deferred_login().expect("deferred login");
    assert_eq!(login.username(), "alice");
    assert_eq!(login.password(), b"secret");
    let responses = first.complete_deferred_login(
        login,
        DeferredLoginResult::Approved(AuthenticatedUser {
            username: "alice".into(),
            domain: Some("example.test".into()),
        }),
    );
    let rendered = String::from_utf8(responses.concat()).unwrap();
    assert!(rendered.contains("d1 OK LOGIN completed"), "{rendered}");
    assert_eq!(first.state(), SessionState::Authenticated);
    assert_eq!(first.authenticated_user(), Some("alice"));

    let mut rejected = session()
        .with_tls_policy(true, true)
        .with_deferred_auth(true);
    assert_eq!(reply(&mut rejected, "d2 LOGIN alice wrong\r\n"), "");
    let login = rejected.take_deferred_login().expect("deferred login");
    let rendered = String::from_utf8(
        rejected
            .complete_deferred_login(login, DeferredLoginResult::Rejected)
            .concat(),
    )
    .unwrap();
    assert!(
        rendered.contains("d2 NO [AUTHENTICATIONFAILED] Authentication failed"),
        "{rendered}"
    );
    assert_eq!(rejected.state(), SessionState::NotAuthenticated);

    let mut unavailable = session()
        .with_tls_policy(true, true)
        .with_deferred_auth(true);
    assert_eq!(reply(&mut unavailable, "d3 LOGIN alice secret\r\n"), "");
    let login = unavailable.take_deferred_login().expect("deferred login");
    let rendered = String::from_utf8(
        unavailable
            .complete_deferred_login(login, DeferredLoginResult::Unavailable)
            .concat(),
    )
    .unwrap();
    assert!(rendered.contains("d3 NO [UNAVAILABLE]"), "{rendered}");
}

#[test]
fn deferred_login_holds_pipelined_commands_until_the_result() {
    let approved = || {
        DeferredLoginResult::Approved(AuthenticatedUser {
            username: "alice".into(),
            domain: None,
        })
    };
    let mut first = session().with_deferred_auth(true);
    let response = reply(
        &mut first,
        "p1 LOGIN alice secret\r\np2 SELECT INBOX\r\np3 LOGIN alice secret\r\n",
    );
    assert_eq!(response, "", "nothing may run before the passdb result");
    let login = first.take_deferred_login().expect("deferred login");
    let rendered =
        String::from_utf8(first.complete_deferred_login(login, approved()).concat()).unwrap();
    let ok = rendered.find("p1 OK LOGIN completed").expect(&rendered);
    let select = rendered
        .find("p2 OK [READ-WRITE] SELECT completed")
        .expect(&rendered);
    let again = rendered.find("p3 BAD").expect(&rendered);
    assert!(ok < select && select < again, "{rendered}");
    assert_eq!(first.state(), SessionState::Selected);
    assert!(first.take_deferred_login().is_none());

    // Several pipelined logins each get exactly one tagged reply, in order.
    let mut second = session().with_deferred_auth(true);
    assert_eq!(
        reply(
            &mut second,
            "q1 LOGIN alice wrong\r\nq2 LOGIN alice secret\r\n"
        ),
        ""
    );
    let login = second.take_deferred_login().expect("first login");
    assert_eq!(login.password(), b"wrong");
    let rendered = String::from_utf8(
        second
            .complete_deferred_login(login, DeferredLoginResult::Rejected)
            .concat(),
    )
    .unwrap();
    assert_eq!(
        rendered,
        "q1 NO [AUTHENTICATIONFAILED] Authentication failed\r\n"
    );
    let login = second.take_deferred_login().expect("second login");
    assert_eq!(login.password(), b"secret");
    let rendered =
        String::from_utf8(second.complete_deferred_login(login, approved()).concat()).unwrap();
    assert_eq!(rendered, "q2 OK LOGIN completed\r\n");
    assert_eq!(second.state(), SessionState::Authenticated);
}

#[test]
fn fetch_over_response_limit_marks_seen_only_what_was_sent() {
    let limits = ImapLimits {
        max_response_bytes: 320,
        ..ImapLimits::default()
    };
    let mut limited = session_with(limits);
    login(&mut limited);
    let response = reply(&mut limited, "f0 SELECT INBOX\r\n");
    assert!(response.contains("SELECT completed"), "{response}");
    // Message 1 fits the budget; message 2 waits for the next piece, and a
    // pipelined command waits for the FETCH to finish.
    let response = reply(&mut limited, "f1 FETCH 1:2 BODY[]\r\nf2 FETCH 2 FLAGS\r\n");
    assert!(response.contains("* 1 FETCH ("), "{response}");
    assert!(!response.contains("* 2 FETCH"), "{response}");
    assert!(limited.take_output_paused());
    let response = reply(&mut limited, "");
    assert!(response.contains("* 2 FETCH ("), "{response}");
    assert!(response.contains("f1 OK FETCH completed\r\n"), "{response}");
    let mut rest = response;
    while limited.take_output_paused() {
        rest.push_str(&reply(&mut limited, ""));
    }
    assert!(rest.contains("f2 OK FETCH completed"), "{rest}");
}

#[test]
fn copy_and_move_between_mailboxes() {
    let mut session = session();
    login(&mut session);
    select_inbox(&mut session);

    let response = reply(&mut session, "c1 COPY 1:2 Archive\r\n");
    // UIDPLUS (RFC 4315): Archive (UIDVALIDITY 2) got UIDs 2 and 3.
    assert!(
        response.contains("c1 OK [COPYUID 2 1:2 2:3] COPY completed"),
        "{response}"
    );
    let response = reply(&mut session, "c2 STATUS Archive (MESSAGES)\r\n");
    assert!(response.contains("(MESSAGES 3)"), "{response}");

    // UID MOVE of 2 and 4: sequence numbers shift after the first EXPUNGE.
    let response = reply(&mut session, "c3 UID MOVE 2,4 Archive\r\n");
    assert!(
        response.contains("* 2 EXPUNGE\r\n* 3 EXPUNGE\r\n"),
        "{response}"
    );
    assert!(response.contains("c3 OK MOVE completed"), "{response}");
    let response = reply(&mut session, "c4 STATUS Archive (MESSAGES)\r\n");
    assert!(response.contains("(MESSAGES 5)"), "{response}");
    let response = reply(&mut session, "c5 SEARCH ALL\r\n");
    assert!(response.contains("* SEARCH 1 2\r\n"), "{response}");

    let response = reply(&mut session, "c6 MOVE 1 Missing\r\n");
    assert!(response.contains("c6 NO [TRYCREATE]"), "{response}");
    let response = reply(&mut session, "c7 MOVE 1 inbox\r\n");
    assert!(response.contains("c7 NO"), "{response}");
}

#[test]
fn create_rename_subscribe_and_delete_mailboxes() {
    let mut session = session();
    login(&mut session);
    let response = reply(&mut session, "f1 CREATE Projects\r\n");
    assert!(response.contains("f1 OK CREATE completed"), "{response}");
    let response = reply(&mut session, "f2 CREATE Projects\r\n");
    assert!(response.contains("f2 NO [ALREADYEXISTS]"), "{response}");
    let response = reply(&mut session, "f3 SUBSCRIBE Projects\r\n");
    assert!(response.contains("f3 OK SUBSCRIBE completed"), "{response}");
    let response = reply(&mut session, "f4 RENAME Projects Done\r\n");
    assert!(response.contains("f4 OK RENAME completed"), "{response}");
    let response = reply(&mut session, "f5 LSUB \"\" \"*\"\r\n");
    assert!(response.contains("Done"), "{response}");
    assert!(!response.contains("Projects"), "{response}");
    let response = reply(&mut session, "f6 DELETE INBOX\r\n");
    assert!(response.contains("f6 NO [CANNOT]"), "{response}");
    let response = reply(&mut session, "f7 DELETE Done\r\n");
    assert!(response.contains("f7 OK DELETE completed"), "{response}");
    let response = reply(&mut session, "f8 UNSUBSCRIBE Archive\r\n");
    assert!(
        response.contains("f8 OK UNSUBSCRIBE completed"),
        "{response}"
    );
}

#[test]
fn pipelined_fetches_pause_at_the_response_budget_and_resume_in_order() {
    let mut session = session_with(ImapLimits {
        max_response_bytes: 1024,
        ..ImapLimits::default()
    });
    login(&mut session);
    select_inbox(&mut session);
    let input: String = (0..10)
        .map(|i| format!("p{i} FETCH 1 RFC822\r\n"))
        .collect();
    let first = reply(&mut session, &input);
    assert!(first.len() < 1024 + 512, "{}", first.len());
    assert!(first.contains("p0 OK"), "{first}");
    assert!(!first.contains("p9 OK"), "{first}");
    let mut all = first;
    while session.take_output_paused() {
        let more = reply(&mut session, "");
        assert!(more.len() < 1024 + 512, "{}", more.len());
        all.push_str(&more);
    }
    let positions: Vec<usize> = (0..10)
        .map(|i| {
            all.find(&format!("p{i} OK"))
                .expect("every command answered")
        })
        .collect();
    assert!(positions.windows(2).all(|w| w[0] < w[1]), "{all}");
}

#[test]
fn search_strings_longer_than_one_kib_are_rejected() {
    let mut session = session();
    login(&mut session);
    select_inbox(&mut session);
    let long = "a".repeat(1025);
    let response = reply(
        &mut session,
        &format!("x1 SEARCH BODY {{1025+}}\r\n{long}\r\n"),
    );
    assert!(response.contains("x1 BAD"), "{response}");
    let ok = "a".repeat(1024);
    let response = reply(
        &mut session,
        &format!("x2 SEARCH TEXT {{1024+}}\r\n{ok}\r\n"),
    );
    assert!(response.contains("x2 OK"), "{response}");
}

#[test]
fn a_uid_set_with_thousands_of_ranges_is_accepted() {
    // Phones fetch headers by listing UIDs; an old folder with gaps from
    // years of deletions needs thousands of ranges (~15 KB here).
    let mut session = session();
    login(&mut session);
    select_inbox(&mut session);
    let set: Vec<String> = (0..3000).map(|i| (i * 2 + 1).to_string()).collect();
    let response = reply(
        &mut session,
        &format!("f1 UID FETCH {} (FLAGS)\r\n", set.join(",")),
    );
    assert!(
        response.contains("f1 OK"),
        "{}",
        &response[response.len().saturating_sub(200)..]
    );
}

#[test]
fn overlapping_reversed_and_star_ranges_still_match_exactly() {
    let mut session = session();
    login(&mut session);
    select_inbox(&mut session);
    // INBOX holds 4 messages: the merged, binary-searched set must agree
    // with the plain definition for reversed, overlapping and * ranges.
    for (set, expected) in [
        ("4:2,1", 4),
        ("3:*,2", 3),
        ("*", 1),
        ("2,2,2:2", 1),
        ("1:2,3:4", 4),
    ] {
        let response = reply(&mut session, &format!("f1 FETCH {set} (FLAGS)\r\n"));
        assert_eq!(
            response.matches(" FETCH (").count(),
            expected,
            "{set}: {response}"
        );
    }
}

#[test]
fn sort_and_thread_follow_rfc_5256() {
    let mut session = session();
    login(&mut session);
    select_inbox(&mut session);
    // Subjects: 1 "Welcome to rmail", 2 "Quarterly report", 3 "Welcome
    // again", 4 "Archived note"; every message has the same date.
    let response = reply(&mut session, "o1 SORT (SUBJECT) UTF-8 ALL\r\n");
    assert!(response.contains("* SORT 4 2 3 1\r\n"), "{response}");
    let response = reply(&mut session, "o2 SORT (REVERSE SUBJECT) US-ASCII ALL\r\n");
    assert!(response.contains("* SORT 1 3 2 4\r\n"), "{response}");
    let response = reply(&mut session, "o3 UID SORT (DATE ARRIVAL) UTF-8 SEEN\r\n");
    assert!(response.contains("* SORT 1 3 4\r\n"), "{response}");
    assert!(response.contains("o3 OK SORT completed"), "{response}");
    let response = reply(&mut session, "o4 SORT (SUBJECT) UTF-8 SUBJECT nothing\r\n");
    assert!(response.contains("* SORT\r\n"), "{response}");
    let response = reply(&mut session, "o5 SORT (SUBJECT) KOI8-R ALL\r\n");
    assert!(response.contains("o5 NO [BADCHARSET"), "{response}");
    for bad in [
        "o6 SORT SUBJECT UTF-8 ALL\r\n",
        "o7 SORT () UTF-8 ALL\r\n",
        "o8 SORT (REVERSE) UTF-8 ALL\r\n",
        "o10 SORT (NAME) UTF-8 ALL\r\n",
        "o11 THREAD FANCY UTF-8 ALL\r\n",
    ] {
        let response = reply(&mut session, bad);
        assert!(response.contains(" BAD "), "{bad}: {response}");
    }
    // All share one Message-ID: duplicates thread on their own.
    let response = reply(&mut session, "t1 THREAD REFERENCES UTF-8 ALL\r\n");
    assert!(response.contains("* THREAD (1)(2)(3)(4)\r\n"), "{response}");
    let response = reply(&mut session, "t2 UID THREAD ORDEREDSUBJECT UTF-8 ALL\r\n");
    assert!(response.contains("* THREAD (1)(2)(3)(4)\r\n"), "{response}");
    assert!(response.contains("t2 OK THREAD completed"), "{response}");
    let response = reply(
        &mut session,
        "t3 THREAD REFERENCES UTF-8 SUBJECT nothing\r\n",
    );
    assert!(response.contains("* THREAD\r\n"), "{response}");
}

#[test]
fn literal_plus_is_advertised_and_non_sync_append_needs_no_continuation() {
    let mut session = session();
    let response = reply(&mut session, "l1 LOGIN {5+}\r\nalice {6+}\r\nsecret\r\n");
    assert!(!response.contains("+ Ready"), "{response}");
    assert!(response.contains("l1 OK LOGIN completed"), "{response}");
    let caps = reply(&mut session, "c1 CAPABILITY\r\n");
    assert!(caps.contains(" LITERAL+"), "{caps}");
    assert!(!caps.contains("LITERAL-"), "{caps}");
}

#[test]
fn condstore_on_the_in_memory_backend() {
    let mut session = session();
    login(&mut session);
    // INBOX messages 1-4 carry mod-sequences 2-5.
    let enabled = reply(&mut session, "e1 ENABLE CONDSTORE X-UNKNOWN\r\n");
    assert!(enabled.contains("* ENABLED CONDSTORE\r\n"), "{enabled}");
    let selected = reply(&mut session, "s1 SELECT INBOX\r\n");
    assert!(selected.contains("* OK [HIGHESTMODSEQ 5]"), "{selected}");
    let fetched = reply(&mut session, "f1 FETCH 1 (MODSEQ)\r\n");
    assert!(fetched.contains("* 1 FETCH (MODSEQ (2))"), "{fetched}");
    let stored = reply(
        &mut session,
        "t1 STORE 2 (UNCHANGEDSINCE 3) +FLAGS (\\Flagged)\r\n",
    );
    assert!(
        stored.contains("* 2 FETCH (UID 2 FLAGS (\\Flagged) MODSEQ (6))"),
        "{stored}"
    );
    let refused = reply(
        &mut session,
        "t2 STORE 2 (UNCHANGEDSINCE 3) -FLAGS (\\Flagged)\r\n",
    );
    assert!(refused.contains("t2 OK [MODIFIED 2]"), "{refused}");
    let search = reply(&mut session, "q1 SEARCH MODSEQ 6\r\n");
    assert!(search.contains("* SEARCH 2 (MODSEQ 6)\r\n"), "{search}");
    let status = reply(&mut session, "q2 STATUS INBOX (HIGHESTMODSEQ)\r\n");
    assert!(status.contains("HIGHESTMODSEQ 6"), "{status}");
    let changed = reply(&mut session, "f2 FETCH 1:* (FLAGS) (CHANGEDSINCE 5)\r\n");
    assert_eq!(changed.matches(" FETCH (").count(), 1, "{changed}");
}
