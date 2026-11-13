//! IMAP extensions over a real Maildir: APPEND/UIDPLUS, ENVELOPE,
//! BODYSTRUCTURE, numbered body parts, RFC822 items, IDLE with updates,
//! NAMESPACE/ID and SPECIAL-USE folder attributes.

use rmail::imap::{
    AuthenticatedUser, DeferredLoginResult, ImapLimits, ImapSession, InMemoryAuthenticator,
};
use rmail::maildir::{Maildir, MaildirLimits};
use rmail::maildir_mailbox::MaildirMailboxLimits;
use rmail::user_mailbox::UserMailbox;

const MIXED: &str = "From: \"Ann B\" <ann@example.test>\r\nTo: bob@example.org\r\nSubject: Report\r\nMessage-ID: <r1@example.test>\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee attached.\r\n--b1\r\nContent-Type: application/pdf; name=r.pdf\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nUERG\r\n--b1--\r\n";

fn reply(session: &mut ImapSession<UserMailbox, InMemoryAuthenticator>, input: &str) -> String {
    session
        .receive(input.as_bytes())
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect()
}

#[test]
fn append_fetch_structure_idle_and_folder_roles() {
    let root = tempfile::tempdir().unwrap();
    let inbox = Maildir::create(root.path().join("example.test/ann/Maildir")).unwrap();
    Maildir::create(root.path().join("example.test/ann/Maildir/.Sent")).unwrap();
    inbox
        .deliver(MIXED.as_bytes(), MaildirLimits::default())
        .unwrap();

    let mailbox = UserMailbox::new(root.path(), MaildirMailboxLimits::default()).unwrap();
    let mut session =
        ImapSession::new(mailbox, InMemoryAuthenticator::new(), ImapLimits::default())
            .unwrap()
            .with_tls_policy(true, true)
            .with_deferred_auth(true);
    reply(&mut session, "a1 LOGIN ann secret\r\n");
    let login = session.take_deferred_login().expect("deferred login");
    let done: String = session
        .complete_deferred_login(
            login,
            DeferredLoginResult::Approved(AuthenticatedUser {
                username: "ann".into(),
                domain: Some("example.test".into()),
            }),
        )
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect();
    assert!(done.contains("a1 OK"), "{done}");

    let caps = reply(&mut session, "c1 CAPABILITY\r\n");
    assert!(
        caps.contains("IDLE") && caps.contains("UIDPLUS") && caps.contains("SPECIAL-USE"),
        "{caps}"
    );
    let list = reply(&mut session, "l1 LIST \"\" \"*\"\r\n");
    assert!(
        list.contains("* LIST (\\Sent \\HasNoChildren) \".\" \"Sent\""),
        "{list}"
    );
    let ns = reply(&mut session, "n1 NAMESPACE\r\n");
    assert!(ns.contains("* NAMESPACE ((\"\" \".\")) NIL NIL"), "{ns}");
    // Subfolders use the Maildir++ separator, as on the legacy server's Dovecot.
    assert!(reply(&mut session, "h1 CREATE Work.2026\r\n").contains("h1 OK"));
    let nested = reply(&mut session, "h2 LIST \"\" \"Work.%\"\r\n");
    assert!(
        nested.contains("\".\" \"Work.2026\"") || nested.contains("\".\" Work.2026"),
        "{nested}"
    );
    assert!(reply(&mut session, "h3 CREATE A/B\r\n").contains("h3 NO"));
    assert!(reply(&mut session, "i1 ID (\"name\" \"test\")\r\n").contains("i1 OK"));

    assert!(reply(&mut session, "s1 SELECT INBOX\r\n").contains("* 1 EXISTS"));
    let fetched = reply(
        &mut session,
        "f1 FETCH 1 (ENVELOPE BODYSTRUCTURE BODY.PEEK[1] BODY.PEEK[2.MIME] RFC822.HEADER)\r\n",
    );
    assert!(
        fetched.contains("ENVELOPE (NIL \"Report\" ((\"Ann B\" NIL \"ann\" \"example.test\"))"),
        "{fetched}"
    );
    assert!(
        fetched.contains("BODYSTRUCTURE ((\"TEXT\" \"PLAIN\""),
        "{fetched}"
    );
    assert!(fetched.contains("\"APPLICATION\" \"PDF\""), "{fetched}");
    assert!(
        fetched.contains("BODY[1] {13}\r\nSee attached."),
        "{fetched}"
    );
    assert!(fetched.contains("BODY[2.MIME] {"), "{fetched}");
    assert!(
        fetched.contains("Content-Disposition: attachment"),
        "{fetched}"
    );
    assert!(fetched.contains("RFC822.HEADER {"), "{fetched}");
    assert!(fetched.contains("f1 OK"), "{fetched}");
    // Peeking does not mark the message read.
    assert!(!reply(&mut session, "f2 FETCH 1 (FLAGS)\r\n").contains("\\Seen"));

    // APPEND with a synchronizing literal; UIDPLUS answers with the UID.
    let message = "Subject: Sent copy\r\n\r\nhello\r\n";
    let started = reply(
        &mut session,
        &format!("p1 APPEND Sent (\\Seen) {{{}}}\r\n", message.len()),
    );
    assert!(started.starts_with("+ "), "{started}");
    let appended = reply(&mut session, &format!("{message}\r\n"));
    assert!(appended.contains("p1 OK [APPENDUID "), "{appended}");
    assert!(reply(&mut session, "t1 STATUS Sent (MESSAGES)\r\n").contains("MESSAGES 1"));
    let missing = reply(&mut session, "p2 APPEND Nowhere {5}\r\n");
    let missing = missing + &reply(&mut session, "hello\r\n");
    assert!(missing.contains("p2 NO [TRYCREATE]"), "{missing}");
    // An APPEND date-time becomes the message's INTERNALDATE.
    let started = reply(
        &mut session,
        &format!(
            "p3 APPEND Sent \" 7-Feb-2024 13:00:00 +0100\" {{{}}}\r\n",
            message.len()
        ),
    );
    assert!(started.starts_with("+ "), "{started}");
    assert!(reply(&mut session, &format!("{message}\r\n")).contains("p3 OK"));
    let dated = reply(&mut session, "p4 EXAMINE Sent\r\n");
    assert!(dated.contains("* 2 EXISTS"), "{dated}");
    let dated = reply(&mut session, "p5 FETCH 2 (INTERNALDATE)\r\n");
    assert!(
        dated.contains("INTERNALDATE \"07-Feb-2024 12:00:00 +0000\""),
        "{dated}"
    );
    let bad = reply(
        &mut session,
        "p6 APPEND Sent \"31-Foo-2024 00:00:00 +0000\" {5}\r\n",
    );
    let bad = bad + &reply(&mut session, "hello\r\n");
    assert!(bad.contains("p6 BAD"), "{bad}");
    assert!(reply(&mut session, "p7 SELECT INBOX\r\n").contains("p7 OK"));

    // IDLE reports new mail; DONE ends it.
    let idle = reply(&mut session, "d1 IDLE\r\n");
    assert!(idle.contains("+ idling"), "{idle}");
    assert!(session.is_idling());
    inbox
        .deliver(
            b"Subject: new\r\n\r\nnew mail\r\n",
            MaildirLimits::default(),
        )
        .unwrap();
    let update: String = session
        .idle_poll()
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect();
    assert!(update.contains("* 2 EXISTS"), "{update}");
    let ended = reply(&mut session, "DONE\r\n");
    assert!(ended.contains("d1 OK IDLE terminated"), "{ended}");
    assert!(!session.is_idling());
    // Flag changes elsewhere show up on NOOP.
    reply(&mut session, "st1 STORE 1 +FLAGS (\\Flagged)\r\n");
    let noop = reply(&mut session, "o1 NOOP\r\n");
    assert!(noop.contains("o1 OK"), "{noop}");
    let whole = reply(&mut session, "f3 FETCH 2 (RFC822)\r\n");
    assert!(
        whole.contains("RFC822 {") && whole.contains("new mail"),
        "{whole}"
    );
}
