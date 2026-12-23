//! IMAP4rev2 (RFC 9051) and the extensions added with it, over a real
//! Maildir: ENABLE IMAP4rev2, ESEARCH/SEARCHRES, UNSELECT, UTF8=ACCEPT,
//! BINARY, COMPRESS=DEFLATE (session side) and NOTIFY.

use rmail::imap::{ImapLimits, ImapSession, InMemoryAuthenticator};
use rmail::maildir::{Maildir, MaildirLimits};
use rmail::maildir_mailbox::{MaildirMailbox, MaildirMailboxLimits};

type Session = ImapSession<MaildirMailbox, InMemoryAuthenticator>;

fn session(root: &std::path::Path) -> Session {
    let mailbox = MaildirMailbox::open(root, MaildirMailboxLimits::default()).unwrap();
    let mut authenticator = InMemoryAuthenticator::new();
    assert!(authenticator.add_user("ann", b"secret".to_vec()));
    let mut session = ImapSession::new(mailbox, authenticator, ImapLimits::default()).unwrap();
    assert!(reply(&mut session, "a1 LOGIN ann secret\r\n").contains("a1 OK"));
    session
}

fn reply(session: &mut Session, input: &str) -> String {
    text(session.receive(input.as_bytes()))
}

fn text(units: Vec<Vec<u8>>) -> String {
    units
        .into_iter()
        .map(|unit| String::from_utf8_lossy(&unit).into_owned())
        .collect()
}

fn deliver(maildir: &Maildir, subject: &str) {
    maildir
        .deliver(
            format!("Subject: {subject}\r\n\r\n{subject}\r\n").as_bytes(),
            MaildirLimits::default(),
        )
        .unwrap();
}

fn inbox_with(subjects: &[&str]) -> (tempfile::TempDir, std::path::PathBuf, Maildir) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("Maildir");
    let maildir = Maildir::create(&path).unwrap();
    for subject in subjects {
        deliver(&maildir, subject);
    }
    (root, path, maildir)
}

#[test]
fn capabilities_list_rev2_and_the_new_extensions() {
    let (_root, path, _) = inbox_with(&[]);
    let mailbox = MaildirMailbox::open(&path, MaildirMailboxLimits::default()).unwrap();
    let mut fresh =
        ImapSession::new(mailbox, InMemoryAuthenticator::new(), ImapLimits::default()).unwrap();
    let before = reply(&mut fresh, "c0 CAPABILITY\r\n");
    assert!(before.contains("IMAP4rev1 IMAP4rev2"), "{before}");
    assert!(before.contains("SASL-IR"), "{before}");
    // COMPRESS and NOTIFY are for signed-in clients only.
    assert!(
        !before.contains("COMPRESS") && !before.contains("NOTIFY"),
        "{before}"
    );
    assert!(reply(&mut fresh, "c1 COMPRESS DEFLATE\r\n").contains("c1 BAD"));

    let mut session = session(&path);
    let caps = reply(&mut session, "c2 CAPABILITY\r\n");
    for wanted in [
        "IMAP4rev2",
        "UNSELECT",
        "ESEARCH",
        "SEARCHRES",
        "UTF8=ACCEPT",
        "COMPRESS=DEFLATE",
        "NOTIFY",
        "LITERAL+",
        "STATUS=SIZE",
        "LIST-STATUS",
    ] {
        assert!(caps.contains(wanted), "{wanted} missing: {caps}");
    }
    assert!(caps.contains(" BINARY "), "{caps}");
}

#[test]
fn rev2_answers_esearch_lists_on_select_and_drops_recent() {
    let (_root, path, _) = inbox_with(&["one", "two", "three"]);
    let mut session = session(&path);
    // IMAP4rev1 behaviour until ENABLE.
    let select = reply(&mut session, "s1 SELECT INBOX\r\n");
    assert!(select.contains("* 0 RECENT"), "{select}");
    assert!(!select.contains("* LIST"), "{select}");
    let search = reply(&mut session, "s2 SEARCH ALL\r\n");
    assert!(search.contains("* SEARCH 1 2 3\r\n"), "{search}");
    // ESEARCH (RFC 4731) also works without IMAP4rev2.
    let extended = reply(&mut session, "s3 SEARCH RETURN (MIN MAX COUNT) ALL\r\n");
    assert!(
        extended.contains("* ESEARCH (TAG \"s3\") MIN 1 MAX 3 COUNT 3\r\n"),
        "{extended}"
    );
    assert!(reply(&mut session, "s4 SEARCH RETURN (FOO) ALL\r\n").contains("s4 BAD"));

    assert!(reply(&mut session, "e0 ENABLE IMAP4rev2\r\n").contains("e0 BAD"));
    assert!(reply(&mut session, "u0 UNSELECT\r\n").contains("u0 OK"));
    let enabled = reply(&mut session, "e1 ENABLE IMAP4rev2\r\n");
    assert!(enabled.contains("* ENABLED IMAP4REV2"), "{enabled}");
    let select = reply(&mut session, "s5 SELECT INBOX\r\n");
    assert!(
        select.contains("* LIST (\\HasNoChildren) \".\" \"INBOX\""),
        "{select}"
    );
    assert!(!select.contains("RECENT"), "{select}");
    let reselect = reply(&mut session, "s6 SELECT INBOX\r\n");
    assert!(reselect.contains("* OK [CLOSED]"), "{reselect}");
    let all = reply(&mut session, "u1 UID SEARCH ALL\r\n");
    assert!(
        all.contains("* ESEARCH (TAG \"u1\") UID ALL 1:3\r\n"),
        "{all}"
    );
    assert!(!all.contains("* SEARCH"), "{all}");
    // No match: ESEARCH is still sent, without ALL.
    let none = reply(&mut session, "u2 SEARCH SUBJECT nothing\r\n");
    assert!(none.contains("* ESEARCH (TAG \"u2\")\r\n"), "{none}");
    let status = reply(&mut session, "t1 STATUS INBOX (MESSAGES DELETED SIZE)\r\n");
    assert!(status.contains("MESSAGES 3 DELETED 0 SIZE "), "{status}");

    // UNSELECT leaves the mailbox without expunging.
    reply(&mut session, "d1 STORE 1 +FLAGS.SILENT (\\Deleted)\r\n");
    assert!(reply(&mut session, "d2 UNSELECT\r\n").contains("d2 OK"));
    assert!(reply(&mut session, "d3 UNSELECT\r\n").contains("d3 BAD"));
    let status = reply(&mut session, "t2 STATUS INBOX (MESSAGES DELETED)\r\n");
    assert!(status.contains("MESSAGES 3 DELETED 1"), "{status}");
}

#[test]
fn searchres_saves_results_for_dollar_sets() {
    let (_root, path, _) = inbox_with(&["one", "two", "three", "two again"]);
    let mut session = session(&path);
    reply(&mut session, "s1 SELECT INBOX\r\n");
    // `$` before any SAVE is the empty set: OK and nothing found.
    let empty = reply(&mut session, "f0 FETCH $ (UID)\r\n");
    assert!(
        empty.contains("f0 OK") && !empty.contains("FETCH ("),
        "{empty}"
    );
    // SAVE alone sends no ESEARCH.
    let saved = reply(&mut session, "s2 UID SEARCH RETURN (SAVE) SUBJECT two\r\n");
    assert!(
        !saved.contains("ESEARCH") && saved.contains("s2 OK"),
        "{saved}"
    );
    let fetched = reply(&mut session, "f1 FETCH $ (UID)\r\n");
    assert!(
        fetched.contains("* 2 FETCH (UID 2)") && fetched.contains("* 4 FETCH (UID 4)"),
        "{fetched}"
    );
    assert!(
        !fetched.contains("UID 1)") && !fetched.contains("UID 3)"),
        "{fetched}"
    );
    let searched = reply(&mut session, "s3 SEARCH RETURN (COUNT) $ SUBJECT again\r\n");
    assert!(searched.contains("COUNT 1"), "{searched}");
    let by_uid = reply(&mut session, "s4 UID SEARCH UID $\r\n");
    assert!(by_uid.contains("* SEARCH 2 4\r\n"), "{by_uid}");
    // SAVE with MIN alone keeps only the lowest message.
    let min = reply(&mut session, "s5 SEARCH RETURN (SAVE MIN) ALL\r\n");
    assert!(min.contains("* ESEARCH (TAG \"s5\") MIN 1\r\n"), "{min}");
    let stored = reply(&mut session, "f2 UID STORE $ +FLAGS (\\Flagged)\r\n");
    assert!(
        stored.contains("* 1 FETCH (UID 1 FLAGS (\\Flagged))"),
        "{stored}"
    );
    assert_eq!(stored.matches("FETCH").count(), 1, "{stored}");
    // A new selection forgets the saved result.
    reply(&mut session, "s6 SELECT INBOX\r\n");
    let cleared = reply(&mut session, "f3 FETCH $ (UID)\r\n");
    assert!(!cleared.contains("FETCH ("), "{cleared}");
}

#[test]
fn utf8_accept_names_mailboxes_in_utf8_and_stores_modified_utf7() {
    let (_root, path, _) = inbox_with(&[]);
    let mut session = session(&path);
    assert!(reply(&mut session, "c1 CREATE Entw&APw-rfe\r\n").contains("c1 OK"));
    let legacy = reply(&mut session, "l1 LIST \"\" *\r\n");
    assert!(legacy.contains("\"Entw&APw-rfe\""), "{legacy}");
    let refused = reply(&mut session, "p1 APPEND INBOX UTF8 (~{3}\r\nx\r\n)\r\n");
    assert!(refused.contains("p1 BAD"), "{refused}");

    assert!(reply(&mut session, "e1 ENABLE UTF8=ACCEPT\r\n").contains("ENABLED UTF8=ACCEPT"));
    let list = reply(&mut session, "l2 LIST \"\" *\r\n");
    assert!(list.contains("\"Entwürfe\""), "{list}");
    assert!(reply(&mut session, "c2 CREATE \"Été & co\"\r\n").contains("c2 OK"));
    assert!(path.join(".&AMk-t&AOk- &- co").is_dir());
    let status = reply(&mut session, "t1 STATUS \"Été & co\" (MESSAGES)\r\n");
    assert!(
        status.contains("* STATUS \"Été & co\" (MESSAGES 0)"),
        "{status}"
    );
    let message = "Subject: Grüße\r\n\r\nHallo\r\n";
    let appended = reply(
        &mut session,
        &format!(
            "p2 APPEND \"Été & co\" UTF8 (~{{{}}}\r\n{message})\r\n",
            message.len()
        ),
    );
    assert!(appended.contains("p2 OK [APPENDUID"), "{appended}");
    assert!(reply(&mut session, "s1 SELECT \"Entwürfe\"\r\n").contains("s1 OK"));
    // RFC 9051 6.4.4 keeps CHARSET UTF-8/US-ASCII; others are NO.
    let charset = reply(&mut session, "s2 SEARCH CHARSET UTF-8 ALL\r\n");
    assert!(charset.contains("s2 OK"), "{charset}");
    let charset = reply(&mut session, "s3 SEARCH CHARSET KOI8-R ALL\r\n");
    assert!(charset.contains("s3 NO [BADCHARSET"), "{charset}");
    let control = reply(&mut session, "c3 CREATE \"bad\u{85}name\"\r\n");
    assert!(control.contains("c3 BAD"), "{control}");
}

#[test]
fn binary_fetch_decodes_parts_and_accepts_literal8() {
    let (_root, path, maildir) = inbox_with(&[]);
    let message = "Subject: parts\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\nAAEC\r\n--b\r\nContent-Type: application/x-old\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\nbegin 644 x\r\n--b--\r\n";
    maildir
        .deliver(message.as_bytes(), MaildirLimits::default())
        .unwrap();
    let mut session = session(&path);
    reply(&mut session, "s1 SELECT INBOX\r\n");
    let units = session.receive(b"f1 FETCH 1 (BINARY.PEEK[1] BINARY.SIZE[2] BINARY.PEEK[2])\r\n");
    let raw: Vec<u8> = units.concat();
    let fetched = String::from_utf8_lossy(&raw);
    assert!(fetched.contains("BINARY[1] {5}\r\ncafé"), "{fetched}");
    assert!(fetched.contains("BINARY.SIZE[2] 3"), "{fetched}");
    // NUL bytes need a literal8.
    assert!(raw.windows(14).any(|w| w == b"BINARY[2] ~{3}"), "{fetched}");
    assert!(
        raw.windows(5).any(|w| w == b"\r\n\x00\x01\x02"),
        "{fetched}"
    );
    assert!(!fetched.contains("\\Seen"), "{fetched}");
    let partial = reply(&mut session, "f2 FETCH 1 (BINARY.PEEK[1]<1.2>)\r\n");
    assert!(partial.contains("BINARY[1]<1> {2}\r\naf"), "{partial}");
    let unknown = reply(&mut session, "f3 FETCH 1 (BINARY.PEEK[3])\r\n");
    assert!(unknown.contains("f3 NO [UNKNOWN-CTE]"), "{unknown}");
    assert!(reply(&mut session, "f4 FETCH 1 (BINARY[1.HEADER])\r\n").contains("f4 BAD"));
    // BINARY (not PEEK) marks the message read.
    let seen = reply(&mut session, "f5 FETCH 1 (BINARY[1] FLAGS)\r\n");
    assert!(seen.contains("\\Seen"), "{seen}");
    // Several items on one part are each answered, in the order asked.
    let many = reply(
        &mut session,
        "f6 FETCH 1 (BINARY.SIZE[1] BINARY.PEEK[1]<0.3> BINARY.PEEK[1])\r\n",
    );
    assert!(
        many.contains("BINARY.SIZE[1] 5 BINARY[1]<0> {3}\r\ncaf BINARY[1] {5}\r\ncaf\u{e9})"),
        "{many}"
    );
    // A NUL in a header has no carrier, even in a literal8.
    let appended = text(session.receive(b"p1 APPEND INBOX ~{14}\r\nSubject: \x00\r\n\r\n\r\n"));
    assert!(appended.contains("p1 NO [UNKNOWN-CTE]"), "{appended}");
    let appended = text(session.receive(b"p2 APPEND INBOX ~{14}\r\nSubject: x\r\n\r\n\r\n"));
    assert!(appended.contains("p2 OK"), "{appended}");
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The `{n}`/`~{n}` literal that follows `item ` in a FETCH response.
fn literal_after<'a>(response: &'a [u8], item: &str) -> (bool, &'a [u8]) {
    let at = find(response, format!("{item} ").as_bytes()).expect(item) + item.len() + 1;
    let binary = response[at] == b'~';
    let open = at + usize::from(binary) + 1;
    let close = open + find(&response[open..], b"}").unwrap();
    let size: usize = std::str::from_utf8(&response[open..close])
        .unwrap()
        .parse()
        .unwrap();
    (binary, &response[close + 3..close + 3 + size])
}

#[test]
fn binary_append_is_stored_exactly_and_fetched_without_nul_elsewhere() {
    let (_root, path, _) = inbox_with(&[]);
    let payload: &[u8] = b"\x00\x01\nbare lf\rbare cr\r\n\xff\x00";
    let mut message = b"Subject: bin\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n".to_vec();
    message.extend_from_slice(payload);
    message.extend_from_slice(b"\r\n--b--\r\n");
    let mut session = session(&path);
    // A plain literal may not carry NUL (RFC 9051 4.3).
    let mut plain = format!("p0 APPEND INBOX {{{}}}\r\n", message.len()).into_bytes();
    plain.extend_from_slice(&message);
    plain.extend_from_slice(b"\r\n");
    let refused = text(session.receive(&plain));
    assert!(refused.contains("p0 BAD"), "{refused}");
    let mut append = format!("p1 APPEND INBOX ~{{{}}}\r\n", message.len()).into_bytes();
    append.extend_from_slice(&message);
    append.extend_from_slice(b"\r\n");
    let appended = text(session.receive(&append));
    assert!(appended.contains("p1 OK [APPENDUID"), "{appended}");
    // Stored byte for byte.
    let stored: Vec<_> = std::fs::read_dir(path.join("new"))
        .unwrap()
        .chain(std::fs::read_dir(path.join("cur")).unwrap())
        .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
        .collect();
    assert_eq!(stored, vec![message.clone()]);

    reply(&mut session, "s1 SELECT INBOX\r\n");
    let whole = session
        .receive(b"f1 FETCH 1 (BINARY.PEEK[] BINARY.SIZE[] BINARY.PEEK[2] BINARY.SIZE[2])\r\n")
        .concat();
    assert_eq!(literal_after(&whole, "BINARY[]"), (true, &message[..]));
    assert_eq!(literal_after(&whole, "BINARY[2]"), (true, payload));
    let shown = String::from_utf8_lossy(&whole);
    assert!(
        shown.contains(&format!("BINARY.SIZE[] {}", message.len())),
        "{shown}"
    );
    assert!(
        shown.contains(&format!("BINARY.SIZE[2] {}", payload.len())),
        "{shown}"
    );

    // Everything else is NUL-free: the binary part goes out base64-encoded,
    // and RFC822.SIZE matches BODY[] with or without the body loaded.
    let text_items = session
        .receive(b"f2 FETCH 1 (RFC822.SIZE BODY.PEEK[] BODY.PEEK[2] BODYSTRUCTURE RFC822.TEXT)\r\n")
        .concat();
    assert!(
        !text_items.contains(&0),
        "{}",
        String::from_utf8_lossy(&text_items)
    );
    let (binary, body) = literal_after(&text_items, "BODY[]");
    assert!(!binary);
    let shown = String::from_utf8_lossy(&text_items);
    assert!(
        shown.contains(&format!("RFC822.SIZE {}", body.len())),
        "{shown}"
    );
    assert!(shown.contains("\"BASE64\""), "{shown}");
    let (_, part) = literal_after(&text_items, "BODY[2]");
    use base64::Engine as _;
    let part: Vec<u8> = part
        .iter()
        .copied()
        .filter(|b| !b"\r\n".contains(b))
        .collect();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(part)
            .unwrap(),
        payload
    );
    let mut fresh = self::session(&path);
    reply(&mut fresh, "s2 EXAMINE INBOX\r\n");
    let size = reply(&mut fresh, "f3 FETCH 1 (RFC822.SIZE)\r\n");
    assert!(
        size.contains(&format!("RFC822.SIZE {})", body.len())),
        "{size}"
    );
}

#[test]
fn single_part_binary_message_headers_agree_with_and_without_the_body() {
    let (_root, path, _) = inbox_with(&[]);
    let mut session = session(&path);
    let append = |session: &mut Session, tag: &str, message: &[u8]| {
        let mut command = format!("{tag} APPEND INBOX ~{{{}}}\r\n", message.len()).into_bytes();
        command.extend_from_slice(message);
        command.extend_from_slice(b"\r\n");
        text(session.receive(&command))
    };
    // Without CTE binary a top-level NUL body is refused.
    let refused = append(&mut session, "p0", b"Subject: x\r\n\r\n\x00\x01\r\n");
    assert!(refused.contains("p0 NO [UNKNOWN-CTE]"), "{refused}");
    let message = b"Subject: x\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n\x00\x01\n\x02";
    assert!(append(&mut session, "p1", message).contains("p1 OK"));
    reply(&mut session, "s1 SELECT INBOX\r\n");
    let alone = session
        .receive(b"f1 FETCH 1 (BODY.PEEK[HEADER])\r\n")
        .concat();
    let both = session
        .receive(b"f2 FETCH 1 (RFC822.SIZE BODY.PEEK[HEADER] BODY.PEEK[TEXT])\r\n")
        .concat();
    let header = literal_after(&alone, "BODY[HEADER]").1;
    assert_eq!(header, literal_after(&both, "BODY[HEADER]").1);
    assert!(
        String::from_utf8_lossy(header).contains("Content-Transfer-Encoding: base64"),
        "{}",
        String::from_utf8_lossy(header)
    );
    let body = literal_after(&both, "BODY[TEXT]").1;
    assert!(!both.contains(&0));
    let shown = String::from_utf8_lossy(&both);
    assert!(
        shown.contains(&format!("RFC822.SIZE {}", header.len() + body.len())),
        "{shown}"
    );
    let binary = session.receive(b"f3 FETCH 1 (BINARY.PEEK[])\r\n").concat();
    assert_eq!(literal_after(&binary, "BINARY[]"), (true, &message[..]));
}

#[test]
fn compress_is_offered_once_and_stops_plain_parsing() {
    let (_root, path, _) = inbox_with(&[]);
    let mut session = session(&path);
    assert!(reply(&mut session, "z1 COMPRESS GZIP\r\n").contains("z1 BAD"));
    assert!(!session.take_compress());
    // Commands pipelined after COMPRESS are not parsed as plain text.
    let done = reply(&mut session, "z2 COMPRESS DEFLATE\r\nz3 NOOP\r\n");
    assert!(done.contains("z2 OK") && !done.contains("z3"), "{done}");
    assert!(session.take_compress());
    assert!(!session.take_compress());
    let caps = reply(&mut session, "c1 CAPABILITY\r\n");
    assert!(!caps.contains("COMPRESS"), "{caps}");
    assert!(reply(&mut session, "z4 COMPRESS DEFLATE\r\n").contains("z4 BAD"));
}

#[test]
fn notify_reports_other_mailboxes_names_and_new_mail() {
    let (_root, path, inbox) = inbox_with(&["old"]);
    let work = Maildir::create(path.join(".Work")).unwrap();
    let mut a = session(&path);
    let mut b = session(&path);
    assert!(!a.wants_poll());

    // Rules of RFC 5465 5 and 6.1.
    assert!(reply(&mut a, "n1 NOTIFY SET (selected (MessageNew))\r\n").contains("n1 BAD"));
    assert!(reply(&mut a, "n2 NOTIFY SET (selected (MailboxName))\r\n").contains("n2 BAD"));
    // AnnotationChange needs MessageNew and MessageExpunge, and a backend
    // that keeps annotations (plain Maildir does not).
    assert!(reply(&mut a, "n3 NOTIFY SET (personal (AnnotationChange))\r\n").contains("n3 BAD"));
    let bad_event = reply(
        &mut a,
        "n3 NOTIFY SET (personal (MessageNew MessageExpunge AnnotationChange))\r\n",
    );
    assert!(
        bad_event.contains("n3 NO [BADEVENT (MessageNew MessageExpunge FlagChange"),
        "{bad_event}"
    );
    assert!(!bad_event.contains("AnnotationChange"), "{bad_event}");

    let set = reply(
        &mut a,
        "n4 NOTIFY SET STATUS (selected (MessageNew (UID BODY[HEADER.FIELDS (SUBJECT)]) MessageExpunge FlagChange)) (personal (MessageNew MessageExpunge FlagChange MailboxName SubscriptionChange MailboxMetadataChange))\r\n",
    );
    assert!(set.contains("n4 OK"), "{set}");
    assert!(
        set.contains("* STATUS \"Work\" (MESSAGES 0 UIDNEXT 1 UIDVALIDITY "),
        "{set}"
    );
    assert!(a.wants_poll());
    assert!(reply(&mut a, "s1 SELECT INBOX\r\n").contains("s1 OK"));
    assert!(a.idle_poll().is_empty());

    // New mail in another mailbox: STATUS; in the selected one: EXISTS and
    // the requested attributes (peeked).
    deliver(&work, "report");
    deliver(&inbox, "fresh");
    let polled = text(a.idle_poll());
    assert!(
        polled.contains("* STATUS \"Work\" (MESSAGES 1 UIDNEXT 2 UIDVALIDITY "),
        "{polled}"
    );
    assert!(polled.contains("* 2 EXISTS"), "{polled}");
    assert!(
        polled.contains("* 2 FETCH (UID 2 BODY[HEADER.FIELDS (SUBJECT)] {"),
        "{polled}"
    );
    assert!(polled.contains("Subject: fresh"), "{polled}");
    assert!(text(a.idle_poll()).is_empty());
    let flags = reply(&mut a, "f1 FETCH 2 (FLAGS)\r\n");
    assert!(!flags.contains("\\Seen"), "{flags}");

    // Another session creates, (un)subscribes and annotates mailboxes.
    assert!(reply(&mut b, "b1 CREATE News\r\n").contains("b1 OK"));
    let polled = text(a.idle_poll());
    assert!(
        polled.contains("* LIST (") && polled.contains("\"News\""),
        "{polled}"
    );
    assert!(polled.contains("\\Subscribed"), "{polled}");
    assert!(reply(&mut b, "b2 UNSUBSCRIBE News\r\n").contains("b2 OK"));
    let polled = text(a.idle_poll());
    assert!(
        polled.contains("\"News\"") && !polled.contains("\\Subscribed"),
        "{polled}"
    );
    assert!(reply(&mut b, "b3 SETMETADATA Work (/private/comment \"x\")\r\n").contains("b3 OK"));
    let polled = text(a.idle_poll());
    assert!(
        polled.contains("* METADATA \"Work\" \"/private/comment\""),
        "{polled}"
    );
    assert!(reply(&mut b, "b4 DELETE News\r\n").contains("b4 OK"));
    let polled = text(a.idle_poll());
    assert!(
        polled.contains("* LIST (\\NonExistent) \".\" \"News\""),
        "{polled}"
    );

    // The client's own changes are not echoed back.
    assert!(reply(&mut a, "c1 CREATE Mine\r\n").contains("c1 OK"));
    assert!(reply(&mut a, "c2 APPEND Work {13}\r\nSubject: me\r\n\r\n").contains("c2 OK"));
    let polled = text(a.idle_poll());
    assert!(
        !polled.contains("Mine") && !polled.contains("Work"),
        "{polled}"
    );

    // NOTIFY NONE ends it.
    assert!(reply(&mut a, "n5 NOTIFY NONE\r\n").contains("n5 OK"));
    assert!(!a.wants_poll());
    deliver(&work, "later");
    assert!(a.idle_poll().is_empty());
}

#[test]
fn notify_selected_delayed_waits_for_a_command() {
    let (_root, path, inbox) = inbox_with(&["old"]);
    let mut a = session(&path);
    reply(&mut a, "s1 SELECT INBOX\r\n");
    let set = reply(
        &mut a,
        "n1 NOTIFY SET (selected-delayed (MessageNew MessageExpunge))\r\n",
    );
    assert!(set.contains("n1 OK"), "{set}");
    deliver(&inbox, "fresh");
    assert!(text(a.idle_poll()).is_empty());
    // The pending change is not lost: NOOP reports it.
    let noop = reply(&mut a, "n2 NOOP\r\n");
    assert!(noop.contains("* 2 EXISTS"), "{noop}");
    // During IDLE the delayed events are sent.
    reply(&mut a, "i1 IDLE\r\n");
    deliver(&inbox, "fresher");
    let polled = text(a.idle_poll());
    assert!(polled.contains("* 3 EXISTS"), "{polled}");
    assert!(reply(&mut a, "DONE\r\n").contains("i1 OK"));
}

#[test]
fn utf8_sessions_keep_legacy_names_reachable_and_safe() {
    let (_root, path, _) = inbox_with(&["one"]);
    // Stored by others: a raw name (webmail), a non-canonical form, a name
    // hiding a TAB, and wildcard characters.
    for name in [
        "R&D",
        "&AOQ-&AOQ-",
        "a&AAk-b",
        "x*y",
        "Entw&APw-rfe",
        "Entw&APw-rfe.Alt",
    ] {
        Maildir::create(path.join(format!(".{name}"))).unwrap();
    }
    let mut session = session(&path);
    reply(&mut session, "e1 ENABLE IMAP4rev2\r\n");
    let list = reply(&mut session, "l1 LIST \"\" *\r\n");
    assert!(list.contains("\"R&D\"\r\n"), "{list}");
    assert!(list.contains("\"&AOQ-&AOQ-\"\r\n"), "{list}");
    assert!(list.contains("\"a&AAk-b\"\r\n"), "{list}");
    assert!(!list.contains('\t'), "{list}");
    assert!(list.contains("\"Entwürfe\""), "{list}");
    // Shown as stored, they open as stored.
    for (tag, name) in [("s1", "R&D"), ("s2", "&AOQ-&AOQ-"), ("s3", "a&AAk-b")] {
        let select = reply(&mut session, &format!("{tag} SELECT \"{name}\"\r\n"));
        assert!(select.contains(&format!("{tag} OK")), "{select}");
    }
    // The SELECT LIST line is the exact mailbox, even with wildcards in it.
    let select = reply(&mut session, "s4 SELECT \"x*y\"\r\n");
    assert!(select.contains("\".\" \"x*y\"\r\n"), "{select}");
    assert_eq!(select.matches("* LIST").count(), 1, "{select}");
    // Wildcards and non-ASCII mix in UTF-8 patterns.
    let list = reply(&mut session, "l2 LIST \"\" \"Entwü%\"\r\n");
    assert!(list.contains("\"Entwürfe\""), "{list}");
    assert!(!list.contains("Alt"), "{list}");
    let list = reply(&mut session, "l3 LIST \"\" \"*ürfe.A*\"\r\n");
    assert!(list.contains("\"Entwürfe.Alt\""), "{list}");
}

#[test]
fn compress_after_a_deferred_login_drops_pipelined_plain_input() {
    let (_root, path, _) = inbox_with(&[]);
    let mailbox = MaildirMailbox::open(&path, MaildirMailboxLimits::default()).unwrap();
    let mut session =
        ImapSession::new(mailbox, InMemoryAuthenticator::new(), ImapLimits::default())
            .unwrap()
            .with_deferred_auth(true);
    assert!(
        reply(
            &mut session,
            "a LOGIN ann secret\r\nb COMPRESS DEFLATE\r\nc NOOP\r\n"
        )
        .is_empty()
    );
    let login = session.take_deferred_login().unwrap();
    let done = text(session.complete_deferred_login(
        login,
        rmail::imap::DeferredLoginResult::Approved(rmail::imap::AuthenticatedUser {
            username: "ann".into(),
            domain: None,
        }),
    ));
    assert!(
        done.contains("a OK") && done.contains("b OK DEFLATE active"),
        "{done}"
    );
    assert!(!done.contains("c OK"), "{done}");
    assert!(session.take_compress());
}

#[test]
fn utf8_sessions_reach_canonical_and_literal_ampersand_folders() {
    let (_root, path, _) = inbox_with(&["one"]);
    // A legacy (IMAP4rev1) client creates "R&D" the canonical way.
    let mut legacy = session(&path);
    assert!(reply(&mut legacy, "c1 CREATE R&-D\r\n").contains("c1 OK"));
    assert!(path.join(".R&-D").is_dir());

    let mut utf8 = session(&path);
    reply(&mut utf8, "e1 ENABLE UTF8=ACCEPT\r\n");
    let list = reply(&mut utf8, "l1 LIST \"\" *\r\n");
    assert!(
        list.contains("\"R&D\"\r\n") && !list.contains("R&-D"),
        "{list}"
    );
    assert!(reply(&mut utf8, "s1 SELECT \"R&D\"\r\n").contains("s1 OK"));
    let status = reply(&mut utf8, "t1 STATUS \"R&D\" (MESSAGES)\r\n");
    assert!(status.contains("* STATUS \"R&D\" (MESSAGES 0)"), "{status}");
    let appended = reply(
        &mut utf8,
        "p1 APPEND \"R&D\" {14}\r\nSubject: a\r\n\r\n\r\n",
    );
    assert!(appended.contains("p1 OK"), "{appended}");
    reply(&mut utf8, "s2 SELECT INBOX\r\n");
    assert!(reply(&mut utf8, "m1 COPY 1 \"R&D\"\r\n").contains("m1 OK"));
    let status = reply(&mut legacy, "t2 STATUS R&-D (MESSAGES)\r\n");
    assert!(status.contains("MESSAGES 2"), "{status}");
    // CREATE of an existing name is refused; a new one is stored canonically.
    assert!(reply(&mut utf8, "c2 CREATE \"R&D\"\r\n").contains("c2 NO"));
    assert!(reply(&mut utf8, "r1 RENAME \"R&D\" \"Q&A\"\r\n").contains("r1 OK"));
    assert!(path.join(".Q&-A").is_dir() && !path.join(".R&-D").exists());
    assert!(reply(&mut utf8, "d1 DELETE \"Q&A\"\r\n").contains("d1 OK"));
    assert!(!path.join(".Q&-A").exists());

    // Webmail-style literal "R&D" next to a canonical "R&-D": the canonical
    // one wins in UTF-8 sessions; the literal one opens when it is alone.
    Maildir::create(path.join(".R&D")).unwrap();
    let mut utf8 = session(&path);
    reply(&mut utf8, "e2 ENABLE UTF8=ACCEPT\r\n");
    assert!(reply(&mut utf8, "s3 SELECT \"R&D\"\r\n").contains("* 0 EXISTS"));
    let canonical = Maildir::create(path.join(".R&-D")).unwrap();
    deliver(&canonical, "canonical");
    let select = reply(&mut utf8, "s4 SELECT \"R&D\"\r\n");
    assert!(select.contains("* 1 EXISTS"), "{select}");
    let list = reply(&mut utf8, "l2 LIST \"\" R*\r\n");
    assert_eq!(list.matches("\"R&D\"").count(), 2, "{list}");
}

#[test]
fn notify_inboxes_watches_only_folders_delivery_files_into() {
    let (root, path, _) = inbox_with(&["old"]);
    for name in ["Work", "Junk", "Invoices"] {
        Maildir::create(path.join(format!(".{name}"))).unwrap();
    }
    // Without Sieve, delivery files into INBOX and Junk only.
    let mut a = session(&path);
    let set = reply(
        &mut a,
        "n1 NOTIFY SET STATUS (inboxes (MessageNew MessageExpunge))\r\n",
    );
    assert!(set.contains("n1 OK"), "{set}");
    assert!(
        set.contains("* STATUS \"INBOX\"") && set.contains("* STATUS \"Junk\""),
        "{set}"
    );
    assert!(
        !set.contains("\"Work\"") && !set.contains("\"Invoices\""),
        "{set}"
    );
    let set = reply(
        &mut a,
        "n2 NOTIFY SET STATUS (personal (MessageNew MessageExpunge))\r\n",
    );
    assert!(
        set.contains("\"Work\"") && set.contains("\"Invoices\""),
        "{set}"
    );

    // With the user's Sieve script, its fileinto folders count too.
    let scripts = root.path().join("sieve");
    std::fs::create_dir(&scripts).unwrap();
    std::fs::write(
        scripts.join("ann@example.test.sieve"),
        "require [\"fileinto\"];\nif header :contains \"subject\" \"invoice\" { fileinto \"Invoices\"; }\n",
    )
    .unwrap();
    let library = rmail::sieve_store::SieveLibrary::shared(&scripts).unwrap();
    let mailbox = MaildirMailbox::open(&path, MaildirMailboxLimits::default()).unwrap();
    let mut authenticator = InMemoryAuthenticator::new();
    assert!(authenticator.add_user("ann@example.test", b"secret".to_vec()));
    let mut b = ImapSession::new(mailbox, authenticator, ImapLimits::default())
        .unwrap()
        .with_sieve(Some(library));
    assert!(reply(&mut b, "a1 LOGIN ann@example.test secret\r\n").contains("a1 OK"));
    let set = reply(
        &mut b,
        "n3 NOTIFY SET STATUS (inboxes (MessageNew MessageExpunge))\r\n",
    );
    assert!(
        set.contains("* STATUS \"Invoices\"") && set.contains("* STATUS \"Junk\""),
        "{set}"
    );
    assert!(!set.contains("\"Work\""), "{set}");
}

#[test]
fn renames_carry_oldname_to_notify_and_rev2_clients() {
    let (_root, path, _) = inbox_with(&[]);
    let mut a = session(&path);
    let mut b = session(&path);
    for (tag, name) in [("c1", "Projects"), ("c2", "Projects.Old"), ("c3", "Other")] {
        assert!(reply(&mut b, &format!("{tag} CREATE {name}\r\n")).contains(" OK"));
    }
    let set = reply(&mut a, "n1 NOTIFY SET (personal (MailboxName))\r\n");
    assert!(set.contains("n1 OK"), "{set}");

    // Another session's rename: one LIST with OLDNAME, nothing for the child.
    assert!(reply(&mut b, "r1 RENAME Projects Archive\r\n").contains("r1 OK"));
    let polled = text(a.idle_poll());
    assert!(
        polled.contains("\"Archive\" (\"OLDNAME\" (\"Projects\"))\r\n"),
        "{polled}"
    );
    assert_eq!(polled.matches("* LIST").count(), 1, "{polled}");
    // A delete stays a delete.
    assert!(reply(&mut b, "d1 DELETE Other\r\n").contains("d1 OK"));
    let polled = text(a.idle_poll());
    assert!(
        polled.contains("* LIST (\\NonExistent) \".\" \"Other\"\r\n"),
        "{polled}"
    );

    // IMAP4rev2: the client's own RENAME answers the new LIST with OLDNAME.
    let renamed = reply(&mut b, "r2 RENAME Archive Projects\r\n");
    assert!(!renamed.contains("OLDNAME"), "{renamed}");
    reply(&mut b, "e1 ENABLE IMAP4rev2\r\n");
    let renamed = reply(&mut b, "r3 RENAME Projects Archive\r\n");
    assert!(
        renamed.contains("* LIST (")
            && renamed.contains("\"Archive\" (\"OLDNAME\" (\"Projects\"))\r\nr3 OK"),
        "{renamed}"
    );
}

#[test]
fn context_search_partial_results_and_updates() {
    let (_root, path, inbox) = inbox_with(&["one", "two", "three", "four"]);
    let mut a = session(&path);
    let mut b = session(&path);
    let caps = reply(&mut a, "c1 CAPABILITY\r\n");
    assert!(caps.contains(" CONTEXT=SEARCH "), "{caps}");
    assert!(
        caps.contains(" ESORT ") && caps.contains(" CONTEXT=SORT "),
        "{caps}"
    );
    // Plain Maildir keeps no annotations: not offered.
    assert!(!caps.contains("ANNOTATE"), "{caps}");
    reply(&mut a, "s1 SELECT INBOX\r\n");

    // PARTIAL (RFC 5267 4.4).
    let partial = reply(&mut a, "p1 UID SEARCH RETURN (PARTIAL 2:3) ALL\r\n");
    assert!(
        partial.contains("* ESEARCH (TAG \"p1\") UID PARTIAL (2:3 2:3)\r\n"),
        "{partial}"
    );
    let beyond = reply(&mut a, "p2 SEARCH RETURN (PARTIAL 9:12) ALL\r\n");
    assert!(beyond.contains("PARTIAL (9:12 NIL)"), "{beyond}");
    assert!(reply(&mut a, "p3 SEARCH RETURN (ALL PARTIAL 1:2) ALL\r\n").contains("p3 BAD"));

    // UPDATE by message number and by UID; the tag may not be reused.
    let up = reply(&mut a, "u1 SEARCH RETURN (UPDATE CONTEXT COUNT) UNSEEN\r\n");
    assert!(
        up.contains("* ESEARCH (TAG \"u1\") COUNT 4\r\nu1 OK"),
        "{up}"
    );
    let up = reply(&mut a, "u2 UID SEARCH RETURN (UPDATE) FLAGGED\r\n");
    assert!(up.contains("* ESEARCH (TAG \"u2\") UID\r\nu2 OK"), "{up}");
    assert!(reply(&mut a, "u1 SEARCH RETURN (UPDATE) ALL\r\n").contains("u1 BAD"));

    // The client's own STORE.
    let stored = reply(&mut a, "f1 STORE 2 +FLAGS (\\Seen \\Flagged)\r\n");
    assert!(
        stored.contains("* ESEARCH (TAG \"u1\") REMOVEFROM (0 2)\r\n"),
        "{stored}"
    );
    assert!(
        stored.contains("* ESEARCH (TAG \"u2\") UID ADDTO (0 2)\r\n"),
        "{stored}"
    );

    // New mail: ADDTO after the EXISTS that numbers it.
    deliver(&inbox, "five");
    let noop = reply(&mut a, "n1 NOOP\r\n");
    let added = noop
        .find("* ESEARCH (TAG \"u1\") ADDTO (0 5)\r\n")
        .expect(&noop);
    assert!(noop.find("* 5 EXISTS").expect(&noop) < added, "{noop}");
    // Another session's expunge: REMOVEFROM before the EXPUNGE.
    reply(&mut b, "s2 SELECT INBOX\r\n");
    reply(&mut b, "f2 STORE 1 +FLAGS.SILENT (\\Deleted)\r\n");
    assert!(reply(&mut b, "e1 EXPUNGE\r\n").contains("e1 OK"));
    let noop = reply(&mut a, "n2 NOOP\r\n");
    let removed = noop
        .find("* ESEARCH (TAG \"u1\") REMOVEFROM (0 1)\r\n")
        .expect(&noop);
    assert!(removed < noop.find("* 1 EXPUNGE").expect(&noop), "{noop}");
    assert!(!noop.contains("\"u2\""), "{noop}");
    // The client's own EXPUNGE.
    reply(&mut a, "f3 STORE 1 +FLAGS.SILENT (\\Deleted)\r\n");
    let expunged = reply(&mut a, "e2 EXPUNGE\r\n");
    let removed = expunged
        .find("* ESEARCH (TAG \"u2\") UID REMOVEFROM (0 2)\r\n")
        .expect(&expunged);
    assert!(
        removed < expunged.find("* 1 EXPUNGE").expect(&expunged),
        "{expunged}"
    );

    // Message numbers in the criteria are taken when the command runs.
    let frozen = reply(&mut a, "u3 SEARCH RETURN (UPDATE COUNT) 1:2\r\n");
    assert!(frozen.contains("COUNT 2"), "{frozen}");
    deliver(&inbox, "six");
    let noop = reply(&mut a, "n3 NOOP\r\n");
    assert!(
        noop.contains("* ESEARCH (TAG \"u1\") ADDTO (0 4)\r\n"),
        "{noop}"
    );
    assert!(!noop.contains("\"u3\""), "{noop}");

    // CANCELUPDATE ends one; a new selection ends them all.
    assert!(reply(&mut a, "x1 CANCELUPDATE \"u1\"\r\n").contains("x1 OK"));
    let stored = reply(&mut a, "f4 STORE 4 +FLAGS (\\Seen)\r\n");
    assert!(!stored.contains("ESEARCH"), "{stored}");
    reply(&mut a, "s3 SELECT INBOX\r\n");
    let stored = reply(&mut a, "f5 STORE 1 +FLAGS (\\Flagged)\r\n");
    assert!(!stored.contains("ESEARCH"), "{stored}");

    // Beyond the context limit the search still answers, without updates.
    for index in 0..8 {
        let tag = format!("m{index}");
        assert!(reply(&mut a, &format!("{tag} SEARCH RETURN (UPDATE) ALL\r\n")).contains(" OK"));
    }
    let over = reply(&mut a, "m8 SEARCH RETURN (UPDATE COUNT) ALL\r\n");
    assert!(
        over.contains("* NO [NOUPDATE \"m8\"]")
            && over.contains("COUNT 4")
            && over.contains("m8 OK"),
        "{over}"
    );
}

#[test]
fn esort_answers_in_sort_order_and_context_sort_reports_positions() {
    let (_root, path, inbox) = inbox_with(&["delta", "alpha", "charlie"]);
    let mut a = session(&path);
    let mut b = session(&path);
    reply(&mut a, "s1 SELECT INBOX\r\n");
    // Without RETURN, SORT answers as before.
    let plain = reply(&mut a, "t0 SORT (SUBJECT) UTF-8 ALL\r\n");
    assert!(plain.contains("* SORT 2 3 1\r\n"), "{plain}");

    // ESORT (RFC 5267 3): MIN/MAX/ALL/PARTIAL follow the sort order.
    let all = reply(
        &mut a,
        "t1 SORT RETURN (MIN MAX COUNT ALL) (SUBJECT) UTF-8 ALL\r\n",
    );
    assert!(
        all.contains("* ESEARCH (TAG \"t1\") MIN 2 MAX 1 ALL 2:3,1 COUNT 3\r\n"),
        "{all}"
    );
    let partial = reply(
        &mut a,
        "t2 UID SORT RETURN (PARTIAL 2:3) (REVERSE SUBJECT) UTF-8 ALL\r\n",
    );
    assert!(
        partial.contains("* ESEARCH (TAG \"t2\") UID PARTIAL (2:3 3,2)\r\n"),
        "{partial}"
    );
    let empty = reply(&mut a, "t3 SORT RETURN () (SUBJECT) UTF-8 ALL\r\n");
    assert!(
        empty.contains("* ESEARCH (TAG \"t3\") ALL 2:3,1\r\n"),
        "{empty}"
    );
    assert!(reply(&mut a, "t4 THREAD RETURN () REFERENCES UTF-8 ALL\r\n").contains("t4 BAD"));
    // SAVE keeps the matches for `$`.
    let saved = reply(
        &mut a,
        "t5 SORT RETURN (SAVE) (SUBJECT) UTF-8 SUBJECT ha\r\n",
    );
    assert!(
        !saved.contains("ESEARCH") && saved.contains("t5 OK"),
        "{saved}"
    );
    assert!(reply(&mut a, "t6 SEARCH $\r\n").contains("* SEARCH 2 3\r\n"));

    // CONTEXT=SORT: updates carry the position in the sorted result.
    let up = reply(
        &mut a,
        "u1 SORT RETURN (UPDATE COUNT) (SUBJECT) UTF-8 UNSEEN\r\n",
    );
    assert!(up.contains("* ESEARCH (TAG \"u1\") COUNT 3\r\n"), "{up}");
    let up = reply(
        &mut a,
        "u2 UID SORT RETURN (UPDATE) (REVERSE SUBJECT) UTF-8 ALL\r\n",
    );
    assert!(up.contains("u2 OK"), "{up}");
    assert!(reply(&mut a, "u1 SORT RETURN (UPDATE) (SUBJECT) UTF-8 ALL\r\n").contains("u1 BAD"));
    deliver(&inbox, "bravo");
    let noop = reply(&mut a, "n1 NOOP\r\n");
    let added = noop
        .find("* ESEARCH (TAG \"u1\") ADDTO (2 4)\r\n")
        .expect(&noop);
    assert!(noop.find("* 4 EXISTS").expect(&noop) < added, "{noop}");
    assert!(
        noop.contains("* ESEARCH (TAG \"u2\") UID ADDTO (3 4)\r\n"),
        "{noop}"
    );
    // The client's own STORE: charlie (3) leaves UNSEEN at position 3; the
    // full list keeps its order, so u2 hears nothing.
    let stored = reply(&mut a, "f1 STORE 3 +FLAGS (\\Seen)\r\n");
    assert!(
        stored.contains("* ESEARCH (TAG \"u1\") REMOVEFROM (3 3)\r\n"),
        "{stored}"
    );
    assert!(!stored.contains("\"u2\""), "{stored}");
    // Another session's expunge of delta (1): REMOVEFROM before EXPUNGE.
    reply(&mut b, "s2 SELECT INBOX\r\n");
    reply(&mut b, "f2 STORE 1 +FLAGS.SILENT (\\Deleted)\r\n");
    assert!(reply(&mut b, "e1 EXPUNGE\r\n").contains("e1 OK"));
    let noop = reply(&mut a, "n2 NOOP\r\n");
    let removed = noop
        .find("* ESEARCH (TAG \"u1\") REMOVEFROM (3 1)\r\n")
        .expect(&noop);
    assert!(removed < noop.find("* 1 EXPUNGE").expect(&noop), "{noop}");
    assert!(
        noop.contains("* ESEARCH (TAG \"u2\") UID REMOVEFROM (1 1)\r\n"),
        "{noop}"
    );
    // Two results leave at once (charlie, then alpha): each position counts
    // the removals before it.
    reply(&mut b, "f3 STORE 1:2 +FLAGS.SILENT (\\Deleted)\r\n");
    assert!(reply(&mut b, "e2 EXPUNGE\r\n").contains("e2 OK"));
    let noop = reply(&mut a, "n3 NOOP\r\n");
    assert!(
        noop.contains("* ESEARCH (TAG \"u2\") UID REMOVEFROM (1 3 2 2)\r\n"),
        "{noop}"
    );
}

/// The file in `new/` or `cur/` holding `subject`.
fn file_of(path: &std::path::Path, subject: &str) -> std::path::PathBuf {
    ["new", "cur"]
        .iter()
        .flat_map(|sub| std::fs::read_dir(path.join(sub)).unwrap())
        .map(|entry| entry.unwrap().path())
        .find(|file| {
            std::fs::read_to_string(file)
                .unwrap()
                .contains(&format!("Subject: {subject}\r\n"))
        })
        .unwrap()
}

#[test]
fn a_file_missed_by_one_scan_is_not_reported_expunged() {
    let (_root, path, _) = inbox_with(&["one", "two", "three"]);
    let mut session = session(&path);
    assert!(reply(&mut session, "s1 SELECT INBOX\r\n").contains("* 3 EXISTS"));
    // Another session renames "two" just as this one scans: the scan misses it.
    let two = file_of(&path, "two");
    let aside = path.join("tmp").join(two.file_name().unwrap());
    std::fs::rename(&two, &aside).unwrap();
    let noop = reply(&mut session, "n1 NOOP\r\n");
    assert!(!noop.contains("EXPUNGE"), "{noop}");
    std::fs::rename(&aside, &two).unwrap();
    let noop = reply(&mut session, "n2 NOOP\r\n");
    assert!(!noop.contains("EXISTS"), "{noop}");
    let fetch = reply(&mut session, "f1 FETCH 2:3 (UID)\r\n");
    assert!(
        fetch.contains("* 2 FETCH (UID 2)") && fetch.contains("* 3 FETCH (UID 3)"),
        "{fetch}"
    );
    // A real expunge (file gone and forgotten by the UID list) is reported.
    std::fs::remove_file(&two).unwrap();
    let name = two.file_name().unwrap().to_str().unwrap().to_owned();
    rmail::uidlist::forget(&path, &[name.as_str()]).unwrap();
    let noop = reply(&mut session, "n3 NOOP\r\n");
    assert!(noop.contains("* 2 EXPUNGE\r\n"), "{noop}");
}

#[test]
fn one_oversize_message_does_not_fail_a_fetch_of_the_others() {
    let (_root, path, maildir) = inbox_with(&["one"]);
    let big = format!("Subject: big\r\n\r\n{}\r\n", "x".repeat(4096));
    maildir
        .deliver(big.as_bytes(), MaildirLimits::default())
        .unwrap();
    deliver(&maildir, "three");
    let mailbox = MaildirMailbox::open(&path, MaildirMailboxLimits::default()).unwrap();
    let mut authenticator = InMemoryAuthenticator::new();
    assert!(authenticator.add_user("ann", b"secret".to_vec()));
    let limits = ImapLimits {
        max_message_bytes: 1024,
        ..ImapLimits::default()
    };
    let mut session = ImapSession::new(mailbox, authenticator, limits).unwrap();
    assert!(reply(&mut session, "a1 LOGIN ann secret\r\n").contains("a1 OK"));
    reply(&mut session, "s1 SELECT INBOX\r\n");
    // No body needed: the size does not matter.
    let flags = reply(&mut session, "f1 FETCH 1:* (FLAGS RFC822.SIZE)\r\n");
    assert!(
        flags.contains("* 2 FETCH") && flags.contains("f1 OK"),
        "{flags}"
    );
    // Bodies: every other message is sent, then the limit is reported.
    let bodies = reply(&mut session, "f2 FETCH 1:* (BODY.PEEK[])\r\n");
    assert!(
        bodies.contains("* 1 FETCH") && bodies.contains("* 3 FETCH"),
        "{bodies}"
    );
    assert!(!bodies.contains("* 2 FETCH"), "{bodies}");
    assert!(
        bodies.contains("f2 NO [LIMIT] Message exceeds limit\r\n"),
        "{bodies}"
    );
}
