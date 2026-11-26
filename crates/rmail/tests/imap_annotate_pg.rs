//! Fresh-PostgreSQL contract for IMAP message annotations (RFC 5257) kept
//! in `rmail.imap_annotations` by the served backend (Maildir + store):
//! STORE/FETCH/SEARCH, the per-message cap, COPY/MOVE carrying values,
//! EXPUNGE/RENAME/DELETE following the folder, APPEND with annotations, and
//! another session hearing the change (SELECT (ANNOTATE), NOTIFY
//! AnnotationChange).
//!
//! Runs only with the isolated lab roles `RMAIL_TEST_MIGRATOR_URL` and
//! `RMAIL_TEST_APP_URL`.

use rmail::imap::{
    AuthenticatedUser, DeferredLoginResult, ImapLimits, ImapSession, InMemoryAuthenticator,
};
use rmail::imap_annotate::AnnotationStore;
use rmail::maildir_mailbox::MaildirMailboxLimits;
use rmail::user_mailbox::UserMailbox;
use sqlx::postgres::PgPoolOptions;

type Session = ImapSession<UserMailbox, InMemoryAuthenticator>;

fn session(root: &std::path::Path, store: &AnnotationStore) -> Session {
    let mailbox = UserMailbox::new(root, MaildirMailboxLimits::default())
        .unwrap()
        .with_annotations(store.clone());
    let mut session =
        ImapSession::new(mailbox, InMemoryAuthenticator::new(), ImapLimits::default())
            .unwrap()
            .with_tls_policy(true, false)
            .with_deferred_auth(true);
    assert_eq!(reply(&mut session, "l1 LOGIN ann secret\r\n"), "");
    let login = session.take_deferred_login().expect("deferred login");
    let done = session.complete_deferred_login(
        login,
        DeferredLoginResult::Approved(AuthenticatedUser {
            username: "ann".into(),
            domain: Some("example.test".into()),
        }),
    );
    assert!(String::from_utf8_lossy(&done.concat()).contains("l1 OK"));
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

fn append(session: &mut Session, mailbox: &str, subject: &str) {
    let raw = format!("Subject: {subject}\r\n\r\nbody\r\n");
    let answer = reply(
        session,
        &format!("p1 APPEND {mailbox} {{{}+}}\r\n{raw}\r\n", raw.len()),
    );
    assert!(answer.contains("p1 OK"), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires fresh isolated PostgreSQL and app role env"]
async fn imap_annotations_postgres_contract() {
    let migrator = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator).await.expect("migrations");
    let app = std::env::var("RMAIL_TEST_APP_URL").expect("app URL");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&app)
        .await
        .expect("app pool");
    let runtime = tokio::runtime::Handle::current();
    // Sessions run on blocking threads, as the listener runs them.
    tokio::task::spawn_blocking(move || scenario(pool, runtime))
        .await
        .expect("scenario");
}

fn scenario(pool: sqlx::PgPool, runtime: tokio::runtime::Handle) {
    let rows = |mailbox: &str, uid: Option<i64>| -> i64 {
        runtime
            .block_on(
                sqlx::query_scalar(
                    "SELECT count(*) FROM rmail.imap_annotations
                     WHERE owner = 'ann@example.test' AND mailbox = $1
                       AND ($2::bigint IS NULL OR uid = $2)",
                )
                .bind(mailbox)
                .bind(uid)
                .fetch_one(&pool),
            )
            .expect("count")
    };
    let root = tempfile::tempdir().unwrap();
    let store = AnnotationStore::postgres(pool.clone(), runtime.clone());
    let mut a = session(root.path(), &store);
    let mut b = session(root.path(), &store);
    let caps = reply(&mut a, "c1 CAPABILITY\r\n");
    assert!(caps.contains(" ANNOTATE-EXPERIMENT-1"), "{caps}");
    assert!(reply(&mut a, "c2 CREATE Work\r\n").contains("c2 OK"));
    for subject in ["one", "two", "three"] {
        append(&mut a, "INBOX", subject);
    }
    let select = reply(&mut a, "s1 SELECT INBOX\r\n");
    assert!(select.contains("* OK [ANNOTATIONS 65536]"), "{select}");

    // STORE / FETCH / SEARCH.
    let stored = reply(
        &mut a,
        "a1 STORE 1 ANNOTATION (/comment (value.priv \"mine\" value.shared \"ours\"))\r\n",
    );
    assert!(stored.contains("a1 OK"), "{stored}");
    let fetched = reply(&mut a, "a2 FETCH 1 (ANNOTATION (/comment value))\r\n");
    assert!(
        fetched.contains("ANNOTATION (/comment (value.priv \"mine\" value.shared \"ours\"))"),
        "{fetched}"
    );
    assert_eq!(rows("INBOX", Some(1)), 2);
    let found = reply(&mut a, "f1 SEARCH ANNOTATION /comment value.shared OUR\r\n");
    assert!(found.contains("* SEARCH 1\r\n"), "{found}");

    // The per-message cap holds in the database, all or nothing.
    let mut full = String::from("a3 STORE 2 ANNOTATION (");
    for index in 0..32 {
        full.push_str(&format!("/e{index} (value.priv \"p\" value.shared \"s\") "));
    }
    full.push_str(")\r\n");
    assert!(reply(&mut a, &full).contains("a3 OK"));
    let more = reply(
        &mut a,
        "a4 STORE 2:3 ANNOTATION (/one (value.shared \"z\"))\r\n",
    );
    assert!(more.contains("a4 NO [ANNOTATE TOOMANY]"), "{more}");
    assert_eq!(rows("INBOX", Some(2)), 64);
    assert_eq!(rows("INBOX", Some(3)), 0);

    // Another session selected with (ANNOTATE) hears the entry names only.
    reply(&mut b, "s2 SELECT INBOX (ANNOTATE)\r\n");
    reply(
        &mut a,
        "a5 STORE 3 ANNOTATION (/altsubject (value.shared \"x\"))\r\n",
    );
    let heard = reply(&mut b, "n1 NOOP\r\n");
    assert!(
        heard.contains("* 3 FETCH (UID 3 ANNOTATION (/altsubject))\r\n"),
        "{heard}"
    );
    assert!(!heard.contains("\"x\""), "{heard}");
    assert!(!reply(&mut b, "n2 NOOP\r\n").contains("ANNOTATION"));

    // COPY carries the values; NOTIFY reports a change in another mailbox.
    let set = reply(
        &mut b,
        "n3 NOTIFY SET (selected (MessageNew MessageExpunge AnnotationChange)) (personal (MessageNew MessageExpunge AnnotationChange))\r\n",
    );
    assert!(set.contains("n3 OK"), "{set}");
    assert!(reply(&mut a, "c3 COPY 1 Work\r\n").contains("c3 OK"));
    b.idle_poll();
    reply(&mut a, "s3 SELECT Work\r\n");
    let copied = reply(&mut a, "a6 FETCH 1 (ANNOTATION (/comment value))\r\n");
    assert!(
        copied.contains("(/comment (value.priv \"mine\" value.shared \"ours\"))"),
        "{copied}"
    );
    reply(
        &mut a,
        "a7 STORE 1 ANNOTATION (/comment (value.shared \"changed\"))\r\n",
    );
    let status = text(b.idle_poll());
    assert!(status.contains("* STATUS \"Work\""), "{status}");

    // MOVE takes the values along; EXPUNGE drops them.
    reply(&mut a, "s4 SELECT INBOX\r\n");
    assert!(reply(&mut a, "m1 MOVE 2 Work\r\n").contains("m1 OK"));
    assert_eq!(rows("INBOX", Some(2)), 0);
    assert_eq!(rows("Work", Some(2)), 64);
    reply(&mut a, "x1 STORE 1 +FLAGS.SILENT (\\Deleted)\r\n");
    assert!(reply(&mut a, "x2 EXPUNGE\r\n").contains("x2 OK"));
    assert_eq!(rows("INBOX", Some(1)), 0);
    assert_eq!(rows("INBOX", None), 1);

    // RENAME follows the folder (children too); DELETE forgets it.
    reply(&mut a, "s5 SELECT INBOX\r\n");
    assert!(reply(&mut a, "c4 CREATE Work.Sub\r\n").contains("c4 OK"));
    append(&mut a, "Work.Sub", "deep");
    reply(&mut a, "s6 SELECT Work.Sub\r\n");
    reply(
        &mut a,
        "a8 STORE 1 ANNOTATION (/comment (value.priv \"deep\"))\r\n",
    );
    reply(&mut a, "s7 SELECT INBOX\r\n");
    assert!(reply(&mut a, "r1 RENAME Work Old\r\n").contains("r1 OK"));
    assert_eq!(rows("Work", None), 0);
    assert_eq!(rows("Old", None), 66);
    assert_eq!(rows("Old.Sub", None), 1);
    assert!(reply(&mut a, "d1 DELETE Old\r\n").contains("d1 OK"));
    assert_eq!(rows("Old", None), 0);

    // APPEND with annotations stores them with the message.
    let raw = "Subject: draft\r\n\r\nbody\r\n";
    let appended = reply(
        &mut a,
        &format!(
            "p2 APPEND INBOX ANNOTATION (/comment (value.priv \"Don't send\")) {{{}+}}\r\n{raw}\r\n",
            raw.len()
        ),
    );
    assert!(appended.contains("p2 OK [APPENDUID"), "{appended}");
    assert_eq!(rows("INBOX", None), 2);
}
