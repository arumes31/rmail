//! End-to-end protocol coverage against the in-memory store.
//! These tests exercise the session boundary, not a socket or PostgreSQL.

use rmail::imap::AuthenticatedUser;
use rmail::pop3::{
    DeferredPop3Result, GREETING, MemoryStore, MemoryStoreLimits, MessageStore, Pop3Limits,
    Pop3Session, Reply, SessionState, StoredMessage,
};

fn text(reply: &Reply) -> String {
    String::from_utf8(reply.bytes().to_vec()).expect("ASCII protocol reply")
}

fn store_with_account() -> (MemoryStore, Vec<String>) {
    let mut store = MemoryStore::new(MemoryStoreLimits::default()).expect("memory store");
    store.add_account("alice", b"secret").expect("test account");
    let first = store
        .add_message(
            "alice",
            b"Subject: one\r\n\r\nfirst\r\n.hidden\r\n..twice\r\n",
        )
        .expect("first message");
    let second = store
        .add_message("alice", b"Subject: two\n\nbody\n")
        .expect("second message");
    let third = store
        .add_message("alice", b"Subject: three\r\n\r\nbody three\r\n")
        .expect("third message");
    (store, vec![first, second, third])
}

fn login(session: &mut Pop3Session<'_, MemoryStore>) -> String {
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    text(&session.handle_command(b"PASS secret"))
}

#[test]
fn authorization_requires_user_then_pass() {
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");

    assert_eq!(session.state(), SessionState::Authorization);
    assert_eq!(GREETING, b"+OK rmail POP3 server ready\r\n");
    assert_eq!(
        text(&session.handle_command(b"STAT")),
        "-ERR not authenticated\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"PASS secret")),
        "-ERR USER required first\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"PASS wrong")),
        "-ERR authentication failed\r\n"
    );
    assert_eq!(session.state(), SessionState::Authorization);
    assert_eq!(
        text(&session.handle_command(b"STAT")),
        "-ERR not authenticated\r\n"
    );

    assert_eq!(
        login(&mut session),
        "+OK maildrop has 3 messages (93 octets)\r\n"
    );
    assert_eq!(session.state(), SessionState::Transaction);
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "-ERR command not valid in this state\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"PASS secret")),
        "-ERR command not valid in this state\r\n"
    );
}

#[test]
fn stat_list_and_uidl_report_the_maildrop() {
    let (mut store, uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    assert_eq!(
        login(&mut session),
        "+OK maildrop has 3 messages (93 octets)\r\n"
    );

    assert_eq!(text(&session.handle_command(b"STAT")), "+OK 3 93\r\n");
    assert_eq!(
        text(&session.handle_command(b"LIST")),
        "+OK scan listing follows\r\n1 41\r\n2 22\r\n3 30\r\n.\r\n"
    );
    assert_eq!(text(&session.handle_command(b"LIST 2")), "+OK 2 22\r\n");
    assert_eq!(
        text(&session.handle_command(b"UIDL")),
        format!(
            "+OK unique-id listing follows\r\n1 {}\r\n2 {}\r\n3 {}\r\n.\r\n",
            uids[0], uids[1], uids[2]
        )
    );
    assert_eq!(
        text(&session.handle_command(b"UIDL 3")),
        format!("+OK 3 {}\r\n", uids[2])
    );

    assert_eq!(
        text(&session.handle_command(b"DELE 2")),
        "+OK message 2 deleted\r\n"
    );
    assert_eq!(text(&session.handle_command(b"STAT")), "+OK 2 71\r\n");
    assert_eq!(
        text(&session.handle_command(b"LIST")),
        "+OK scan listing follows\r\n1 41\r\n3 30\r\n.\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"UIDL")),
        format!(
            "+OK unique-id listing follows\r\n1 {}\r\n3 {}\r\n.\r\n",
            uids[0], uids[2]
        )
    );
    for command in [b"LIST 2".as_slice(), b"UIDL 2", b"RETR 2", b"TOP 2 0"] {
        assert!(text(&session.handle_command(command)).starts_with("-ERR message deleted"));
    }
    assert_eq!(
        text(&session.handle_command(b"DELE 2")),
        "-ERR message deleted\r\n"
    );

    assert_eq!(
        text(&session.handle_command(b"RSET")),
        "+OK maildrop has 3 messages (93 octets)\r\n"
    );
    assert_eq!(text(&session.handle_command(b"STAT")), "+OK 3 93\r\n");
    assert_eq!(
        text(&session.handle_command(b"UIDL 2")),
        format!("+OK 2 {}\r\n", uids[1])
    );
}

#[test]
fn retr_stuffs_dots_and_terminates_multiline() {
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    assert_eq!(
        login(&mut session),
        "+OK maildrop has 3 messages (93 octets)\r\n"
    );

    assert_eq!(
        text(&session.handle_command(b"RETR 1")),
        concat!(
            "+OK 41 octets\r\n",
            "Subject: one\r\n",
            "\r\n",
            "first\r\n",
            "..hidden\r\n",
            "...twice\r\n",
            ".\r\n"
        )
    );
    assert_eq!(
        text(&session.handle_command(b"RETR 2")),
        concat!(
            "+OK 22 octets\r\n",
            "Subject: two\r\n",
            "\r\n",
            "body\r\n",
            ".\r\n"
        )
    );
    assert_eq!(
        text(&session.handle_command(b"RETR 3")),
        concat!(
            "+OK 30 octets\r\n",
            "Subject: three\r\n",
            "\r\n",
            "body three\r\n",
            ".\r\n"
        )
    );
}

#[test]
fn top_returns_headers_and_requested_body_lines() {
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    assert_eq!(
        login(&mut session),
        "+OK maildrop has 3 messages (93 octets)\r\n"
    );

    assert_eq!(
        text(&session.handle_command(b"TOP 1 0")),
        concat!(
            "+OK top of message follows\r\n",
            "Subject: one\r\n",
            "\r\n",
            ".\r\n"
        )
    );
    assert_eq!(
        text(&session.handle_command(b"TOP 1 1")),
        concat!(
            "+OK top of message follows\r\n",
            "Subject: one\r\n",
            "\r\n",
            "first\r\n",
            ".\r\n"
        )
    );
    assert_eq!(
        text(&session.handle_command(b"TOP 1 2")),
        concat!(
            "+OK top of message follows\r\n",
            "Subject: one\r\n",
            "\r\n",
            "first\r\n",
            "..hidden\r\n",
            ".\r\n"
        )
    );
    assert_eq!(
        text(&session.handle_command(b"TOP 1 100")),
        concat!(
            "+OK top of message follows\r\n",
            "Subject: one\r\n",
            "\r\n",
            "first\r\n",
            "..hidden\r\n",
            "...twice\r\n",
            ".\r\n"
        )
    );
    assert_eq!(
        text(&session.handle_command(b"TOP 2 0")),
        concat!(
            "+OK top of message follows\r\n",
            "Subject: two\r\n",
            "\r\n",
            ".\r\n"
        )
    );
}

#[test]
fn dele_rset_and_quit_commit_semantics() {
    let (mut store, uids) = store_with_account();
    {
        let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
        assert_eq!(
            login(&mut session),
            "+OK maildrop has 3 messages (93 octets)\r\n"
        );

        assert!(text(&session.handle_command(b"DELE 1")).starts_with("+OK"));
        assert!(text(&session.handle_command(b"DELE 3")).starts_with("+OK"));
        assert_eq!(text(&session.handle_command(b"STAT")), "+OK 1 22\r\n");
        assert_eq!(
            text(&session.handle_command(b"RSET")),
            "+OK maildrop has 3 messages (93 octets)\r\n"
        );
        assert_eq!(
            text(&session.handle_command(b"DELE 2")),
            "+OK message 2 deleted\r\n"
        );

        let quit = session.handle_command(b"QUIT");
        assert!(quit.is_ok());
        assert!(quit.closes());
        assert_eq!(text(&quit), "+OK rmail POP3 server signing off\r\n");
        assert_eq!(session.state(), SessionState::Update);
        assert_eq!(
            text(&session.handle_command(b"NOOP")),
            "-ERR session closed\r\n"
        );
    }

    assert_eq!(store.message_count("alice"), Some(2));
    let remaining = store.list_messages("alice", 10).expect("maildrop");
    assert_eq!(remaining.len(), 2);
    assert_eq!(remaining[0].uid, uids[0]);
    assert_eq!(remaining[0].octets, 41);
    assert_eq!(remaining[1].uid, uids[2]);
    assert_eq!(remaining[1].octets, 30);

    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    assert_eq!(
        login(&mut session),
        "+OK maildrop has 2 messages (71 octets)\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"UIDL 1")),
        format!("+OK 1 {}\r\n", uids[0])
    );
    assert_eq!(
        text(&session.handle_command(b"UIDL 2")),
        format!("+OK 2 {}\r\n", uids[2])
    );
    let quit = session.handle_command(b"QUIT");
    assert!(quit.closes());
}

#[test]
fn quit_before_login_closes_without_a_maildrop() {
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    let quit = session.handle_command(b"QUIT");
    assert!(quit.is_ok());
    assert!(quit.closes());
    assert_eq!(text(&quit), "+OK rmail POP3 server signing off\r\n");
    assert_eq!(session.state(), SessionState::Closed);
    assert_eq!(
        text(&session.handle_command(b"NOOP")),
        "-ERR session closed\r\n"
    );
    assert_eq!(store.message_count("alice"), Some(3));
}

#[test]
fn capa_advertises_only_supported_capabilities() {
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");

    let before = text(&session.handle_command(b"CAPA"));
    assert_eq!(
        before,
        "+OK Capability list follows\r\n\
         TOP\r\n\
         USER\r\n\
         UIDL\r\n\
         IMPLEMENTATION rmail\r\n\
         .\r\n"
    );
    assert!(!before.contains("APOP"));
    assert!(!before.contains("SASL"));
    assert!(!before.contains("STLS"));
    assert_eq!(
        text(&session.handle_command(b"CAPA extra")),
        "-ERR syntax error\r\n"
    );

    assert_eq!(
        login(&mut session),
        "+OK maildrop has 3 messages (93 octets)\r\n"
    );
    let after = text(&session.handle_command(b"CAPA"));
    assert_eq!(
        after,
        "+OK Capability list follows\r\n\
         TOP\r\n\
         UIDL\r\n\
         IMPLEMENTATION rmail\r\n\
         .\r\n"
    );
    assert!(!after.contains("USER"));
}

#[test]
fn malformed_commands_return_err_and_keep_the_session_usable() {
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    assert_eq!(
        login(&mut session),
        "+OK maildrop has 3 messages (93 octets)\r\n"
    );

    assert_eq!(text(&session.handle_wire_line(b"NOOP\r\n")), "+OK\r\n");
    assert!(text(&session.handle_wire_line(b"NOOP\n")).starts_with("-ERR"));
    assert!(text(&session.handle_wire_line(b"NOOP")).starts_with("-ERR"));
    assert!(text(&session.handle_wire_line(b"NOOP\r\nRETR 1\r\n")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"NOOP\r")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"NOOP\0")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b" LIST")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"LIST 0")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"LIST -1")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"LIST 1x")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"UIDL 0")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"RETR 99")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"DELE 0")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"TOP 1")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"TOP 1 0 0")).starts_with("-ERR"));
    assert!(text(&session.handle_command(b"TOP 1 x")).starts_with("-ERR"));
    assert_eq!(
        text(&session.handle_command(b"APOP alice digest")),
        "-ERR APOP not supported\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"FROBNICATE")),
        "-ERR unknown command\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"STAT extra")),
        "-ERR syntax error\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"RSET extra")),
        "-ERR syntax error\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"NOOP extra")),
        "-ERR syntax error\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"QUIT extra")),
        "-ERR syntax error\r\n"
    );
    assert_eq!(session.state(), SessionState::Transaction);

    let long = vec![b'A'; Pop3Limits::default().max_command_line_bytes + 1];
    assert_eq!(
        text(&session.handle_command(&long)),
        "-ERR command line too long\r\n"
    );
    let exact = vec![b'A'; Pop3Limits::default().max_command_line_bytes];
    let exact_reply = text(&session.handle_command(&exact));
    assert!(exact_reply.starts_with("-ERR unknown command"));
    assert!(!exact_reply.contains("too long"));

    assert_eq!(text(&session.handle_command(b"STAT")), "+OK 3 93\r\n");
}

#[test]
fn line_and_message_limits_are_enforced() {
    let limits = Pop3Limits {
        max_command_line_bytes: 16,
        ..Pop3Limits::default()
    };
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, limits).expect("session");
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"USER alicexxxxxx")),
        "+OK user accepted\r\n"
    );
    let overlong = vec![b'A'; 17];
    assert_eq!(
        text(&session.handle_command(&overlong)),
        "-ERR command line too long\r\n"
    );

    let limits = Pop3Limits {
        max_messages: 2,
        ..Pop3Limits::default()
    };
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, limits).expect("session");
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"PASS secret")),
        "-ERR maildrop unavailable\r\n"
    );
    assert_eq!(session.state(), SessionState::Authorization);

    let mut store = MemoryStore::new(MemoryStoreLimits::default()).expect("store");
    store.add_account("alice", b"secret").expect("test account");
    let body_line = "a".repeat(20);
    store
        .add_message(
            "alice",
            format!("Subject: large\r\n\r\n{body_line}\r\n{body_line}\r\n{body_line}\r\n")
                .as_bytes(),
        )
        .expect("large message");
    let limits = Pop3Limits {
        max_message_bytes: 64,
        max_top_lines: 2,
        ..Pop3Limits::default()
    };
    let mut session = Pop3Session::new(&mut store, limits).expect("session");
    assert_eq!(
        login(&mut session),
        "+OK maildrop has 1 messages (84 octets)\r\n"
    );
    assert_eq!(text(&session.handle_command(b"STAT")), "+OK 1 84\r\n");
    assert_eq!(
        text(&session.handle_command(b"RETR 1")),
        "-ERR message too large\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"TOP 1 3")),
        "-ERR line count too large\r\n"
    );
    assert!(text(&session.handle_command(b"TOP 1 2")).starts_with("+OK"));
    assert!(text(&session.handle_command(b"TOP 1 0")).starts_with("+OK"));

    let mut store = MemoryStore::new(MemoryStoreLimits::default()).expect("store");
    store.add_account("alice", b"secret").expect("test account");
    let body = "x".repeat(120);
    store
        .add_message(
            "alice",
            format!("Subject: big\r\n\r\n{body}\r\n").as_bytes(),
        )
        .expect("big message");
    let limits = Pop3Limits {
        max_response_bytes: 128,
        ..Pop3Limits::default()
    };
    let mut session = Pop3Session::new(&mut store, limits).expect("session");
    assert_eq!(
        login(&mut session),
        "+OK maildrop has 1 messages (138 octets)\r\n"
    );
    assert_eq!(text(&session.handle_command(b"STAT")), "+OK 1 138\r\n");
    assert_eq!(
        text(&session.handle_command(b"RETR 1")),
        "-ERR response too large\r\n"
    );
    assert_eq!(text(&session.handle_command(b"LIST 1")), "+OK 1 138\r\n");
}

struct ScriptedStore {
    messages: Vec<StoredMessage>,
    payload: Option<Vec<u8>>,
    fail_next_commit: bool,
    commits: usize,
}

impl ScriptedStore {
    fn new(messages: Vec<StoredMessage>, payload: Option<Vec<u8>>) -> Self {
        Self {
            messages,
            payload,
            fail_next_commit: false,
            commits: 0,
        }
    }
}

impl MessageStore for ScriptedStore {
    type Error = &'static str;

    fn authenticate(&self, _username: &str, _password: &[u8]) -> Result<bool, Self::Error> {
        Ok(true)
    }

    fn list_messages(
        &mut self,
        _username: &str,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, Self::Error> {
        if self.messages.len() > limit {
            return Err("too many messages");
        }
        Ok(self.messages.clone())
    }

    fn read_message(
        &self,
        _username: &str,
        _uid: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        match &self.payload {
            Some(payload) if payload.len() <= max_bytes => Ok(Some(payload.clone())),
            Some(_) => Err("message too large"),
            None => Ok(None),
        }
    }

    fn read_top(
        &self,
        _username: &str,
        _uid: &str,
        _body_lines: usize,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, Self::Error> {
        match &self.payload {
            Some(payload) if payload.len() <= max_bytes => Ok(Some(payload.clone())),
            Some(_) => Err("message too large"),
            None => Ok(None),
        }
    }

    fn commit_deletions(&mut self, _username: &str, _uids: &[String]) -> Result<(), Self::Error> {
        self.commits += 1;
        if self.fail_next_commit {
            self.fail_next_commit = false;
            Err("commit failed")
        } else {
            Ok(())
        }
    }
}

#[test]
fn store_contract_violations_are_rejected() {
    let cases = [
        vec![StoredMessage::new("bad uid", 1)],
        vec![StoredMessage::new("same", 1), StoredMessage::new("same", 2)],
    ];
    for messages in cases {
        let mut store = ScriptedStore::new(messages, None);
        let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
        assert_eq!(
            text(&session.handle_command(b"USER alice")),
            "+OK user accepted\r\n"
        );
        assert_eq!(
            text(&session.handle_command(b"PASS secret")),
            "-ERR maildrop unavailable\r\n"
        );
        assert_eq!(session.state(), SessionState::Authorization);
    }

    let mut store = ScriptedStore::new(
        vec![
            StoredMessage::new("a", 1),
            StoredMessage::new("b", 1),
            StoredMessage::new("c", 1),
        ],
        None,
    );
    let limits = Pop3Limits {
        max_messages: 2,
        ..Pop3Limits::default()
    };
    let mut session = Pop3Session::new(&mut store, limits).expect("session");
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"PASS secret")),
        "-ERR maildrop unavailable\r\n"
    );

    let malformed = b"Subject: x\n\nbody\n".to_vec();
    let mut store = ScriptedStore::new(
        vec![StoredMessage::new("u1", malformed.len() as u64)],
        Some(malformed),
    );
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert!(session.handle_command(b"PASS secret").is_ok());
    assert_eq!(
        text(&session.handle_command(b"RETR 1")),
        "-ERR maildrop unavailable\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"TOP 1 0")),
        "-ERR maildrop unavailable\r\n"
    );

    let mut store = ScriptedStore::new(vec![StoredMessage::new("u1", 1)], Some(b"..".to_vec()));
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert!(session.handle_command(b"PASS secret").is_ok());
    assert_eq!(
        text(&session.handle_command(b"RETR 1")),
        "-ERR maildrop unavailable\r\n"
    );

    let mut store = ScriptedStore::new(vec![StoredMessage::new("u1", 5)], Some(b"abcde".to_vec()));
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert!(session.handle_command(b"PASS secret").is_ok());
    for command in [b"RETR 1".as_slice(), b"TOP 1 0"] {
        assert_eq!(
            text(&session.handle_command(command)),
            "-ERR maildrop unavailable\r\n"
        );
    }

    let mut store = ScriptedStore::new(vec![StoredMessage::new("u1", 1)], None);
    store.fail_next_commit = true;
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    assert_eq!(
        login_for_scripted(&mut session),
        "+OK maildrop has 1 messages (1 octets)\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"DELE 1")),
        "+OK message 1 deleted\r\n"
    );
    let failed = session.handle_command(b"QUIT");
    assert_eq!(text(&failed), "-ERR unable to update maildrop\r\n");
    assert!(!failed.closes());
    assert_eq!(session.state(), SessionState::Transaction);
    let quit = session.handle_command(b"QUIT");
    assert!(quit.is_ok());
    assert!(quit.closes());
    assert_eq!(session.state(), SessionState::Update);
    assert_eq!(session.store().commits, 2);
}

fn login_for_scripted(session: &mut Pop3Session<'_, ScriptedStore>) -> String {
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    text(&session.handle_command(b"PASS secret"))
}

#[test]
fn uids_are_stable_across_sessions_and_deletions() {
    let (mut store, uids) = store_with_account();
    {
        let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
        assert_eq!(
            login(&mut session),
            "+OK maildrop has 3 messages (93 octets)\r\n"
        );
        assert_eq!(
            text(&session.handle_command(b"UIDL")),
            format!(
                "+OK unique-id listing follows\r\n1 {}\r\n2 {}\r\n3 {}\r\n.\r\n",
                uids[0], uids[1], uids[2]
            )
        );
        assert!(text(&session.handle_command(b"DELE 2")).starts_with("+OK"));
        assert!(session.handle_command(b"QUIT").closes());
    }

    let new_uid = store
        .add_message("alice", b"Subject: four\r\n\r\nfour\r\n")
        .expect("new message");
    assert!(!uids.contains(&new_uid));

    let mut session = Pop3Session::new(&mut store, Pop3Limits::default()).expect("session");
    assert_eq!(
        login(&mut session),
        "+OK maildrop has 3 messages (94 octets)\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"UIDL")),
        format!(
            "+OK unique-id listing follows\r\n1 {}\r\n2 {}\r\n3 {}\r\n.\r\n",
            uids[0], uids[2], new_uid
        )
    );
    assert!(session.handle_command(b"QUIT").closes());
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
async fn live_pop3_server_greets_and_responds() {
    greets_and_responds(None).await;
}

/// Maildir commands run through `block_in_place` on a multi-thread runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_pop3_maildir_server_responds_on_multi_thread_runtime() {
    let root = tempfile::tempdir().unwrap();
    greets_and_responds(Some(root.path().to_path_buf())).await;
}

async fn greets_and_responds(mail_root: Option<std::path::PathBuf>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (_tls_tx, tls_rx) = tokio::sync::watch::channel(test_tls_config());

    let server_handle = tokio::spawn(rmail::pop3::serve(
        listener, false, false, None, mail_root, None, None, None, None, tls_rx, None, stop_rx,
    ));

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = client.read(&mut buf).await.unwrap();
    let greeting = String::from_utf8_lossy(&buf[..n]);
    assert!(greeting.starts_with("+OK"), "{greeting}");

    client.write_all(b"CAPA\r\n").await.unwrap();
    let n = client.read(&mut buf).await.unwrap();
    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(response.starts_with("+OK"), "{response}");
    assert!(response.contains("IMPLEMENTATION"), "{response}");

    client.write_all(b"QUIT\r\n").await.unwrap();
    let n = client.read(&mut buf).await.unwrap();
    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(response.starts_with("+OK"), "{response}");

    stop_tx.send_replace(true);
    let _ = server_handle.await;
}

#[test]
fn cleartext_user_and_pass_are_rejected_when_tls_is_required() {
    let (mut store, _uids) = store_with_account();
    let mut cleartext = Pop3Session::new(&mut store, Pop3Limits::default())
        .expect("session")
        .with_tls_policy(false, true);

    assert_eq!(
        text(&cleartext.handle_command(b"USER alice")),
        "-ERR TLS required\r\n"
    );
    assert_eq!(
        text(&cleartext.handle_command(b"PASS secret")),
        "-ERR TLS required\r\n"
    );
    assert_eq!(cleartext.state(), SessionState::Authorization);
    let capability = text(&cleartext.handle_command(b"CAPA"));
    assert!(!capability.contains("USER\r\n"), "{capability}");

    let mut secure = Pop3Session::new(&mut store, Pop3Limits::default())
        .expect("session")
        .with_tls_policy(true, true);
    assert_eq!(
        text(&secure.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert_eq!(
        text(&secure.handle_command(b"PASS secret")),
        "+OK maildrop has 3 messages (93 octets)\r\n"
    );
    assert_eq!(secure.state(), SessionState::Transaction);
}

#[test]
fn stls_is_advertised_and_allows_login_after_upgrade() {
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default())
        .expect("session")
        .with_tls_policy(false, true)
        .with_starttls(true);

    let capability = text(&session.handle_command(b"CAPA"));
    assert!(capability.contains("STLS\r\n"), "{capability}");
    assert_eq!(
        text(&session.handle_command(b"STLS")),
        "+OK Begin TLS negotiation\r\n"
    );
    assert!(session.take_starttls());
    assert!(!session.take_starttls(), "the upgrade signal is one-shot");

    session.tls_established();
    let capability = text(&session.handle_command(b"CAPA"));
    assert!(!capability.contains("STLS\r\n"), "{capability}");
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert_eq!(
        text(&session.handle_command(b"PASS secret")),
        "+OK maildrop has 3 messages (93 octets)\r\n"
    );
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
async fn live_pop3_stls_upgrades_and_allows_user_after_handshake() {
    use tokio::io::AsyncWriteExt;

    let (server_config, cert) = test_tls_material();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (_tls_tx, tls_rx) = tokio::sync::watch::channel(server_config);

    let server_handle = tokio::spawn(rmail::pop3::serve(
        listener, false, true, None, None, None, None, None, None, tls_rx, None, stop_rx,
    ));

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let greeting = read_until(&mut client, "\r\n").await;
    assert!(greeting.starts_with("+OK"), "{greeting}");

    client.write_all(b"CAPA\r\n").await.unwrap();
    let capa = read_until(&mut client, ".\r\n").await;
    assert!(capa.contains("STLS\r\n"), "{capa}");

    client.write_all(b"STLS\r\n").await.unwrap();
    let response = read_until(&mut client, "\r\n").await;
    assert!(
        response.starts_with("+OK Begin TLS negotiation"),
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
        .expect("STLS handshake");

    tls.write_all(b"CAPA\r\n").await.unwrap();
    let capa = read_until(&mut tls, ".\r\n").await;
    assert!(capa.contains("USER\r\n"), "{capa}");
    assert!(!capa.contains("STLS\r\n"), "{capa}");

    tls.write_all(b"USER alice\r\n").await.unwrap();
    let response = read_until(&mut tls, "\r\n").await;
    assert_eq!(response, "+OK user accepted\r\n");

    stop_tx.send_replace(true);
    let _ = server_handle.await;
}

#[test]
fn deferred_pass_surfaces_credentials_and_completes() {
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default())
        .expect("session")
        .with_tls_policy(true, true)
        .with_deferred_auth(true);
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    let silent = session.handle_command(b"PASS secret");
    assert_eq!(silent.bytes(), b"");
    let login = session.take_deferred_login().expect("deferred login");
    assert_eq!(login.username(), "alice");
    assert_eq!(login.password(), b"secret");
    let approved =
        session.complete_deferred_login(DeferredPop3Result::Approved(AuthenticatedUser {
            username: "alice".into(),
            domain: Some("example.test".into()),
        }));
    assert_eq!(
        text(&approved),
        "+OK maildrop has 3 messages (93 octets)\r\n"
    );
    assert_eq!(session.state(), SessionState::Transaction);

    let (mut store, _uids) = store_with_account();
    let mut rejected = Pop3Session::new(&mut store, Pop3Limits::default())
        .expect("session")
        .with_tls_policy(true, true)
        .with_deferred_auth(true);
    assert_eq!(
        text(&rejected.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert_eq!(rejected.handle_command(b"PASS wrong").bytes(), b"");
    assert!(rejected.take_deferred_login().is_some());
    assert_eq!(
        text(&rejected.complete_deferred_login(DeferredPop3Result::Rejected)),
        "-ERR authentication failed\r\n"
    );
    assert_eq!(rejected.state(), SessionState::Authorization);

    let (mut store, _uids) = store_with_account();
    let mut unavailable = Pop3Session::new(&mut store, Pop3Limits::default())
        .expect("session")
        .with_tls_policy(true, true)
        .with_deferred_auth(true);
    assert_eq!(
        text(&unavailable.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert_eq!(unavailable.handle_command(b"PASS secret").bytes(), b"");
    assert!(unavailable.take_deferred_login().is_some());
    assert_eq!(
        text(&unavailable.complete_deferred_login(DeferredPop3Result::Unavailable)),
        "-ERR authentication unavailable\r\n"
    );
}

#[test]
fn deferred_pass_uses_the_maildir_store_and_quit_commits_deletions() {
    use rmail::imap::AuthenticatedUser;
    use rmail::maildir::{Maildir, MaildirLimits};
    use rmail::maildir_pop3::{MaildirMessageStore, MaildirStoreLimits};

    let root = tempfile::tempdir().unwrap();
    let mail_root = root.path().join("mail");
    std::fs::create_dir(&mail_root).unwrap();
    let maildir =
        Maildir::create(mail_root.join("example.test").join("alice").join("Maildir")).unwrap();
    maildir
        .deliver(b"Subject: one\n\nfirst\n", MaildirLimits::default())
        .unwrap();
    maildir
        .deliver(b"Subject: two\r\n\r\nsecond\r\n", MaildirLimits::default())
        .unwrap();

    let mut store = MaildirMessageStore::new(&mail_root, MaildirStoreLimits::default()).unwrap();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default())
        .expect("session")
        .with_tls_policy(true, true)
        .with_deferred_auth(true);
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert_eq!(session.handle_command(b"PASS secret").bytes(), b"");
    assert!(session.take_deferred_login().is_some());
    let greeted = text(
        &session.complete_deferred_login(DeferredPop3Result::Approved(AuthenticatedUser {
            username: "alice".into(),
            domain: Some("example.test".into()),
        })),
    );
    assert!(
        greeted.starts_with("+OK maildrop has 2 messages"),
        "{greeted}"
    );

    let stat = text(&session.handle_command(b"STAT"));
    assert!(stat.starts_with("+OK 2 "), "{stat}");
    let list = text(&session.handle_command(b"LIST"));
    assert!(list.starts_with("+OK"), "{list}");
    assert!(list.contains("\r\n1 ") && list.contains("\r\n2 "), "{list}");
    let retr = text(&session.handle_command(b"RETR 1"));
    assert!(retr.contains("Subject: one\r\n"), "{retr}");
    let top = text(&session.handle_command(b"TOP 1 1"));
    assert!(top.contains("Subject: one\r\n"), "{top}");
    assert_eq!(
        text(&session.handle_command(b"DELE 1")),
        "+OK message 1 deleted\r\n"
    );
    let quit = text(&session.handle_command(b"QUIT"));
    assert!(quit.starts_with("+OK"), "{quit}");
    assert_eq!(
        maildir
            .list(MaildirLimits::default())
            .unwrap()
            .entries
            .len(),
        1
    );
}

#[test]
fn login_outcomes_are_recorded_in_service_stats() {
    use rmail::dovecot_stats::{Counter, DovecotStats, Service};
    use std::sync::Arc;

    let stats = Arc::new(DovecotStats::new());
    let (mut store, _uids) = store_with_account();
    let mut session = Pop3Session::new(&mut store, Pop3Limits::default())
        .expect("session")
        .with_stats(stats.clone());
    assert_eq!(
        text(&session.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert!(text(&session.handle_command(b"PASS secret")).starts_with("+OK"));
    assert_eq!(stats.get(Service::Pop3, Counter::Logins), 1);
    assert_eq!(stats.get(Service::Pop3, Counter::AuthSuccess), 1);

    let (mut store, _uids) = store_with_account();
    let mut failed = Pop3Session::new(&mut store, Pop3Limits::default())
        .expect("session")
        .with_stats(stats.clone());
    assert_eq!(
        text(&failed.handle_command(b"USER alice")),
        "+OK user accepted\r\n"
    );
    assert_eq!(
        text(&failed.handle_command(b"PASS wrong")),
        "-ERR authentication failed\r\n"
    );
    assert_eq!(stats.get(Service::Pop3, Counter::Logins), 2);
    assert_eq!(stats.get(Service::Pop3, Counter::AuthFailure), 1);
    assert_eq!(stats.get(Service::Pop3, Counter::AuthSuccess), 1);
}
