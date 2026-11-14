//! Integration tests for the bounded ManageSieve session.
//! These tests drive the parser with in-memory octets; no listener or TLS
//! stack is involved, and no Sieve interpreter is claimed.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rmail::managesieve::{
    ConfigError, InMemoryAuthenticator, Limits, ScriptValidator, Session, Utf8ScriptValidator,
};

type TestSession = Session<InMemoryAuthenticator, Utf8ScriptValidator>;

fn session_with(limits: Limits) -> TestSession {
    Session::new(
        limits,
        InMemoryAuthenticator::new().add_user("alice", "secret"),
        Utf8ScriptValidator,
    )
    .expect("valid test policy")
}

fn test_session() -> TestSession {
    session_with(Limits::default())
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("protocol output is UTF-8 in these tests")
}

fn feed<V: ScriptValidator>(
    session: &mut Session<InMemoryAuthenticator, V>,
    input: &str,
) -> String {
    text(session.feed(input.as_bytes()))
}

fn plain_response() -> String {
    STANDARD.encode("alice\0alice\0secret")
}

fn authenticate(session: &mut TestSession) -> String {
    let encoded = plain_response();
    feed(
        session,
        &format!("AUTHENTICATE \"PLAIN\" \"{encoded}\"\r\n"),
    )
}

fn literal(prefix: &str, content: &[u8]) -> Vec<u8> {
    let mut wire = format!("{prefix} {{{}+}}\r\n", content.len()).into_bytes();
    wire.extend_from_slice(content);
    wire.extend_from_slice(b"\r\n");
    wire
}

#[test]
fn invalid_limits_are_rejected() {
    let result = Session::new(
        Limits {
            max_line_bytes: 0,
            ..Limits::default()
        },
        InMemoryAuthenticator::new(),
        Utf8ScriptValidator,
    );
    assert!(matches!(result, Err(ConfigError::InvalidLimits)));
}

#[test]
fn capability_greeting_noop_and_logout() {
    let mut session = test_session();
    assert_eq!(
        text(session.initial_response()),
        concat!(
            "\"IMPLEMENTATION\" \"rmail-managesieve 0.1\"\r\n",
            "\"VERSION\" \"1.0\"\r\n",
            "\"SASL\" \"PLAIN\"\r\n",
            "\"SIEVE\" \"\"\r\n",
            "OK\r\n",
        )
    );
    assert_eq!(
        feed(&mut session, "NOOP \"sync-42\"\r\n"),
        "OK (TAG \"sync-42\") \"NOOP completed.\"\r\n"
    );
    assert_eq!(feed(&mut session, "NOOP\r\n"), "OK \"NOOP completed.\"\r\n");
    assert_eq!(
        feed(&mut session, "LOGOUT\r\n"),
        "OK \"Logout completed.\"\r\n"
    );
    assert!(session.is_closed());
    assert_eq!(feed(&mut session, "NOOP\r\n"), "");
}

#[test]
fn plain_auth_and_full_script_lifecycle() {
    let mut session = test_session();
    let auth = authenticate(&mut session);
    assert!(auth.contains("\"OWNER\" \"alice\"\r\n"));
    assert!(auth.ends_with("OK \"Authentication successful.\"\r\n"));
    assert_eq!(session.identity(), Some("alice"));

    assert_eq!(feed(&mut session, "LISTSCRIPTS\r\n"), "OK\r\n");

    let content = b"require [\"fileinto\"];\r\nfileinto \"INBOX\";\r\n";
    assert_eq!(
        text(session.feed(&literal("PUTSCRIPT \"main\"", content))),
        "OK \"Script stored.\"\r\n"
    );
    assert_eq!(feed(&mut session, "LISTSCRIPTS\r\n"), "\"main\"\r\nOK\r\n");
    assert_eq!(
        text(session.feed(b"GETSCRIPT \"main\"\r\n")),
        format!(
            "{{{}}}\r\n{}\r\nOK\r\n",
            content.len(),
            text(content.to_vec())
        )
    );

    assert_eq!(
        feed(&mut session, "SETACTIVE \"main\"\r\n"),
        "OK \"Active script updated.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "LISTSCRIPTS\r\n"),
        "\"main\" ACTIVE\r\nOK\r\n"
    );
    assert_eq!(
        feed(&mut session, "RENAMESCRIPT \"main\" \"holiday\"\r\n"),
        "OK \"Script renamed.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "LISTSCRIPTS\r\n"),
        "\"holiday\" ACTIVE\r\nOK\r\n"
    );
    assert_eq!(
        feed(&mut session, "DELETESCRIPT \"holiday\"\r\n"),
        "NO (ACTIVE) \"You may not delete an active script.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "SETACTIVE \"\"\r\n"),
        "OK \"Active script updated.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "DELETESCRIPT \"holiday\"\r\n"),
        "OK \"Script deleted.\"\r\n"
    );
    assert_eq!(feed(&mut session, "LISTSCRIPTS\r\n"), "OK\r\n");
    assert!(session.store().is_empty());

    assert_eq!(
        text(session.feed(&literal("CHECKSCRIPT", b"reject \"x\";"))),
        "OK \"Script is valid.\"\r\n"
    );
}

#[test]
fn quoted_strings_and_escaped_names() {
    let mut session = test_session();
    authenticate(&mut session);

    let content = b"reject \"no\";\r\n";
    let command = format!("PUTSCRIPT \"say \\\"hi\\\"\" {{{}+}}\r\n", content.len());
    let mut wire = command.into_bytes();
    wire.extend_from_slice(content);
    wire.extend_from_slice(b"\r\n");
    assert_eq!(text(session.feed(&wire)), "OK \"Script stored.\"\r\n");
    assert_eq!(
        feed(&mut session, "LISTSCRIPTS\r\n"),
        "\"say \\\"hi\\\"\"\r\nOK\r\n"
    );
    assert_eq!(
        text(session.feed(b"GETSCRIPT \"say \\\"hi\\\"\"\r\n")),
        format!(
            "{{{}}}\r\n{}\r\nOK\r\n",
            content.len(),
            text(content.to_vec())
        )
    );

    // Quoted script content uses the same string grammar as a literal.
    assert_eq!(
        feed(
            &mut session,
            "PUTSCRIPT \"quoted\" \"reject \\\"x\\\";\"\r\n"
        ),
        "OK \"Script stored.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "NOOP \"bad\\q\"\r\n"),
        "NO \"Invalid command syntax.\"\r\n"
    );
    let huge = "a".repeat(1_025);
    assert_eq!(
        feed(&mut session, &format!("NOOP \"{huge}\"\r\n")),
        "NO \"Invalid command syntax.\"\r\n"
    );
}

#[test]
fn literal_name_count_and_total_size_limits() {
    let limits = Limits {
        max_script_bytes: 40,
        max_script_name_bytes: 16,
        max_scripts: 2,
        max_total_script_bytes: 48,
        ..Limits::default()
    };
    let mut session = session_with(limits);
    authenticate(&mut session);

    let too_large = vec![b'a'; 41];
    assert_eq!(
        text(session.feed(&literal("PUTSCRIPT \"big\"", &too_large))),
        "NO (QUOTA/MAXSIZE) \"Script exceeds the size limit.\"\r\n"
    );
    // The oversized literal and its trailing CRLF were consumed, not left to
    // be interpreted as commands.
    assert_eq!(feed(&mut session, "NOOP\r\n"), "OK \"NOOP completed.\"\r\n");

    let long_name = "n".repeat(17);
    assert_eq!(
        feed(
            &mut session,
            &format!("PUTSCRIPT \"{long_name}\" \"x\"\r\n")
        ),
        "NO \"Invalid script name.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "PUTSCRIPT \"\" \"x\"\r\n"),
        "NO \"Invalid script name.\"\r\n"
    );

    let first = vec![b'a'; 32];
    assert_eq!(
        text(session.feed(&literal("PUTSCRIPT \"first\"", &first))),
        "OK \"Script stored.\"\r\n"
    );
    assert_eq!(
        text(session.feed(&literal("PUTSCRIPT \"second\"", b"123456789"))),
        "OK \"Script stored.\"\r\n"
    );
    assert_eq!(
        text(session.feed(&literal("PUTSCRIPT \"third\"", b"x"))),
        "NO (QUOTA/MAXSCRIPTS) \"Script count exceeds the quota.\"\r\n"
    );
    // Replacing the first script would raise the aggregate over 48 octets.
    let replacement = vec![b'b'; 40];
    assert_eq!(
        text(session.feed(&literal("PUTSCRIPT \"first\"", &replacement))),
        "NO (QUOTA/MAXSIZE) \"Script size exceeds the quota.\"\r\n"
    );
    assert_eq!(session.store().get("first"), Some(first.as_slice()));

    assert_eq!(
        text(session.feed(b"PUTSCRIPT \"zero\" {0+}\r\n\r\n")),
        "NO \"line 1: empty script\"\r\n"
    );
    assert_eq!(
        feed(
            &mut session,
            &format!("PUTSCRIPT \"quoted\" \"{}\"\r\n", "c".repeat(41))
        ),
        "NO (QUOTA/MAXSIZE) \"Script size exceeds the quota.\"\r\n"
    );
}

#[test]
fn malformed_commands_and_wrong_states() {
    let mut session = test_session();
    assert_eq!(
        feed(&mut session, "LISTSCRIPTS\r\n"),
        "NO \"Authentication required.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "GETSCRIPT \"missing\"\r\n"),
        "NO \"Authentication required.\"\r\n"
    );
    assert!(feed(&mut session, "CAPABILITY\r\n").ends_with("OK\r\n"));

    assert_eq!(
        feed(&mut session, "\r\n"),
        "NO \"Invalid command syntax.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "AUTHENTICATE \"DIGEST-MD5\"\r\n"),
        "NO \"Unsupported SASL mechanism.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "AUTHENTICATE \"PLAIN\" \"!!!!\"\r\n"),
        "NO \"Authentication failed.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "AUTHENTICATE \"PLAIN\" \"!!!!\"\r\n"),
        "NO \"Authentication failed.\"\r\n"
    );

    authenticate(&mut session);
    assert_eq!(
        feed(&mut session, "AUTHENTICATE \"PLAIN\" \"!!!!\"\r\n"),
        "NO \"Reauthentication is not supported.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "FROBNICATE\r\n"),
        "NO \"Unknown command.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "NOOP \"one\" \"two\"\r\n"),
        "NO \"Invalid arguments.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "SETACTIVE\r\n"),
        "NO \"Invalid arguments.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "PUTSCRIPT \"name\"\r\n"),
        "NO \"Invalid arguments.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "CHECKSCRIPT\r\n"),
        "NO \"Invalid arguments.\"\r\n"
    );
}

#[test]
fn too_many_failed_authentication_attempts_close_the_session() {
    let mut session = test_session();
    assert_eq!(
        feed(&mut session, "AUTHENTICATE \"PLAIN\" \"!!!!\"\r\n"),
        "NO \"Authentication failed.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "AUTHENTICATE \"PLAIN\" \"!!!!\"\r\n"),
        "NO \"Authentication failed.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "AUTHENTICATE \"PLAIN\" \"!!!!\"\r\n"),
        "BYE \"Too many failed authentication attempts.\"\r\n"
    );
    assert!(session.is_closed());
    assert_eq!(feed(&mut session, "NOOP\r\n"), "");
}

#[test]
fn auth_challenge_cancel_and_literal_response_rejection() {
    let mut session = test_session();
    assert_eq!(feed(&mut session, "AUTHENTICATE \"PLAIN\"\r\n"), "\"\"\r\n");
    let encoded = plain_response();
    let response = feed(&mut session, &format!("\"{encoded}\"\r\n"));
    assert!(response.contains("\"OWNER\" \"alice\"\r\n"));
    assert!(response.ends_with("OK \"Authentication successful.\"\r\n"));

    let mut cancelled = test_session();
    assert_eq!(
        feed(&mut cancelled, "AUTHENTICATE \"PLAIN\"\r\n"),
        "\"\"\r\n"
    );
    assert_eq!(
        feed(&mut cancelled, "\"*\"\r\n"),
        "NO \"Authentication cancelled.\"\r\n"
    );
    assert!(!cancelled.is_closed());
    assert!(authenticate(&mut cancelled).ends_with("OK \"Authentication successful.\"\r\n"));

    let mut literal_response = test_session();
    assert_eq!(
        feed(&mut literal_response, "AUTHENTICATE \"PLAIN\" {4+}\r\n"),
        "NO \"Invalid command syntax.\"\r\n"
    );
    assert_eq!(feed(&mut literal_response, "abcd\r\n"), "");
    assert_eq!(
        feed(&mut literal_response, "NOOP\r\n"),
        "OK \"NOOP completed.\"\r\n"
    );
}

#[test]
fn chunked_literals_and_framing_failures() {
    let mut session = test_session();
    authenticate(&mut session);

    let content = b"require [\"fileinto\"];\r\nfileinto \"INBOX\";\r\n";
    let prefix = format!("PUTSCRIPT \"split\" {{{}+}}\r\n", content.len());
    assert_eq!(feed(&mut session, &prefix), "");
    let (first, second) = content.split_at(content.len() / 2);
    assert_eq!(text(session.feed(first)), "");
    assert_eq!(text(session.feed(second)), "");
    assert_eq!(text(session.feed(b"\r\n")), "OK \"Script stored.\"\r\n");
    assert_eq!(
        text(session.feed(b"GETSCRIPT \"split\"\r\n")),
        format!(
            "{{{}}}\r\n{}\r\nOK\r\n",
            content.len(),
            text(content.to_vec())
        )
    );

    assert_eq!(
        feed(&mut session, "NOOP\n"),
        "BYE \"Bare LF in command line.\"\r\n"
    );
    assert!(session.is_closed());

    let mut overlong = session_with(Limits {
        max_line_bytes: 16,
        ..Limits::default()
    });
    assert_eq!(
        feed(&mut overlong, "AAAAAAAAAAAAAAAAA\r\n"),
        "BYE \"Command line too long.\"\r\n"
    );
    assert!(overlong.is_closed());

    let mut bad_literal = test_session();
    authenticate(&mut bad_literal);
    assert_eq!(
        text(bad_literal.feed(b"PUTSCRIPT \"x\" {3+}\r\nabcX")),
        "BYE \"Literal is not followed by CRLF.\"\r\n"
    );
    assert!(bad_literal.is_closed());

    let mut bad_shape = test_session();
    authenticate(&mut bad_shape);
    assert_eq!(
        text(bad_shape.feed(b"PUTSCRIPT \"x\" {3+} \"tail\"\r\nabc\r\n")),
        "NO \"Invalid command syntax.\"\r\n"
    );
    assert_eq!(
        feed(&mut bad_shape, "NOOP\r\n"),
        "OK \"NOOP completed.\"\r\n"
    );

    let mut malformed_marker = test_session();
    assert_eq!(
        feed(&mut malformed_marker, "NOOP {3}\r\n"),
        "BYE \"Invalid client literal.\"\r\n"
    );
    assert!(malformed_marker.is_closed());
}

#[test]
fn setactive_delete_and_rename_error_paths() {
    let mut session = test_session();
    authenticate(&mut session);

    assert_eq!(
        feed(&mut session, "SETACTIVE \"missing\"\r\n"),
        "NO (NONEXISTENT) \"There is no script by that name.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "DELETESCRIPT \"missing\"\r\n"),
        "NO (NONEXISTENT) \"There is no script by that name.\"\r\n"
    );

    assert_eq!(
        text(session.feed(&literal("PUTSCRIPT \"a\"", b"a"))),
        "OK \"Script stored.\"\r\n"
    );
    assert_eq!(
        text(session.feed(&literal("PUTSCRIPT \"b\"", b"b"))),
        "OK \"Script stored.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "RENAMESCRIPT \"a\" \"b\"\r\n"),
        "NO (ALREADYEXISTS) \"A script with that name already exists.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "RENAMESCRIPT \"missing\" \"c\"\r\n"),
        "NO (NONEXISTENT) \"There is no script by that name.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "RENAMESCRIPT \"a\" \"a\"\r\n"),
        "OK \"Script renamed.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "SETACTIVE \"a\"\r\n"),
        "OK \"Active script updated.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "RENAMESCRIPT \"a\" \"c\"\r\n"),
        "OK \"Script renamed.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "LISTSCRIPTS\r\n"),
        "\"b\"\r\n\"c\" ACTIVE\r\nOK\r\n"
    );
    assert_eq!(
        feed(&mut session, "SETACTIVE \"\"\r\n"),
        "OK \"Active script updated.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "SETACTIVE \"\"\r\n"),
        "OK \"Active script updated.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "DELETESCRIPT \"c\"\r\n"),
        "OK \"Script deleted.\"\r\n"
    );

    assert_eq!(
        text(session.feed(&literal("PUTSCRIPT \"café\"", b"keep"))),
        "OK \"Script stored.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "LISTSCRIPTS\r\n"),
        "\"b\"\r\n\"café\"\r\nOK\r\n"
    );
}

struct RejectBad;

impl ScriptValidator for RejectBad {
    fn validate(&self, script: &[u8]) -> Result<(), String> {
        if script.windows(3).any(|window| window == b"BAD") {
            Err("line 2: BAD is not allowed".to_owned())
        } else {
            Utf8ScriptValidator.validate(script)
        }
    }
}

#[test]
fn custom_validator_is_the_sieve_grammar_seam() {
    let mut session: Session<InMemoryAuthenticator, RejectBad> = Session::new(
        Limits::default(),
        InMemoryAuthenticator::new().add_user("alice", "secret"),
        RejectBad,
    )
    .expect("valid test policy");
    authenticate_custom(&mut session);

    let content = b"line 1\r\nBAD\r\n";
    assert_eq!(
        text(session.feed(&literal("PUTSCRIPT \"bad\"", content))),
        "NO \"line 2: BAD is not allowed\"\r\n"
    );
    assert!(session.store().is_empty());
    assert_eq!(
        text(session.feed(&literal("CHECKSCRIPT", b"GOOD"))),
        "OK \"Script is valid.\"\r\n"
    );
    assert_eq!(
        text(session.feed(&literal("CHECKSCRIPT", b"BAD"))),
        "NO \"line 2: BAD is not allowed\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "CHECKSCRIPT \"GOOD\"\r\n"),
        "OK \"Script is valid.\"\r\n"
    );
    assert_eq!(
        feed(&mut session, "PUTSCRIPT \"good\" \"GOOD\"\r\n"),
        "OK \"Script stored.\"\r\n"
    );
}

fn authenticate_custom<V: ScriptValidator>(session: &mut Session<InMemoryAuthenticator, V>) {
    let encoded = plain_response();
    let response =
        text(session.feed(format!("AUTHENTICATE \"PLAIN\" \"{encoded}\"\r\n").as_bytes()));
    assert!(response.ends_with("OK \"Authentication successful.\"\r\n"));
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
async fn live_managesieve_server_greets_and_responds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (_tls_tx, tls_rx) = tokio::sync::watch::channel(test_tls_config());

    let server_handle = tokio::spawn(rmail::managesieve::serve(
        listener, tls_rx, stop_rx, false, None, None, None, None, None,
    ));

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = client.read(&mut buf).await.unwrap();
    let greeting = String::from_utf8_lossy(&buf[..n]);
    assert!(greeting.contains("\"IMPLEMENTATION\""), "{greeting}");
    assert!(greeting.contains("OK\r\n"), "{greeting}");

    client.write_all(b"NOOP\r\n").await.unwrap();
    let n = client.read(&mut buf).await.unwrap();
    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(response.starts_with("OK"), "{response}");

    client.write_all(b"LOGOUT\r\n").await.unwrap();
    let n = client.read(&mut buf).await.unwrap();
    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(response.starts_with("OK"), "{response}");

    stop_tx.send_replace(true);
    let _ = server_handle.await;
}

#[test]
fn cleartext_authenticate_is_rejected_when_tls_is_required() {
    let mut cleartext = test_session().with_tls_policy(false, true);
    let initial = text(cleartext.initial_response());
    assert!(!initial.contains("\"SASL\""), "{initial}");

    let response = authenticate(&mut cleartext);
    assert!(response.contains("NO (ENCRYPT-NEEDED)"), "{response}");
    assert!(cleartext.identity().is_none());

    let mut secure = test_session().with_tls_policy(true, true);
    let response = authenticate(&mut secure);
    assert!(response.contains("OK"), "{response}");
    assert_eq!(secure.identity(), Some("alice"));
}

#[test]
fn starttls_is_advertised_and_allows_authentication_after_upgrade() {
    let mut session = test_session()
        .with_tls_policy(false, true)
        .with_starttls(true);
    let initial = text(session.initial_response());
    assert!(initial.contains("\"STARTTLS\""), "{initial}");
    assert!(!initial.contains("\"SASL\""), "{initial}");

    let response = feed(&mut session, "STARTTLS\r\n");
    assert!(
        response.contains("OK") && response.contains("Begin TLS negotiation now"),
        "{response}"
    );
    assert!(session.take_starttls());
    assert!(!session.take_starttls(), "the upgrade signal is one-shot");

    let post_tls = text(session.tls_established());
    assert!(post_tls.contains("\"SASL\" \"PLAIN\""), "{post_tls}");
    assert!(!post_tls.contains("\"STARTTLS\""), "{post_tls}");

    let response = authenticate(&mut session);
    assert!(response.contains("OK"), "{response}");
    assert_eq!(session.identity(), Some("alice"));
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
async fn live_managesieve_starttls_upgrades_and_reports_sasl() {
    use tokio::io::AsyncWriteExt;

    let (server_config, cert) = test_tls_material();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (_tls_tx, tls_rx) = tokio::sync::watch::channel(server_config);

    let server_handle = tokio::spawn(rmail::managesieve::serve(
        listener, tls_rx, stop_rx, true, None, None, None, None, None,
    ));

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let greeting = read_until(&mut client, "OK\r\n").await;
    assert!(greeting.contains("\"STARTTLS\""), "{greeting}");
    assert!(!greeting.contains("\"SASL\""), "{greeting}");

    client.write_all(b"STARTTLS\r\n").await.unwrap();
    let response = read_until(&mut client, "\r\n").await;
    assert!(
        response.contains("OK") && response.contains("Begin TLS"),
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

    let post_tls = read_until(&mut tls, "OK\r\n").await;
    assert!(post_tls.contains("\"SASL\" \"PLAIN\""), "{post_tls}");
    assert!(!post_tls.contains("\"STARTTLS\""), "{post_tls}");

    stop_tx.send_replace(true);
    let _ = server_handle.await;
}

#[test]
fn authentication_outcomes_are_recorded_in_service_stats() {
    use rmail::dovecot_stats::{Counter, DovecotStats, Service};
    use std::sync::Arc;

    let stats = Arc::new(DovecotStats::new());
    let mut success = test_session().with_stats(stats.clone());
    let response = authenticate(&mut success);
    assert!(response.contains("OK"), "{response}");
    assert_eq!(stats.get(Service::Sieve, Counter::Logins), 1);
    assert_eq!(stats.get(Service::Sieve, Counter::AuthSuccess), 1);
    assert_eq!(stats.get(Service::Sieve, Counter::AuthFailure), 0);

    let mut failed = test_session().with_stats(stats.clone());
    let encoded = STANDARD.encode("alice\0alice\0wrong");
    let response = feed(
        &mut failed,
        &format!("AUTHENTICATE \"PLAIN\" \"{encoded}\"\r\n"),
    );
    assert!(response.contains("NO"), "{response}");
    assert_eq!(stats.get(Service::Sieve, Counter::Logins), 2);
    assert_eq!(stats.get(Service::Sieve, Counter::AuthFailure), 1);
    assert_eq!(stats.get(Service::Sieve, Counter::AuthSuccess), 1);
}
