//! Real isolated PostgreSQL/TLS/DATA/attachment refusal through the existing
//! Core listener. This is not full Submission hooks or queue/delivery parity.
#![cfg(target_os = "linux")]

use super::{
    MailRcptArchiveComponent, MailRcptArchiveHardCaps, MailRcptAttachmentDiagnosticDisposition,
    MailRcptAttachmentDiagnosticRecord, MailRcptAttachmentHardCaps, MailRcptAttachmentPolicy,
    MailRcptBsdtarLaunch, MailRcptCoreServices, MailRcptDataConfig, MailRcptDataConfigurationError,
    MailRcptReceivedConfig, SubmissionMode,
    envelope_core_tests::{
        USER, authenticate, certificate, connector, core_config, exchange, expect, prepare_database,
    },
    serve_mail_rcpt_core,
};
use crate::{
    header_decode::HeaderDecodeFactory,
    message_stream::SpoolService,
    mime_body::{BodyFactory, BodyLimits, BodyProfile},
    smtp_data::{DataFramingLimits, DataFramingProfile, DataResponseLimits, DataSocketTimeouts},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::pki_types::ServerName;
use serde_json::Value;
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(15);
// Independently specified MIME wire bytes: aGVsbG8= decodes to five bytes
// "hello", known MD5 5d41402abc4b2a76b9719d911017c592. No fake attachment
// callback or asserted internal hash result replaces processing these bytes.
const MESSAGE: &[u8] = b"From: a@example.invalid\r\nTo: a@example.invalid\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=mailtron-wire\r\n\r\n--mailtron-wire\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=blocked.exe\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--mailtron-wire--\r\n.\r\n";

fn launch() -> MailRcptBsdtarLaunch {
    // Same actual read-only bundle manifest contract as attachment_archive/tests.rs.
    let path = std::env::var("MAILTRON_TEST_BSDTAR_MANIFEST")
        .expect("actual read-only bsdtar manifest required for DATA wire fixture");
    let value: Value =
        serde_json::from_slice(&std::fs::read(path).expect("read actual bsdtar manifest"))
            .expect("actual bsdtar manifest JSON");
    fn component(value: &Value) -> MailRcptArchiveComponent {
        let hex = value["sha256"].as_str().expect("actual component SHA256");
        assert_eq!(hex.len(), 64);
        let mut sha256 = [0_u8; 32];
        for (index, byte) in sha256.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                .expect("actual component SHA256 encoding");
        }
        MailRcptArchiveComponent {
            path: PathBuf::from(value["path"].as_str().expect("actual component path")),
            sha256,
        }
    }
    MailRcptBsdtarLaunch {
        root: PathBuf::from(value["root"].as_str().expect("actual bsdtar root")),
        executable: component(&value["executable"]),
        loader: (!value["loader"].is_null()).then(|| component(&value["loader"])),
        library_directory: value["library_directory"].as_str().map(PathBuf::from),
        libraries: value["libraries"]
            .as_array()
            .expect("actual bsdtar libraries")
            .iter()
            .map(component)
            .collect(),
    }
}

fn data_config(archive_temp_root: PathBuf) -> MailRcptDataConfig {
    MailRcptDataConfig {
        attachment_policy: MailRcptAttachmentPolicy {
            source_key: "captured-submission-attachment-wire".into(),
            version: 1,
            timeout: Duration::from_secs(10),
            archive_extensions: "zip,tar,7z".encode_utf16().collect(),
            max_depth: 5,
            max_total_bytes: 104_857_600,
            max_total_entries: 1000,
            allow_encrypted_archives: false,
            disallowed_extensions: "exe".encode_utf16().collect(),
            filename_regex: vec![],
            ctype_regex: vec![],
            archive_filename_regex: vec![],
        },
        attachment_caps: MailRcptAttachmentHardCaps::default(),
        archive_launch: launch(),
        archive_temp_root,
        archive_caps: MailRcptArchiveHardCaps {
            runs: 2,
            upload_bytes: 4_194_304,
            temp_bytes: 8_388_608,
            temp_files: 32,
            commands: 64,
            max_inflight_commands: 4,
            max_pending_commands: 16,
            stdout_bytes: 65_536,
            stderr_bytes: 4096,
            member_units: 1024,
            command_timeout: Duration::from_secs(3),
            run_timeout: Duration::from_secs(15),
        },
        received: MailRcptReceivedConfig {
            host: "mx.example.invalid".into(),
            info: "Mailtron Wire".into(),
            timezone: "UTC".into(),
            enabled: true,
            max_header_bytes: 4096,
        },
        framing: DataFramingProfile { line_length: 1000 },
        frame_limits: DataFramingLimits {
            max_wire_bytes: 65_536,
            max_frames: 4096,
            work_units: 1_048_576,
        },
        timeouts: DataSocketTimeouts {
            idle: Duration::from_secs(30),
            total: Duration::from_secs(60),
        },
        response: DataResponseLimits::default(),
    }
}

async fn response<S: AsyncRead + Unpin>(stream: &mut S, stage: &'static str) -> Vec<u8> {
    // Existing core helper deliberately forbids354; this real DATA contract
    // owns its bounded reply reader without weakening that earlier invariant.
    let mut output = Vec::new();
    timeout(WAIT, async {
        loop {
            let start = output.len();
            loop {
                assert!(
                    output.len() < 65_536,
                    "DATA wire reply exceeded fixture bound"
                );
                output.push(stream.read_u8().await.unwrap_or_else(|error| {
                    panic!("actual DATA wire reply read failed at {stage}: {error}")
                }));
                if output.last() == Some(&b'\n') {
                    break;
                }
            }
            assert!(output.len() - start >= 5 && output.ends_with(b"\r\n"));
            if output[start + 3] == b' ' {
                return;
            }
            assert_eq!(output[start + 3], b'-');
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("actual DATA wire reply timeout at {stage}; observed reply bytes={output:?}")
    });
    output
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL, pinned Linux codecs/Node/bsdtar manifest and actual TLS"]
async fn actual_attachment_data_entry_postgres_wire_contract() {
    let auth = prepare_database().await;
    let options = std::env::var("MAILTRON_TEST_MIGRATOR_URL")
        .expect("isolated DATA maintenance URL required")
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated DATA maintenance configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    let mut maintenance = timeout(WAIT, PgConnection::connect_with(&options))
        .await
        .expect("actual DATA maintenance connection timeout")
        .unwrap_or_else(|_| panic!("actual DATA maintenance connection failed"));
    let mut tx = crate::authority_guard::begin_writer(&mut maintenance)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO mailtron.smtp_submission_limits_profile
         (singleton,enabled,profile,source_key,timezone,policy_version)
         VALUES(true,true,'LegacySubmissionLimitsV1','data-entry-wire','UTC',1)",
    )
    .execute(&mut *tx)
    .await
    .expect("actual M13 limits profile");
    sqlx::query(
        "INSERT INTO mailtron.smtp_submission_box_limits
         (identifier,day_limit,block,notify_admin,notify_domain_admin,notify_box)
         VALUES($1,100,false,false,false,false)",
    )
    .bind(USER)
    .execute(&mut *tx)
    .await
    .expect("actual positive box limit");
    // No domain row is a real database observation in an enabled profile,
    // not a stubbed success or caller-owned authorization boolean.
    tx.commit().await.unwrap();

    let factory = Arc::new(
        HeaderDecodeFactory::new()
            .await
            .expect("actual pinned Linux codec factory"),
    );
    let body = BodyFactory::new(
        Arc::clone(&factory),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let spool = SpoolService::new(directory.path().to_path_buf(), 4).unwrap();
    let archive_directory = tempfile::tempdir().unwrap();
    let mut services = MailRcptCoreServices::new(body, spool, core_config()).unwrap();
    services
        .configure_data(data_config(archive_directory.path().into()))
        .await
        .expect("public configuration must construct the actual hash/version-verified providers");
    let mut replacement = data_config(archive_directory.path().into());
    replacement.archive_launch.executable.sha256[0] ^= 1;
    // This would fail the actual provider's pin check if configuration reached
    // a resource factory. AlreadyConfigured takes precedence and preserves the
    // valid first configuration, which the real wire exchange below exercises.
    assert_eq!(
        services.configure_data(replacement).await,
        Err(MailRcptDataConfigurationError::AlreadyConfigured)
    );
    assert_eq!(
        std::fs::read_dir(archive_directory.path()).unwrap().count(),
        0
    );
    let services = Arc::new(services);
    let (tls, certificate) = certificate();
    let client = connector(certificate);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tls_sender, tls_receiver) = watch::channel(tls);
    let (stop_sender, stop_receiver) = watch::channel(false);
    let server_services = Arc::clone(&services);
    let server = tokio::spawn(async move {
        serve_mail_rcpt_core(
            listener,
            SubmissionMode::ImplicitTls,
            tls_receiver,
            auth,
            server_services,
            stop_receiver,
        )
        .await
    });
    let tcp = timeout(WAIT, TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();
    let mut secure = timeout(
        WAIT,
        client.connect(ServerName::try_from("localhost").unwrap(), tcp),
    )
    .await
    .expect("actual DATA TLS handshake timeout")
    .expect("actual DATA TLS handshake");
    expect(&mut secure, b"220").await;
    exchange(&mut secure, b"EHLO localhost\r\n", b"250").await;
    authenticate(&mut secure).await;
    let mail = format!("MAIL FROM:<{USER}>\r\n");
    let rcpt = format!("RCPT TO:<{USER}>\r\n");
    exchange(&mut secure, mail.as_bytes(), b"250").await;
    exchange(&mut secure, rcpt.as_bytes(), b"250").await;
    timeout(WAIT, secure.write_all(b"DATA\r\n"))
        .await
        .unwrap()
        .unwrap();
    // Genuine semantic RED on the old wired Core is451 here, not an absent
    // constructor/compiler diagnostic. Root freezes/runs that old branch first.
    assert_eq!(
        &response(&mut secure, "initial DATA354 before MIME body").await[..3],
        b"354",
        "existing Core never entered actual DATA"
    );
    assert_eq!(STANDARD.decode("aGVsbG8=").unwrap(), b"hello");
    timeout(WAIT, secure.write_all(MESSAGE))
        .await
        .unwrap()
        .unwrap();
    // Source attachment/index.js579–594,625–627 returns the filename's last
    // suffix, not its entire name: the genuine policy message must be retained.
    assert_eq!(
        response(&mut secure, "post-Dot attachment550").await,
        b"550 Message contains disallowed file extension (exe)\r\n"
    );
    exchange(&mut secure, b"NOOP\r\n", b"250").await;
    exchange(&mut secure, mail.as_bytes(), b"250").await;
    // A new actual owner cannot inherit the rejected owner's committed RCPTs.
    exchange(&mut secure, b"DATA\r\n", b"503").await;
    exchange(&mut secure, b"RSET\r\n", b"250").await;
    exchange(&mut secure, b"QUIT\r\n", b"221").await;
    drop(secure);
    stop_sender.send(true).unwrap();
    timeout(WAIT, server)
        .await
        .expect("DATA listener shutdown timeout")
        .expect("DATA listener task")
        .expect("actual DATA listener shutdown");
    drop(tls_sender);
    // Inspect only actual service observations after the listener and every
    // connection owner have drained, before closing the configured providers.
    let diagnostics = services
        .attachment_diagnostics()
        .unwrap()
        .expect("configured attachment diagnostics");
    let expected_filename: Vec<_> = "blocked.exe".encode_utf16().collect();
    let expected_md5: Vec<_> = "5d41402abc4b2a76b9719d911017c592".encode_utf16().collect();
    let expected_source: Vec<_> = "captured-submission-attachment-wire"
        .encode_utf16()
        .collect();
    let attachment_index = diagnostics
        .records()
        .iter()
        .position(|record| match record {
            MailRcptAttachmentDiagnosticRecord::Attachment {
                source_key,
                policy_version,
                filename,
                md5,
                bytes,
                ..
            } => {
                !source_key.is_truncated()
                    && !filename.is_truncated()
                    && !md5.is_truncated()
                    && source_key.units() == expected_source.as_slice()
                    && *policy_version == 1
                    && filename.units() == expected_filename.as_slice()
                    && md5.units() == expected_md5.as_slice()
                    && *bytes == 5
            }
            _ => false,
        })
        .expect("actual decoded attachment end/MD5/byte count and Source policy provenance");
    let denial_index = diagnostics
        .records()
        .iter()
        .position(|record| match record {
            MailRcptAttachmentDiagnosticRecord::Completion {
                source_key,
                policy_version,
                disposition,
                ..
            } => {
                !source_key.is_truncated()
                    && source_key.units() == expected_source.as_slice()
                    && *policy_version == 1
                    && *disposition == MailRcptAttachmentDiagnosticDisposition::Denied
            }
            _ => false,
        })
        .expect("actual denied policy completion provenance");
    assert!(
        attachment_index < denial_index,
        "attachment end must be recorded before policy denial"
    );
    let charged: i64 = sqlx::query_scalar("SELECT count(*) FROM mailtron.smtp_submission_counters")
        .fetch_one(&mut maintenance)
        .await
        .unwrap();
    assert_eq!(
        charged, 0,
        "a rejected DATA transaction charged sending counters"
    );
    maintenance.close().await.unwrap();
    let mut services = Arc::try_unwrap(services)
        .unwrap_or_else(|_| panic!("DATA listener retained actual resources"));
    services.shutdown().await.unwrap();
    drop(services);
    factory.close().await.expect("actual codec cleanup");
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    assert_eq!(
        std::fs::read_dir(archive_directory.path()).unwrap().count(),
        0
    );
}
