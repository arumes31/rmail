use std::process::{Command, Output};

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mailtron"));
    for key in [
        "DATABASE_URL",
        "MIGRATION_DATABASE_URL",
        "HTTP_BIND",
        "HEALTH_BIND",
        "TLS_CERT_FILE",
        "TLS_KEY_FILE",
        "TLS_CHAIN_FILE",
        "TLS_RELOAD_INTERVAL",
        "NPM_CERT_SYNC_ENABLED",
        "NPM_CERT_SOURCE_DIR",
        "NPM_CERT_SYNC_INTERVAL",
    ] {
        command.env_remove(key);
    }
    command
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn projection_commands_require_migrator_without_app_fallback() {
    for verb in ["stage-identities", "stage-webauthn", "activate-identities"] {
        let mut command = command();
        command.args([verb, "copy", "descriptor", "mapping", "source"]);
        if verb == "activate-identities" {
            command.args(["request", "webauthn-mapping"]);
        }
        let output = command
            .env("DATABASE_URL", "private-secret-sentinel")
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output_text(&output).contains("MIGRATION_DATABASE_URL is required"));
        assert!(!output_text(&output).contains("secret-sentinel"));
    }
}

#[test]
fn projection_commands_reject_unavailable_descriptor_before_source_or_database() {
    for verb in ["stage-identities", "stage-webauthn", "activate-identities"] {
        let mut command = command();
        command.args([
            verb,
            "private-secret-sentinel",
            "missing-descriptor",
            "mapping",
            "source",
        ]);
        if verb == "activate-identities" {
            command.args(["request", "webauthn-mapping"]);
        }
        let output = command
            .env("MIGRATION_DATABASE_URL", "private-secret-sentinel")
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output_text(&output).contains("identity descriptor is invalid or unavailable"));
        assert!(!output_text(&output).contains("secret-sentinel"));
    }
}

#[test]
fn activation_requires_explicit_credential_mapping_argument() {
    let output = command()
        .args([
            "activate-identities",
            "copy",
            "descriptor",
            "mapping",
            "source",
            "request",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("usage:"));
}

#[test]
fn capture_requires_migrator_credentials_without_app_fallback() {
    let output = command()
        .args(["capture-identities", "copy", "descriptor", "test-slot"])
        .env(
            "DATABASE_URL",
            "postgresql://app:secret-sentinel@127.0.0.1:1/lab",
        )
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("MIGRATION_DATABASE_URL is required"));
    assert!(!output_text(&output).contains("secret-sentinel"));
}

#[test]
fn capture_rejects_malformed_descriptor_without_echoing_file_or_credentials() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private-secret-sentinel");
    std::fs::write(&path, b"private-secret-sentinel").unwrap();
    let output = command()
        .arg("capture-identities")
        .arg("missing-copy")
        .arg(path)
        .arg("test-slot")
        .env("MIGRATION_DATABASE_URL", "private-secret-sentinel")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("identity descriptor is invalid or unavailable"));
    assert!(!output_text(&output).contains("secret-sentinel"));
}

#[test]
fn capture_checks_independent_descriptor_before_database_connection() {
    use mailtron_legacy::{
        capture::{CaptureLimits, prepare_capture},
        descriptor::{DescriptorLimits, ExpectedDescriptor, validate_descriptor},
        snapshot::DatabaseSnapshot,
    };
    let expected = ExpectedDescriptor {
        descriptor_version: 1,
        profile: "empty-fixture".into(),
        provenance: "independently specified empty database".into(),
        snapshot_format_version: 1,
        user_version: 0,
        application_id: 0,
        schema: vec![],
        tables: vec![],
    };
    let empty = DatabaseSnapshot {
        format_version: 1,
        user_version: 0,
        application_id: 0,
        schema: vec![],
        tables: vec![],
    };
    let validated = validate_descriptor(&empty, &expected, DescriptorLimits::default()).unwrap();
    let approved = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let descriptor = dir.path().join("approved.bin");
    std::fs::write(&descriptor, approved.descriptor_bytes()).unwrap();
    let source = dir.path().join("candidate.db");
    let db = rusqlite::Connection::open(&source).unwrap();
    db.execute_batch("CREATE TABLE unexpected(secret_sentinel)")
        .unwrap();
    drop(db);
    let output = command()
        .arg("capture-identities")
        .arg(source)
        .arg(descriptor)
        .arg("test-slot")
        .env("MIGRATION_DATABASE_URL", "secret-sentinel")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("identity descriptor does not match isolated copy"));
    assert!(!output_text(&output).contains("secret-sentinel"));
}

#[test]
fn capture_rejects_oversized_descriptor_and_directory_without_reading_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("oversized.bin");
    std::fs::File::create(&path)
        .unwrap()
        .set_len(32 * 1024 * 1024 + 1)
        .unwrap();
    for descriptor in [path.as_path(), dir.path()] {
        let output = command()
            .arg("capture-identities")
            .arg("missing-copy")
            .arg(descriptor)
            .arg("test-slot")
            .env("MIGRATION_DATABASE_URL", "secret-sentinel")
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output_text(&output).contains("identity descriptor is invalid or unavailable"));
        assert!(!output_text(&output).contains("secret-sentinel"));
    }
}

#[cfg(unix)]
#[test]
fn capture_rejects_fifo_descriptor_without_waiting_for_a_writer() {
    let dir = tempfile::tempdir().unwrap();
    let pipe = dir.path().join("descriptor.pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let mut child = command()
        .arg("capture-identities")
        .arg("missing-copy")
        .arg(&pipe)
        .arg("test-slot")
        .env("MIGRATION_DATABASE_URL", "unused")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while child.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let completed = child.try_wait().unwrap().is_some();
    if !completed {
        child.kill().unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(completed, "descriptor FIFO waited for an external writer");
    assert!(!output.status.success());
    assert!(output_text(&output).contains("identity descriptor is invalid or unavailable"));
}

#[test]
fn check_config_reports_missing_database_without_starting_a_service() {
    let output = command().arg("check-config").output().unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("DATABASE_URL"));
}

#[test]
fn migrate_requires_separate_credentials_without_falling_back_to_app_url() {
    let output = command()
        .arg("migrate")
        .env(
            "DATABASE_URL",
            "postgresql://app:secret-sentinel@127.0.0.1:1/lab",
        )
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("MIGRATION_DATABASE_URL is required"));
    assert!(!output_text(&output).contains("secret-sentinel"));
}

#[test]
fn migrate_rejects_invalid_url_without_disclosing_input() {
    let output = command()
        .arg("migrate")
        .env("MIGRATION_DATABASE_URL", "invalid-secret-sentinel")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("invalid migration database configuration"));
    assert!(!output_text(&output).contains("secret-sentinel"));
}

#[test]
fn migrate_reports_connection_failure_without_runtime_configuration_or_secrets() {
    let output = command()
        .arg("migrate")
        .env(
            "MIGRATION_DATABASE_URL",
            "postgresql://migrator:secret-sentinel@127.0.0.1:1/lab",
        )
        .env("TLS_CERT_FILE", "unused.pem")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("migration database connection failed"));
    assert!(!output_text(&output).contains("secret-sentinel"));
}

#[test]
fn check_config_succeeds_without_contacting_database_or_disclosing_credentials() {
    let output = command()
        .arg("check-config")
        .env(
            "DATABASE_URL",
            "postgresql://lab:secret-sentinel@127.0.0.1:1/lab",
        )
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output_text(&output).contains("configuration valid"));
    assert!(!output_text(&output).contains("secret-sentinel"));
}

#[test]
fn configured_tls_cannot_silently_start_a_plaintext_listener() {
    let output = command()
        .arg("serve")
        .env(
            "DATABASE_URL",
            "postgresql://lab:secret-sentinel@127.0.0.1:1/lab",
        )
        .env("TLS_CERT_FILE", "missing-certificate.pem")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("TLS"));
    assert!(!output_text(&output).contains("secret-sentinel"));
}

#[test]
fn unknown_arguments_fail_without_echoing_potential_secrets() {
    let output = command()
        .arg("accidentally-pasted-secret")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("usage:"));
    assert!(!output_text(&output).contains("accidentally-pasted-secret"));
}

#[test]
fn missing_sqlite_source_is_an_error_and_is_not_created() {
    let source =
        std::env::temp_dir().join(format!("mailtron-absent-{}.sqlite", std::process::id()));
    assert!(!source.exists());
    let output = command()
        .arg("inspect-sqlite")
        .arg(&source)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!source.exists());
}

fn healthcheck_response(response: &'static [u8], tls: bool) -> Output {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::Duration,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let until = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < until {
            if let Ok((mut socket, _)) = listener.accept() {
                // Windows accepted sockets inherit the listener's nonblocking mode.
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut chunk = [0; 64];
                    let count = socket.read(&mut chunk).unwrap();
                    assert!(count > 0 && request.len() + count <= 512);
                    request.extend_from_slice(&chunk[..count]);
                }
                assert!(request.starts_with(b"GET /readyz HTTP/1.1\r\n"));
                let _ = socket.write_all(response);
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    let mut probe = command();
    probe.arg("healthcheck");
    if tls {
        probe
            .env("TLS_CERT_FILE", "operator-managed.pem")
            .env("HTTP_BIND", "127.0.0.1:1")
            .env("HEALTH_BIND", addr.to_string());
    } else {
        probe.env("HTTP_BIND", addr.to_string());
    }
    let output = probe.output().unwrap();
    server.join().unwrap();
    output
}

#[test]
fn healthcheck_requires_exact_success_status_from_readiness_endpoint() {
    let good = healthcheck_response(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false);
    assert!(good.status.success());
    let down = healthcheck_response(
        b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n",
        false,
    );
    assert!(!down.status.success());
    let malformed = healthcheck_response(b"HTTP/1.1 2000 invalid\r\n\r\n", false);
    assert!(!malformed.status.success());
}

#[test]
fn tls_healthcheck_uses_separate_loopback_probe_without_reading_certificates() {
    let good = healthcheck_response(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true);
    assert!(good.status.success(), "{}", output_text(&good));
    let down = healthcheck_response(
        b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n",
        true,
    );
    assert!(!down.status.success());
}

#[test]
fn tls_healthcheck_rejects_public_health_bind_before_contacting_it() {
    let output = command()
        .arg("healthcheck")
        .env("TLS_CERT_FILE", "operator-managed.pem")
        .env("HEALTH_BIND", "192.0.2.1:8081")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("HEALTH_BIND"));
}
