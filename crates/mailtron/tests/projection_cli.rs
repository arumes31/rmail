#[path = "support/projection_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "support/webauthn_fixture.rs"]
mod webauthn_fixture;
use mailtron_legacy::{
    capture::{CaptureLimits, prepare_capture},
    descriptor::{DescriptorLimits, validate_descriptor},
};
use serde_json::json;
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::{
    path::PathBuf,
    process::{Command, Output},
    time::Duration,
};

struct Files {
    _dir: tempfile::TempDir,
    copy: PathBuf,
    descriptor: PathBuf,
    mapping: PathBuf,
    webauthn_mapping: PathBuf,
    request: PathBuf,
}
fn files() -> Files {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.db");
    webauthn_fixture::write_candidate(&copy);
    let expected = webauthn_fixture::expected();
    let candidate = webauthn_fixture::candidate();
    let token = validate_descriptor(&candidate, &expected, DescriptorLimits::default()).unwrap();
    let capture = prepare_capture(&token, CaptureLimits::default()).unwrap();
    let descriptor = dir.path().join("approved.bin");
    std::fs::write(&descriptor, capture.descriptor_bytes()).unwrap();
    // Field definitions come from the independently authored fixture descriptor,
    // never inferred from the candidate SQLite being passed to the CLI.
    let columns = |table: &str| {
        let mut fields = serde_json::Map::new();
        for (ordinal, col) in expected
            .tables
            .iter()
            .find(|t| t.name == table)
            .unwrap()
            .columns
            .iter()
            .enumerate()
        {
            let required = if table == "domains" {
                col.name == "name"
            } else {
                ["address", "username", "password", "home", "uid"].contains(&col.name.as_str())
            };
            fields.insert(
                col.name.clone(),
                json!({"name":col.name,"ordinal":ordinal,"null_allowed":!required}),
            );
        }
        fields
    };
    let approved = fixture::mapping(&expected);
    let mut raw_only = approved
        .raw_only
        .iter()
        .map(|r| json!({"name":r.name,"reason":r.reason}))
        .collect::<Vec<_>>();
    raw_only.push(json!({"name":"webauthn","reason":"separately required credential projection"}));
    let mapping = dir.path().join("mapping.json");
    std::fs::write(
        &mapping,
        serde_json::to_vec(&json!({
            "version":1,"domain_table":"domains","user_table":"users",
            "domains":columns("domains"),"users":columns("users"),
            "raw_only":raw_only
        }))
        .unwrap(),
    )
    .unwrap();
    let webauthn_mapping = dir.path().join("webauthn-mapping.json");
    let approved_webauthn = webauthn_fixture::mapping(&expected);
    let w = &approved_webauthn.columns;
    let webauthn_columns = [
        ("id", w.id),
        ("box_address", w.box_address),
        ("credential_id", w.credential_id),
        ("public_key", w.public_key),
        ("sign_count", w.sign_count),
        ("session_password", w.session_password),
        (
            "session_password_expires_legacy",
            w.session_password_expires_legacy,
        ),
        ("aaguid", w.aaguid),
        ("created_legacy", w.created_legacy),
        ("updated_legacy", w.updated_legacy),
        ("last_used_legacy", w.last_used_legacy),
    ]
    .into_iter()
    .map(|(field, column)| {
        (
            field.to_string(),
            json!({"name":column.name,"ordinal":column.ordinal,"null_allowed":column.null_allowed}),
        )
    })
    .collect::<serde_json::Map<_, _>>();
    std::fs::write(
        &webauthn_mapping,
        serde_json::to_vec(&json!({"version":1,"table":"webauthn","columns":webauthn_columns}))
            .unwrap(),
    )
    .unwrap();
    let request = dir.path().join("request.json");
    std::fs::write(&request, br#"{"version":2,"expected_revision":1,"min_uid":8,"max_uid":1004,"min_gid":8,"max_gid":1004,"home_root":"/data/domains","allow_empty":false}"#).unwrap();
    Files {
        _dir: dir,
        copy,
        descriptor,
        mapping,
        webauthn_mapping,
        request,
    }
}
fn invoke(f: &Files, verb: &str, url: &str) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mailtron"));
    cmd.env_remove("DATABASE_URL")
        .env("MIGRATION_DATABASE_URL", url)
        .arg(verb)
        .arg(&f.copy)
        .arg(&f.descriptor);
    if verb == "stage-webauthn" {
        cmd.arg(&f.webauthn_mapping);
    } else if verb != "capture-identities" {
        cmd.arg(&f.mapping);
    }
    cmd.arg("cli-projection-fixture");
    if verb == "activate-identities" {
        cmd.arg(&f.request).arg(&f.webauthn_mapping);
    }
    cmd.output().unwrap()
}
fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}
fn failure(out: Output, expected: &str) {
    assert!(!out.status.success());
    let value = text(&out);
    assert!(
        value.contains(expected),
        "missing expected redacted error class"
    );
    assert!(!value.contains("secret-sentinel"));
}

#[test]
fn strict_artifacts_fail_before_source_or_connection() {
    let f = files();
    let approved = std::fs::read(&f.mapping).unwrap();
    let original = String::from_utf8(approved.clone()).unwrap();
    for invalid in [
        original.replacen("{", "{\"version\":1,", 1),
        original.replacen("{", "{\"secret-sentinel\":true,", 1),
        original.replace("\"version\":1", "\"version\":2"),
        original.replace("\"ordinal\":0", "\"ordinal\":-1"),
        original.replace(
            "\"name\":\"name\"",
            "\"name\":\"name\",\"null_allowed\":false",
        ),
        "secret-sentinel".into(),
    ] {
        std::fs::write(&f.mapping, invalid).unwrap();
        failure(
            invoke(&f, "stage-identities", "secret-sentinel"),
            "identity mapping is invalid or unavailable",
        );
    }
    std::fs::write(&f.mapping, approved).unwrap();
    let original = std::fs::read_to_string(&f.request).unwrap();
    for invalid in [
        original.replacen("{", "{\"version\":2,", 1),
        original.replace("\"allow_empty\":false", "\"allow_empty\":\"false\""),
        original.replace("\"expected_revision\":1", "\"expected_revision\":0"),
        original.replace("\"version\":2", "\"version\":1"),
        original.replacen("{", "{\"secret-sentinel\":1,", 1),
    ] {
        std::fs::write(&f.request, invalid).unwrap();
        failure(
            invoke(&f, "activate-identities", "secret-sentinel"),
            "identity activation request is invalid or unavailable",
        );
    }
}

#[test]
fn artifact_limits_and_regular_file_checks_precede_source_read() {
    let mut f = files();
    std::fs::remove_file(&f.copy).unwrap();
    for (verb, path, limit, message) in [
        (
            "stage-identities",
            f.mapping.clone(),
            1024 * 1024,
            "identity mapping",
        ),
        (
            "activate-identities",
            f.request.clone(),
            16 * 1024,
            "identity activation request",
        ),
        (
            "stage-webauthn",
            f.webauthn_mapping.clone(),
            1024 * 1024,
            "webauthn mapping",
        ),
    ] {
        let prior = std::fs::read(&path).unwrap();
        std::fs::File::create(&path)
            .unwrap()
            .set_len(limit + 1)
            .unwrap();
        failure(invoke(&f, verb, "secret-sentinel"), message);
        std::fs::write(&path, prior).unwrap();
    }
    f.mapping = f._dir.path().to_path_buf();
    failure(
        invoke(&f, "stage-identities", "secret-sentinel"),
        "identity mapping",
    );
}

#[test]
fn mapped_columns_and_policy_are_validated_before_connect() {
    let f = files();
    let original = std::fs::read_to_string(&f.mapping).unwrap();
    std::fs::write(
        &f.mapping,
        original.replace("\"ordinal\":0", "\"ordinal\":999"),
    )
    .unwrap();
    failure(
        invoke(&f, "stage-identities", "secret-sentinel"),
        "MappingMismatch",
    );
    std::fs::write(&f.mapping, original).unwrap();
    let request = std::fs::read_to_string(&f.request).unwrap();
    std::fs::write(&f.request, request.replace("/data/domains", "/other")).unwrap();
    failure(
        invoke(&f, "activate-identities", "secret-sentinel"),
        "ActivationRejected",
    );
    // All preflight now passes; only malformed connection configuration fails.
    failure(
        invoke(&f, "stage-identities", "secret-sentinel"),
        "InvalidConfiguration",
    );
}

#[test]
fn artifact_structs_require_named_objects_not_positional_arrays() {
    let f = files();
    let original = std::fs::read_to_string(&f.mapping).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&original).unwrap();
    value["domains"]["name"] = json!(["name", 0, false]);
    std::fs::write(&f.mapping, serde_json::to_vec(&value).unwrap()).unwrap();
    failure(
        invoke(&f, "stage-identities", "secret-sentinel"),
        "identity mapping is invalid or unavailable",
    );
    std::fs::write(&f.mapping, original).unwrap();
    std::fs::write(&f.request, br#"[2,1,8,1004,8,1004,"/data/domains",false]"#).unwrap();
    failure(
        invoke(&f, "activate-identities", "secret-sentinel"),
        "identity activation request is invalid or unavailable",
    );
}

#[test]
fn webauthn_mapping_is_strict_and_independent() {
    let f = files();
    let original = std::fs::read_to_string(&f.webauthn_mapping).unwrap();
    for invalid in [
        original.replacen("{", "{\"version\":1,", 1),
        original.replacen("{", "{\"secret-sentinel\":1,", 1),
        original.replace("\"version\":1", "\"version\":2"),
        original.replace("\"ordinal\":0", "\"ordinal\":-1"),
        original.replace("\"name\":\"id\"", "\"name\":\"id\",\"name\":\"id\""),
        "[]".to_string(),
    ] {
        std::fs::write(&f.webauthn_mapping, invalid).unwrap();
        for verb in ["stage-webauthn", "activate-identities"] {
            failure(
                invoke(&f, verb, "secret-sentinel"),
                "webauthn mapping is invalid or unavailable",
            );
        }
    }
    let mut value: serde_json::Value = serde_json::from_str(&original).unwrap();
    value["columns"]["id"] = json!(["id", 0, false]);
    std::fs::write(&f.webauthn_mapping, serde_json::to_vec(&value).unwrap()).unwrap();
    failure(
        invoke(&f, "stage-webauthn", "secret-sentinel"),
        "webauthn mapping is invalid or unavailable",
    );
    std::fs::write(
        &f.webauthn_mapping,
        original.replace("\"ordinal\":0", "\"ordinal\":999"),
    )
    .unwrap();
    failure(
        invoke(&f, "stage-webauthn", "secret-sentinel"),
        "MappingMismatch",
    );
    std::fs::write(&f.webauthn_mapping, original).unwrap();
    failure(
        invoke(&f, "stage-webauthn", "secret-sentinel"),
        "InvalidConfiguration",
    );
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL via test-identity-import.ps1 -Contract projection-cli"]
async fn identity_projection_cli_postgres_contract() {
    let url = std::env::var("MAILTRON_TEST_MIGRATOR_URL").expect("isolated DB required");
    let f = files();
    // A command never installs its own schema implicitly.
    failure(
        invoke(&f, "stage-identities", &url),
        "StorageContractMismatch",
    );
    failure(
        invoke(&f, "stage-webauthn", &url),
        "StorageContractMismatch",
    );
    mailtron::migration::run(&url)
        .await
        .expect("migrate isolated DB");
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated URL"))
        .options([("statement_timeout", "5000")])
        .disable_statement_logging();
    let mut db = tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("connection deadline")
        .unwrap_or_else(|_| panic!("isolated DB unavailable"));
    let before = [
        &f.copy,
        &f.descriptor,
        &f.mapping,
        &f.request,
        &f.webauthn_mapping,
    ]
    .map(|p| std::fs::read(p).unwrap());
    failure(invoke(&f, "stage-identities", &url), "CaptureNotFound");
    failure(invoke(&f, "stage-webauthn", &url), "CaptureNotFound");
    assert!(invoke(&f, "capture-identities", &url).status.success());
    failure(invoke(&f, "stage-webauthn", &url), "InvalidInput");
    failure(invoke(&f, "activate-identities", &url), "InvalidInput");
    for (verb, result) in [
        ("stage-identities", "identity generation staged:"),
        ("stage-identities", "identity generation already staged:"),
    ] {
        let out = invoke(&f, verb, &url);
        assert!(out.status.success());
        assert!(text(&out).contains(result));
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_passdb_main")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(n, 0);
    assert!(
        !invoke(&f, "activate-identities", &url).status.success(),
        "CLI activated without required credential staging"
    );
    for (verb, result) in [
        ("stage-webauthn", "webauthn projection staged:"),
        ("stage-webauthn", "webauthn projection already staged:"),
    ] {
        let out = invoke(&f, verb, &url);
        assert!(out.status.success());
        assert!(text(&out).contains(result));
    }
    let out = invoke(&f, "activate-identities", &url);
    assert!(out.status.success());
    assert!(text(&out).contains("revision=2"));
    sqlx::query("UPDATE mailtron.identity_users SET password='edited-hash',disabled=true,revision=7 WHERE address='a@example.invalid'")
        .execute(&mut db).await.unwrap();
    sqlx::query("UPDATE mailtron.identity_webauthn SET session_password=NULL,sign_count=42,revision=7 WHERE id=11").execute(&mut db).await.unwrap();
    for verb in ["stage-identities", "stage-webauthn", "activate-identities"] {
        let out = invoke(&f, verb, &url);
        assert!(out.status.success());
        assert!(text(&out).contains("already active"));
        assert!(!text(&out).contains("edited-hash"));
    }
    let preserved:bool=sqlx::query_scalar("SELECT password='edited-hash' AND disabled AND revision=7 FROM mailtron.identity_users WHERE address='a@example.invalid'")
        .fetch_one(&mut db).await.unwrap();
    assert!(preserved);
    let preserved:bool=sqlx::query_scalar("SELECT session_password IS NULL AND sign_count=42 AND revision=7 FROM mailtron.identity_webauthn WHERE id=11")
        .fetch_one(&mut db).await.unwrap();
    assert!(preserved);
    for (path, bytes) in [
        &f.copy,
        &f.descriptor,
        &f.mapping,
        &f.request,
        &f.webauthn_mapping,
    ]
    .iter()
    .zip(before)
    {
        assert!(
            std::fs::read(path).unwrap() == bytes,
            "CLI changed an input artifact"
        );
    }
    let request = std::fs::read_to_string(&f.request).unwrap();
    std::fs::write(
        &f.request,
        request.replace("\"expected_revision\":1", "\"expected_revision\":2"),
    )
    .unwrap();
    failure(invoke(&f, "activate-identities", &url), "ReplayConflict");
}
