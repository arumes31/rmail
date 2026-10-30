#[path = "support/projection_fixture.rs"]
#[allow(dead_code)] // Shared fixture also serves PostgreSQL and Dovecot tests.
mod fixture;
#[path = "support/webauthn_fixture.rs"]
#[allow(dead_code)] // This CLI suite needs only its independent schema and hash.
mod web_fixture;

use mailtron_legacy::{
    capture::{CaptureLimits, prepare_capture},
    descriptor::{DescriptorLimits, validate_descriptor},
    snapshot::{SnapshotLimits, read_snapshot},
};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    process::{Command, Output},
};

struct Files {
    _dir: tempfile::TempDir,
    copy: PathBuf,
    descriptor: PathBuf,
    identities: PathBuf,
    credentials: PathBuf,
    request: PathBuf,
}

fn credential_mapping() -> Value {
    let fields = [
        ("id", "id", false),
        ("box_address", "box_address", true),
        ("credential_id", "credentialId", false),
        ("public_key", "publicKey", false),
        ("sign_count", "signCount", false),
        ("session_password", "sessionPassword", true),
        (
            "session_password_expires_legacy",
            "sessionPasswordExpires",
            true,
        ),
        ("aaguid", "aaguid", true),
        ("created_legacy", "created", false),
        ("updated_legacy", "updated", true),
        ("last_used_legacy", "lastUsed", true),
    ];
    let columns = fields
        .iter()
        .enumerate()
        .map(|(ordinal, (field, name, null_allowed))| {
            (
                (*field).to_string(),
                json!({"name":name,"ordinal":ordinal,"null_allowed":null_allowed}),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    json!({"version":1,"table":"webauthn","columns":columns})
}

fn files() -> Files {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.db");
    fixture::write_candidate(&copy);
    let db = rusqlite::Connection::open(&copy).unwrap();
    db.execute_batch("CREATE TABLE webauthn(id INTEGER,box_address TEXT,credentialId TEXT,publicKey TEXT,signCount INTEGER,sessionPassword TEXT,sessionPasswordExpires TEXT,aaguid TEXT,created TEXT,updated TEXT,lastUsed TEXT)").unwrap();
    db.execute("INSERT INTO webauthn VALUES(1,'a@example.invalid','synthetic-id','synthetic-key',0,?1,'2099-01-01 00:00:00',NULL,'0000-00-00',NULL,NULL)", [web_fixture::HASH]).unwrap();
    drop(db);
    let expected = web_fixture::expected();
    let snapshot = read_snapshot(&copy, SnapshotLimits::default()).unwrap();
    let validated = validate_descriptor(&snapshot, &expected, DescriptorLimits::default()).unwrap();
    let capture = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    let descriptor = dir.path().join("approved.bin");
    std::fs::write(&descriptor, capture.descriptor_bytes()).unwrap();
    let columns = |table: &str| {
        expected
            .tables
            .iter()
            .find(|t| t.name == table)
            .unwrap()
            .columns
            .iter()
            .enumerate()
            .map(|(ordinal, col)| {
                let required = if table == "domains" {
                    col.name == "name"
                } else {
                    ["address", "username", "password", "home", "uid"].contains(&col.name.as_str())
                };
                (
                    col.name.clone(),
                    json!({"name":col.name,"ordinal":ordinal,"null_allowed":!required}),
                )
            })
            .collect::<serde_json::Map<_, _>>()
    };
    let approved = fixture::mapping(&expected);
    let mut raw = approved
        .raw_only
        .iter()
        .map(|r| json!({"name":r.name,"reason":r.reason}))
        .collect::<Vec<_>>();
    raw.push(json!({"name":"webauthn","reason":"separate explicit credential projection"}));
    let identities = dir.path().join("identities.json");
    std::fs::write(&identities, serde_json::to_vec(&json!({"version":1,"domain_table":"domains","user_table":"users","domains":columns("domains"),"users":columns("users"),"raw_only":raw})).unwrap()).unwrap();
    let credentials = dir.path().join("credentials.json");
    std::fs::write(
        &credentials,
        serde_json::to_vec(&credential_mapping()).unwrap(),
    )
    .unwrap();
    let request = dir.path().join("request.json");
    std::fs::write(&request, br#"{"version":2,"expected_revision":1,"min_uid":8,"max_uid":1004,"min_gid":8,"max_gid":1004,"home_root":"/data/domains","allow_empty":false}"#).unwrap();
    Files {
        _dir: dir,
        copy,
        descriptor,
        identities,
        credentials,
        request,
    }
}

fn invoke(f: &Files, activate: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mailtron"));
    command
        .env_remove("DATABASE_URL")
        .env("MIGRATION_DATABASE_URL", "secret-sentinel")
        .arg(if activate {
            "activate-identities"
        } else {
            "stage-webauthn"
        })
        .arg(&f.copy)
        .arg(&f.descriptor)
        .arg(if activate {
            &f.identities
        } else {
            &f.credentials
        })
        .arg("credential-cli-fixture");
    if activate {
        command.arg(&f.request).arg(&f.credentials);
    }
    command.output().unwrap()
}

fn failure(output: Output, expected: &str) {
    assert!(!output.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.contains(expected),
        "missing expected redacted error class"
    );
    assert!(!text.contains("secret-sentinel"));
    assert!(!text.contains(web_fixture::HASH));
}

#[test]
fn credential_json_requires_complete_named_objects_at_every_level() {
    let f = files();
    let original = serde_json::to_string(&credential_mapping()).unwrap();
    let mut missing = credential_mapping();
    missing["columns"]
        .as_object_mut()
        .unwrap()
        .remove("public_key");
    let mut column_array = credential_mapping();
    column_array["columns"]["id"] = json!(["id", 0, false]);
    let mut columns_array = credential_mapping();
    columns_array["columns"] = json!([]);
    for invalid in [
        original.replacen('{', "{\"version\":1,", 1),
        original.replacen('{', "{\"secret-sentinel\":true,", 1),
        original.replace("\"version\":1", "\"version\":2"),
        original.replace("\"ordinal\":0", "\"ordinal\":-1"),
        original.replace(
            "\"name\":\"id\"",
            "\"name\":\"id\",\"name\":\"secret-sentinel\"",
        ),
        original.replace("\"null_allowed\":false", "\"null_allowed\":\"false\""),
        serde_json::to_string(&missing).unwrap(),
        serde_json::to_string(&column_array).unwrap(),
        serde_json::to_string(&columns_array).unwrap(),
        "[1,\"webauthn\",{}]".into(),
        "secret-sentinel".into(),
    ] {
        std::fs::write(&f.credentials, invalid).unwrap();
        for activate in [false, true] {
            failure(
                invoke(&f, activate),
                "webauthn mapping is invalid or unavailable",
            );
        }
    }
}

#[test]
fn credential_mapping_file_limits_and_type_precede_source_read() {
    let mut f = files();
    std::fs::remove_file(&f.copy).unwrap();
    std::fs::File::create(&f.credentials)
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    for activate in [false, true] {
        failure(
            invoke(&f, activate),
            "webauthn mapping is invalid or unavailable",
        );
    }
    f.credentials = f._dir.path().to_path_buf();
    for activate in [false, true] {
        failure(
            invoke(&f, activate),
            "webauthn mapping is invalid or unavailable",
        );
    }
}

#[test]
fn credential_mapping_and_values_are_checked_before_database_configuration() {
    let f = files();
    let mut mapping = credential_mapping();
    mapping["columns"]["id"]["ordinal"] = json!(999);
    std::fs::write(&f.credentials, serde_json::to_vec(&mapping).unwrap()).unwrap();
    for activate in [false, true] {
        failure(invoke(&f, activate), "MappingMismatch");
    }
    std::fs::write(
        &f.credentials,
        serde_json::to_vec(&credential_mapping()).unwrap(),
    )
    .unwrap();
    for activate in [false, true] {
        failure(invoke(&f, activate), "InvalidConfiguration");
    }
    let db = rusqlite::Connection::open(&f.copy).unwrap();
    db.execute("UPDATE webauthn SET sessionPassword=x'736563726574'", [])
        .unwrap();
    drop(db);
    for activate in [false, true] {
        failure(invoke(&f, activate), "UnsupportedValue");
    }
}

#[test]
fn activation_requires_version_two_request_and_explicit_policy() {
    let f = files();
    let original = std::fs::read_to_string(&f.request).unwrap();
    for invalid in [
        original.replace("\"version\":2", "\"version\":1"),
        original.replace("\"version\":2", "\"version\":3"),
        original.replacen('{', "{\"version\":2,", 1),
        original.replace("\"expected_revision\":1", "\"expected_revision\":0"),
        "[2,1,8,1004,8,1004,\"/data/domains\",false]".into(),
    ] {
        std::fs::write(&f.request, invalid).unwrap();
        failure(
            invoke(&f, true),
            "identity activation request is invalid or unavailable",
        );
    }
    std::fs::write(&f.request, original.replace("/data/domains", "/other")).unwrap();
    failure(invoke(&f, true), "ActivationRejected");
}
