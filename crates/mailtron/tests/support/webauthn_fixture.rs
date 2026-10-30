use mailtron_legacy::{
    descriptor::{ExpectedDescriptor, TableDescriptor},
    identity_projection::ColumnRef,
    snapshot::{ColumnSnapshot, DatabaseSnapshot, SchemaDefinition, SnapshotLimits, read_snapshot},
    webauthn_projection::{WebauthnColumns, WebauthnMappingV1},
};

pub const PASSWORD: &str = "Mailtron-session-login-42";
pub const HASH: &str = "$6$MailtronSess$fRxKt1Jozh25Lzw9pVi9xesfQiKFP3756xGwMMziA6uFTM3di4yVT4q2dsuQg5ZvlAvhpEvqRPYmeSG2LFBer.";
const SQL: &str = "CREATE TABLE webauthn(id INTEGER,box_address TEXT,credentialId TEXT,publicKey TEXT,signCount INTEGER,sessionPassword TEXT,sessionPasswordExpires TEXT,aaguid TEXT,created TEXT,updated TEXT,lastUsed TEXT)";
const FIELDS: &[(&str, &str)] = &[
    ("id", "INTEGER"),
    ("box_address", "TEXT"),
    ("credentialId", "TEXT"),
    ("publicKey", "TEXT"),
    ("signCount", "INTEGER"),
    ("sessionPassword", "TEXT"),
    ("sessionPasswordExpires", "TEXT"),
    ("aaguid", "TEXT"),
    ("created", "TEXT"),
    ("updated", "TEXT"),
    ("lastUsed", "TEXT"),
];

pub fn expected() -> ExpectedDescriptor {
    let mut descriptor = super::fixture::expected();
    descriptor.profile = "synthetic-identities-with-webauthn-v1".into();
    descriptor.schema.push(SchemaDefinition {
        kind: "table".into(),
        name: "webauthn".into(),
        table_name: "webauthn".into(),
        sql: Some(SQL.into()),
    });
    descriptor.tables.push(TableDescriptor {
        name: "webauthn".into(),
        without_rowid: false,
        strict: false,
        columns: FIELDS
            .iter()
            .map(|(name, kind)| ColumnSnapshot {
                name: (*name).into(),
                declared_type: (*kind).into(),
                not_null: false,
                default_sql: None,
                primary_key_position: 0,
            })
            .collect(),
    });
    descriptor
}

pub fn candidate() -> DatabaseSnapshot {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("webauthn.sqlite");
    let mut snapshot = super::fixture::candidate();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(SQL).unwrap();
    // Includes optional/orphan boxes, signed counters, NULLs, empty strings and
    // noncanonical timestamp text. No lifecycle callbacks or source mutations.
    for (id, address) in [
        (11, Some("a@example.invalid")),
        (12, Some("z@example.invalid")),
        (13, Some("m@example.invalid")),
        (14, Some("o@missing.invalid")),
        (15, None),
        (16, Some("absent@example.invalid")),
    ] {
        db.execute("INSERT INTO webauthn VALUES(?1,?2,?3,'synthetic-public-key',-2,?4,'2099-01-01 00:00:00',NULL,'0000-00-00','','unchanged')",
            rusqlite::params![id, address, format!("credential-{id}"), HASH]).unwrap();
    }
    drop(db);
    let additional = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    snapshot.tables.extend(additional.tables);
    snapshot.schema.extend(additional.schema);
    snapshot.tables.reverse();
    for table in &mut snapshot.tables {
        table.rows.reverse();
    }
    snapshot
}

pub fn mapping(descriptor: &ExpectedDescriptor) -> WebauthnMappingV1<'_> {
    let col = |ordinal: usize, null_allowed| ColumnRef {
        name: FIELDS[ordinal].0,
        ordinal,
        null_allowed,
    };
    WebauthnMappingV1 {
        descriptor,
        table: "webauthn",
        columns: WebauthnColumns {
            id: col(0, false),
            box_address: col(1, true),
            credential_id: col(2, false),
            public_key: col(3, false),
            sign_count: col(4, false),
            session_password: col(5, true),
            session_password_expires_legacy: col(6, true),
            aaguid: col(7, true),
            created_legacy: col(8, false),
            updated_legacy: col(9, true),
            last_used_legacy: col(10, true),
        },
    }
}
