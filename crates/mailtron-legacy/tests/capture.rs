use mailtron_legacy::capture::{
    CaptureError, CaptureLimits, decode_descriptor, decode_row, prepare_capture,
};
use mailtron_legacy::descriptor::{
    DescriptorLimits, ExpectedDescriptor, TableDescriptor, validate_descriptor,
};
use mailtron_legacy::snapshot::{
    ColumnSnapshot, DatabaseSnapshot, RowSnapshot, SchemaDefinition, SqliteValue, TableSnapshot,
};
use mailtron_legacy::snapshot::{SnapshotLimits, read_snapshot};
use rusqlite::Connection;
use tempfile::tempdir;

#[test]
fn canonical_rows_keep_their_original_snapshot_position() {
    let mut source = candidate();
    for table in &mut source.tables {
        table.rows.reverse();
    }
    let descriptor = expected();
    let validated = validate_descriptor(&source, &descriptor, DescriptorLimits::default()).unwrap();
    let capture = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    for table in capture.tables() {
        let original = source
            .tables
            .iter()
            .find(|t| t.name == table.name())
            .unwrap();
        for row in table.rows() {
            let decoded = decode_row(row.payload(), CaptureLimits::default()).unwrap();
            let source_row = &original.rows[row.source_row_index()];
            assert_eq!(decoded.rowid, source_row.rowid);
            assert!(
                decoded.values == source_row.values,
                "canonical provenance mismatch"
            );
        }
    }
}

fn column(primary_key_position: i64) -> ColumnSnapshot {
    ColumnSnapshot {
        name: "value".into(),
        declared_type: "BLOB".into(),
        not_null: primary_key_position != 0,
        default_sql: None,
        primary_key_position,
    }
}

fn schema(name: &str, sql: &str) -> SchemaDefinition {
    SchemaDefinition {
        kind: "table".into(),
        name: name.into(),
        table_name: name.into(),
        sql: Some(sql.into()),
    }
}

// Explicit approved synthetic manifest, never populated from the candidate.
fn expected() -> ExpectedDescriptor {
    ExpectedDescriptor {
        descriptor_version: 1,
        profile: "synthetic-capture-v1".into(),
        provenance: "independent test manifest".into(),
        snapshot_format_version: 1,
        user_version: 17,
        application_id: 123,
        schema: vec![
            schema("a", "CREATE TABLE a(value BLOB)"),
            schema("b", "CREATE TABLE b(value BLOB PRIMARY KEY) WITHOUT ROWID"),
        ],
        tables: vec![
            TableDescriptor {
                name: "a".into(),
                without_rowid: false,
                strict: false,
                columns: vec![column(0)],
            },
            TableDescriptor {
                name: "b".into(),
                without_rowid: true,
                strict: false,
                columns: vec![column(1)],
            },
        ],
    }
}

fn candidate() -> DatabaseSnapshot {
    let values = vec![
        SqliteValue::Null,
        SqliteValue::Integer(i64::MIN),
        SqliteValue::Integer(i64::MAX),
        SqliteValue::RealBits(0x8000_0000_0000_0000),
        SqliteValue::RealBits(0x7ff8_0000_0000_0001),
        SqliteValue::Text(vec![0xff, 0, b'a']),
        SqliteValue::Blob(vec![0xff, 0, b'a']),
        SqliteValue::Text(vec![]),
        SqliteValue::Blob(vec![]),
    ];
    DatabaseSnapshot {
        format_version: 1,
        user_version: 17,
        application_id: 123,
        schema: vec![
            schema("b", "CREATE TABLE b(value BLOB PRIMARY KEY) WITHOUT ROWID"),
            schema("a", "CREATE TABLE a(value BLOB)"),
        ],
        tables: vec![
            TableSnapshot {
                name: "a".into(),
                without_rowid: false,
                strict: false,
                columns: vec![column(0)],
                rows: values
                    .into_iter()
                    .enumerate()
                    .map(|(index, value)| RowSnapshot {
                        rowid: Some(index as i64 - 9),
                        values: vec![value],
                    })
                    .collect(),
            },
            TableSnapshot {
                name: "b".into(),
                without_rowid: true,
                strict: false,
                columns: vec![column(1)],
                // General typed-codec multiplicity contract, not a claim that
                // SQLite accepts duplicate primary keys in WITHOUT ROWID.
                rows: [vec![2], vec![1], vec![1]]
                    .into_iter()
                    .map(|value| RowSnapshot {
                        rowid: None,
                        values: vec![SqliteValue::Blob(value)],
                    })
                    .collect(),
            },
        ],
    }
}

#[test]
fn typed_values_descriptor_and_duplicate_multiplicity_roundtrip() {
    let source = candidate();
    let manifest = expected();
    let validated = validate_descriptor(&source, &manifest, DescriptorLimits::default()).unwrap();
    let capture = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    let decoded = decode_descriptor(capture.descriptor_bytes(), CaptureLimits::default()).unwrap();
    assert_eq!(decoded.profile, "synthetic-capture-v1");
    assert_eq!(decoded.provenance, "independent test manifest");
    assert!(validate_descriptor(&source, &decoded, DescriptorLimits::default()).is_ok());
    assert_eq!(capture.tables()[0].name(), "a");
    assert_eq!(capture.tables()[1].rows().len(), 3);
    for (encoded, original) in capture.tables()[0]
        .rows()
        .iter()
        .zip(&source.tables[0].rows)
    {
        let decoded = decode_row(encoded.payload(), CaptureLimits::default()).unwrap();
        assert_eq!(decoded.rowid, original.rowid);
        assert!(decoded.values == original.values);
    }
    let duplicate_rows = capture.tables()[1].rows();
    assert!(duplicate_rows[0].payload() == duplicate_rows[1].payload());
    assert!(duplicate_rows[1].payload() != duplicate_rows[2].payload());
}

#[test]
fn permutations_are_canonical_but_data_metadata_and_rowids_remain_distinct() {
    let source = candidate();
    let manifest = expected();
    let validated = validate_descriptor(&source, &manifest, DescriptorLimits::default()).unwrap();
    let first = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    let mut reordered = candidate();
    reordered.schema.reverse();
    reordered.tables.reverse();
    for table in &mut reordered.tables {
        table.rows.reverse();
    }
    let validated =
        validate_descriptor(&reordered, &manifest, DescriptorLimits::default()).unwrap();
    let second = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    assert!(first.descriptor_bytes() == second.descriptor_bytes());
    assert!(first.fingerprint() == second.fingerprint());
    for (left, right) in first.tables().iter().zip(second.tables()) {
        assert_eq!(left.name(), right.name());
        for (left, right) in left.rows().iter().zip(right.rows()) {
            assert!(left.payload() == right.payload());
        }
    }
    for change in 0..4 {
        let mut changed = candidate();
        let mut metadata = expected();
        match change {
            0 => changed.tables[0].rows[0].rowid = Some(i64::MIN),
            1 => changed.tables[0].rows[0].values[0] = SqliteValue::Text(vec![]),
            2 => metadata.profile.push('x'),
            _ => metadata.provenance.push('x'),
        }
        let checked =
            validate_descriptor(&changed, &metadata, DescriptorLimits::default()).unwrap();
        let changed = prepare_capture(&checked, CaptureLimits::default()).unwrap();
        assert!(first.fingerprint() != changed.fingerprint());
    }
}

#[test]
fn row_wire_vector_is_versioned_framed_and_typed() {
    let source = candidate();
    let manifest = expected();
    let validated = validate_descriptor(&source, &manifest, DescriptorLimits::default()).unwrap();
    let capture = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    let mut wire = b"MTROW\0\0\0".to_vec();
    wire.extend_from_slice(&1u32.to_be_bytes());
    wire.push(1);
    wire.extend_from_slice(&(-9i64).to_be_bytes());
    wire.extend_from_slice(&1u64.to_be_bytes());
    wire.push(0);
    assert!(capture.tables()[0].rows()[0].payload() == wire);
}

#[test]
fn duplicate_ordinary_rowids_are_rejected_without_deduplication() {
    let mut source = candidate();
    source.tables[0].rows[1].rowid = source.tables[0].rows[0].rowid;
    let manifest = expected();
    let validated = validate_descriptor(&source, &manifest, DescriptorLimits::default()).unwrap();
    assert!(matches!(
        prepare_capture(&validated, CaptureLimits::default()),
        Err(CaptureError::InvalidSnapshot)
    ));
}

#[test]
fn byte_row_table_and_value_limits_fail_closed() {
    let source = candidate();
    let manifest = expected();
    let validated = validate_descriptor(&source, &manifest, DescriptorLimits::default()).unwrap();
    for limits in [
        CaptureLimits {
            max_bytes: 1,
            ..CaptureLimits::default()
        },
        CaptureLimits {
            max_value_bytes: 2,
            ..CaptureLimits::default()
        },
        CaptureLimits {
            max_rows: 11,
            ..CaptureLimits::default()
        },
        CaptureLimits {
            max_tables: 1,
            ..CaptureLimits::default()
        },
        CaptureLimits {
            max_total_columns: 1,
            ..CaptureLimits::default()
        },
    ] {
        assert!(matches!(
            prepare_capture(&validated, limits),
            Err(CaptureError::LimitExceeded)
        ));
    }
}

#[test]
fn decoders_reject_truncation_trailing_bytes_bad_tags_versions_and_huge_counts() {
    let source = candidate();
    let manifest = expected();
    let validated = validate_descriptor(&source, &manifest, DescriptorLimits::default()).unwrap();
    let capture = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    let row = capture.tables()[0].rows()[0].payload();
    for length in 0..row.len() {
        assert!(decode_row(&row[..length], CaptureLimits::default()).is_err());
    }
    for length in 0..capture.descriptor_bytes().len() {
        assert!(
            decode_descriptor(
                &capture.descriptor_bytes()[..length],
                CaptureLimits::default()
            )
            .is_err()
        );
    }
    let mut trailing = row.to_vec();
    trailing.push(0);
    assert!(decode_row(&trailing, CaptureLimits::default()).is_err());
    let mut trailing = capture.descriptor_bytes().to_vec();
    trailing.push(0);
    assert!(decode_descriptor(&trailing, CaptureLimits::default()).is_err());
    let mut bad_tag = row.to_vec();
    *bad_tag.last_mut().unwrap() = 255;
    assert!(decode_row(&bad_tag, CaptureLimits::default()).is_err());
    let mut version = row.to_vec();
    version[11] = 2;
    assert!(matches!(
        decode_row(&version, CaptureLimits::default()),
        Err(CaptureError::UnsupportedVersion)
    ));
    let mut huge = row.to_vec();
    huge[21..29].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(decode_row(&huge, CaptureLimits::default()).is_err());
}

#[test]
fn descriptor_gate_prevents_invalid_row_shapes_reaching_capture() {
    let manifest = expected();
    for change in 0..4 {
        let mut source = candidate();
        match change {
            0 => source.tables[0].rows[0].rowid = None,
            1 => source.tables[1].rows[0].rowid = Some(1),
            2 => source.tables[0].rows[0].values.clear(),
            _ => source.tables[0].rows[0].values.push(SqliteValue::Null),
        }
        assert!(validate_descriptor(&source, &manifest, DescriptorLimits::default()).is_err());
    }
}

#[test]
fn row_decoder_checks_limits_before_reserving_cells_or_payload() {
    let source = candidate();
    let manifest = expected();
    let validated = validate_descriptor(&source, &manifest, DescriptorLimits::default()).unwrap();
    let capture = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    let bytes = capture.tables()[0].rows()[5].payload();
    assert!(
        decode_row(
            bytes,
            CaptureLimits {
                max_columns_per_table: 1,
                max_value_bytes: 3,
                ..CaptureLimits::default()
            }
        )
        .is_ok()
    );
    for limits in [
        CaptureLimits {
            max_columns_per_table: 0,
            ..CaptureLimits::default()
        },
        CaptureLimits {
            max_value_bytes: 2,
            ..CaptureLimits::default()
        },
        CaptureLimits {
            max_bytes: bytes.len() - 1,
            ..CaptureLimits::default()
        },
    ] {
        assert!(matches!(
            decode_row(bytes, limits),
            Err(CaptureError::LimitExceeded)
        ));
    }
    let mut oversized = bytes.to_vec();
    oversized[30..38].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(decode_row(&oversized, CaptureLimits::default()).is_err());
}

// Walk only the specified descriptor framing to mutate otherwise valid wire
// records. This is not a second encoder used as a roundtrip oracle.
fn skip_string(bytes: &[u8], offset: usize) -> usize {
    let count = u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap()) as usize;
    offset + 8 + count
}

fn first_schema_records(bytes: &[u8]) -> (usize, usize, usize, usize) {
    let offset = skip_string(bytes, 16); // descriptor version follows codec version
    let offset = skip_string(bytes, offset); // provenance
    let count_offset = offset + 4 + 8 + 8; // snapshot format, user/app versions
    let first = count_offset + 8;
    let next = |mut offset| {
        for _ in 0..3 {
            offset = skip_string(bytes, offset);
        }
        let tag = bytes[offset];
        offset += 1;
        if tag == 1 {
            offset = skip_string(bytes, offset);
        }
        offset
    };
    let second = next(first);
    (count_offset, first, second, next(second))
}

#[test]
fn descriptor_decoder_rejects_noncanonical_and_duplicate_identities() {
    let source = candidate();
    let manifest = expected();
    let validated = validate_descriptor(&source, &manifest, DescriptorLimits::default()).unwrap();
    let capture = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    let bytes = capture.descriptor_bytes();
    let (count_offset, first, second, end) = first_schema_records(bytes);
    let mut reordered = bytes[..first].to_vec();
    reordered.extend_from_slice(&bytes[second..end]);
    reordered.extend_from_slice(&bytes[first..second]);
    reordered.extend_from_slice(&bytes[end..]);
    assert!(matches!(
        decode_descriptor(&reordered, CaptureLimits::default()),
        Err(CaptureError::InvalidEncoding)
    ));
    let mut duplicate = bytes[..second].to_vec();
    duplicate.extend_from_slice(&bytes[first..second]);
    duplicate.extend_from_slice(&bytes[end..]);
    assert!(matches!(
        decode_descriptor(&duplicate, CaptureLimits::default()),
        Err(CaptureError::InvalidEncoding)
    ));
    let mut oversized = bytes.to_vec();
    oversized[count_offset..count_offset + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(matches!(
        decode_descriptor(&oversized, CaptureLimits::default()),
        Err(CaptureError::LimitExceeded)
    ));
}

#[test]
fn real_sqlite_reader_gate_capture_and_decode_preserve_actual_values() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("capture-source.db");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE cells(a,b,c,d);
        INSERT INTO cells(rowid,a,b,c,d) VALUES
        (-9,NULL,1.125,CAST(x'ff0061' AS TEXT),x'');",
        )
        .unwrap();
    drop(connection);
    let source = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    let manifest = ExpectedDescriptor {
        descriptor_version: 1,
        profile: "synthetic-reader-capture-v1".into(),
        provenance: "independent cells fixture manifest".into(),
        snapshot_format_version: 1,
        user_version: 0,
        application_id: 0,
        schema: vec![schema("cells", "CREATE TABLE cells(a,b,c,d)")],
        tables: vec![TableDescriptor {
            name: "cells".into(),
            without_rowid: false,
            strict: false,
            columns: ["a", "b", "c", "d"]
                .into_iter()
                .map(|name| ColumnSnapshot {
                    name: name.into(),
                    declared_type: String::new(),
                    not_null: false,
                    default_sql: None,
                    primary_key_position: 0,
                })
                .collect(),
        }],
    };
    let checked = validate_descriptor(&source, &manifest, DescriptorLimits::default()).unwrap();
    let capture = prepare_capture(&checked, CaptureLimits::default()).unwrap();
    let restored = decode_row(
        capture.tables()[0].rows()[0].payload(),
        CaptureLimits::default(),
    )
    .unwrap();
    assert_eq!(restored.rowid, Some(-9));
    assert!(
        restored.values
            == vec![
                SqliteValue::Null,
                SqliteValue::RealBits(1.125f64.to_bits()),
                SqliteValue::Text(vec![0xff, 0, b'a']),
                SqliteValue::Blob(vec![])
            ]
    );
    let restored_manifest =
        decode_descriptor(capture.descriptor_bytes(), CaptureLimits::default()).unwrap();
    assert!(validate_descriptor(&source, &restored_manifest, DescriptorLimits::default()).is_ok());
}

#[test]
fn accepted_signed_metadata_remains_opaque_in_codec_roundtrip() {
    let mut source = candidate();
    let mut manifest = expected();
    source.tables[0].columns[0].primary_key_position = -1;
    manifest.tables[0].columns[0].primary_key_position = -1;
    let checked = validate_descriptor(&source, &manifest, DescriptorLimits::default()).unwrap();
    let capture = prepare_capture(&checked, CaptureLimits::default()).unwrap();
    let decoded = decode_descriptor(capture.descriptor_bytes(), CaptureLimits::default()).unwrap();
    assert_eq!(decoded.tables[0].columns[0].primary_key_position, -1);
    // Synthetic metadata roundtrip, not a claim that SQLite produces this PK.
    assert!(validate_descriptor(&source, &decoded, DescriptorLimits::default()).is_ok());
}
