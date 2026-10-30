//! Borrowed WebAuthn fields from an independently described SQLite snapshot.
//! Preserves raw time strings; does not authenticate, normalize or activate them.

use crate::{
    descriptor::{ExpectedDescriptor, ValidatedSnapshot},
    identity_projection::{ColumnRef, ProjectionError},
};

pub struct WebauthnColumns<'a> {
    pub id: ColumnRef<'a>,
    pub box_address: ColumnRef<'a>,
    pub credential_id: ColumnRef<'a>,
    pub public_key: ColumnRef<'a>,
    pub sign_count: ColumnRef<'a>,
    pub session_password: ColumnRef<'a>,
    pub session_password_expires_legacy: ColumnRef<'a>,
    pub aaguid: ColumnRef<'a>,
    pub created_legacy: ColumnRef<'a>,
    pub updated_legacy: ColumnRef<'a>,
    pub last_used_legacy: ColumnRef<'a>,
}

pub struct WebauthnMappingV1<'a> {
    pub descriptor: &'a ExpectedDescriptor,
    pub table: &'a str,
    pub columns: WebauthnColumns<'a>,
}

/// Sensitive credential fields deliberately omit Debug and serialization.
/// ```compile_fail
/// use mailtron_legacy::webauthn_projection::ProjectedWebauthn;
/// fn dump(row: &ProjectedWebauthn<'_>) { println!("{row:?}"); }
/// ```
pub struct ProjectedWebauthn<'a> {
    pub source_row_index: usize,
    pub id: i64,
    pub box_address: Option<&'a str>,
    pub credential_id: &'a str,
    pub public_key: &'a str,
    pub sign_count: i64,
    pub session_password: Option<&'a str>,
    pub session_password_expires_legacy: Option<&'a str>,
    pub aaguid: Option<&'a str>,
    pub created_legacy: &'a str,
    pub updated_legacy: Option<&'a str>,
    pub last_used_legacy: Option<&'a str>,
}

/// Immutable credential projection tied to the validated input and mapping.
/// ```compile_fail
/// use mailtron_legacy::webauthn_projection::PreparedWebauthnProjection;
/// fn dump(value: &PreparedWebauthnProjection<'_>) { println!("{value:?}"); }
/// ```
/// ```compile_fail
/// use mailtron_legacy::webauthn_projection::PreparedWebauthnProjection;
/// fn export(value: &PreparedWebauthnProjection<'_>) { let _ = serde_json::to_string(value); }
/// ```
/// ```compile_fail
/// use mailtron_legacy::webauthn_projection::PreparedWebauthnProjection;
/// fn change(value: &mut PreparedWebauthnProjection<'_>) { value.rows()[0].sign_count = 0; }
/// ```
pub struct PreparedWebauthnProjection<'a> {
    validated: &'a ValidatedSnapshot<'a>,
    mapping: &'a WebauthnMappingV1<'a>,
    rows: Vec<ProjectedWebauthn<'a>>,
}

impl<'a> PreparedWebauthnProjection<'a> {
    pub fn validated(&self) -> &'a ValidatedSnapshot<'a> {
        self.validated
    }
    pub fn mapping(&self) -> &'a WebauthnMappingV1<'a> {
        self.mapping
    }
    pub fn rows(&self) -> &[ProjectedWebauthn<'a>] {
        &self.rows
    }
}

/// Text budgets count inspected bytes, although values remain borrowed. Working
/// bytes count output and duplicate-index capacities; caller input, stack,
/// allocator overhead, process RSS and wall-clock time are not included.
#[derive(Clone, Copy)]
pub struct WebauthnProjectionLimits {
    pub max_rows: usize,
    pub max_field_bytes: usize,
    pub max_total_text_bytes: usize,
    pub max_working_bytes: usize,
    pub max_mapping_metadata_bytes: usize,
}
impl Default for WebauthnProjectionLimits {
    fn default() -> Self {
        Self {
            max_rows: 100_000,
            max_field_bytes: 1024 * 1024,
            max_total_text_bytes: 64 * 1024 * 1024,
            max_working_bytes: 32 * 1024 * 1024,
            max_mapping_metadata_bytes: 64 * 1024,
        }
    }
}

pub fn prepare_webauthn_projection<'a>(
    validated: &'a ValidatedSnapshot<'a>,
    mapping: &'a WebauthnMappingV1<'a>,
    limits: WebauthnProjectionLimits,
) -> Result<PreparedWebauthnProjection<'a>, ProjectionError> {
    if !std::ptr::eq(validated.descriptor(), mapping.descriptor) {
        return Err(ProjectionError::MappingMismatch);
    }
    let c = &mapping.columns;
    let fields = [
        (c.id, true),
        (c.box_address, false),
        (c.credential_id, true),
        (c.public_key, true),
        (c.sign_count, true),
        (c.session_password, false),
        (c.session_password_expires_legacy, false),
        (c.aaguid, false),
        (c.created_legacy, true),
        (c.updated_legacy, false),
        (c.last_used_legacy, false),
    ];
    let mut metadata = Budget(limits.max_mapping_metadata_bytes);
    metadata.charge(mapping.table.len())?;
    for (column, _) in fields {
        metadata.charge(column.name.len())?;
    }
    let table = validated
        .snapshot()
        .tables
        .iter()
        .find(|table| table.name == mapping.table)
        .ok_or(ProjectionError::MappingMismatch)?;
    if table.columns.len() != fields.len() {
        return Err(ProjectionError::MappingMismatch);
    }
    // Fixed-size metadata check: every source column is named exactly once.
    for (index, (field, required)) in fields.iter().enumerate() {
        let column = table
            .columns
            .get(field.ordinal)
            .ok_or(ProjectionError::MappingMismatch)?;
        if column.name != field.name
            || (field.null_allowed && (*required || column.not_null))
            || fields[..index]
                .iter()
                .any(|(prior, _)| prior.ordinal == field.ordinal || prior.name == field.name)
        {
            return Err(ProjectionError::MappingMismatch);
        }
    }
    if table.rows.len() > limits.max_rows {
        return Err(ProjectionError::LimitExceeded);
    }
    let mut working = Budget(limits.max_working_bytes);
    let mut rows = working.vector::<ProjectedWebauthn<'_>>(table.rows.len())?;
    let mut index = working.vector::<usize>(table.rows.len())?;
    let mut values = Values {
        field_limit: limits.max_field_bytes,
        text: Budget(limits.max_total_text_bytes),
    };
    for (source_row_index, row) in table.rows.iter().enumerate() {
        rows.push(ProjectedWebauthn {
            source_row_index,
            id: values.integer(row, c.id)?,
            box_address: values.optional_text(row, c.box_address)?,
            credential_id: values.text(row, c.credential_id)?,
            public_key: values.text(row, c.public_key)?,
            sign_count: values.integer(row, c.sign_count)?,
            session_password: values.optional_text(row, c.session_password)?,
            session_password_expires_legacy: values
                .optional_text(row, c.session_password_expires_legacy)?,
            aaguid: values.optional_text(row, c.aaguid)?,
            created_legacy: values.text(row, c.created_legacy)?,
            updated_legacy: values.optional_text(row, c.updated_legacy)?,
            last_used_legacy: values.optional_text(row, c.last_used_legacy)?,
        });
    }
    index.extend(0..rows.len());
    index.sort_unstable_by_key(|i| rows[*i].id);
    if index.windows(2).any(|w| rows[w[0]].id == rows[w[1]].id) {
        return Err(ProjectionError::IdentityConflict);
    }
    index.sort_unstable_by(|a, b| rows[*a].credential_id.cmp(rows[*b].credential_id));
    if index
        .windows(2)
        .any(|w| rows[w[0]].credential_id == rows[w[1]].credential_id)
    {
        return Err(ProjectionError::IdentityConflict);
    }
    Ok(PreparedWebauthnProjection {
        validated,
        mapping,
        rows,
    })
}

struct Budget(usize);
impl Budget {
    fn charge(&mut self, bytes: usize) -> Result<(), ProjectionError> {
        self.0 = self
            .0
            .checked_sub(bytes)
            .ok_or(ProjectionError::LimitExceeded)?;
        Ok(())
    }
    fn vector<T>(&mut self, count: usize) -> Result<Vec<T>, ProjectionError> {
        let bytes = count
            .checked_mul(std::mem::size_of::<T>())
            .ok_or(ProjectionError::LimitExceeded)?;
        self.charge(bytes)?;
        let mut result = Vec::new();
        result
            .try_reserve_exact(count)
            .map_err(|_| ProjectionError::LimitExceeded)?;
        let extra = result
            .capacity()
            .checked_sub(count)
            .and_then(|n| n.checked_mul(std::mem::size_of::<T>()))
            .ok_or(ProjectionError::LimitExceeded)?;
        self.charge(extra)?;
        Ok(result)
    }
}

struct Values {
    field_limit: usize,
    text: Budget,
}
impl Values {
    fn cell<'a>(
        &self,
        row: &'a crate::snapshot::RowSnapshot,
        column: ColumnRef<'_>,
    ) -> Result<&'a crate::snapshot::SqliteValue, ProjectionError> {
        let value = row
            .values
            .get(column.ordinal)
            .ok_or(ProjectionError::MappingMismatch)?;
        if matches!(value, crate::snapshot::SqliteValue::Null) && !column.null_allowed {
            return Err(ProjectionError::UnsupportedValue);
        }
        Ok(value)
    }
    fn integer(
        &self,
        row: &crate::snapshot::RowSnapshot,
        column: ColumnRef<'_>,
    ) -> Result<i64, ProjectionError> {
        match self.cell(row, column)? {
            crate::snapshot::SqliteValue::Integer(value) => Ok(*value),
            _ => Err(ProjectionError::UnsupportedValue),
        }
    }
    fn optional_text<'a>(
        &mut self,
        row: &'a crate::snapshot::RowSnapshot,
        column: ColumnRef<'_>,
    ) -> Result<Option<&'a str>, ProjectionError> {
        match self.cell(row, column)? {
            crate::snapshot::SqliteValue::Null => Ok(None),
            crate::snapshot::SqliteValue::Text(bytes) => {
                if bytes.len() > self.field_limit {
                    return Err(ProjectionError::LimitExceeded);
                }
                self.text.charge(bytes.len())?;
                if bytes.contains(&0) {
                    return Err(ProjectionError::UnsupportedValue);
                }
                std::str::from_utf8(bytes)
                    .map(Some)
                    .map_err(|_| ProjectionError::UnsupportedValue)
            }
            _ => Err(ProjectionError::UnsupportedValue),
        }
    }
    fn text<'a>(
        &mut self,
        row: &'a crate::snapshot::RowSnapshot,
        column: ColumnRef<'_>,
    ) -> Result<&'a str, ProjectionError> {
        self.optional_text(row, column)?
            .ok_or(ProjectionError::UnsupportedValue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        descriptor::{DescriptorLimits, TableDescriptor, validate_descriptor},
        snapshot::{
            ColumnSnapshot, DatabaseSnapshot, RowSnapshot, SchemaDefinition, SqliteValue,
            TableSnapshot,
        },
    };

    // Independently fixed schema fixture, never inferred from candidate rows.
    const FIELDS: [(&str, bool); 11] = [
        ("id", true),
        ("box_address", false),
        ("credentialId", true),
        ("publicKey", true),
        ("signCount", true),
        ("sessionPassword", false),
        ("sessionPasswordExpires", false),
        ("aaguid", false),
        ("created", true),
        ("updated", false),
        ("lastUsed", false),
    ];
    fn columns() -> Vec<ColumnSnapshot> {
        FIELDS
            .iter()
            .enumerate()
            .map(|(i, (name, required))| ColumnSnapshot {
                name: (*name).into(),
                declared_type: if i == 0 || i == 4 { "INTEGER" } else { "TEXT" }.into(),
                not_null: *required,
                default_sql: None,
                primary_key_position: if i == 0 { 1 } else { 0 },
            })
            .collect()
    }
    fn descriptor() -> ExpectedDescriptor {
        ExpectedDescriptor {
            descriptor_version: 1,
            profile: "synthetic-webauthn".into(),
            provenance: "independent-test-schema".into(),
            snapshot_format_version: 1,
            user_version: 0,
            application_id: 0,
            schema: schema(),
            tables: vec![TableDescriptor {
                name: "webauthn".into(),
                without_rowid: false,
                strict: false,
                columns: columns(),
            }],
        }
    }
    fn schema() -> Vec<SchemaDefinition> {
        vec![SchemaDefinition {
            kind: "table".into(),
            name: "webauthn".into(),
            table_name: "webauthn".into(),
            sql: Some("CREATE TABLE webauthn(synthetic fixture)".into()),
        }]
    }
    fn col(i: usize) -> ColumnRef<'static> {
        ColumnRef {
            name: FIELDS[i].0,
            ordinal: i,
            null_allowed: !FIELDS[i].1,
        }
    }
    fn mapping(descriptor: &ExpectedDescriptor) -> WebauthnMappingV1<'_> {
        WebauthnMappingV1 {
            descriptor,
            table: "webauthn",
            columns: WebauthnColumns {
                id: col(0),
                box_address: col(1),
                credential_id: col(2),
                public_key: col(3),
                sign_count: col(4),
                session_password: col(5),
                session_password_expires_legacy: col(6),
                aaguid: col(7),
                created_legacy: col(8),
                updated_legacy: col(9),
                last_used_legacy: col(10),
            },
        }
    }
    fn text(value: &str) -> SqliteValue {
        SqliteValue::Text(value.as_bytes().to_vec())
    }
    fn row(id: i64, credential: &str) -> RowSnapshot {
        RowSnapshot {
            rowid: Some(id),
            values: vec![
                SqliteValue::Integer(id),
                text("Orphan@ExAmPle.invalid"),
                text(credential),
                text(" public-key\nbytes "),
                SqliteValue::Integer(-7),
                text("  session hash  "),
                text("not-a-date"),
                SqliteValue::Null,
                text("0000-00-00"),
                text(""),
                SqliteValue::Null,
            ],
        }
    }
    fn candidate() -> DatabaseSnapshot {
        DatabaseSnapshot {
            format_version: 1,
            user_version: 0,
            application_id: 0,
            schema: schema(),
            tables: vec![TableSnapshot {
                name: "webauthn".into(),
                without_rowid: false,
                strict: false,
                columns: columns(),
                rows: vec![row(-2, "Key")],
            }],
        }
    }
    fn result(
        snapshot: &DatabaseSnapshot,
        limits: WebauthnProjectionLimits,
    ) -> Result<(), ProjectionError> {
        let descriptor = descriptor();
        let validated =
            validate_descriptor(snapshot, &descriptor, DescriptorLimits::default()).unwrap();
        let mapping = mapping(&descriptor);
        prepare_webauthn_projection(&validated, &mapping, limits).map(|_| ())
    }

    #[test]
    fn preserves_every_field_without_normalizing_or_resolving_box() {
        let mut snapshot = candidate();
        let mut second = row(i64::MAX, "key");
        second.values[1] = SqliteValue::Null;
        second.values[4] = SqliteValue::Integer(i64::MIN);
        snapshot.tables[0].rows.push(second);
        let descriptor = descriptor();
        let validated =
            validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).unwrap();
        let mapping = mapping(&descriptor);
        let projection =
            prepare_webauthn_projection(&validated, &mapping, WebauthnProjectionLimits::default())
                .unwrap();
        assert!(std::ptr::eq(projection.validated(), &validated));
        assert!(std::ptr::eq(projection.mapping(), &mapping));
        let first = &projection.rows()[0];
        assert_eq!(first.source_row_index, 0);
        assert_eq!(first.id, -2);
        assert_eq!(first.box_address, Some("Orphan@ExAmPle.invalid"));
        assert_eq!(first.credential_id, "Key");
        assert_eq!(first.public_key, " public-key\nbytes ");
        assert_eq!(first.sign_count, -7);
        assert_eq!(first.session_password, Some("  session hash  "));
        assert_eq!(first.session_password_expires_legacy, Some("not-a-date"));
        assert_eq!(first.aaguid, None);
        assert_eq!(first.created_legacy, "0000-00-00");
        assert_eq!(first.updated_legacy, Some(""));
        assert_eq!(first.last_used_legacy, None);
        assert_eq!(projection.rows()[1].source_row_index, 1);
        assert_eq!(projection.rows()[1].box_address, None);
        assert_eq!(projection.rows()[1].sign_count, i64::MIN);
        let SqliteValue::Text(bytes) = &snapshot.tables[0].rows[0].values[3] else {
            unreachable!()
        };
        assert_eq!(first.public_key.as_ptr(), bytes.as_ptr());
    }

    #[test]
    fn rejects_equivalent_but_different_descriptor_and_bad_mapping() {
        let snapshot = candidate();
        let descriptor = descriptor();
        let other_descriptor = self::descriptor();
        let validated =
            validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).unwrap();
        let wrong = mapping(&other_descriptor);
        assert_eq!(
            prepare_webauthn_projection(&validated, &wrong, WebauthnProjectionLimits::default())
                .err(),
            Some(ProjectionError::MappingMismatch)
        );
        for variant in 0..5 {
            let mut wrong = mapping(&descriptor);
            match variant {
                0 => wrong.table = "absent",
                1 => wrong.columns.public_key = col(2),
                2 => wrong.columns.id.null_allowed = true,
                3 => wrong.columns.last_used_legacy.ordinal = usize::MAX,
                _ => wrong.columns.created_legacy.name = "CREATED",
            }
            assert_eq!(
                prepare_webauthn_projection(
                    &validated,
                    &wrong,
                    WebauthnProjectionLimits::default()
                )
                .err(),
                Some(ProjectionError::MappingMismatch)
            );
        }
    }

    #[test]
    fn rejects_extra_column_even_when_descriptor_accepts_it() {
        let mut snapshot = candidate();
        let mut descriptor = descriptor();
        for columns in [
            &mut snapshot.tables[0].columns,
            &mut descriptor.tables[0].columns,
        ] {
            columns.push(ColumnSnapshot {
                name: "extra".into(),
                declared_type: "TEXT".into(),
                not_null: false,
                default_sql: None,
                primary_key_position: 0,
            });
        }
        snapshot.tables[0].rows[0].values.push(SqliteValue::Null);
        let validated =
            validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).unwrap();
        let mapping = mapping(&descriptor);
        assert_eq!(
            prepare_webauthn_projection(&validated, &mapping, WebauthnProjectionLimits::default())
                .err(),
            Some(ProjectionError::MappingMismatch)
        );
    }

    #[test]
    fn rejects_wrong_storage_classes_invalid_utf8_and_nul_without_values_in_error() {
        for (index, value) in [
            (0, text("1")),
            (4, SqliteValue::RealBits(1.0_f64.to_bits())),
            (2, SqliteValue::Null),
            (8, SqliteValue::Null),
            (5, SqliteValue::Blob(b"secret".to_vec())),
            (6, SqliteValue::Integer(42)),
            (3, SqliteValue::Text(vec![255])),
            (9, SqliteValue::Text(b"secret\0".to_vec())),
        ] {
            let mut snapshot = candidate();
            snapshot.tables[0].rows[0].values[index] = value;
            let error = result(&snapshot, WebauthnProjectionLimits::default()).unwrap_err();
            assert_eq!(error, ProjectionError::UnsupportedValue);
            assert!(!error.to_string().contains("secret"));
        }
    }

    #[test]
    fn rejects_duplicate_ids_and_case_exact_credentials() {
        for second in [row(-2, "Different"), row(9, "Key")] {
            let mut snapshot = candidate();
            snapshot.tables[0].rows.push(second);
            assert_eq!(
                result(&snapshot, WebauthnProjectionLimits::default()),
                Err(ProjectionError::IdentityConflict)
            );
        }
    }

    #[test]
    fn enforces_each_budget_at_boundary() {
        let snapshot = candidate();
        let text_bytes = snapshot.tables[0].rows[0]
            .values
            .iter()
            .map(|value| match value {
                SqliteValue::Text(bytes) => bytes.len(),
                _ => 0,
            })
            .sum();
        let metadata_bytes =
            "webauthn".len() + FIELDS.iter().map(|(name, _)| name.len()).sum::<usize>();
        let largest_field = "Orphan@ExAmPle.invalid".len();
        let limits = WebauthnProjectionLimits {
            max_rows: 1,
            max_field_bytes: largest_field,
            max_total_text_bytes: text_bytes,
            max_working_bytes: std::mem::size_of::<ProjectedWebauthn<'_>>()
                + std::mem::size_of::<usize>(),
            max_mapping_metadata_bytes: metadata_bytes,
        };
        assert_eq!(result(&snapshot, limits), Ok(()));
        for dimension in 0..5 {
            let mut too_small = limits;
            match dimension {
                0 => too_small.max_rows -= 1,
                1 => too_small.max_field_bytes -= 1,
                2 => too_small.max_total_text_bytes -= 1,
                3 => too_small.max_working_bytes -= 1,
                _ => too_small.max_mapping_metadata_bytes -= 1,
            }
            assert_eq!(
                result(&snapshot, too_small),
                Err(ProjectionError::LimitExceeded)
            );
        }
    }

    #[test]
    fn nullable_field_can_have_stricter_explicit_admission() {
        let snapshot = candidate();
        let descriptor = descriptor();
        let validated =
            validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).unwrap();
        let mut mapping = mapping(&descriptor);
        mapping.columns.aaguid.null_allowed = false;
        assert_eq!(
            prepare_webauthn_projection(&validated, &mapping, WebauthnProjectionLimits::default())
                .err(),
            Some(ProjectionError::UnsupportedValue)
        );
    }
}
