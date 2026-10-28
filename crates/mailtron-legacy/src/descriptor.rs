//! Exact, bounded comparison against an independently reviewed schema descriptor.
//!
//! The caller supplies the expected artifact independently of the candidate.
//! Profile/provenance are opaque required labels, not cryptographic proof of that
//! review. This module never derives an expected descriptor from a snapshot and
//! never executes schema SQL. It compares raw bytes without normalization.
//!
//! The gate checks metadata and basic row shape, not database/data integrity or
//! operational identity semantics. Duplicate ordinary-table rowids are checked
//! by capture preparation before persistence; application values require a
//! separate reviewed mapping before operational activation.

use crate::snapshot::{ColumnSnapshot, DatabaseSnapshot, SchemaDefinition, TableSnapshot};
use std::{cmp::Ordering, fmt, mem::size_of};

/// Sensitive schema expressions must not acquire an accidental debug dump.
///
/// ```compile_fail
/// use mailtron_legacy::descriptor::ExpectedDescriptor;
/// fn dump(value: &ExpectedDescriptor) { println!("{value:?}"); }
/// ```
///
/// ```compile_fail
/// use mailtron_legacy::descriptor::ExpectedDescriptor;
/// fn export(value: &ExpectedDescriptor) { let _ = serde_json::to_string(value); }
/// ```
pub struct ExpectedDescriptor {
    pub descriptor_version: u32,
    pub profile: String,
    pub provenance: String,
    pub snapshot_format_version: u32,
    pub user_version: i64,
    pub application_id: i64,
    pub schema: Vec<SchemaDefinition>,
    pub tables: Vec<TableDescriptor>,
}

/// Column defaults can contain secrets; this type intentionally omits Debug.
///
/// ```compile_fail
/// use mailtron_legacy::descriptor::TableDescriptor;
/// fn dump(value: &TableDescriptor) { println!("{value:?}"); }
/// ```
pub struct TableDescriptor {
    pub name: String,
    pub without_rowid: bool,
    pub strict: bool,
    pub columns: Vec<ColumnSnapshot>,
}

/// Counts apply to each input separately. Metadata bytes include both inputs,
/// including repeated strings, and profile/provenance. Row payloads are neither
/// copied nor included in this budget. Index bytes cumulatively bound all
/// temporary reference-index capacities, including indices already dropped.
/// These budgets do not bound allocator overhead, process RSS, or wall-clock
/// time. Existing input allocation is owned and bounded by the caller.
#[derive(Clone, Copy)]
pub struct DescriptorLimits {
    pub max_schema_objects: usize,
    pub max_tables: usize,
    pub max_columns_per_table: usize,
    pub max_total_columns: usize,
    pub max_rows: usize,
    pub max_metadata_bytes: usize,
    pub max_field_bytes: usize,
    pub max_index_bytes: usize,
}

impl Default for DescriptorLimits {
    fn default() -> Self {
        Self {
            max_schema_objects: 10_000,
            max_tables: 1_024,
            max_columns_per_table: 2_048,
            max_total_columns: 65_536,
            max_rows: 1_000_000,
            max_metadata_bytes: 32 * 1024 * 1024,
            max_field_bytes: 16 * 1024 * 1024,
            max_index_bytes: 4 * 1024 * 1024,
        }
    }
}

/// A borrowed gate token: callers cannot construct or retarget it.
///
/// ```compile_fail
/// use mailtron_legacy::{descriptor::{ValidatedSnapshot, ExpectedDescriptor}, snapshot::DatabaseSnapshot};
/// fn bypass<'a>(s: &'a DatabaseSnapshot, d: &'a ExpectedDescriptor) -> ValidatedSnapshot<'a> {
///     ValidatedSnapshot { snapshot: s, descriptor: d }
/// }
/// ```
///
/// ```compile_fail
/// use mailtron_legacy::descriptor::ValidatedSnapshot;
/// fn dump(value: &ValidatedSnapshot<'_>) { println!("{value:?}"); }
/// ```
///
/// ```compile_fail
/// use mailtron_legacy::{descriptor::{validate_descriptor, DescriptorLimits, ExpectedDescriptor}, snapshot::DatabaseSnapshot};
/// fn mutate(s: &mut DatabaseSnapshot, d: &ExpectedDescriptor) {
///     let token = validate_descriptor(s, d, DescriptorLimits::default()).unwrap();
///     s.user_version += 1;
///     let _ = token.snapshot();
/// }
/// ```
///
/// ```compile_fail
/// use mailtron_legacy::{descriptor::{validate_descriptor, DescriptorLimits, ExpectedDescriptor}, snapshot::DatabaseSnapshot};
/// fn mutate(s: &DatabaseSnapshot, d: &mut ExpectedDescriptor) {
///     let token = validate_descriptor(s, d, DescriptorLimits::default()).unwrap();
///     d.provenance.clear();
///     let _ = token.descriptor();
/// }
/// ```
pub struct ValidatedSnapshot<'a> {
    snapshot: &'a DatabaseSnapshot,
    descriptor: &'a ExpectedDescriptor,
}

impl<'a> ValidatedSnapshot<'a> {
    pub fn snapshot(&self) -> &'a DatabaseSnapshot {
        self.snapshot
    }

    pub fn descriptor(&self) -> &'a ExpectedDescriptor {
        self.descriptor
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    Mismatch,
    InvalidExpected,
    InvalidSnapshot,
    LimitExceeded,
}

impl fmt::Display for DescriptorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "descriptor validation failed: {self:?}")
    }
}

impl std::error::Error for DescriptorError {}

/// Compare version-1 inputs exactly, ignoring schema/table enumeration order but
/// preserving column order. Duplicate schema (kind, name), table, and column
/// identifiers are rejected with ASCII-insensitive identifier comparisons;
/// matching expected/candidate metadata still requires byte equality.
/// Unsupported expected versions are InvalidExpected; unsupported candidate
/// formats are InvalidSnapshot. Well-formed differences are Mismatch.
pub fn validate_descriptor<'a>(
    snapshot: &'a DatabaseSnapshot,
    expected: &'a ExpectedDescriptor,
    limits: DescriptorLimits,
) -> Result<ValidatedSnapshot<'a>, DescriptorError> {
    if expected.descriptor_version != 1
        || expected.snapshot_format_version != 1
        || expected.profile.is_empty()
        || expected.provenance.is_empty()
    {
        return Err(DescriptorError::InvalidExpected);
    }
    if snapshot.format_version != 1 {
        return Err(DescriptorError::InvalidSnapshot);
    }

    // Bound every string and collection on both sides before sorting or making
    // even a bounded copy of references. Cell payloads are not traversed here.
    let mut metadata = MetadataBudget {
        remaining: limits.max_metadata_bytes,
        field_limit: limits.max_field_bytes,
    };
    metadata.field(&expected.profile)?;
    metadata.field(&expected.provenance)?;
    preflight(&expected.schema, &expected.tables, limits, &mut metadata)?;
    preflight(&snapshot.schema, &snapshot.tables, limits, &mut metadata)?;
    let mut rows = 0usize;
    for table in &snapshot.tables {
        add_count(&mut rows, table.rows.len(), limits.max_rows)?;
        for row in &table.rows {
            if row.values.len() != table.columns.len() || row.rowid.is_some() == table.without_rowid
            {
                return Err(DescriptorError::InvalidSnapshot);
            }
        }
    }

    let mut index_bytes = limits.max_index_bytes;
    let (expected_schema, expected_tables) = checked_indices(
        &expected.schema,
        &expected.tables,
        &mut index_bytes,
        DescriptorError::InvalidExpected,
    )?;
    let (snapshot_schema, snapshot_tables) = checked_indices(
        &snapshot.schema,
        &snapshot.tables,
        &mut index_bytes,
        DescriptorError::InvalidSnapshot,
    )?;

    if snapshot.user_version != expected.user_version
        || snapshot.application_id != expected.application_id
        || expected_schema.len() != snapshot_schema.len()
        || expected_tables.len() != snapshot_tables.len()
    {
        return Err(DescriptorError::Mismatch);
    }
    for (actual, wanted) in snapshot_schema.iter().zip(&expected_schema) {
        if actual.kind != wanted.kind
            || actual.name != wanted.name
            || actual.table_name != wanted.table_name
            || actual.sql != wanted.sql
        {
            return Err(DescriptorError::Mismatch);
        }
    }
    for (actual, wanted) in snapshot_tables.iter().zip(&expected_tables) {
        if actual.name != wanted.name
            || actual.without_rowid != wanted.without_rowid
            || actual.strict != wanted.strict
            || actual.columns.len() != wanted.columns.len()
        {
            return Err(DescriptorError::Mismatch);
        }
        for (actual, wanted) in actual.columns.iter().zip(&wanted.columns) {
            if actual.name != wanted.name
                || actual.declared_type != wanted.declared_type
                || actual.not_null != wanted.not_null
                || actual.default_sql != wanted.default_sql
                || actual.primary_key_position != wanted.primary_key_position
            {
                return Err(DescriptorError::Mismatch);
            }
        }
    }
    Ok(ValidatedSnapshot {
        snapshot,
        descriptor: expected,
    })
}

struct MetadataBudget {
    remaining: usize,
    field_limit: usize,
}

impl MetadataBudget {
    fn field(&mut self, value: &str) -> Result<(), DescriptorError> {
        if value.len() > self.field_limit {
            return Err(DescriptorError::LimitExceeded);
        }
        self.remaining = self
            .remaining
            .checked_sub(value.len())
            .ok_or(DescriptorError::LimitExceeded)?;
        Ok(())
    }
}

fn add_count(total: &mut usize, added: usize, limit: usize) -> Result<(), DescriptorError> {
    *total = total
        .checked_add(added)
        .filter(|count| *count <= limit)
        .ok_or(DescriptorError::LimitExceeded)?;
    Ok(())
}

// A private shared view avoids cloning schema strings or manufacturing a
// descriptor from the candidate. Both original input types remain borrowed.
trait TableMetadata {
    fn name(&self) -> &str;
    fn columns(&self) -> &[ColumnSnapshot];
}

impl TableMetadata for TableDescriptor {
    fn name(&self) -> &str {
        &self.name
    }
    fn columns(&self) -> &[ColumnSnapshot] {
        &self.columns
    }
}

impl TableMetadata for TableSnapshot {
    fn name(&self) -> &str {
        &self.name
    }
    fn columns(&self) -> &[ColumnSnapshot] {
        &self.columns
    }
}

fn preflight<T: TableMetadata>(
    schema: &[SchemaDefinition],
    tables: &[T],
    limits: DescriptorLimits,
    metadata: &mut MetadataBudget,
) -> Result<(), DescriptorError> {
    if schema.len() > limits.max_schema_objects || tables.len() > limits.max_tables {
        return Err(DescriptorError::LimitExceeded);
    }
    for object in schema {
        metadata.field(&object.kind)?;
        metadata.field(&object.name)?;
        metadata.field(&object.table_name)?;
        if let Some(sql) = &object.sql {
            metadata.field(sql)?;
        }
    }
    let mut columns = 0;
    for table in tables {
        metadata.field(table.name())?;
        if table.columns().len() > limits.max_columns_per_table {
            return Err(DescriptorError::LimitExceeded);
        }
        add_count(
            &mut columns,
            table.columns().len(),
            limits.max_total_columns,
        )?;
        for column in table.columns() {
            metadata.field(&column.name)?;
            metadata.field(&column.declared_type)?;
            if let Some(default) = &column.default_sql {
                metadata.field(default)?;
            }
        }
    }
    Ok(())
}

fn reference_index<'a, T>(
    items: &'a [T],
    remaining: &mut usize,
) -> Result<Vec<&'a T>, DescriptorError> {
    let requested = items
        .len()
        .checked_mul(size_of::<&T>())
        .ok_or(DescriptorError::LimitExceeded)?;
    *remaining = remaining
        .checked_sub(requested)
        .ok_or(DescriptorError::LimitExceeded)?;
    let mut index = Vec::new();
    index
        .try_reserve_exact(items.len())
        .map_err(|_| DescriptorError::LimitExceeded)?;
    // An allocator may grant more capacity than requested. Never silently
    // continue outside the budget even if such extra capacity is reported.
    let actual = index
        .capacity()
        .checked_mul(size_of::<&T>())
        .ok_or(DescriptorError::LimitExceeded)?;
    *remaining = remaining
        .checked_sub(actual - requested)
        .ok_or(DescriptorError::LimitExceeded)?;
    index.extend(items);
    Ok(index)
}

fn identifier_order(left: &str, right: &str) -> Ordering {
    left.bytes()
        .map(|b| b.to_ascii_lowercase())
        .cmp(right.bytes().map(|b| b.to_ascii_lowercase()))
}

fn is_statistics(name: &str) -> bool {
    matches!(
        name,
        "sqlite_stat1" | "sqlite_stat2" | "sqlite_stat3" | "sqlite_stat4"
    )
}

fn checked_indices<'a, T: TableMetadata>(
    schema: &'a [SchemaDefinition],
    tables: &'a [T],
    remaining: &mut usize,
    invalid: DescriptorError,
) -> Result<(Vec<&'a SchemaDefinition>, Vec<&'a T>), DescriptorError> {
    let mut objects = reference_index(schema, remaining)?;
    objects.sort_unstable_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| identifier_order(&a.name, &b.name))
    });
    for object in &objects {
        if !matches!(object.kind.as_str(), "table" | "index" | "view" | "trigger") {
            return Err(invalid);
        }
    }
    if objects.windows(2).any(|pair| {
        pair[0].kind == pair[1].kind && pair[0].name.eq_ignore_ascii_case(&pair[1].name)
    }) {
        return Err(invalid);
    }
    let mut table_index = reference_index(tables, remaining)?;
    table_index.sort_unstable_by(|a, b| identifier_order(a.name(), b.name()));
    if table_index
        .windows(2)
        .any(|pair| pair[0].name().eq_ignore_ascii_case(pair[1].name()))
    {
        return Err(invalid);
    }
    for table in &table_index {
        let mut columns = reference_index(table.columns(), remaining)?;
        columns.sort_unstable_by(|a, b| identifier_order(&a.name, &b.name));
        if columns
            .windows(2)
            .any(|pair| pair[0].name.eq_ignore_ascii_case(&pair[1].name))
        {
            return Err(invalid);
        }
    }

    // The reader omits only these four statistics tables from table data. All
    // other schema table definitions require exactly one table metadata entry.
    let mut definitions = objects
        .iter()
        .filter(|o| o.kind == "table" && !is_statistics(&o.name));
    for table in &table_index {
        if definitions
            .next()
            .is_none_or(|object| object.name != table.name())
        {
            return Err(invalid);
        }
    }
    if definitions.next().is_some() {
        return Err(invalid);
    }
    Ok((objects, table_index))
}
