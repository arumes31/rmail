//! Private, bounded canonical migration material. Never log these payloads.
//!
//! Codec version 1 uses big-endian fixed-width integers and u64 byte/count
//! frames. Descriptor magic is `MTDESC\0\0`; row magic is `MTROW\0\0\0`.
//! Each is followed by a u32 codec version. Descriptor fields follow the public
//! ExpectedDescriptor declaration, with schema and tables sorted by identities;
//! column order is retained. Optional strings and rowids use tags 0/1. Cell
//! tags are NULL=0, INTEGER=1, REAL bits=2, TEXT=3, BLOB=4. All REAL u64 bits
//! are opaque codec values, including hand-built NaNs; SQLite reader behavior
//! is separately documented and does not promise to return NaNs.
//!
//! Profile/provenance are exact capture identity, not normalized annotations.
//! A descriptor-valid token is necessary but not sufficient: preparation also
//! rejects duplicate ordinary rowids. WITHOUT ROWID rows sort by encoded cells
//! and retain multiplicity. No claim of general SQL-semantic equivalence is
//! made. Fingerprints are private prefilters; replay must compare exact bytes.
//!
//! max_bytes bounds requested owned payload/collection/sort storage for this
//! operation, excluding its already retained input snapshot or borrowed bytes.
//! It is not a process RSS/allocator-overhead limit. No SQL is executed.
//! Geometric spare capacity and dropped temporary indices remain charged;
//! consequently a payload whose byte sum fits may still exceed this budget.

use crate::descriptor::{ExpectedDescriptor, TableDescriptor, ValidatedSnapshot};
use crate::snapshot::{ColumnSnapshot, RowSnapshot, SchemaDefinition, SqliteValue};
use sha2::{Digest, Sha256};
use std::{cmp::Ordering, fmt, mem::size_of};

pub const CAPTURE_CODEC_VERSION: u32 = 1;
const DESCRIPTOR_MAGIC: &[u8; 8] = b"MTDESC\0\0";
const ROW_MAGIC: &[u8; 8] = b"MTROW\0\0\0";
const CAPTURE_MAGIC: &[u8; 8] = b"MTCAP\0\0\0";

#[derive(Clone, Copy)]
pub struct CaptureLimits {
    pub max_bytes: usize,
    pub max_value_bytes: usize,
    pub max_schema_objects: usize,
    pub max_tables: usize,
    pub max_columns_per_table: usize,
    pub max_total_columns: usize,
    pub max_rows: usize,
}

impl Default for CaptureLimits {
    fn default() -> Self {
        Self {
            max_bytes: 256 * 1024 * 1024,
            max_value_bytes: 16 * 1024 * 1024,
            max_schema_objects: 10_000,
            max_tables: 1_024,
            max_columns_per_table: 2_048,
            max_total_columns: 65_536,
            max_rows: 1_000_000,
        }
    }
}

/// Sensitive material has no debug or general serialization implementation.
///
/// ```compile_fail
/// use mailtron_legacy::capture::PreparedCapture;
/// fn dump(value: &PreparedCapture) { println!("{value:?}"); }
/// ```
///
/// ```compile_fail
/// use mailtron_legacy::capture::PreparedCapture;
/// fn change(value: &mut PreparedCapture) { value.descriptor_bytes()[0] = 0; }
/// ```
///
/// ```compile_fail
/// use mailtron_legacy::capture::PreparedCapture;
/// fn export(value: &PreparedCapture) { let _ = serde_json::to_string(value); }
/// ```
pub struct PreparedCapture {
    descriptor_bytes: Vec<u8>,
    tables: Vec<CapturedTable>,
    fingerprint: [u8; 32],
}

impl PreparedCapture {
    pub fn descriptor_bytes(&self) -> &[u8] {
        &self.descriptor_bytes
    }

    pub fn tables(&self) -> &[CapturedTable] {
        &self.tables
    }

    pub fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }
}

/// Private table material must not be included in diagnostic debug dumps.
///
/// ```compile_fail
/// use mailtron_legacy::capture::CapturedTable;
/// fn dump(value: &CapturedTable) { println!("{value:?}"); }
/// ```
pub struct CapturedTable {
    name: String,
    rows: Vec<CapturedRow>,
}

impl CapturedTable {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn rows(&self) -> &[CapturedRow] {
        &self.rows
    }
}

/// A private typed row, exposed only through immutable payload getters.
///
/// ```compile_fail
/// use mailtron_legacy::capture::CapturedRow;
/// fn dump(value: &CapturedRow) { println!("{value:?}"); }
/// ```
pub struct CapturedRow {
    source_row_index: usize,
    rowid: Option<i64>,
    payload: Vec<u8>,
}

impl CapturedRow {
    /// Original snapshot position; not part of the persistent capture codec.
    pub fn source_row_index(&self) -> usize {
        self.source_row_index
    }

    pub fn rowid(&self) -> Option<i64> {
        self.rowid
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureError {
    InvalidEncoding,
    InvalidSnapshot,
    UnsupportedVersion,
    LimitExceeded,
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "private snapshot capture failed: {self:?}")
    }
}

impl std::error::Error for CaptureError {}

pub fn prepare_capture(
    validated: &ValidatedSnapshot<'_>,
    limits: CaptureLimits,
) -> Result<PreparedCapture, CaptureError> {
    let snapshot = validated.snapshot();
    let descriptor = validated.descriptor();
    let mut budget = Budget::new(limits.max_bytes);
    bounded(snapshot.tables.len(), limits.max_tables)?;
    let descriptor_bytes = encode_descriptor(descriptor, limits, &mut budget)?;
    let mut ordered =
        reserved::<&crate::snapshot::TableSnapshot>(snapshot.tables.len(), &mut budget)?;
    ordered.extend(snapshot.tables.iter());
    ordered.sort_unstable_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    let mut tables = reserved::<CapturedTable>(ordered.len(), &mut budget)?;
    let mut total_rows = 0usize;
    for table in ordered {
        total_rows = checked_add(total_rows, table.rows.len())?;
        bounded(total_rows, limits.max_rows)?;
        let name = copy_string(table.name.as_bytes(), limits, &mut budget)?;
        let mut rows = reserved::<CapturedRow>(table.rows.len(), &mut budget)?;
        for (source_row_index, row) in table.rows.iter().enumerate() {
            if row.values.len() != table.columns.len() || row.rowid.is_some() == table.without_rowid
            {
                return Err(CaptureError::InvalidSnapshot);
            }
            let payload = encode_row(row, limits, &mut budget)?;
            rows.push(CapturedRow {
                source_row_index,
                rowid: row.rowid,
                payload,
            });
        }
        if table.without_rowid {
            // Every row has the same no-rowid/count prefix, so comparing these
            // bytes is exactly comparing its encoded, ordered cell tuple.
            rows.sort_unstable_by(|a, b| a.payload.cmp(&b.payload));
        } else {
            rows.sort_unstable_by_key(|row| row.rowid);
            if rows.windows(2).any(|pair| pair[0].rowid == pair[1].rowid) {
                return Err(CaptureError::InvalidSnapshot);
            }
        }
        tables.push(CapturedTable { name, rows });
    }
    // Domain-separated, unambiguous framing. Exact stored bytes, not a second
    // serialization of the values, are hashed. No digest is logged.
    let mut hash = Sha256::new();
    hash.update(CAPTURE_MAGIC);
    hash.update(CAPTURE_CODEC_VERSION.to_be_bytes());
    hash_frame(&mut hash, &descriptor_bytes)?;
    hash_count(&mut hash, tables.len())?;
    for table in &tables {
        hash_frame(&mut hash, table.name.as_bytes())?;
        hash_count(&mut hash, table.rows.len())?;
        for row in &table.rows {
            hash_frame(&mut hash, &row.payload)?;
        }
    }
    Ok(PreparedCapture {
        descriptor_bytes,
        tables,
        fingerprint: hash.finalize().into(),
    })
}

/// Decode bounded private material, not approval of a reference descriptor.
/// A caller must still independently authorize and validate the returned
/// descriptor. Noncanonical ordering, duplicate identities and trailing bytes
/// are rejected rather than normalized.
pub fn decode_descriptor(
    bytes: &[u8],
    limits: CaptureLimits,
) -> Result<ExpectedDescriptor, CaptureError> {
    let mut reader = Reader::new(bytes, limits)?;
    reader.header(DESCRIPTOR_MAGIC)?;
    let descriptor_version = reader.u32()?;
    if descriptor_version != 1 {
        return Err(CaptureError::UnsupportedVersion);
    }
    let profile = reader.string()?;
    let provenance = reader.string()?;
    if profile.is_empty() || provenance.is_empty() {
        return Err(CaptureError::InvalidEncoding);
    }
    let snapshot_format_version = reader.u32()?;
    if snapshot_format_version != 1 {
        return Err(CaptureError::UnsupportedVersion);
    }
    let user_version = reader.i64()?;
    let application_id = reader.i64()?;
    let count = reader.count(limits.max_schema_objects)?;
    reader.minimum_bytes(count, 25)?;
    let mut schema = reserved::<SchemaDefinition>(count, &mut reader.budget)?;
    for _ in 0..count {
        let object = SchemaDefinition {
            kind: reader.string()?,
            name: reader.string()?,
            table_name: reader.string()?,
            sql: reader.optional_string()?,
        };
        if !matches!(object.kind.as_str(), "table" | "index" | "view" | "trigger")
            || schema
                .last()
                .is_some_and(|previous| schema_order(previous, &object) != Ordering::Less)
        {
            return Err(CaptureError::InvalidEncoding);
        }
        schema.push(object);
    }
    // SQLite treats ASCII identifier case variants as the same identity. The
    // canonical wire order remains bytewise, so use a separately budgeted index
    // to detect case variants which need not be adjacent in that wire order.
    reject_schema_duplicates(&schema, &mut reader.budget)?;
    let count = reader.count(limits.max_tables)?;
    reader.minimum_bytes(count, 18)?;
    let mut tables = reserved::<TableDescriptor>(count, &mut reader.budget)?;
    let mut total_columns = 0usize;
    for _ in 0..count {
        let name = reader.string()?;
        if tables
            .last()
            .is_some_and(|previous| previous.name.as_bytes() >= name.as_bytes())
        {
            return Err(CaptureError::InvalidEncoding);
        }
        let without_rowid = reader.flag()?;
        let strict = reader.flag()?;
        let count = reader.count(limits.max_columns_per_table)?;
        total_columns = checked_add(total_columns, count)?;
        bounded(total_columns, limits.max_total_columns)?;
        reader.minimum_bytes(count, 26)?;
        let mut columns = reserved::<ColumnSnapshot>(count, &mut reader.budget)?;
        for _ in 0..count {
            let column = ColumnSnapshot {
                name: reader.string()?,
                declared_type: reader.string()?,
                not_null: reader.flag()?,
                default_sql: reader.optional_string()?,
                primary_key_position: reader.i64()?,
            };
            columns.push(column);
        }
        reject_name_duplicates(
            columns.iter().map(|column| column.name.as_str()),
            count,
            &mut reader.budget,
        )?;
        tables.push(TableDescriptor {
            name,
            without_rowid,
            strict,
            columns,
        });
    }
    reject_name_duplicates(
        tables.iter().map(|table| table.name.as_str()),
        tables.len(),
        &mut reader.budget,
    )?;
    reader.finish()?;
    Ok(ExpectedDescriptor {
        descriptor_version,
        profile,
        provenance,
        snapshot_format_version,
        user_version,
        application_id,
        schema,
        tables,
    })
}

/// Decode one framed row without interpreting its table or executing SQL.
/// Table arity and rowid presence must subsequently match its descriptor.
pub fn decode_row(bytes: &[u8], limits: CaptureLimits) -> Result<RowSnapshot, CaptureError> {
    let mut reader = Reader::new(bytes, limits)?;
    reader.header(ROW_MAGIC)?;
    let rowid = if reader.flag()? {
        Some(reader.i64()?)
    } else {
        None
    };
    let count = reader.count(limits.max_columns_per_table.min(limits.max_total_columns))?;
    reader.minimum_bytes(count, 1)?;
    let mut values = reserved::<SqliteValue>(count, &mut reader.budget)?;
    for _ in 0..count {
        values.push(match reader.byte()? {
            0 => SqliteValue::Null,
            1 => SqliteValue::Integer(reader.i64()?),
            2 => SqliteValue::RealBits(reader.u64()?),
            3 => SqliteValue::Text(reader.owned_bytes()?),
            4 => SqliteValue::Blob(reader.owned_bytes()?),
            _ => return Err(CaptureError::InvalidEncoding),
        });
    }
    reader.finish()?;
    Ok(RowSnapshot { rowid, values })
}

fn encode_descriptor(
    descriptor: &ExpectedDescriptor,
    limits: CaptureLimits,
    budget: &mut Budget,
) -> Result<Vec<u8>, CaptureError> {
    bounded(descriptor.schema.len(), limits.max_schema_objects)?;
    bounded(descriptor.tables.len(), limits.max_tables)?;
    let mut schema = reserved::<&SchemaDefinition>(descriptor.schema.len(), budget)?;
    schema.extend(descriptor.schema.iter());
    schema.sort_unstable_by(|a, b| schema_order(a, b));
    let mut tables = reserved::<&TableDescriptor>(descriptor.tables.len(), budget)?;
    tables.extend(descriptor.tables.iter());
    tables.sort_unstable_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    let mut writer = Writer::new(limits, budget);
    writer.raw(DESCRIPTOR_MAGIC)?;
    writer.u32(CAPTURE_CODEC_VERSION)?;
    writer.u32(descriptor.descriptor_version)?;
    writer.string(&descriptor.profile)?;
    writer.string(&descriptor.provenance)?;
    writer.u32(descriptor.snapshot_format_version)?;
    writer.i64(descriptor.user_version)?;
    writer.i64(descriptor.application_id)?;
    writer.count(schema.len())?;
    for object in schema {
        writer.string(&object.kind)?;
        writer.string(&object.name)?;
        writer.string(&object.table_name)?;
        writer.optional_string(object.sql.as_deref())?;
    }
    writer.count(tables.len())?;
    let mut total_columns = 0usize;
    for table in tables {
        bounded(table.columns.len(), limits.max_columns_per_table)?;
        total_columns = checked_add(total_columns, table.columns.len())?;
        bounded(total_columns, limits.max_total_columns)?;
        writer.string(&table.name)?;
        writer.byte(u8::from(table.without_rowid))?;
        writer.byte(u8::from(table.strict))?;
        writer.count(table.columns.len())?;
        for column in &table.columns {
            writer.string(&column.name)?;
            writer.string(&column.declared_type)?;
            writer.byte(u8::from(column.not_null))?;
            writer.optional_string(column.default_sql.as_deref())?;
            writer.i64(column.primary_key_position)?;
        }
    }
    Ok(writer.bytes)
}

fn encode_row(
    row: &RowSnapshot,
    limits: CaptureLimits,
    budget: &mut Budget,
) -> Result<Vec<u8>, CaptureError> {
    bounded(
        row.values.len(),
        limits.max_columns_per_table.min(limits.max_total_columns),
    )?;
    let mut writer = Writer::new(limits, budget);
    writer.raw(ROW_MAGIC)?;
    writer.u32(CAPTURE_CODEC_VERSION)?;
    writer.byte(u8::from(row.rowid.is_some()))?;
    if let Some(rowid) = row.rowid {
        writer.i64(rowid)?;
    }
    writer.count(row.values.len())?;
    for value in &row.values {
        match value {
            SqliteValue::Null => writer.byte(0)?,
            SqliteValue::Integer(value) => {
                writer.byte(1)?;
                writer.i64(*value)?;
            }
            SqliteValue::RealBits(value) => {
                writer.byte(2)?;
                writer.raw(&value.to_be_bytes())?;
            }
            SqliteValue::Text(bytes) => {
                writer.byte(3)?;
                writer.framed(bytes)?;
            }
            SqliteValue::Blob(bytes) => {
                writer.byte(4)?;
                writer.framed(bytes)?;
            }
        }
    }
    Ok(writer.bytes)
}

fn schema_order(a: &SchemaDefinition, b: &SchemaDefinition) -> Ordering {
    a.kind
        .as_bytes()
        .cmp(b.kind.as_bytes())
        .then_with(|| a.name.as_bytes().cmp(b.name.as_bytes()))
}

fn ascii_order(a: &str, b: &str) -> Ordering {
    a.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(b.bytes().map(|byte| byte.to_ascii_lowercase()))
}

fn reject_schema_duplicates(
    schema: &[SchemaDefinition],
    budget: &mut Budget,
) -> Result<(), CaptureError> {
    let mut ordered = reserved::<&SchemaDefinition>(schema.len(), budget)?;
    ordered.extend(schema.iter());
    ordered.sort_unstable_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| ascii_order(&a.name, &b.name))
    });
    if ordered.windows(2).any(|pair| {
        pair[0].kind == pair[1].kind && pair[0].name.eq_ignore_ascii_case(&pair[1].name)
    }) {
        return Err(CaptureError::InvalidEncoding);
    }
    Ok(())
}

fn reject_name_duplicates<'a>(
    names: impl Iterator<Item = &'a str>,
    count: usize,
    budget: &mut Budget,
) -> Result<(), CaptureError> {
    let mut ordered = reserved::<&str>(count, budget)?;
    ordered.extend(names);
    ordered.sort_unstable_by(|a, b| ascii_order(a, b));
    if ordered
        .windows(2)
        .any(|pair| pair[0].eq_ignore_ascii_case(pair[1]))
    {
        return Err(CaptureError::InvalidEncoding);
    }
    Ok(())
}

fn hash_count(hash: &mut Sha256, count: usize) -> Result<(), CaptureError> {
    hash.update(
        u64::try_from(count)
            .map_err(|_| CaptureError::LimitExceeded)?
            .to_be_bytes(),
    );
    Ok(())
}

fn hash_frame(hash: &mut Sha256, bytes: &[u8]) -> Result<(), CaptureError> {
    hash_count(hash, bytes.len())?;
    hash.update(bytes);
    Ok(())
}

fn checked_add(a: usize, b: usize) -> Result<usize, CaptureError> {
    a.checked_add(b).ok_or(CaptureError::LimitExceeded)
}

fn bounded(value: usize, maximum: usize) -> Result<(), CaptureError> {
    if value > maximum {
        Err(CaptureError::LimitExceeded)
    } else {
        Ok(())
    }
}

struct Budget {
    remaining: usize,
}

impl Budget {
    fn new(bytes: usize) -> Self {
        Self { remaining: bytes }
    }

    // Conservative cumulative requested storage: temporary indices are charged
    // too and never credited back. This bounds simultaneous owned storage.
    fn charge(&mut self, bytes: usize) -> Result<(), CaptureError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or(CaptureError::LimitExceeded)?;
        Ok(())
    }
}

fn reserved<T>(count: usize, budget: &mut Budget) -> Result<Vec<T>, CaptureError> {
    budget.charge(
        count
            .checked_mul(size_of::<T>())
            .ok_or(CaptureError::LimitExceeded)?,
    )?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(count)
        .map_err(|_| CaptureError::LimitExceeded)?;
    budget.charge(
        output
            .capacity()
            .saturating_sub(count)
            .checked_mul(size_of::<T>())
            .ok_or(CaptureError::LimitExceeded)?,
    )?;
    Ok(output)
}

fn copy_string(
    bytes: &[u8],
    limits: CaptureLimits,
    budget: &mut Budget,
) -> Result<String, CaptureError> {
    bounded(bytes.len(), limits.max_value_bytes)?;
    let value = std::str::from_utf8(bytes).map_err(|_| CaptureError::InvalidEncoding)?;
    budget.charge(bytes.len())?;
    let mut output = String::new();
    output
        .try_reserve_exact(bytes.len())
        .map_err(|_| CaptureError::LimitExceeded)?;
    budget.charge(output.capacity().saturating_sub(bytes.len()))?;
    output.push_str(value);
    Ok(output)
}

struct Writer<'a> {
    bytes: Vec<u8>,
    limits: CaptureLimits,
    budget: &'a mut Budget,
}

impl<'a> Writer<'a> {
    fn new(limits: CaptureLimits, budget: &'a mut Budget) -> Self {
        Self {
            bytes: Vec::new(),
            limits,
            budget,
        }
    }

    fn raw(&mut self, bytes: &[u8]) -> Result<(), CaptureError> {
        let required = checked_add(self.bytes.len(), bytes.len())?;
        let current = self.bytes.capacity();
        if required > current {
            let available = checked_add(current, self.budget.remaining)?;
            bounded(required, available)?;
            // Geometric growth avoids repeatedly copying the entire descriptor
            // for small tags/fields. Charge spare capacity before allocation,
            // capped at the remaining budget. Reserving only the required byte
            // there would return to linear growth on every following write.
            let desired = current
                .checked_mul(2)
                .unwrap_or(required)
                .max(64)
                .max(required);
            let target = desired.min(available);
            self.budget.charge(target - current)?;
            self.bytes
                .try_reserve_exact(target - self.bytes.len())
                .map_err(|_| CaptureError::LimitExceeded)?;
            self.budget
                .charge(self.bytes.capacity().saturating_sub(target))?;
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn byte(&mut self, byte: u8) -> Result<(), CaptureError> {
        self.raw(&[byte])
    }
    fn u32(&mut self, value: u32) -> Result<(), CaptureError> {
        self.raw(&value.to_be_bytes())
    }
    fn i64(&mut self, value: i64) -> Result<(), CaptureError> {
        self.raw(&value.to_be_bytes())
    }
    fn count(&mut self, value: usize) -> Result<(), CaptureError> {
        self.raw(
            &u64::try_from(value)
                .map_err(|_| CaptureError::LimitExceeded)?
                .to_be_bytes(),
        )
    }
    fn framed(&mut self, bytes: &[u8]) -> Result<(), CaptureError> {
        bounded(bytes.len(), self.limits.max_value_bytes)?;
        self.count(bytes.len())?;
        self.raw(bytes)
    }
    fn string(&mut self, value: &str) -> Result<(), CaptureError> {
        self.framed(value.as_bytes())
    }
    fn optional_string(&mut self, value: Option<&str>) -> Result<(), CaptureError> {
        self.byte(u8::from(value.is_some()))?;
        if let Some(value) = value {
            self.string(value)?;
        }
        Ok(())
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
    limits: CaptureLimits,
    budget: Budget,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], limits: CaptureLimits) -> Result<Self, CaptureError> {
        bounded(bytes.len(), limits.max_bytes)?;
        Ok(Self {
            bytes,
            offset: 0,
            limits,
            budget: Budget::new(limits.max_bytes),
        })
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], CaptureError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or(CaptureError::InvalidEncoding)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(CaptureError::InvalidEncoding)?;
        self.offset = end;
        Ok(value)
    }

    fn byte(&mut self) -> Result<u8, CaptureError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, CaptureError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| CaptureError::InvalidEncoding)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, CaptureError> {
        Ok(u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| CaptureError::InvalidEncoding)?,
        ))
    }
    fn i64(&mut self) -> Result<i64, CaptureError> {
        Ok(i64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| CaptureError::InvalidEncoding)?,
        ))
    }
    fn flag(&mut self) -> Result<bool, CaptureError> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CaptureError::InvalidEncoding),
        }
    }
    fn count(&mut self, maximum: usize) -> Result<usize, CaptureError> {
        let count = usize::try_from(self.u64()?).map_err(|_| CaptureError::LimitExceeded)?;
        bounded(count, maximum)?;
        Ok(count)
    }
    fn minimum_bytes(&self, count: usize, bytes_per_element: usize) -> Result<(), CaptureError> {
        let required = count
            .checked_mul(bytes_per_element)
            .ok_or(CaptureError::LimitExceeded)?;
        if required > self.bytes.len() - self.offset {
            Err(CaptureError::InvalidEncoding)
        } else {
            Ok(())
        }
    }
    fn header(&mut self, magic: &[u8; 8]) -> Result<(), CaptureError> {
        if self.take(8)? != magic {
            return Err(CaptureError::InvalidEncoding);
        }
        if self.u32()? != CAPTURE_CODEC_VERSION {
            return Err(CaptureError::UnsupportedVersion);
        }
        Ok(())
    }
    fn string(&mut self) -> Result<String, CaptureError> {
        let count = self.count(self.limits.max_value_bytes)?;
        let value = self.take(count)?;
        copy_string(value, self.limits, &mut self.budget)
    }
    fn optional_string(&mut self) -> Result<Option<String>, CaptureError> {
        if self.flag()? {
            Ok(Some(self.string()?))
        } else {
            Ok(None)
        }
    }
    fn owned_bytes(&mut self) -> Result<Vec<u8>, CaptureError> {
        let count = self.count(self.limits.max_value_bytes)?;
        let value = self.take(count)?;
        let mut output = reserved::<u8>(count, &mut self.budget)?;
        output.extend_from_slice(value);
        Ok(output)
    }
    fn finish(&self) -> Result<(), CaptureError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(CaptureError::InvalidEncoding)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_writes_grow_geometrically_and_charge_spare_capacity() {
        let mut budget = Budget::new(4096);
        let mut writer = Writer::new(CaptureLimits::default(), &mut budget);
        let mut capacity = 0;
        let mut changes = 0;
        for _ in 0..1024 {
            writer.byte(1).unwrap();
            if writer.bytes.capacity() != capacity {
                changes += 1;
                capacity = writer.bytes.capacity();
            }
            assert_eq!(writer.budget.remaining + capacity, 4096);
        }
        assert!(changes <= 11, "small writes repeatedly reallocated");
    }

    #[test]
    fn growth_stays_within_remaining_budget() {
        let mut budget = Budget::new(17);
        let mut writer = Writer::new(CaptureLimits::default(), &mut budget);
        writer.raw(&[7; 9]).unwrap();
        writer.raw(&[8; 8]).unwrap();
        assert_eq!(writer.bytes.len(), 17);
        assert_eq!(writer.budget.remaining, 0);
        let capacity = writer.bytes.capacity();
        assert_eq!(writer.byte(9), Err(CaptureError::LimitExceeded));
        assert_eq!(writer.bytes.capacity(), capacity);
        assert_eq!(writer.bytes.len(), 17);
    }

    #[test]
    fn small_writes_stay_geometric_at_a_non_power_of_two_budget() {
        let mut budget = Budget::new(3000);
        let mut writer = Writer::new(CaptureLimits::default(), &mut budget);
        let mut capacity = 0;
        let mut changes = 0;
        for _ in 0..3000 {
            writer.byte(1).unwrap();
            if writer.bytes.capacity() != capacity {
                changes += 1;
                capacity = writer.bytes.capacity();
            }
        }
        assert_eq!(writer.budget.remaining, 0);
        assert!(changes <= 13, "near-budget writes repeatedly reallocated");
    }
}
