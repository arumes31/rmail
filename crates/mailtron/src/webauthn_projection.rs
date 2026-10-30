//! Maintenance-only WebAuthn projection bound to an existing exact capture.
//! Staging does not verify WebAuthn assertions, issue sessions, or activate users.

use crate::{
    identity_import::{IDENTITY_CAPTURE_LOCK, ImportError, match_existing_capture},
    identity_projection::{ProjectionStoreError as Error, StageLimits},
};
use mailtron_legacy::{
    capture::{CaptureError, PreparedCapture, prepare_capture},
    identity_projection::ColumnRef,
    webauthn_projection::{PreparedWebauthnProjection, WebauthnMappingV1},
};
use sqlx::{
    ConnectOptions, Connection, PgConnection, Postgres, QueryBuilder, Row, Transaction,
    postgres::PgConnectOptions,
};
use std::time::Duration;
use tokio::time::{Instant, timeout, timeout_at};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebauthnStageOutcome {
    Staged {
        generation_id: i64,
        credentials: usize,
    },
    AlreadyStaged {
        generation_id: i64,
    },
    AlreadyActive {
        generation_id: i64,
    },
}

/// Attach credentials to a still-staged identity generation from the same raw
/// capture. An active generation can only replay an already attached exact
/// origin; operational edits are neither compared nor reset on that replay.
/// No implicit capture, migration, identity staging or activation occurs.
///
/// Preparation budgets are separate from the connection/transaction deadlines.
/// SQL parameter buffers contain at most `batch_rows` prepared records; the
/// caller's projection and capture limits bound their field bytes, not RSS.
pub async fn stage_webauthn_projection(
    url: &str,
    source_key: &str,
    prepared: &PreparedWebauthnProjection<'_>,
    limits: StageLimits,
) -> Result<WebauthnStageOutcome, Error> {
    validate_input(source_key, limits)?;
    let material = prepare(prepared, limits)?;
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| Error::InvalidConfiguration)?
        .options([
            ("search_path", "mailtron,pg_catalog"),
            ("statement_timeout", "30000"),
            ("lock_timeout", "10000"),
        ])
        .disable_statement_logging();
    let mut connection = timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Database)?;
    let deadline = Instant::now() + limits.transaction_timeout;
    let (tx, outcome) = timeout_at(deadline, async {
        let mut tx = connection.begin().await.map_err(|_| Error::Database)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Database)?;
        crate::migration::validate_projection_history(&mut tx)
            .await
            .map_err(|_| Error::StorageContractMismatch)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(IDENTITY_CAPTURE_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Database)?;
        let import = match_existing_capture(
            &mut tx,
            source_key,
            &material.capture,
            material.tables,
            material.rows,
            limits.batch_rows,
        )
        .await
        .map_err(capture_error)?
        .ok_or(Error::CaptureNotFound)?;
        let outcome = store(
            &mut tx,
            prepared,
            &material,
            import,
            limits.batch_rows,
            false,
        )
        .await?;
        Ok::<_, Error>((tx, outcome))
    })
    .await
    .map_err(|_| Error::Timeout)??;
    if Instant::now() >= deadline {
        drop(tx);
        return Err(Error::Timeout);
    }
    match timeout_at(deadline, tx.commit()).await {
        Ok(Ok(())) => Ok(outcome),
        _ => Err(Error::CommitOutcomeUnknown),
    }
}

async fn store(
    tx: &mut Transaction<'_, Postgres>,
    prepared: &PreparedWebauthnProjection<'_>,
    material: &Material,
    import: i64,
    batch: usize,
    require_existing: bool,
) -> Result<WebauthnStageOutcome, Error> {
    let generation = sqlx::query("SELECT id, status='active' AS active, status='staged' AS staged FROM mailtron.identity_generations WHERE import_id=$1 FOR UPDATE")
        .bind(import).fetch_optional(&mut **tx).await.map_err(|_| Error::Database)?
        .ok_or(Error::InvalidInput)?;
    let generation_id: i64 = generation.try_get("id").map_err(|_| Error::Database)?;
    let active: bool = generation.try_get("active").map_err(|_| Error::Database)?;
    let staged: bool = generation.try_get("staged").map_err(|_| Error::Database)?;
    let singleton = sqlx::query("SELECT generation_id,revision,activation_intent IS NULL AS empty_intent FROM mailtron.identity_activation WHERE singleton FOR UPDATE")
        .fetch_optional(&mut **tx).await.map_err(|_| Error::Database)?
        .ok_or(Error::StorageContractMismatch)?;
    let active_id: Option<i64> = singleton
        .try_get("generation_id")
        .map_err(|_| Error::Database)?;
    let revision: i64 = singleton.try_get("revision").map_err(|_| Error::Database)?;
    let empty_intent: bool = singleton
        .try_get("empty_intent")
        .map_err(|_| Error::Database)?;
    if (!active && !staged)
        || active != (active_id == Some(generation_id))
        || revision <= 0
        || active_id.is_none() != empty_intent
    {
        return Err(Error::ReplayConflict);
    }
    let count = integer(prepared.rows().len())?;
    let exact: Option<bool> = sqlx::query_scalar("SELECT mapping=$2 AND credential_count=$3 FROM mailtron.identity_webauthn_projections WHERE generation_id=$1 FOR UPDATE")
        .bind(generation_id).bind(material.mapping.as_slice()).bind(count)
        .fetch_optional(&mut **tx).await.map_err(|_| Error::Database)?;
    if let Some(exact) = exact {
        if !exact {
            return Err(Error::ReplayConflict);
        }
        if active {
            return Ok(WebauthnStageOutcome::AlreadyActive { generation_id });
        }
        rows(tx, prepared, material, generation_id, import, batch, true).await?;
        return Ok(WebauthnStageOutcome::AlreadyStaged { generation_id });
    }
    if require_existing {
        return Err(Error::InvalidInput);
    }
    if active {
        // Never introduce previously unapproved credentials into an active view.
        return Err(Error::AlreadyInitialized);
    }
    let existing: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mailtron.identity_webauthn WHERE generation_id=$1",
    )
    .bind(generation_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| Error::Database)?;
    if existing != 0 {
        return Err(Error::ReplayConflict);
    }
    sqlx::query("INSERT INTO mailtron.identity_webauthn_projections(generation_id,mapping,credential_count) VALUES($1,$2,$3)")
        .bind(generation_id).bind(material.mapping.as_slice()).bind(count)
        .execute(&mut **tx).await.map_err(|_| Error::Database)?;
    rows(tx, prepared, material, generation_id, import, batch, false).await?;
    Ok(WebauthnStageOutcome::Staged {
        generation_id,
        credentials: prepared.rows().len(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn rows(
    tx: &mut Transaction<'_, Postgres>,
    prepared: &PreparedWebauthnProjection<'_>,
    material: &Material,
    generation: i64,
    import: i64,
    batch: usize,
    compare: bool,
) -> Result<(), Error> {
    if compare {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mailtron.identity_webauthn WHERE generation_id=$1",
        )
        .bind(generation)
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Database)?;
        if count != integer(prepared.rows().len())? {
            return Err(Error::ReplayConflict);
        }
    }
    let table_ordinal = integer(material.table)?;
    let table = &material.capture.tables()[material.table];
    for (batch_index, records) in table.rows().chunks(batch).enumerate() {
        let base = batch_index.checked_mul(batch).ok_or(Error::LimitExceeded)?;
        let prefix = if compare {
            "WITH expected(generation_id,import_id,source_table_ordinal,source_row_ordinal,revision,id,box_address,credential_id,public_key,sign_count,session_password,session_password_expires_legacy,aaguid,created_legacy,updated_legacy,last_used_legacy) AS ("
        } else {
            "INSERT INTO mailtron.identity_webauthn(generation_id,import_id,source_table_ordinal,source_row_ordinal,revision,id,box_address,credential_id,public_key,sign_count,session_password,session_password_expires_legacy,aaguid,created_legacy,updated_legacy,last_used_legacy) "
        };
        let mut query = QueryBuilder::<Postgres>::new(prefix);
        query.push_values(records.iter().enumerate(), |mut values, (index, record)| {
            let row = &prepared.rows()[record.source_row_index()];
            values
                .push_bind(generation)
                .push_bind(import)
                .push_bind(table_ordinal)
                .push_bind((base + index) as i64)
                .push_bind(1i64)
                .push_bind(row.id)
                .push_bind(row.box_address)
                .push_bind(row.credential_id)
                .push_bind(row.public_key)
                .push_bind(row.sign_count)
                .push_bind(row.session_password)
                .push_bind(row.session_password_expires_legacy)
                .push_bind(row.aaguid)
                .push_bind(row.created_legacy)
                .push_bind(row.updated_legacy)
                .push_bind(row.last_used_legacy);
        });
        if compare {
            query.push(") SELECT count(*) FROM mailtron.identity_webauthn stored JOIN expected ON stored.generation_id=expected.generation_id AND stored.id=expected.id");
            query.push(" AND stored.import_id IS NOT DISTINCT FROM expected.import_id AND stored.source_table_ordinal IS NOT DISTINCT FROM expected.source_table_ordinal AND stored.source_row_ordinal IS NOT DISTINCT FROM expected.source_row_ordinal AND stored.revision IS NOT DISTINCT FROM expected.revision AND stored.box_address IS NOT DISTINCT FROM expected.box_address AND stored.credential_id IS NOT DISTINCT FROM expected.credential_id AND stored.public_key IS NOT DISTINCT FROM expected.public_key AND stored.sign_count IS NOT DISTINCT FROM expected.sign_count AND stored.session_password IS NOT DISTINCT FROM expected.session_password AND stored.session_password_expires_legacy IS NOT DISTINCT FROM expected.session_password_expires_legacy AND stored.aaguid IS NOT DISTINCT FROM expected.aaguid AND stored.created_legacy IS NOT DISTINCT FROM expected.created_legacy AND stored.updated_legacy IS NOT DISTINCT FROM expected.updated_legacy AND stored.last_used_legacy IS NOT DISTINCT FROM expected.last_used_legacy");
            let matched: i64 = query
                .build()
                .persistent(false)
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| Error::Database)?
                .try_get(0)
                .map_err(|_| Error::Database)?;
            if matched != integer(records.len())? {
                return Err(Error::ReplayConflict);
            }
        } else {
            query
                .build()
                .persistent(false)
                .execute(&mut **tx)
                .await
                .map_err(|_| Error::Database)?;
        }
    }
    Ok(())
}

pub(crate) struct Material {
    capture: PreparedCapture,
    mapping: Vec<u8>,
    table: usize,
    tables: i64,
    rows: i64,
}

impl Material {
    pub(crate) fn mapping(&self) -> &[u8] {
        &self.mapping
    }
}

/// Caller owns the common maintenance lock and activation transaction. This
/// check never inserts a missing marker or rows, even for an empty projection.
pub(crate) async fn validate_activation(
    tx: &mut Transaction<'_, Postgres>,
    source: &str,
    expected_import: i64,
    prepared: &PreparedWebauthnProjection<'_>,
    material: &Material,
    batch: usize,
) -> Result<(), Error> {
    let import = match_existing_capture(
        tx,
        source,
        &material.capture,
        material.tables,
        material.rows,
        batch,
    )
    .await
    .map_err(capture_error)?
    .ok_or(Error::CaptureNotFound)?;
    if import != expected_import {
        return Err(Error::ReplayConflict);
    }
    store(tx, prepared, material, import, batch, true).await?;
    Ok(())
}

pub(crate) fn prepare(
    prepared: &PreparedWebauthnProjection<'_>,
    limits: StageLimits,
) -> Result<Material, Error> {
    let mapping = encode_mapping(prepared.mapping(), limits.max_mapping_bytes)?;
    let capture =
        prepare_capture(prepared.validated(), limits.capture).map_err(|error| match error {
            CaptureError::LimitExceeded => Error::LimitExceeded,
            _ => Error::InvalidInput,
        })?;
    let table = capture
        .tables()
        .iter()
        .position(|table| table.name() == prepared.mapping().table)
        .ok_or(Error::InvalidInput)?;
    if capture.tables()[table].rows().len() != prepared.rows().len()
        || prepared
            .rows()
            .iter()
            .enumerate()
            .any(|(index, row)| row.source_row_index != index)
        || capture.tables()[table]
            .rows()
            .iter()
            .any(|row| row.source_row_index() >= prepared.rows().len())
    {
        return Err(Error::InvalidInput);
    }
    let tables = integer(capture.tables().len())?;
    let count = capture.tables().iter().try_fold(0usize, |total, table| {
        total
            .checked_add(table.rows().len())
            .ok_or(Error::LimitExceeded)
    })?;
    let rows = integer(count)?;
    integer(prepared.rows().len())?;
    Ok(Material {
        capture,
        mapping,
        table,
        tables,
        rows,
    })
}

fn integer(value: usize) -> Result<i64, Error> {
    i64::try_from(value).map_err(|_| Error::LimitExceeded)
}

fn validate_input(source: &str, limits: StageLimits) -> Result<(), Error> {
    if !(1..=256).contains(&limits.batch_rows)
        || limits.transaction_timeout.is_zero()
        || limits.transaction_timeout > Duration::from_secs(60)
    {
        return Err(Error::InvalidConfiguration);
    }
    if source.is_empty()
        || source.len() > 256
        || !source
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn capture_error(error: ImportError) -> Error {
    match error {
        ImportError::ReplayConflict => Error::ReplayConflict,
        ImportError::LimitExceeded => Error::LimitExceeded,
        ImportError::StorageContractMismatch => Error::StorageContractMismatch,
        ImportError::InvalidInput => Error::InvalidInput,
        ImportError::InvalidConfiguration => Error::InvalidConfiguration,
        ImportError::Timeout => Error::Timeout,
        ImportError::CommitOutcomeUnknown => Error::CommitOutcomeUnknown,
        ImportError::Database => Error::Database,
    }
}

// Domain-separated mapping contract, fixed semantic field order and framed
// names/ordinals/nullability. Descriptor identity is in the exact raw capture.
fn encode_mapping(mapping: &WebauthnMappingV1<'_>, limit: usize) -> Result<Vec<u8>, Error> {
    let mut count = Writer {
        bytes: None,
        len: 0,
        limit,
    };
    mapping_fields(&mut count, mapping)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(count.len)
        .map_err(|_| Error::LimitExceeded)?;
    if bytes.capacity() > limit {
        return Err(Error::LimitExceeded);
    }
    let mut writer = Writer {
        bytes: Some(bytes),
        len: 0,
        limit: count.len,
    };
    mapping_fields(&mut writer, mapping)?;
    writer.bytes.ok_or(Error::InvalidInput)
}

struct Writer {
    bytes: Option<Vec<u8>>,
    len: usize,
    limit: usize,
}
impl Writer {
    fn raw(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let next = self
            .len
            .checked_add(bytes.len())
            .filter(|n| *n <= self.limit)
            .ok_or(Error::LimitExceeded)?;
        if let Some(buffer) = &mut self.bytes {
            buffer.extend_from_slice(bytes);
        }
        self.len = next;
        Ok(())
    }
    fn frame(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.raw(
            &u64::try_from(bytes.len())
                .map_err(|_| Error::LimitExceeded)?
                .to_be_bytes(),
        )?;
        self.raw(bytes)
    }
    fn column(&mut self, column: ColumnRef<'_>) -> Result<(), Error> {
        self.frame(column.name.as_bytes())?;
        self.raw(
            &u64::try_from(column.ordinal)
                .map_err(|_| Error::LimitExceeded)?
                .to_be_bytes(),
        )?;
        self.raw(&[u8::from(column.null_allowed)])
    }
}
fn mapping_fields(writer: &mut Writer, mapping: &WebauthnMappingV1<'_>) -> Result<(), Error> {
    writer.raw(b"MTWMAP\0\0")?;
    writer.raw(&1u32.to_be_bytes())?;
    writer.frame(mapping.table.as_bytes())?;
    let columns = &mapping.columns;
    for column in [
        columns.id,
        columns.box_address,
        columns.credential_id,
        columns.public_key,
        columns.sign_count,
        columns.session_password,
        columns.session_password_expires_legacy,
        columns.aaguid,
        columns.created_legacy,
        columns.updated_legacy,
        columns.last_used_legacy,
    ] {
        writer.column(column)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_and_transaction_limits_are_explicit() {
        for source in ["", "private\nsource", "secret source", "ü"] {
            assert_eq!(
                validate_input(source, StageLimits::default()),
                Err(Error::InvalidInput)
            );
        }
        assert_eq!(
            validate_input(&"a".repeat(257), StageLimits::default()),
            Err(Error::InvalidInput)
        );
        assert!(validate_input("source.1:test-2_3", StageLimits::default()).is_ok());
        for batch_rows in [0, 257] {
            assert_eq!(
                validate_input(
                    "source",
                    StageLimits {
                        batch_rows,
                        ..StageLimits::default()
                    }
                ),
                Err(Error::InvalidConfiguration)
            );
        }
        for transaction_timeout in [Duration::ZERO, Duration::from_secs(61)] {
            assert_eq!(
                validate_input(
                    "source",
                    StageLimits {
                        transaction_timeout,
                        ..StageLimits::default()
                    }
                ),
                Err(Error::InvalidConfiguration)
            );
        }
    }

    #[test]
    fn mapping_writer_bounds_before_extending() {
        let mut writer = Writer {
            bytes: Some(Vec::with_capacity(3)),
            len: 0,
            limit: 3,
        };
        writer.raw(b"abc").unwrap();
        assert_eq!(writer.raw(b"private"), Err(Error::LimitExceeded));
        assert_eq!(writer.len, 3);
        assert_eq!(writer.bytes.unwrap(), b"abc");
    }
}
