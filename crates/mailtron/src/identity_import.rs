//! Maintenance-only capture of private, descriptor-validated identity material.
//! Capturing is not operative user/domain activation or runtime readiness.

use mailtron_legacy::{
    capture::{
        CAPTURE_CODEC_VERSION, CaptureError, CaptureLimits, PreparedCapture, prepare_capture,
    },
    descriptor::ValidatedSnapshot,
};
use sqlx::{
    ConnectOptions, Connection, PgConnection, Postgres, QueryBuilder, Row, Transaction,
    postgres::PgConnectOptions,
};
use std::{fmt, time::Duration};
use tokio::time::{Instant, timeout, timeout_at};

// Fixed transaction-scoped namespace "MTRONIDC", independent of randomized
// language hashes and source-key contents. Serializes this maintenance slice.
pub(crate) const IDENTITY_CAPTURE_LOCK: i64 = 0x4d54_524f_4e49_4443;

#[derive(Clone, Copy)]
pub struct ImportLimits {
    pub capture: CaptureLimits,
    pub max_source_key_bytes: usize,
    pub batch_rows: usize,
    pub transaction_timeout: Duration,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self {
            capture: CaptureLimits::default(),
            max_source_key_bytes: 256,
            batch_rows: 128,
            transaction_timeout: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureOutcome {
    Captured {
        import_id: i64,
        tables: usize,
        rows: usize,
    },
    AlreadyCaptured {
        import_id: i64,
    },
}

/// Fixed categories only: never store DSNs, driver messages or private bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    InvalidInput,
    InvalidConfiguration,
    ReplayConflict,
    StorageContractMismatch,
    LimitExceeded,
    Database,
    Timeout,
    CommitOutcomeUnknown,
}

impl fmt::Display for ImportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "identity capture failed: {self:?}")
    }
}

impl std::error::Error for ImportError {}

/// The source key names a logical import slot, not a filesystem path or secret.
/// A validated descriptor is required before any database operation. This API
/// never runs schema migrations and never changes runtime readiness.
///
/// The transaction deadline covers BEGIN, history validation, lock acquisition,
/// replay checks and inserts through COMMIT. Connection establishment has a
/// separate five-second bound; synchronous bounded preparation happens first.
/// Driver parameter buffers are additional to the capture's own allocation
/// budget, bounded by each batch and the prepared input. Untrusted database
/// payloads are compared inside PostgreSQL and are never loaded into Rust.
/// The privileged schema owner is a trusted deployment boundary: migration
/// checksums/markers are not a full live DDL or ACL attestation.
pub async fn capture_identity_snapshot(
    url: &str,
    source_key: &str,
    validated: &ValidatedSnapshot<'_>,
    limits: ImportLimits,
) -> Result<CaptureOutcome, ImportError> {
    validate_input(source_key, limits)?;
    let capture = prepare_capture(validated, limits.capture).map_err(|error| match error {
        CaptureError::LimitExceeded => ImportError::LimitExceeded,
        _ => ImportError::InvalidInput,
    })?;
    let table_count = to_i64(capture.tables().len())?;
    let row_count = capture.tables().iter().try_fold(0usize, |count, table| {
        count
            .checked_add(table.rows().len())
            .ok_or(ImportError::LimitExceeded)
    })?;
    let row_count_sql = to_i64(row_count)?;
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| ImportError::InvalidConfiguration)?
        .options([
            ("search_path", "mailtron,pg_catalog"),
            ("statement_timeout", "30000"),
            ("lock_timeout", "10000"),
        ])
        .disable_statement_logging();
    let mut connection = timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .map_err(|_| ImportError::Timeout)?
        .map_err(|_| ImportError::Database)?;
    let deadline = Instant::now() + limits.transaction_timeout;
    let before_commit = timeout_at(deadline, async {
        let mut transaction = connection
            .begin()
            .await
            .map_err(|_| ImportError::Database)?;
        // Inherited REPEATABLE READ/SERIALIZABLE would retain a snapshot taken
        // before waiting for the advisory lock and miss the preceding winner.
        // Choose the required statement-snapshot contract before any read.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *transaction)
            .await
            .map_err(|_| ImportError::Database)?;
        // No migrations or schema repair. The helper validates exact accepted
        // history and the separate capture contract, not runtime readiness.
        crate::migration::validate_capture_history(&mut transaction)
            .await
            .map_err(|_| ImportError::StorageContractMismatch)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(IDENTITY_CAPTURE_LOCK)
            .execute(&mut *transaction)
            .await
            .map_err(|_| ImportError::Database)?;
        let outcome = capture_in_transaction(
            &mut transaction,
            source_key,
            &capture,
            table_count,
            row_count_sql,
            row_count,
            limits.batch_rows,
        )
        .await?;
        Ok::<_, ImportError>((transaction, outcome))
    })
    .await;
    let (transaction, outcome) = match before_commit {
        Ok(result) => result?,
        Err(_) => return Err(ImportError::Timeout),
    };
    // There has been no COMMIT attempt before this point. Dropping a timed-out
    // transaction and its dedicated connection aborts all uncommitted writes.
    if Instant::now() >= deadline {
        drop(transaction);
        return Err(ImportError::Timeout);
    }
    // Once COMMIT may have reached the server, any error/timeout is uncertain.
    // An identical retry resolves that uncertainty by exact replay comparison.
    let committed = timeout_at(deadline, transaction.commit()).await;
    // The dedicated connection is dropped on every return, after any remaining
    // transaction/result temporaries; it is never returned to a shared pool.
    match committed {
        Ok(Ok(())) => Ok(outcome),
        _ => Err(ImportError::CommitOutcomeUnknown),
    }
}

fn validate_input(source_key: &str, limits: ImportLimits) -> Result<(), ImportError> {
    if !(1..=256).contains(&limits.max_source_key_bytes)
        || !(1..=256).contains(&limits.batch_rows)
        || limits.transaction_timeout.is_zero()
        || limits.transaction_timeout > Duration::from_secs(60)
    {
        return Err(ImportError::InvalidConfiguration);
    }
    if source_key.is_empty()
        || source_key.len() > limits.max_source_key_bytes
        || !source_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(ImportError::InvalidInput);
    }
    Ok(())
}

fn to_i64(value: usize) -> Result<i64, ImportError> {
    i64::try_from(value).map_err(|_| ImportError::LimitExceeded)
}

async fn capture_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    source_key: &str,
    capture: &PreparedCapture,
    table_count: i64,
    row_count_sql: i64,
    row_count: usize,
    batch_rows: usize,
) -> Result<CaptureOutcome, ImportError> {
    if let Some(import_id) = match_existing_capture(
        transaction,
        source_key,
        capture,
        table_count,
        row_count_sql,
        batch_rows,
    )
    .await?
    {
        return Ok(CaptureOutcome::AlreadyCaptured { import_id });
    }
    let import_id: i64 = sqlx::query_scalar(
        "INSERT INTO mailtron.identity_imports
         (source_key,codec_version,descriptor,fingerprint,table_count,row_count,status)
         VALUES ($1,$2,$3,$4,$5,$6,'captured') RETURNING id",
    )
    .bind(source_key)
    .bind(CAPTURE_CODEC_VERSION as i32)
    .bind(capture.descriptor_bytes())
    .bind(capture.fingerprint().as_slice())
    .bind(table_count)
    .bind(row_count_sql)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| ImportError::Database)?;
    for (table_ordinal, table) in capture.tables().iter().enumerate() {
        let table_ordinal = to_i64(table_ordinal)?;
        for (batch_index, rows) in table.rows().chunks(batch_rows).enumerate() {
            let base = batch_index
                .checked_mul(batch_rows)
                .ok_or(ImportError::LimitExceeded)?;
            // All ordinals are bounded by row_count already checked for bigint.
            let mut query = QueryBuilder::<Postgres>::new(
                "INSERT INTO mailtron.identity_import_rows (import_id,table_ordinal,ordinal,rowid,payload) ",
            );
            query.push_values(rows.iter().enumerate(), |mut values, (index, row)| {
                values
                    .push_bind(import_id)
                    .push_bind(table_ordinal)
                    .push_bind((base + index) as i64)
                    .push_bind(row.rowid())
                    .push_bind(row.payload());
            });
            query
                .build()
                .persistent(false)
                .execute(&mut **transaction)
                .await
                .map_err(|_| ImportError::Database)?;
        }
    }
    Ok(CaptureOutcome::Captured {
        import_id,
        tables: capture.tables().len(),
        rows: row_count,
    })
}

// Caller holds IDENTITY_CAPTURE_LOCK and validates a nonzero bounded batch.
// Read-only shared matcher; no capture insertion, repair or digest-only trust.
pub(crate) async fn match_existing_capture(
    transaction: &mut Transaction<'_, Postgres>,
    source_key: &str,
    capture: &PreparedCapture,
    table_count: i64,
    row_count_sql: i64,
    batch_rows: usize,
) -> Result<Option<i64>, ImportError> {
    // Only an ID and equality boolean leave PostgreSQL. Descriptor/fingerprint
    // and status/counts are compared even when a digest appears to match.
    let existing = sqlx::query(
        "SELECT id, COALESCE(codec_version = $2 AND descriptor = $3 AND fingerprint = $4
            AND table_count = $5 AND row_count = $6 AND status = 'captured', false) AS exact
         FROM mailtron.identity_imports WHERE source_key = $1 FOR UPDATE",
    )
    .bind(source_key)
    .bind(CAPTURE_CODEC_VERSION as i32)
    .bind(capture.descriptor_bytes())
    .bind(capture.fingerprint().as_slice())
    .bind(table_count)
    .bind(row_count_sql)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| ImportError::Database)?;
    if let Some(existing) = existing {
        let import_id: i64 = existing.try_get("id").map_err(|_| ImportError::Database)?;
        let exact: bool = existing
            .try_get("exact")
            .map_err(|_| ImportError::Database)?;
        if !exact {
            return Err(ImportError::ReplayConflict);
        }
        let stored_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mailtron.identity_import_rows WHERE import_id = $1",
        )
        .bind(import_id)
        .fetch_one(&mut **transaction)
        .await
        .map_err(|_| ImportError::Database)?;
        if stored_count != row_count_sql {
            return Err(ImportError::ReplayConflict);
        }
        compare_rows(transaction, import_id, capture, batch_rows).await?;
        return Ok(Some(import_id));
    }
    Ok(None)
}

async fn compare_rows(
    transaction: &mut Transaction<'_, Postgres>,
    import_id: i64,
    capture: &PreparedCapture,
    batch_rows: usize,
) -> Result<(), ImportError> {
    // Empty tables remain represented by the descriptor and table count. The
    // enumerated position still advances, so their following ordinals agree.
    for (table_ordinal, table) in capture.tables().iter().enumerate() {
        let table_ordinal = to_i64(table_ordinal)?;
        for (batch_index, rows) in table.rows().chunks(batch_rows).enumerate() {
            let base = batch_index
                .checked_mul(batch_rows)
                .ok_or(ImportError::LimitExceeded)?;
            let mut query =
                QueryBuilder::<Postgres>::new("WITH expected(ordinal,rowid,payload) AS (");
            query.push_values(rows.iter().enumerate(), |mut values, (index, row)| {
                values
                    .push_bind((base + index) as i64)
                    .push_bind(row.rowid())
                    .push_bind(row.payload());
            });
            query
                .push(
                    ") SELECT count(*) FROM mailtron.identity_import_rows AS stored
                 JOIN expected ON stored.ordinal = expected.ordinal
                    AND stored.rowid IS NOT DISTINCT FROM expected.rowid
                    AND stored.payload = expected.payload
                 WHERE stored.import_id = ",
                )
                .push_bind(import_id)
                .push(" AND stored.table_ordinal = ")
                .push_bind(table_ordinal);
            let result = query
                .build()
                .persistent(false)
                .fetch_one(&mut **transaction)
                .await
                .map_err(|_| ImportError::Database)?;
            let matched: i64 = result.try_get(0).map_err(|_| ImportError::Database)?;
            if matched != to_i64(rows.len())? {
                return Err(ImportError::ReplayConflict);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mailtron_legacy::{
        descriptor::{DescriptorLimits, ExpectedDescriptor, validate_descriptor},
        snapshot::DatabaseSnapshot,
    };

    fn empty_fixture() -> (DatabaseSnapshot, ExpectedDescriptor) {
        // Independent explicit synthetic descriptor, not generated from source.
        (
            DatabaseSnapshot {
                format_version: 1,
                user_version: 0,
                application_id: 0,
                schema: vec![],
                tables: vec![],
            },
            ExpectedDescriptor {
                descriptor_version: 1,
                profile: "synthetic-empty-v1".into(),
                provenance: "independent unit fixture".into(),
                snapshot_format_version: 1,
                user_version: 0,
                application_id: 0,
                schema: vec![],
                tables: vec![],
            },
        )
    }

    #[tokio::test]
    async fn invalid_source_keys_are_rejected_before_database_access() {
        let (source, expected) = empty_fixture();
        let validated =
            validate_descriptor(&source, &expected, DescriptorLimits::default()).unwrap();
        for key in [
            "",
            "a/b",
            "a\\b",
            "a b",
            "é",
            "a\0b",
            "secret@example.invalid",
            "a\nb",
        ] {
            assert_eq!(
                capture_identity_snapshot("invalid-url", key, &validated, ImportLimits::default())
                    .await,
                Err(ImportError::InvalidInput)
            );
        }
        let long_key = "a".repeat(257);
        assert_eq!(
            capture_identity_snapshot(
                "invalid-url",
                &long_key,
                &validated,
                ImportLimits::default()
            )
            .await,
            Err(ImportError::InvalidInput)
        );
        assert_eq!(
            capture_identity_snapshot(
                "invalid-url",
                "abc",
                &validated,
                ImportLimits {
                    max_source_key_bytes: 2,
                    ..ImportLimits::default()
                }
            )
            .await,
            Err(ImportError::InvalidInput)
        );
    }

    #[tokio::test]
    async fn invalid_operation_limits_are_rejected_before_database_access() {
        let (source, expected) = empty_fixture();
        let validated =
            validate_descriptor(&source, &expected, DescriptorLimits::default()).unwrap();
        for limits in [
            ImportLimits {
                max_source_key_bytes: 0,
                ..ImportLimits::default()
            },
            ImportLimits {
                max_source_key_bytes: 257,
                ..ImportLimits::default()
            },
            ImportLimits {
                batch_rows: 0,
                ..ImportLimits::default()
            },
            ImportLimits {
                batch_rows: 257,
                ..ImportLimits::default()
            },
            ImportLimits {
                transaction_timeout: Duration::ZERO,
                ..ImportLimits::default()
            },
            ImportLimits {
                transaction_timeout: Duration::from_secs(61),
                ..ImportLimits::default()
            },
        ] {
            assert_eq!(
                capture_identity_snapshot("invalid-url", "fixture-1", &validated, limits).await,
                Err(ImportError::InvalidConfiguration)
            );
        }
    }

    #[tokio::test]
    async fn capture_budget_is_checked_before_connection_configuration() {
        let (source, expected) = empty_fixture();
        let validated =
            validate_descriptor(&source, &expected, DescriptorLimits::default()).unwrap();
        assert_eq!(
            capture_identity_snapshot(
                "invalid-url",
                "fixture-1",
                &validated,
                ImportLimits {
                    capture: CaptureLimits {
                        max_bytes: 0,
                        ..CaptureLimits::default()
                    },
                    ..ImportLimits::default()
                }
            )
            .await,
            Err(ImportError::LimitExceeded)
        );
    }

    #[tokio::test]
    async fn invalid_connection_configuration_is_redacted() {
        let (source, expected) = empty_fixture();
        let validated =
            validate_descriptor(&source, &expected, DescriptorLimits::default()).unwrap();
        let error = capture_identity_snapshot(
            "not-a-database-url secret-value",
            "fixture-1",
            &validated,
            ImportLimits::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(error, ImportError::InvalidConfiguration);
        assert!(!format!("{error:?} {error}").contains("secret-value"));
    }
}
