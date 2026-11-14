//! Cooperative database entry order for authority-changing maintenance.
//! This is neither a queue publication check nor a guard on arbitrary owner SQL.

use sqlx::{Connection, PgConnection, Postgres, Transaction};

// Fixed "MTRONAUT" namespace. Keep distinct from identity capture and SQLx's
// migration locks. A future publisher must use this same key in shared mode.
const AUTHORITY_KEY: i64 = 0x4d54_524f_4e41_5554;

/// Begin the writer's transaction before any history/identity table access.
/// The lock-acquisition statement may have a pre-wait snapshot; subsequent
/// READ COMMITTED commands must take the authoritative fresh observations.
pub(crate) async fn begin_writer(
    connection: &mut PgConnection,
) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
    let mut transaction = connection.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(AUTHORITY_KEY)
        .execute(&mut *transaction)
        .await?;
    Ok(transaction)
}

/// SQLx commits individual migrations itself, so a transaction lock acquired
/// in autocommit mode would be ineffective. The caller owns a dedicated,
/// non-pooled connection and must drop it on every outcome. Take this session
/// lock before SQLx's own migration lock and retain it through all commits.
pub(crate) async fn enter_schema_maintenance(
    connection: &mut PgConnection,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_catalog.pg_advisory_lock($1)")
        .bind(AUTHORITY_KEY)
        .execute(connection)
        .await?;
    Ok(())
}
