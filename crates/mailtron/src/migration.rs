use sqlx::{
    ConnectOptions, Connection, PgConnection, SqlSafeStr,
    migrate::{Migration, MigrationType, Migrator},
    postgres::PgConnectOptions,
};
use std::time::Duration;

pub const SCHEMA_VERSION: i64 = 1;

/// Embedded, immutable migrations. SQLx provides transactional application,
/// checksum validation and PostgreSQL advisory locking; never disable locking.
fn migrations() -> Migrator {
    let mut migrator = Migrator::with_migrations(vec![Migration::new(
        1,
        "runtime configuration".into(),
        MigrationType::Simple,
        include_str!("../migrations/0001_runtime.sql").into_sql_str(),
        false,
    )]);
    // Set from the first release, independently of user-controlled search_path.
    migrator.dangerous_set_table_name("mailtron._sqlx_migrations");
    migrator
}

/// Explicit maintenance operation. Serving never invokes this function.
/// Errors intentionally omit SQL/driver details and credential-bearing input.
pub async fn run(url: &str) -> Result<(), &'static str> {
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| "invalid migration database configuration")?
        .options([
            ("search_path", "mailtron,pg_catalog"),
            ("statement_timeout", "30000"),
            ("lock_timeout", "10000"),
        ])
        .disable_statement_logging();
    let mut connection =
        tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
            .await
            .map_err(|_| "migration database connection timed out")?
            .map_err(|_| "migration database connection failed")?;

    // A dedicated connection is dropped on failure/timeout, releasing the
    // session lock and rolling back any uncommitted PostgreSQL transaction.
    let result = tokio::time::timeout(Duration::from_secs(60), migrations().run(&mut connection))
        .await
        .map_err(|_| "database migration timed out")?
        .map_err(|_| "database migration failed; verify permissions and migration history");
    drop(connection);
    result
}
