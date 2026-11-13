use sqlx::{
    ConnectOptions, Connection, PgConnection, SqlSafeStr,
    migrate::{Migration, MigrationType, Migrator},
    postgres::PgConnectOptions,
};
use std::time::Duration;

pub const RUNTIME_SCHEMA_CONTRACT_VERSION: i64 = 1;
pub(crate) const IDENTITY_CAPTURE_STORAGE_VERSION: i64 = 2;
pub(crate) const IDENTITY_PROJECTION_STORAGE_VERSION: i64 = 1;

/// Embedded, immutable migrations. SQLx provides transactional application,
/// checksum validation and PostgreSQL advisory locking; never disable locking.
fn migrations() -> Migrator {
    let mut migrator = Migrator::with_migrations(vec![
        Migration::new(
            1,
            "runtime configuration".into(),
            MigrationType::Simple,
            include_str!("../migrations/0001_runtime.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            2,
            "private identity capture".into(),
            MigrationType::Simple,
            include_str!("../migrations/0002_identity_capture.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            3,
            "typed identity projection".into(),
            MigrationType::Simple,
            include_str!("../migrations/0003_identity_projection.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            4,
            "WebAuthn session projection".into(),
            MigrationType::Simple,
            include_str!("../migrations/0004_webauthn_projection.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            5,
            "SMTP password candidates".into(),
            MigrationType::Simple,
            include_str!("../migrations/0005_smtp_auth.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            6,
            "SMTP credential provenance".into(),
            MigrationType::Simple,
            include_str!("../migrations/0006_smtp_credentials.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            7,
            "database-issued SMTP auth versions".into(),
            MigrationType::Simple,
            include_str!("../migrations/0007_auth_versions.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            8,
            "SMTP sender account context".into(),
            MigrationType::Simple,
            include_str!("../migrations/0008_sender_context.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            9,
            "SMTP sender policy settings and alias context".into(),
            MigrationType::Simple,
            include_str!("../migrations/0009_sender_policy.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            10,
            "SMTP recipient context and routing versions".into(),
            MigrationType::Simple,
            include_str!("../migrations/0010_recipient_context.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            11,
            "private unpublished queue payload preparation".into(),
            MigrationType::Simple,
            include_str!("../migrations/0011_queue_payload.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            12,
            "aggregate private payload budget and bounded expiry reaping".into(),
            MigrationType::Simple,
            include_str!("../migrations/0012_queue_payload_budget.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            13,
            "authoritative Submission sending limits and guard bookkeeping".into(),
            MigrationType::Simple,
            include_str!("../migrations/0013_submission_limits.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            14,
            "durable antispam quarantine jobs over sealed payload preparations".into(),
            MigrationType::Simple,
            include_str!("../migrations/0014_antispam_quarantine.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            15,
            "privileged delivery access for released antispam quarantine jobs".into(),
            MigrationType::Simple,
            include_str!("../migrations/0015_antispam_quarantine_delivery.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            16,
            "bounded message header snapshots".into(),
            MigrationType::Simple,
            include_str!("../migrations/0016_message_headers.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            17,
            "relay-scoped daily Submission limits".into(),
            MigrationType::Simple,
            include_str!("../migrations/0017_submission_relay_limits.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            18,
            "relay-scoped Submission counter charging".into(),
            MigrationType::Simple,
            include_str!("../migrations/0018_submission_relay_counter.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            19,
            "payload preparation recovery status".into(),
            MigrationType::Simple,
            include_str!("../migrations/0019_queue_payload_status.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            20,
            "admin quarantine views and actions".into(),
            MigrationType::Simple,
            include_str!("../migrations/0020_quarantine_admin.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            21,
            "dedicated admin accounts".into(),
            MigrationType::Simple,
            include_str!("../migrations/0021_admin_users.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            22,
            "submission box and domain counter charging".into(),
            MigrationType::Simple,
            include_str!("../migrations/0022_submission_counter_charge.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            23,
            "native admin domain and mailbox edits".into(),
            MigrationType::Simple,
            include_str!("../migrations/0023_admin_identity_edits.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            24,
            "antispam score tiers".into(),
            MigrationType::Simple,
            include_str!("../migrations/0024_antispam_settings.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            25,
            "antispam quarantine tier".into(),
            MigrationType::Simple,
            include_str!("../migrations/0025_antispam_quarantine_tier.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            26,
            "allow and block lists".into(),
            MigrationType::Simple,
            include_str!("../migrations/0026_sender_lists.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            27,
            "mail flow rules".into(),
            MigrationType::Simple,
            include_str!("../migrations/0027_mail_rules.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            28,
            "rmail profile names".into(),
            MigrationType::Simple,
            include_str!("../migrations/0028_rmail_profile_names.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            29,
            "password change revokes sessions".into(),
            MigrationType::Simple,
            include_str!("../migrations/0029_password_change_revokes_sessions.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            30,
            "mailbox delete keeps shared homes".into(),
            MigrationType::Simple,
            include_str!("../migrations/0030_mailbox_delete_shared_home.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            31,
            "domain catch-all".into(),
            MigrationType::Simple,
            include_str!("../migrations/0031_domain_catch_all.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            32,
            "admin users management".into(),
            MigrationType::Simple,
            include_str!("../migrations/0032_admin_users_management.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            33,
            "message trace".into(),
            MigrationType::Simple,
            include_str!("../migrations/0033_message_trace.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            34,
            "admin totp and api tokens".into(),
            MigrationType::Simple,
            include_str!("../migrations/0034_admin_totp_and_api_tokens.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            35,
            "recipient copy to sent".into(),
            MigrationType::Simple,
            include_str!("../migrations/0035_recipient_copy_to_sent.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            36,
            "send-as aliases are enabled forward-only rows".into(),
            MigrationType::Simple,
            include_str!("../migrations/0036_sender_alias_redirect_only.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            37,
            "admin token owner totp step".into(),
            MigrationType::Simple,
            include_str!("../migrations/0037_admin_token_owner_totp_step.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            38,
            "smtp credential lookup".into(),
            MigrationType::Simple,
            include_str!("../migrations/0038_smtp_credential_lookup.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            39,
            "trace purge and mailbox paths".into(),
            MigrationType::Simple,
            include_str!("../migrations/0039_trace_purge_and_mailbox_paths.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            40,
            "admin audit".into(),
            MigrationType::Simple,
            include_str!("../migrations/0040_admin_audit.sql").into_sql_str(),
            false,
        ),
    ]);
    // Set from the first release, independently of user-controlled search_path.
    migrator.dangerous_set_table_name("rmail._sqlx_migrations");
    migrator
}

/// Reads the complete embedded migration history without migrating. This assumes
/// a trusted schema owner: a ledger is not an attestation of all current DDL or
/// privileges. It never fetches source values, SQL text or stored checksums.
pub(crate) async fn validate_history(connection: &mut PgConnection) -> Result<(), ()> {
    let migrator = migrations();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM rmail._sqlx_migrations")
        .fetch_one(&mut *connection)
        .await
        .map_err(|_| ())?;
    if count != i64::try_from(migrator.iter().count()).map_err(|_| ())? {
        return Err(());
    }
    for migration in migrator.iter() {
        let matches: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM rmail._sqlx_migrations WHERE version=$1 AND success AND checksum=$2)"
        ).bind(migration.version).bind(migration.checksum.as_ref())
            .fetch_one(&mut *connection).await.map_err(|_| ())?;
        if !matches {
            return Err(());
        }
    }
    Ok(())
}

/// The capture format remains version 2 after additive identity migrations.
pub(crate) async fn validate_capture_history(connection: &mut PgConnection) -> Result<(), ()> {
    validate_history(connection).await?;
    let matches: bool = sqlx::query_scalar(
        "SELECT count(*) = 1 AND coalesce(bool_and(version=$1), false) FROM rmail.identity_capture_schema"
    ).bind(IDENTITY_CAPTURE_STORAGE_VERSION)
        .fetch_one(&mut *connection).await.map_err(|_| ())?;
    if !matches {
        return Err(());
    }
    Ok(())
}

/// Projection relies on intact capture storage as well as its own marker.
/// As above, this is a history check, not a live DDL/privilege attestation.
pub(crate) async fn validate_projection_history(connection: &mut PgConnection) -> Result<(), ()> {
    validate_capture_history(connection).await?;
    let matches: bool = sqlx::query_scalar(
        "SELECT count(*) = 1 AND coalesce(bool_and(version=$1), false) FROM rmail.identity_projection_schema"
    ).bind(IDENTITY_PROJECTION_STORAGE_VERSION)
        .fetch_one(&mut *connection).await.map_err(|_| ())?;
    if !matches {
        return Err(());
    }
    Ok(())
}

/// Explicit maintenance operation. Serving never invokes this function.
/// Errors intentionally omit SQL/driver details and credential-bearing input.
pub async fn run(url: &str) -> Result<(), &'static str> {
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| "invalid migration database configuration")?
        .options([
            ("search_path", "rmail,pg_catalog"),
            ("statement_timeout", "30000"),
            ("lock_timeout", "10000"),
        ])
        .disable_statement_logging();
    let mut connection =
        tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
            .await
            .map_err(|_| "migration database connection timed out")?
            .map_err(|_| "migration database connection failed")?;

    // The common maintenance session lock spans SQLx's individual migration
    // commits. Acquire it before SQLx takes its own lock or reads history.
    // Drop this dedicated connection on every outcome; never return it to a
    // pool holding a session lock. The existing total deadline includes waiting.
    let result = tokio::time::timeout(Duration::from_secs(60), async {
        crate::authority_guard::enter_schema_maintenance(&mut connection)
            .await
            .map_err(|_| "database authority maintenance lock failed")?;
        migrations()
            .run(&mut connection)
            .await
            .map_err(|_| "database migration failed; verify permissions and migration history")
    })
    .await
    .map_err(|_| "database migration timed out")?;
    drop(connection);
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn submission_limits_migration_is_registered() {
        let versions: Vec<i64> = super::migrations().iter().map(|m| m.version).collect();
        assert_eq!(versions, (1..=40).collect::<Vec<_>>());
    }
}
