use sqlx::{
    ConnectOptions, Connection, PgConnection, SqlSafeStr,
    migrate::{Migration, MigrationType, Migrator},
    postgres::PgConnectOptions,
};
use std::time::Duration;

pub const RUNTIME_SCHEMA_CONTRACT_VERSION: i64 = 1;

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
        Migration::new(
            41,
            "message trace client ip".into(),
            MigrationType::Simple,
            include_str!("../migrations/0041_message_trace_client_ip.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            42,
            "admin roles".into(),
            MigrationType::Simple,
            include_str!("../migrations/0042_admin_roles.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            43,
            "domain admins".into(),
            MigrationType::Simple,
            include_str!("../migrations/0043_domain_admins.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            44,
            "passkeys".into(),
            MigrationType::Simple,
            include_str!("../migrations/0044_passkeys.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            45,
            "submission limit notice mail".into(),
            MigrationType::Simple,
            include_str!("../migrations/0045_submission_limit_notice_mail.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            46,
            "admin tokens follow owner role".into(),
            MigrationType::Simple,
            include_str!("../migrations/0046_admin_tokens_follow_owner_role.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            47,
            "default sending limits".into(),
            MigrationType::Simple,
            include_str!("../migrations/0047_default_sending_limits.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            48,
            "default attachment rules".into(),
            MigrationType::Simple,
            include_str!("../migrations/0048_default_attachment_rules.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            49,
            "mailbox admin extras".into(),
            MigrationType::Simple,
            include_str!("../migrations/0049_mailbox_admin_extras.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            50,
            "admin security".into(),
            MigrationType::Simple,
            include_str!("../migrations/0050_admin_security.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            51,
            "device setup links".into(),
            MigrationType::Simple,
            include_str!("../migrations/0051_device_setup_links.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            52,
            "jmap push subscriptions".into(),
            MigrationType::Simple,
            include_str!("../migrations/0052_jmap_push_subscriptions.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            53,
            "jmap push credentials".into(),
            MigrationType::Simple,
            include_str!("../migrations/0053_jmap_push_credentials.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            54,
            "imap annotations".into(),
            MigrationType::Simple,
            include_str!("../migrations/0054_imap_annotations.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            55,
            "shared auth state".into(),
            MigrationType::Simple,
            include_str!("../migrations/0055_shared_auth_state.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            56,
            "admin notify email".into(),
            MigrationType::Simple,
            include_str!("../migrations/0056_admin_notify_email.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            57,
            "login known ips".into(),
            MigrationType::Simple,
            include_str!("../migrations/0057_login_known_ips.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            58,
            "webmail push subscriptions".into(),
            MigrationType::Simple,
            include_str!("../migrations/0058_webmail_push_subscriptions.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            59,
            "mailbox resources".into(),
            MigrationType::Simple,
            include_str!("../migrations/0059_mailbox_resources.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            60,
            "admin alert actions".into(),
            MigrationType::Simple,
            include_str!("../migrations/0060_admin_alert_actions.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            61,
            "reserved dkim local parts".into(),
            MigrationType::Simple,
            include_str!("../migrations/0061_reserved_dkim_local_parts.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            62,
            "mailbox lifecycle".into(),
            MigrationType::Simple,
            include_str!("../migrations/0062_mailbox_lifecycle.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            63,
            "secret reseal".into(),
            MigrationType::Simple,
            include_str!("../migrations/0063_secret_reseal.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            64,
            "audit fixes".into(),
            MigrationType::Simple,
            include_str!("../migrations/0064_audit_fixes.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            65,
            "round 2 audit fixes".into(),
            MigrationType::Simple,
            include_str!("../migrations/0065_audit_r2_fixes.sql").into_sql_str(),
            false,
        ),
    ]);
    // Set from the first release, independently of user-controlled search_path.
    migrator.dangerous_set_table_name("rmail._sqlx_migrations");
    migrator
}

/// Every migration version this build carries.
pub fn versions() -> Vec<i64> {
    migrations()
        .migrations
        .iter()
        .map(|migration| migration.version)
        .collect()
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
        assert_eq!(versions, (1..=65).collect::<Vec<_>>());
    }
}
