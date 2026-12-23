use rmail::tls_server::TlsSource;
use rmail_config::Config;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::{process::ExitCode, sync::Arc, time::Duration};

fn main() -> ExitCode {
    // Two rustls providers are compiled in, so libraries that call builder() need this default.
    let _ = rmail_tls::crypto_provider().install_default();
    // New mail, state and key files are private unless a site sets a wider mode explicitly.
    #[cfg(target_os = "linux")]
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    // Panic text may carry session data (addresses, commands): log the location only.
    std::panic::set_hook(Box::new(|info| {
        let at = info
            .location()
            .map_or_else(String::new, |l| format!(" at {}:{}", l.file(), l.line()));
        eprintln!("rmail: a task panicked{at}");
    }));
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("rmail: cannot start asynchronous runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run());
    // A kernel-blocked filesystem read cannot be cancelled by Tokio. Do not let
    // a stalled operator mount prevent process termination indefinitely.
    runtime.shutdown_timeout(Duration::from_secs(1));
    rmail::log_capture::finish();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("rmail: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match (args.first().and_then(|s| s.to_str()), args.len()) {
        (Some("check-config"), 1) => {
            let config = Config::from_env().map_err(rmail::startup_hint::config)?;
            config.database_url.parse::<PgConnectOptions>()
                .map_err(|_| "invalid PostgreSQL connection configuration")?;
            println!("configuration valid (syntax only; no services contacted)");
            Ok(())
        }
        (Some("serve"), 1) => serve().await,
        (Some("quota"), _) => rmail::quota_cli::run(&args).await,
        (Some("admin"), _) => rmail::admin_users::run(&args).await,
        (Some("backup"), _) => rmail::backup_web::run_cli(&args),
        (Some("import-legacy" | "import-legacy-users"), _) => {
            Err("the legacy import moved to the rmail-import image (Dockerfile target `import`)".into())
        }
        (Some("migrate"), 1) => {
            let url = std::env::var("MIGRATION_DATABASE_URL")
                .map_err(|_| "MIGRATION_DATABASE_URL is required and must be valid Unicode")?;
            rmail::migration::run(&url)
                .await
                .map_err(|error| format!("{error}; see doc/operations.md#database-unreachable"))?;
            println!("database migrations complete");
            Ok(())
        }
        (Some("doctor"), 1) => match rmail::doctor::cli().await? {
            true => Ok(()),
            false => Err("doctor found failing checks".into()),
        },
        (Some("healthcheck"), 1) => healthcheck(None).await,
        (Some("healthcheck"), 2) => healthcheck(args.get(1).and_then(|s| s.to_str())).await,
        (Some("--version"), 1) => {
            println!("rmail {}", rmail::VERSION);
            Ok(())
        }
        _ => Err("usage: rmail serve | migrate | quota show|set-user|remove-user|set-domain|remove-domain|set-warn|refresh-state | admin add|passwd|disable|enable|delete <username> | admin list | backup create|restore <from> <to> | check-config | doctor | healthcheck [target] | --version".into()),
    }
}

async fn serve() -> Result<(), String> {
    // Admin log viewer: keep the recent stderr lines (still printed as before).
    let log_ring = std::sync::Arc::new(rmail::log_capture::LogRing::default());
    if rmail::log_capture::install(log_ring.clone()).is_err() {
        eprintln!("rmail: log capture unavailable; the admin log viewer stays empty");
    }
    let config = Config::from_env().map_err(rmail::startup_hint::config)?;
    if let Some(domain) = &config.auth_default_domain {
        rmail::failure_throttle::set_default_domain(domain);
    }
    // These configured the removed legacy submission parser; refuse
    // them instead of silently ignoring a setting the operator relies on.
    if std::env::var_os("QUARANTINE_MAINTENANCE_URL").is_some() {
        return Err(
            "QUARANTINE_MAINTENANCE_URL is no longer used: held spam lives in \
             /data/quarantine and expires on its own; remove the setting"
                .into(),
        );
    }
    // The other four keys were only read with a profile set; alone they stay ignored.
    if std::env::var_os("SMTP_INPUT_PROFILE").is_some() {
        return Err(
            "SMTP_INPUT_PROFILE (and SMTP_RFC1869_STRICT, SMTP_ADDRESS_PROFILE, \
             SMTP_MAX_MESSAGE_BYTES, SMTP_COMMAND_LINE_BYTES) are no longer used; remove them"
                .into(),
        );
    }
    let data_root = std::env::var("RMAIL_DATA_DIR")
        .or_else(|_| std::env::var("DATA_DIR"))
        .unwrap_or_else(|_| "/data".into());
    let mut layout = rmail::data_layout::DataLayout::new(&data_root);
    // Imported mailboxes live at /data/domains/<domain>/<user>/Maildir.
    if let Some(dir) = std::env::var_os("RMAIL_MAIL_DIR") {
        layout.mail = std::path::PathBuf::from(dir);
    }
    match layout.initialize() {
        Ok(summary) => {
            eprintln!(
                "rmail: data directory initialized at {} (instance id: {}, verified {} directories)",
                summary.root.display(),
                summary.instance_id,
                summary.directories_created_or_verified
            );
        }
        Err(err) => {
            eprintln!(
                "rmail: data directory initialization warning at {}: {err}",
                layout.root.display()
            );
        }
    }
    // The one live quota config: local delivery and user writes (IMAP
    // APPEND/COPY, Sent/Drafts copies) read it; admin edits replace it.
    if let Some(dir) = std::env::var_os("QUOTA_STORE_DIR") {
        let config = rmail::quota_store::QuotaStore::open(std::path::PathBuf::from(dir))
            .and_then(|store| store.load_config())
            .map_err(|_| "the quota configuration is invalid".to_string())?;
        rmail::maildir_sink::install_store_quota(&layout.mail, std::sync::Arc::new(config));
    }
    let http_settings = rmail::HttpSettings {
        version: format!("rmail {} {}", rmail::VERSION, config.mode),
        hostname: config.mail_hostname.clone(),
        monitoring: config.monitoring.clone(),
        storage_path: layout.root.clone(),
        certificate_file: config.tls.as_ref().map(|tls| tls.cert_file.clone()),
        submission_enabled: config.submission_bind.is_some(),
        smtps_enabled: config.smtps_bind.is_some(),
        submission_bind: config.submission_bind,
        smtps_bind: config.smtps_bind,
        smtp_bind: config.smtp_bind,
        imap_bind: config.imap_bind,
        imaps_bind: config.imaps_bind,
        sieve_bind: config.sieve_bind,
        smtp_enabled: config.smtp_bind.is_some(),
        imap_enabled: config.imap_bind.is_some() || config.imaps_bind.is_some(),
        sieve_enabled: config.sieve_bind.is_some(),
        disable_clamav: config.rmail.disable_clamav,
        disable_rspamd: config.rmail.disable_rspamd,
        // The HTTP server always serves CalDAV/CardDAV under /dav (dav_server).
        dav_enabled: true,
        activesync_enabled: true,
        started_at: std::time::Instant::now(),
        mta_sts_policy: rmail::mta_sts::own_policy(
            rmail::mta_sts::serving_mode(|key| std::env::var(key).ok())?,
            &config.mail_hostname,
        ),
        health: rmail::ops_health::Health::new(
            config.tls.as_ref().map(|tls| tls.cert_file.clone()),
            rmail::ops_health::Backup::from_lookup(|key| std::env::var(key).ok()),
        ),
        queue: rmail::queue_spool::QueueSpool::create(&layout.queue).ok(),
    };
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy(&config.database_url)
        .map_err(|_| "invalid PostgreSQL connection configuration")?;
    // Lazy pool: say once, with the fix, when the database is not usable.
    tokio::spawn(rmail::startup_hint::check_database(pool.clone()));
    // Background loops over the shared spools run in one instance at a time,
    // sharing one dedicated PostgreSQL connection for advisory locks.
    let lock_hub = rmail::instance_lock::InstanceLockHub::new(
        config
            .database_url
            .parse::<PgConnectOptions>()
            .map_err(|_| "invalid PostgreSQL connection configuration")?,
    );
    let instance_lock = |key| {
        let key = rmail::instance_lock::spool_key(key, std::path::Path::new(&data_root));
        lock_hub.lock(key)
    };
    let mut dovecot_pool: Option<sqlx::PgPool> = None;
    let passdb = match &config.dovecot_database_url {
        Some(url) => {
            let connected = PgPoolOptions::new()
                .max_connections(4)
                .acquire_timeout(Duration::from_secs(2))
                .connect(url)
                .await
                .map_err(|_| {
                    rmail::startup_hint::database(
                        "cannot connect the Dovecot passdb database",
                        "DOVECOT_DATABASE_URL",
                        false,
                    )
                })?;
            let auth = rmail::login_passdb::PassdbAuth::new(
                connected.clone(),
                rmail::login_passdb::PassdbPolicy {
                    default_domain: config.auth_default_domain.clone(),
                    require_tls: config.auth_require_tls,
                    ..rmail::login_passdb::PassdbPolicy::default()
                },
            )
            .map_err(|_| "invalid Dovecot passdb policy")?;
            dovecot_pool = Some(connected);
            Some(auth)
        }
        None => {
            let mail_logins = ["IMAP_BIND", "IMAPS_BIND"]
                .iter()
                .any(|key| std::env::var_os(key).is_some());
            if mail_logins {
                eprintln!("rmail: DOVECOT_DATABASE_URL is not set; IMAP logins will be refused");
            }
            None
        }
    };
    let login_audit = std::sync::Arc::new(rmail::login_audit::LoginAuditor::default());
    // One pool and one validated `identity_userdb.home` map for every login
    // and delivery path. Both are loaded before any listener starts.
    let home = match std::env::var_os("HOME_OVERRIDE_ROOTS") {
        Some(raw) => {
            let roots: Vec<std::path::PathBuf> = raw
                .to_str()
                .ok_or("HOME_OVERRIDE_ROOTS must be valid Unicode")?
                .split(',')
                .map(str::trim)
                .filter(|root| !root.is_empty())
                .map(std::path::PathBuf::from)
                .collect();
            let pool = dovecot_pool
                .clone()
                .ok_or("HOME_OVERRIDE_ROOTS requires DOVECOT_DATABASE_URL")?;
            let overrides = rmail::mail_home_db::load(
                &pool,
                roots.clone(),
                rmail::mail_home_db::HomeLoadLimits::default(),
            )
            .await
            .map_err(|_| "invalid identity_userdb home overrides")?;
            let lookup = rmail::mail_home_db::HomeLookup::new(
                pool,
                roots.clone(),
                rmail::mail_home_db::HomeLoadLimits::default(),
            )
            .map_err(|_| "invalid identity_userdb home lookup")?;
            Some((std::sync::Arc::new(lookup), roots, overrides))
        }
        None => None,
    };
    let home_lookup = home.as_ref().map(|(lookup, _, _)| lookup.clone());
    let home_delivery =
        home.as_ref()
            .map(|(_, roots, overrides)| rmail::lmtp_server::HomeDelivery {
                overrides: std::sync::Arc::new(overrides.clone()),
                roots: roots.clone(),
            });
    let dovecot_stats = std::sync::Arc::new(rmail::dovecot_stats::DovecotStats::new());
    let stats_registry = std::sync::Arc::new(rmail::stats::StatsRegistry::new());
    let daily_stats = std::sync::Arc::new(
        rmail::stats::DailyStats::new(rmail::stats::DEFAULT_DAILY_DAYS)
            .ok_or("invalid daily stats configuration")?,
    );
    let stats_recorder =
        rmail::stats::StatsRecorder::new(stats_registry.clone(), daily_stats.clone());
    // One shared spam-tier cache for the MX filter and the admin API.
    let spam_settings = rmail::spam_policy::SpamSettings::new(pool.clone());
    // Allow/block lists: MX (admin-wide), local delivery (per mailbox), admin.
    let sender_lists = rmail::sender_lists::SenderLists::new(pool.clone());
    // Mail flow rules for MX (inbound) and submission (outbound).
    let mail_rules = rmail::mail_rules::MailRules::new(pool.clone());
    // Message trace / delivery reports (30 days in PostgreSQL).
    let (tracer, trace_writer) = rmail::message_trace::channel(pool.clone());
    let tracer = if rmail::message_trace::subjects_setting(
        std::env::var("MESSAGE_TRACE_SUBJECTS").ok().as_deref(),
    )? {
        tracer
    } else {
        tracer.without_subjects()
    };
    // Early talker, HELO, DNSBL, FCrDNS and karma in front of rspamd (MX only).
    let connection_checks =
        rmail::connection_checks::ConnectionChecks::from_lookup(|key| std::env::var(key).ok())?;
    // Karma survives restarts, so a restart is no way around a deferral.
    let karma_state = layout.root.join("karma.state");
    if connection_checks.load_karma(&karma_state).is_err() {
        eprintln!("karma state could not be read; starting empty");
    }
    tokio::spawn({
        let (pool, checks) = (pool.clone(), connection_checks.clone());
        async move { rmail::admin_settings::load_karma(&pool, &checks).await }
    });
    // Maintenance mode: set in the admin center, read by the SMTP listeners,
    // which answer 421 until the stored state has been read.
    let maintenance = std::sync::Arc::new(rmail::admin_ops::Maintenance::loading());
    tokio::spawn({
        let (pool, maintenance) = (pool.clone(), maintenance.clone());
        async move { rmail::admin_ops::load(&pool, &maintenance).await }
    });
    // Secret-free overview of the running configuration for the admin center.
    let settings_summary =
        rmail::admin_settings::summary(&config, &connection_checks, |key| std::env::var(key).ok());
    let connections = std::sync::Arc::new(
        rmail::connection_registry::ConnectionRegistry::new(
            rmail::connection_registry::RegistryLimits::default(),
        )
        .map_err(|_| "invalid connection registry configuration")?,
    );
    let result = if let Some(files) = config.tls.clone() {
        // ACME is the single writer: give the listeners a temporary certificate
        // when none exists yet; the first ACME run replaces it.
        if let Some(acme) = config.acme.as_ref()
            && rmail::acme::bootstrap_placeholder(&files, &acme.domains)?
        {
            eprintln!("rmail: wrote a temporary self-signed certificate until ACME issues one");
        }
        // Fail before opening even the private probe when initial material is invalid.
        let reload_interval = Duration::from_secs(
            config
                .npm_sync
                .as_ref()
                .map_or(config.tls_reload_interval_secs, |npm| npm.interval_secs),
        );
        let npm_sync = config.npm_sync;
        let (source, initial) = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || -> Result<_, String> {
                if let Some(npm) = npm_sync {
                    let copier = Arc::new(
                        rmail_tls::npm::NpmCopier::open(&npm.source_dir, &files)
                            .map_err(|_| "TLS NPM copier initialization failed")?,
                    );
                    let initial = match copier.refresh() {
                        Ok(loaded) => loaded,
                        Err(error) if !error.is_fatal() => {
                            let loaded = copier.load_current().map_err(
                                |_| "TLS NPM source and current generation are unavailable",
                            )?;
                            eprintln!(
                                "TLS NPM source rejected; using the current valid generation"
                            );
                            loaded
                        }
                        Err(_) => return Err("TLS NPM certificate source integrity failed".into()),
                    };
                    Ok((TlsSource::Npm(copier), initial))
                } else {
                    // Disabled NPM never opens a copier or touches its source/state.
                    // An expired certificate is served (degraded, with notices) rather
                    // than leaving every client without TLS; reloads stay strict.
                    let (initial, outside_validity) = rmail_tls::load_allow_expired(&files)
                        .map_err(|error| rmail::startup_hint::tls(error, &files))?;
                    if outside_validity {
                        eprintln!(
                            "rmail: {}",
                            rmail::startup_hint::expiry_warning(
                                &files.cert_file,
                                Some(initial.not_after),
                            )
                        );
                    }
                    Ok((TlsSource::File(files), initial))
                }
            }),
        )
        .await
        .map_err(|_| "TLS initial material read timed out")?
        .map_err(|_| "TLS initial material task failed")??;
        let listener = rmail::startup_hint::listen("HTTPS", config.http_bind)
            .await?
            .into_std()
            .map_err(|_| "cannot prepare TLS listener")?;
        let health_listener =
            rmail::startup_hint::listen("loopback health", config.health_bind).await?;
        // Bind every enabled endpoint before starting any task. A collision must
        // fail startup rather than leave a partially running mail/status service.
        let mut mail_listeners = Vec::new();
        for (address, mode) in [
            (config.submission_bind, rmail::mx::TlsMode::StartTls),
            (config.smtps_bind, rmail::mx::TlsMode::Implicit),
        ] {
            if let Some(address) = address {
                let listener = rmail::startup_hint::listen("SMTP/submission", address).await?;
                mail_listeners.push((listener, mode));
            }
        }
        // Port 25 is the inbound MX path (local recipients, accept-then-queue).
        let mx_listener = match config.smtp_bind {
            Some(address) => Some(rmail::startup_hint::listen("SMTP (MX)", address).await?),
            None => None,
        };
        let imap_listener = if let Some(address) = config.imap_bind {
            Some(rmail::startup_hint::listen("IMAP", address).await?)
        } else {
            None
        };
        let imaps_listener = if let Some(address) = config.imaps_bind {
            Some(rmail::startup_hint::listen("IMAPS", address).await?)
        } else {
            None
        };
        let sieve_listener = if let Some(address) = config.sieve_bind {
            Some(rmail::startup_hint::listen("ManageSieve", address).await?)
        } else {
            None
        };
        let lmtp_listener = if let Some(address) = config.lmtp_bind {
            Some(rmail::startup_hint::listen("LMTP", address).await?)
        } else {
            None
        };
        // One backend across all listeners: cloning preserves the shared CPU cap.
        let auth = if mail_listeners.is_empty() {
            None
        } else {
            Some(
                rmail::smtp_auth::SmtpAuthenticator::new(
                    &config.database_url,
                    rmail::smtp_auth::SmtpAuthPolicy {
                        default_domain: config.auth_default_domain.clone(),
                        ..rmail::smtp_auth::SmtpAuthPolicy::default()
                    },
                )
                .map_err(|_| "invalid submission authentication configuration")?,
            )
        };
        let (stop, _) = tokio::sync::watch::channel(false);
        let (published, certificates) = tokio::sync::watch::channel(initial.server_config.clone());
        // Before any service runs: a SIGTERM from here on stops them gracefully.
        let shutdown = shutdown_signal();
        let mut services = tokio::task::JoinSet::new();
        // IMAP/ManageSieve bans hold on every instance of this database.
        login_audit.share(pool.clone());
        tokio::spawn(login_audit.clone().sync_loop(stop.subscribe()));
        services.spawn(
            connection_checks
                .clone()
                .persist_karma_loop(karma_state.clone(), stop.subscribe()),
        );
        if let Some(heartbeat) = config.heartbeat.clone() {
            services.spawn(rmail::heartbeat::run(
                heartbeat.url,
                Duration::from_secs(heartbeat.interval_secs),
                stop.subscribe(),
            ));
        }
        // Optional live SYSLOG_TARGET shipping (bounded mpsc, drops on backpressure).
        if let Some(emitter) = rmail::syslog::from_env(&config.mail_hostname).await? {
            let (tx, rx) = tokio::sync::mpsc::channel(1024);
            log_ring.set_syslog(tx);
            let syslog_stop = stop.subscribe();
            tokio::spawn(rmail::syslog::run_shipper(emitter, rx, syslog_stop));
        }
        if let Some(cleaning) = config.cleaning {
            services.spawn(rmail::cleaning::run(
                layout.root.clone(),
                Duration::from_secs(cleaning.interval_secs),
                rmail::cleaning::CleaningPolicy {
                    log_retention: Duration::from_secs(
                        cleaning.log_retention_days.saturating_mul(86_400),
                    ),
                    rotated_retention: Duration::from_secs(
                        cleaning.rotated_retention_days.saturating_mul(86_400),
                    ),
                },
                rmail::cleaning::RotationPolicy {
                    max_bytes: cleaning.log_max_bytes,
                    max_age: Duration::from_secs(cleaning.log_max_age_days.saturating_mul(86_400)),
                    generations: cleaning.log_generations,
                },
                Some(instance_lock(rmail::instance_lock::CLEANING)),
                stop.subscribe(),
            ));
        }
        // Everything that publishes to the spool uses the queue worker's
        // policy, or its mail would ignore QUEUE_EXPIRY_SECS.
        let queue_policy = rmail::queue_service::policy_from_env()
            .map_err(|error| format!("invalid outbound queue configuration: {error}"))?;
        // Held spam lives in /data/quarantine; releases go back to the queue.
        let quarantine_store = std::sync::Arc::new(
            rmail::quarantine_store::QuarantineStore::open(
                &layout.quarantine,
                std::sync::Arc::new(
                    rmail::alias_forward::QueueForwarder::new(
                        rmail::queue_spool::QueueSpool::create(&layout.queue)
                            .map_err(|_| "cannot open the queue spool for quarantine releases")?,
                        queue_policy,
                    )
                    .map_err(|_| "invalid quarantine release policy")?,
                ),
            )
            .map_err(|_| "cannot open the quarantine store")?,
        );
        services.spawn(trace_writer.run(stop.subscribe()));
        // Sealed secrets (relay passwords, admin TOTP) need a readable key file.
        // Without one they sit in the database and its backups as plaintext,
        // so starting without it takes an explicit opt-out (labs and tests).
        if rmail::secret_box::configured()
            .map_err(|error| format!("RMAIL_SECRET_KEY_FILE is unusable: {error}"))?
        {
            // Secrets stored before the key existed: seal them now.
            match rmail::secret_box::legacy_plaintext(&pool, true).await {
                Ok(0) => {}
                Ok(sealed) => {
                    eprintln!("rmail: sealed {sealed} stored secret(s) that were plaintext")
                }
                Err(error) => eprintln!(
                    "rmail: WARNING: stored plaintext secrets were not sealed ({error}); \
                     the next start tries again"
                ),
            }
        } else {
            match std::env::var("RMAIL_ALLOW_PLAINTEXT_SECRETS").as_deref() {
                Ok("true") => {
                    eprintln!(
                        "rmail: WARNING: RMAIL_SECRET_KEY_FILE is not set; admin TOTP seeds, \
                         relay passwords, the VAPID private key, the alert webhook and push \
                         subscription URLs are stored in the database (and its backups) as \
                         plaintext"
                    );
                    // Shown as degraded (`secrets_plaintext`) and by the doctor.
                    http_settings.health.set_plaintext_secrets();
                }
                Err(_) | Ok("") | Ok("false") => {
                    return Err("RMAIL_SECRET_KEY_FILE is required (create the key with \
                         `openssl rand -base64 32`); RMAIL_ALLOW_PLAINTEXT_SECRETS=true starts \
                         without it, for labs and tests only"
                        .into());
                }
                Ok(_) => return Err("RMAIL_ALLOW_PLAINTEXT_SECRETS must be true or false".into()),
            }
        }
        // rspamd is the only SPF/DKIM/DMARC checker on the MX path.
        if std::env::var_os("RSPAMD_HOST").is_none_or(|host| host.is_empty()) {
            eprintln!(
                "rmail: WARNING: RSPAMD_HOST is not set; inbound mail gets no SPF, DKIM or \
                 DMARC checks and spoofed sender domains are accepted"
            );
        }
        services.spawn(rmail::mailbox_admin::purge_deleted_mail_loop(
            layout.mail.clone(),
            Some(instance_lock(rmail::instance_lock::PURGE_DELETED)),
            stop.subscribe(),
        ));
        // Webmail folder policies: archive and delete old mail hourly.
        services.spawn(rmail::folder_policy::run(
            pool.clone(),
            layout.mail.clone(),
            Some(instance_lock(rmail::instance_lock::FOLDER_POLICY)),
            stop.subscribe(),
        ));
        services.spawn(rmail::quarantine_store::expire_loop(
            quarantine_store.clone(),
            Some(instance_lock(rmail::instance_lock::QUARANTINE_EXPIRE)),
            stop.subscribe(),
        ));
        // IMAP moves into / out of Junk train rspamd through its controller.
        let spam_learner = match rmail::spam_learn::from_lookup(|key| std::env::var(key).ok())? {
            Some((learner, worker)) => {
                services.spawn(worker.run(stop.subscribe()));
                Some(learner)
            }
            None => None,
        };
        // Releasing a held message trains it as ham.
        quarantine_store.set_learner(spam_learner.clone());
        // Quarantine digests to local mailboxes (QUARANTINE_DIGEST_HOURS).
        if let Some(interval) =
            rmail::user_quarantine::digest_interval(|key| std::env::var(key).ok())?
        {
            services.spawn(rmail::user_quarantine::digest_loop(
                quarantine_store.clone(),
                std::sync::Arc::new(rmail::mx::PgDirectory::new(pool.clone())),
                std::sync::Arc::new(
                    rmail::alias_forward::QueueForwarder::new(
                        rmail::queue_spool::QueueSpool::create(&layout.queue)
                            .map_err(|_| "cannot open the queue spool for digests")?,
                        queue_policy,
                    )
                    .map_err(|_| "invalid digest queue policy")?,
                ),
                config.mail_hostname.clone(),
                interval,
                Some(instance_lock(rmail::instance_lock::QUARANTINE_DIGEST)),
                stop.subscribe(),
            ));
        }
        let mut router = rmail::http_router(pool.clone(), http_settings.clone())
            .merge(rmail::org_settings::public_router(pool.clone()))
            .merge(rmail::admin_ops::public_router(maintenance.clone()));
        // One failure budget for SMTP AUTH, IMAP, ManageSieve and the quarantine sign-in.
        let auth_throttle = rmail::submit::default_throttle();
        // Counted in the database too, so the limits hold across instances.
        auth_throttle.share(pool.clone(), "mail");
        // Login bans hold on every mail login, which also feed spraying detection.
        auth_throttle.set_auditor(login_audit.clone());
        // End-user quarantine page API (mailbox sign-in), rate-limited per client IP.
        let user_guard = std::sync::Arc::new(
            rmail::http_guard::GuardState::new(
                config.http_trusted_proxies.clone(),
                8,
                rmail::http_rate_limit::RateLimitPolicy::interactive(),
                "user",
            )
            .map_err(|_| "invalid user rate limit configuration")?,
        );
        let users = std::sync::Arc::new(rmail::user_quarantine::UserQuarantineState::new(
            quarantine_store.clone(),
            rmail::smtp_auth::SmtpAuthenticator::new(
                &config.database_url,
                rmail::smtp_auth::SmtpAuthPolicy {
                    default_domain: config.auth_default_domain.clone(),
                    ..rmail::smtp_auth::SmtpAuthPolicy::default()
                },
            )
            .map_err(|_| "invalid quarantine sign-in configuration")?,
            auth_throttle.clone(),
        ));
        users.set_pool(pool.clone());
        // Webmail (/web/) shares the mailbox sign-in and session.
        // Users' Sieve scripts: one shared, reloadable library for delivery,
        // webmail settings and ManageSieve.
        let sieve_library = match std::env::var_os("SIEVE_STORE_DIR") {
            Some(dir) => Some(
                rmail::sieve_store::SieveLibrary::shared(std::path::Path::new(&dir))
                    .map_err(|_| "SIEVE_STORE_DIR is invalid")?,
            ),
            None => None,
        };
        if let Some(library) = &sieve_library {
            services.spawn(rmail::sieve_store::reload_loop(
                library.clone(),
                stop.subscribe(),
            ));
        }
        let webmail = std::sync::Arc::new(
            rmail::webmail::WebmailState::new(
                users.clone(),
                layout.mail.clone(),
                spam_learner.clone(),
            )
            .with_sieve(sieve_library.clone())
            .with_pool(pool.clone())
            .with_dav_root(layout.root.join("dav"))
            .with_authserv(
                rmail::mx::ContentFilter::from_lookup(|key| std::env::var(key).ok())?.authserv_id(),
            ),
        );
        // "New mail" Web Push to browsers that turned notifications on.
        webmail.spawn_push();
        // Calendars and contacts (CalDAV/CardDAV) with the mailbox password.
        let dav_root = layout.root.join("dav");
        std::fs::create_dir_all(&dav_root).map_err(|_| "cannot create the DAV data directory")?;
        let backfill = dav_root.clone();
        let fixed = tokio::task::spawn_blocking(move || {
            rmail::dav_server::add_missing_vtimezones(&backfill)
        })
        .await
        .unwrap_or(0);
        if fixed > 0 {
            eprintln!("rmail: added time zone definitions to {fixed} calendar events");
        }
        let dav = std::sync::Arc::new(rmail::dav_server::DavState::new(
            dav_root,
            users.authenticator().clone(),
            auth_throttle.clone(),
        ));
        // ActiveSync for phones (mail), with the mailbox password.
        let activesync = std::sync::Arc::new(
            rmail::activesync::ActiveSync::new(
                layout.mail.clone(),
                layout.root.join("activesync"),
                users.authenticator().clone(),
                auth_throttle.clone(),
                stop.subscribe(),
            )
            .with_dav_root(layout.root.join("dav"))
            .with_learner(spam_learner.clone())
            .with_sieve(sieve_library.clone())
            .with_pool(pool.clone()),
        );
        // DAV and ActiveSync take Basic credentials on every request: rate-limit
        // them per client IP, and the guard's client address feeds the
        // per-client login throttle.
        let dav_guard = std::sync::Arc::new(
            rmail::http_guard::GuardState::new(
                config.http_trusted_proxies.clone(),
                8,
                rmail::http_rate_limit::RateLimitPolicy::interactive(),
                "dav",
            )
            .map_err(|_| "invalid DAV rate limit configuration")?,
        );
        router = router.merge(rmail::admin_api::with_guard(
            dav.clone()
                .router()
                .merge(activesync.clone().router())
                .layer(axum::middleware::from_fn(rmail::http_guard::body_budget)),
            dav_guard,
        ));
        let pim = std::sync::Arc::new(
            rmail::pim::PimState::new(users.clone(), layout.root.join("dav"))
                .with_pool(pool.clone()),
        );
        // Last activity per mailbox: collected in memory, written once a minute.
        services.spawn(rmail::last_seen::flush_loop(pool.clone(), stop.subscribe()));
        // To Do reminders arrive as mail from todo@<domain>, also with no browser open.
        services.spawn(rmail::pim::reminder_loop(
            layout.root.join("dav"),
            layout.mail.clone(),
            config.mail_hostname.clone(),
            Some(instance_lock(rmail::instance_lock::PIM_REMINDERS)),
            stop.subscribe(),
        ));
        // Snoozed webmail messages come back to the Inbox when due.
        services.spawn(rmail::webmail::snooze_loop(
            layout.mail.clone(),
            Some(instance_lock(rmail::instance_lock::SNOOZE)),
            stop.subscribe(),
        ));
        // Passkey sign-in for admins and mailboxes; RP id MAIL_HOSTNAME, origin
        // WEBAUTHN_ORIGIN. A mismatching origin turns passkeys off, not the server.
        let passkeys = match rmail::passkeys::PasskeyService::from_env(
            &config.mail_hostname,
            std::sync::Arc::new(rmail::passkeys::PgPasskeys::new(pool.clone())),
        ) {
            Ok(service) => Some(std::sync::Arc::new(service.with_pool(pool.clone()))),
            Err(error) => {
                eprintln!("rmail: passkey sign-in disabled: {error}");
                None
            }
        };
        // Phone setup: one-time .mobileconfig links at the web origin passkeys use.
        let device_origin = std::env::var("WEBAUTHN_ORIGIN")
            .ok()
            .filter(|origin| !origin.trim().is_empty())
            .unwrap_or_else(|| format!("https://{}", config.mail_hostname));
        let device_setup = std::sync::Arc::new(
            rmail::device_setup::DeviceSetup::new(http_settings.clone(), &device_origin)
                .with_sessions(users.clone())
                .with_pool(pool.clone())
                .with_signing(config.tls.clone()),
        );
        let mut user_router = users
            .clone()
            .router()
            .merge(webmail.clone().router())
            .merge(pim.clone().router())
            .merge(device_setup.clone().router());
        if let Some(service) = &passkeys {
            user_router = user_router.merge(
                std::sync::Arc::new(rmail::passkeys::MailPasskeys::new(
                    service.clone(),
                    users.clone(),
                ))
                .router(),
            );
        }
        // JMAP (RFC 8620/8621) for the own mailbox: Basic or the webmail session.
        let jmap_enabled = match std::env::var("JMAP_ENABLED").as_deref() {
            Err(_) | Ok("") | Ok("false") => false,
            Ok("true") => true,
            Ok(_) => return Err("JMAP_ENABLED must be true or false".into()),
        };
        if jmap_enabled {
            // VAPID contact of push POSTs: JMAP_PUSH_CONTACT, else the postmaster.
            // Only an explicit, invalid JMAP_PUSH_CONTACT stops startup; an
            // unusable postmaster falls back to postmaster@ the web origin.
            let jmap = rmail::jmap::JmapState::new(webmail.clone(), &device_origin);
            let jmap = match std::env::var("JMAP_PUSH_CONTACT")
                .ok()
                .filter(|value| !value.trim().is_empty())
            {
                Some(contact) => jmap
                    .with_push_contact(&contact)
                    .map_err(|error| format!("JMAP_PUSH_CONTACT: {error}"))?,
                None => {
                    let postmaster = rmail::mx::postmaster_address(
                        |key| std::env::var(key).ok(),
                        &config.mail_hostname,
                    );
                    let fallback = rmail::jmap::JmapState::new(webmail.clone(), &device_origin);
                    jmap.with_push_contact(&format!("mailto:{postmaster}"))
                        .unwrap_or(fallback)
                }
            };
            let jmap = std::sync::Arc::new(jmap);
            // PushSubscription StateChanges (with a database only).
            jmap.spawn_push();
            user_router = user_router.merge(jmap.router());
        }
        // Sessions of disabled, deleted or re-keyed mailboxes end within a minute.
        let user_router = users
            .clone()
            .with_session_check(user_router)
            // One server-wide budget for request bodies still being received.
            .layer(axum::middleware::from_fn(rmail::http_guard::body_budget));
        router = router.merge(rmail::admin_api::with_guard(user_router, user_guard));
        let acme = match config.acme.clone() {
            Some(acme) => {
                let http_bind = acme.http_bind;
                let manager = rmail::acme::AcmeManager::new(
                    acme,
                    config.tls.clone().ok_or("ACME requires TLS_CERT_FILE")?,
                    &layout.root,
                )?;
                router = router.merge(manager.tokens().router());
                if let Some(bind) = http_bind {
                    let listener = rmail::startup_hint::listen("ACME_HTTP_BIND", bind).await?;
                    let challenges = manager.tokens().router();
                    let acme_stop = stop.subscribe();
                    // A public port: bounded, unlike plain `axum::serve`.
                    let listener = rmail::acme::http01::bounded(
                        listener,
                        rmail::acme::http01::MAX_CONNECTIONS,
                        rmail::acme::http01::MAX_PER_CLIENT,
                        rmail::acme::http01::CONNECTION_LIFETIME,
                    );
                    services.spawn(async move {
                        axum::serve(listener, challenges)
                            .with_graceful_shutdown(stop_requested(acme_stop))
                            .await
                            .map_err(|_| "ACME http-01 listener failed")
                    });
                }
                manager
                    .set_instance_lock(instance_lock(rmail::instance_lock::ACME))
                    .await;
                services.spawn(manager.clone().run(stop.subscribe()));
                Some(manager)
            }
            None => None,
        };
        let static_authorizer: Option<
            std::sync::Arc<dyn rmail::admin_auth::AdminAuthorizer + Send + Sync>,
        > = match std::env::var_os("ADMIN_API_TOKEN") {
            Some(raw) => {
                let token = raw
                    .to_str()
                    .ok_or("ADMIN_API_TOKEN must be valid Unicode")?;
                if token.len() < rmail::admin_auth::MIN_CONFIGURED_TOKEN_BYTES {
                    return Err("ADMIN_API_TOKEN must be 32 to 512 printable characters".into());
                }
                Some(std::sync::Arc::new(
                    rmail::admin_auth::StaticToken::new(token)
                        .map_err(|_| "ADMIN_API_TOKEN must be 32 to 512 printable characters")?,
                ))
            }
            None => None,
        };
        // Greylisting at the MX (off until enabled in the admin center).
        let greylist = rmail::greylist::Greylist::with_file(
            pool.clone(),
            Some(layout.root.join("greylist.json")),
        );
        services.spawn(greylist.clone().save_loop(stop.subscribe()));
        // Addresses our users wrote to in the last 90 days skip greylisting;
        // kept across restarts like karma.
        let known_senders = std::sync::Arc::new(std::sync::Mutex::new(
            rmail::reputation_store::KnownSenders::new(65_536, 90 * 86_400)
                .map_err(|_| "invalid known-senders limits")?,
        ));
        let known_state = layout.root.join("known_senders.state");
        if rmail::reputation_store::load_known_senders(&known_senders, &known_state).is_err() {
            eprintln!("known-senders state could not be read; starting empty");
        }
        services.spawn({
            let known = known_senders.clone();
            rmail::reputation_store::persist_loop("known-senders", stop.subscribe(), move || {
                rmail::reputation_store::save_known_senders(&known, &known_state)
            })
        });
        tokio::spawn({
            let greylist = greylist.clone();
            async move { greylist.load().await }
        });
        let remote_domains = rmail::remote_domains::RemoteDomainsAdmin::new(pool.clone());
        tokio::spawn({
            let remote_domains = remote_domains.clone();
            async move { remote_domains.load().await }
        });
        let url_policy = rmail::url_policy::UrlPolicy::new(pool.clone());
        // Settings load in the background so a slow database never delays startup.
        tokio::spawn({
            let url_policy = url_policy.clone();
            async move { url_policy.load().await }
        });
        // Relay routes (smarthosts): edited in the admin center, read by the queue.
        let smtp_routes = rmail::relay_admin::SharedRoutes::default();
        tokio::spawn({
            let (pool, smtp_routes) = (pool.clone(), smtp_routes.clone());
            async move {
                if let Err(error) = rmail::relay_admin::load(&pool, &smtp_routes).await {
                    eprintln!("rmail: {error}; outbound mail uses MX delivery only");
                }
            }
        });
        // Alerting, told below whether a queue worker delivers its mail.
        let alerting_state: Option<std::sync::Arc<rmail::alerting::AlertState>>;
        // "Test setup", told below which submission services send its test mail.
        let setup_test: std::sync::Arc<rmail::setup_test::SetupTestState>;
        // Session login for dedicated admin accounts (`rmail admin add`) is
        // always available; ADMIN_API_TOKEN stays an optional machine credential.
        {
            // Unset: required unless the admin security settings turn it off;
            // true: always required; false: off unless the settings turn it on.
            let mfa_env = match std::env::var("ADMIN_REQUIRE_MFA").as_deref() {
                Err(_) | Ok("") => None,
                Ok("true") => Some(true),
                Ok("false") => Some(false),
                Ok(_) => return Err("ADMIN_REQUIRE_MFA must be true or false".into()),
            };
            // Escape hatch for a locked-out admin: ignore the stored IP allowlist.
            let allowlist_off = match std::env::var("ADMIN_IP_ALLOWLIST").as_deref() {
                Err(_) | Ok("") | Ok("on") => false,
                Ok("off") => true,
                Ok(_) => return Err("ADMIN_IP_ALLOWLIST must be on or off".into()),
            };
            let admin_allowlist = rmail::admin_security::AdminAllowlist::new(allowlist_off);
            let store = std::sync::Arc::new(
                rmail::admin_session::SessionStore::new(rmail::admin_session::SessionLimits {
                    require_mfa: mfa_env != Some(false),
                    mfa_forced: mfa_env == Some(true),
                    ..rmail::admin_session::SessionLimits::default()
                })
                .map_err(|_| "invalid admin session configuration")?,
            );
            store.share_failures(pool.clone());
            let admin_lookup: std::sync::Arc<dyn rmail::admin_session::AdminUserLookup> =
                std::sync::Arc::new(rmail::admin_users::PgAdminUsers::new(pool.clone()));
            services.spawn(rmail::admin_session::revalidate_periodically(
                store.clone(),
                admin_lookup.clone(),
                stop.subscribe(),
            ));
            let mut authorizers: Vec<
                std::sync::Arc<dyn rmail::admin_auth::AdminAuthorizer + Send + Sync>,
            > = vec![std::sync::Arc::new(
                rmail::admin_session::SessionAuthorizer::new(
                    store.clone(),
                    rmail::admin_session::Role::Admin,
                ),
            )];
            if let Some(authorizer) = static_authorizer {
                authorizers.push(authorizer);
            }
            // API tokens created in the admin center (permissions -> API tokens).
            // Creating/deleting tokens and admins needs an admin session.
            let api_tokens = rmail::admin_users::ApiTokens::new(pool.clone(), store.clone());
            services.spawn(api_tokens.clone().refresh_loop(stop.subscribe()));
            authorizers.push(api_tokens.clone());
            let admin_sessions = store.clone();
            let scope_sessions = store.clone();
            let security_sessions = store.clone();
            let security_lookup = admin_lookup.clone();
            // Audit entries name the signed-in admin; also used by modules without a pool.
            rmail::admin_audit::init(pool.clone(), store.clone());
            let mut session_router = std::sync::Arc::new(
                rmail::admin_session::SessionWebState::new(store.clone(), admin_lookup.clone()),
            )
            .router();
            if let Some(service) = &passkeys {
                session_router = session_router.merge(
                    std::sync::Arc::new(rmail::passkeys::AdminPasskeys::new(
                        service.clone(),
                        store,
                        admin_lookup,
                    ))
                    .router(),
                );
            }
            let authorizer: std::sync::Arc<dyn rmail::admin_auth::AdminAuthorizer + Send + Sync> =
                if authorizers.len() == 1 {
                    authorizers.remove(0)
                } else {
                    std::sync::Arc::new(rmail::admin_auth::AnyAuthorizer::new(authorizers))
                };
            let quota_store = match std::env::var_os("QUOTA_STORE_DIR") {
                Some(dir) => Some(
                    rmail::quota_store::QuotaStore::open(std::path::PathBuf::from(dir))
                        .map_err(|_| "invalid admin quota store")?,
                ),
                None => None,
            };
            let spool = rmail::queue_spool::QueueSpool::create(&layout.queue)
                .map_err(|_| "cannot open the admin queue spool".to_string())?;
            let daily = daily_stats.clone();
            let redis: Option<std::sync::Arc<dyn rmail::redis_admin::RedisAdmin>> =
                match std::env::var("REDIS_ADMIN_URL")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                {
                    Some(url) => {
                        let target = rmail::stats_redis::RedisStatsTarget::parse(url.trim())
                            .map_err(|_| "invalid REDIS_ADMIN_URL")?;
                        let client = rmail::redis_admin::RedisFlushClient::new(
                            target,
                            Duration::from_secs(10),
                        )
                        .await
                        .map_err(|_| "cannot resolve REDIS_ADMIN_URL")?
                        .with_password(std::env::var("REDIS_ADMIN_PASSWORD").ok());
                        Some(std::sync::Arc::new(client))
                    }
                    None => None,
                };
            // With ACME enabled it is the only certificate writer: no manual upload.
            let tls = match config.tls.as_ref().filter(|_| config.acme.is_none()) {
                Some(files) => Some(std::sync::Arc::new(rmail::tls_admin::TlsAdminState::new(
                    std::sync::Arc::new(
                        rmail::tls_admin::TlsUploader::new(
                            files.clone(),
                            rmail::tls_admin::TlsAdminLimits::default(),
                        )
                        .map_err(|_| "invalid TLS upload configuration")?,
                    ),
                    authorizer.clone(),
                ))),
                None => None,
            };
            let acme_admin = acme
                .as_ref()
                .map(|manager| manager.clone().admin_router(authorizer.clone()));
            let dkim_authorizer = authorizer.clone();
            let gate_authorizer = authorizer.clone();
            let security = std::sync::Arc::new(rmail::admin_security::SecurityState::new(
                pool.clone(),
                gate_authorizer.clone(),
                security_sessions,
                security_lookup,
                admin_allowlist.clone(),
                login_audit.clone(),
                auth_throttle.clone(),
            ));
            // DNS health / wizard plus blocklist monitoring of the server IPs.
            let dns_health = rmail::dns_health::DnsHealthState::from_lookup(
                |key| std::env::var(key).ok(),
                config.mail_hostname.clone(),
                gate_authorizer.clone(),
            )?
            .with_dnsbl(Some(pool.clone()));
            let dnsbl = dns_health.dnsbl();
            if let Some(monitor) = &dnsbl {
                services.spawn(monitor.clone().run(stop.subscribe()));
            }
            let dns_health = std::sync::Arc::new(dns_health);
            let thresholds_state = std::sync::Arc::new(
                rmail::monitoring_thresholds::ThresholdsWebState::new(
                    spool.clone(),
                    daily.clone(),
                    queue_policy,
                    rmail::monitoring_snapshot::SnapshotLimits::default(),
                    rmail::monitoring_thresholds::Thresholds::default(),
                    gate_authorizer.clone(),
                )
                .map_err(|_| "invalid monitoring thresholds configuration")?
                .with_store(pool.clone()),
            );
            // Alerting: rule checks every minute; alert mail goes through the
            // queue spool and leaves on the next queue poll.
            let alert_mailer: std::sync::Arc<
                dyn rmail::alias_forward::AliasForwarder + Send + Sync,
            > = std::sync::Arc::new(
                rmail::alias_forward::QueueForwarder::new(spool.clone(), queue_policy)
                    .map_err(|_| "invalid alert queue policy".to_string())?,
            );
            let alerting = std::sync::Arc::new(rmail::alerting::AlertState::new(
                rmail::alerting::AlertSources {
                    spool: spool.clone(),
                    policy: queue_policy,
                    data_root: Some(http_settings.storage_path.clone()),
                    certificate_file: http_settings.certificate_file.clone(),
                    filter: Some(rmail::mx::ContentFilter::from_lookup(|key| {
                        std::env::var(key).ok()
                    })?),
                    health: http_settings.health.clone(),
                },
                Some(alert_mailer.clone()),
                config.mail_hostname.clone(),
                Some(pool.clone()),
                gate_authorizer.clone(),
            ));
            let parts = rmail::admin_api::AdminApiParts {
                authorizer,
                quarantine: Some(quarantine_store.clone()),
                sender_lists: Some(sender_lists.clone()),
                quota_store,
                mail_root: layout.mail.clone(),
                spool: spool.clone(),
                daily,
                dovecot: dovecot_stats.clone(),
                policy: queue_policy,
                redis,
                connections: Some(connections.clone()),
                tls,
                thresholds: Some(rmail::monitoring_thresholds::Thresholds::default()),
                thresholds_state: Some(thresholds_state.clone()),
                settings_pool: Some(pool.clone()),
                ops: Some(rmail::admin_ops::OpsParts {
                    maintenance: maintenance.clone(),
                    data_root: Some(http_settings.storage_path.clone()),
                    certificate_file: http_settings.certificate_file.clone(),
                    filter: Some(rmail::mx::ContentFilter::from_lookup(|key| {
                        std::env::var(key).ok()
                    })?),
                    logins: Some(login_audit.clone()),
                    reloads: component_reloads(ComponentReloads {
                        pool: pool.clone(),
                        maintenance: maintenance.clone(),
                        checks: connection_checks.clone(),
                        greylist: greylist.clone(),
                        url_policy: url_policy.clone(),
                        remote_domains: remote_domains.clone(),
                        smtp_routes: smtp_routes.clone(),
                        spam_settings: spam_settings.clone(),
                        mail_rules: mail_rules.clone(),
                        sender_lists: sender_lists.clone(),
                        sieve: sieve_library.clone(),
                        security: security.clone(),
                        dnsbl: dnsbl.clone(),
                        alerting: alerting.clone(),
                        thresholds: thresholds_state.clone(),
                    }),
                    dnsbl,
                }),
            };
            let admin_router = rmail::admin_api::router(parts)
                .map_err(|_| "invalid admin API configuration".to_string())?
                .merge(session_router);
            let admin_router = match acme_admin {
                Some(acme_admin) => admin_router.merge(acme_admin),
                None => admin_router,
            };
            let admin_router = admin_router.merge(
                std::sync::Arc::new(rmail::mail_rules::RulesAdminState::new(
                    mail_rules.clone(),
                    dkim_authorizer.clone(),
                ))
                .router(),
            );
            let admin_router = admin_router.merge(
                std::sync::Arc::new(rmail::sender_lists::ListsAdminState::new(
                    sender_lists.clone(),
                    dkim_authorizer.clone(),
                ))
                .router(),
            );
            let admin_router = admin_router.merge(
                std::sync::Arc::new(
                    rmail::spam_admin::SpamAdminState::new(
                        spam_settings.clone(),
                        dkim_authorizer.clone(),
                    )
                    .with_filter(rmail::mx::ContentFilter::from_lookup(|key| {
                        std::env::var(key).ok()
                    })?)
                    .with_controller(
                        rmail::spam_learn::controller_from_lookup(|key| std::env::var(key).ok())?,
                    ),
                )
                .router(),
            );
            let mailbox_admin = std::sync::Arc::new(
                rmail::mailbox_admin::MailboxAdminState::new(
                    pool.clone(),
                    dkim_authorizer.clone(),
                    layout.mail.clone(),
                    home_delivery
                        .as_ref()
                        .map(|home| home.roots.clone())
                        .unwrap_or_default(),
                )
                // Deleting a mailbox also removes its calendars, contacts, shares,
                // filters, quarantine entries and device partnerships.
                .with_cleanup(
                    Some(layout.root.join("dav")),
                    std::env::var_os("SIEVE_STORE_DIR").map(std::path::PathBuf::from),
                    Some(quarantine_store.clone()),
                )
                .with_activesync_state(layout.root.join("activesync"))
                // "Sign out everywhere" ends the mailbox's webmail sessions.
                .with_sessions(users.clone())
                // "Sign in as this user" needs an admin account session.
                .with_admin_sessions(admin_sessions.clone())
                .with_device_setup(device_setup.clone()),
            );
            // A delete whose cleanup failed keeps its address reserved until
            // this finishes it.
            services.spawn(
                mailbox_admin
                    .clone()
                    .retry_cleanups_loop(http_settings.health.clone(), stop.subscribe()),
            );
            let admin_router = admin_router.merge(mailbox_admin.router());
            let admin_router = match std::env::var_os("DKIM_KEY_DIR") {
                Some(dir) => admin_router.merge(
                    std::sync::Arc::new(rmail::dkim_admin::DkimAdminState::new(
                        rmail::dkim_admin::DkimStore::new(dir),
                        dkim_authorizer,
                    ))
                    .router(),
                ),
                None => admin_router,
            };
            // Rate-limit the whole admin surface (login included) per client IP.
            let guard = std::sync::Arc::new(
                rmail::http_guard::GuardState::new(
                    config.http_trusted_proxies.clone(),
                    8,
                    rmail::http_rate_limit::RateLimitPolicy::interactive(),
                    "admin",
                )
                .map_err(|_| "invalid admin rate limit configuration")?,
            );
            // IMAP migration jobs (copy a remote IMAP account into a mailbox).
            let migration = rmail::imap_migration::MigrationState::open(
                layout.root.join("migration"),
                layout.mail.clone(),
                gate_authorizer.clone(),
                pool.clone(),
            )
            .map_err(|_| "cannot open the migration job store")?;
            migration
                .set_instance_lock(instance_lock(rmail::instance_lock::IMAP_MIGRATION))
                .await;
            services.spawn(migration.clone().run_loop(stop.subscribe()));
            let admin_router = admin_router.merge(migration.router());
            let admin_router = admin_router.merge(
                std::sync::Arc::new(rmail::sharing_admin::SharingAdminState::new(
                    layout.root.join("dav"),
                    gate_authorizer.clone(),
                ))
                .router(),
            );
            let admin_router = admin_router.merge(
                std::sync::Arc::new(
                    rmail::admin_users::AdminAccountsState::new(
                        pool.clone(),
                        gate_authorizer.clone(),
                    )
                    .with_session_gate(admin_sessions, api_tokens.clone()),
                )
                .router(),
            );
            setup_test = std::sync::Arc::new(rmail::setup_test::SetupTestState::new(
                dns_health.clone(),
                gate_authorizer.clone(),
                http_settings.certificate_file.clone(),
                Some(pool.clone()),
            ));
            let doctor = std::sync::Arc::new(rmail::doctor::DoctorState {
                inputs: rmail::doctor::Inputs {
                    // The server runs: its configuration loaded.
                    config: Ok(()),
                    pool: Some(pool.clone()),
                    dns: Some(dns_health.clone()),
                    tls: config.tls.clone(),
                    data_dir: layout.root.clone(),
                    backup_dir: std::env::var_os("BACKUP_DIR").map(std::path::PathBuf::from),
                    queue: Some(spool.clone()),
                },
                authorizer: gate_authorizer.clone(),
            });
            let admin_router = admin_router
                .merge(dns_health.router())
                .merge(setup_test.clone().router())
                .merge(doctor.router());
            alerting
                .set_instance_lock(instance_lock(rmail::instance_lock::ALERTING))
                .await;
            services.spawn(alerting.clone().run(stop.subscribe()));
            alerting_state = Some(alerting.clone());
            let admin_router = admin_router.merge(alerting.router());
            let admin_router = admin_router.merge(
                std::sync::Arc::new(
                    rmail::message_trace::TraceAdminState::new(
                        pool.clone(),
                        gate_authorizer.clone(),
                    )
                    .with_live(&tracer),
                )
                .router(),
            );
            let admin_router = admin_router.merge(
                std::sync::Arc::new(rmail::admin_settings::SettingsAdminState::new(
                    settings_summary.clone(),
                    pool.clone(),
                    connection_checks.clone(),
                    gate_authorizer.clone(),
                ))
                .router(),
            );
            let admin_router = admin_router.merge(
                std::sync::Arc::new(rmail::org_settings::OrgState::new(
                    pool.clone(),
                    gate_authorizer.clone(),
                ))
                .admin_router(),
            );
            let admin_router = admin_router.merge(rmail::login_audit::admin_router(
                login_audit.clone(),
                gate_authorizer.clone(),
            ));
            // Optional scheduled file backups into BACKUP_DIR (BACKUP_KEEP retention).
            let backup_interval = match std::env::var("BACKUP_INTERVAL_HOURS") {
                Err(_) => None,
                Ok(hours) if hours.trim().is_empty() => None,
                Ok(hours) => match hours.trim().parse::<u64>() {
                    Ok(hours @ 1..=720) if std::env::var_os("BACKUP_DIR").is_some() => {
                        Some(Duration::from_secs(hours * 3600))
                    }
                    _ => {
                        return Err(
                            "BACKUP_INTERVAL_HOURS must be 1 to 720 and needs BACKUP_DIR".into(),
                        );
                    }
                },
            };
            // A backup that leaves the mail out would still count as good.
            if std::env::var_os("BACKUP_DIR").is_some() {
                if !rmail::backup_web::covers(&layout.root, &layout.mail) {
                    return Err(format!(
                        "BACKUP_DIR backs up only folders of the data directory; the mail directory {} is not one of them",
                        layout.mail.display()
                    ));
                }
                for key in ["SIEVE_STORE_DIR", "DKIM_KEY_DIR"] {
                    if let Some(dir) = std::env::var_os(key)
                        && !rmail::backup_web::covers(&layout.root, std::path::Path::new(&dir))
                    {
                        eprintln!("rmail: WARNING: {key} is outside the file backup (BACKUP_DIR)");
                    }
                }
            }
            let admin_router = admin_router
                .merge(api_tokens.clone().router(gate_authorizer.clone()))
                .merge(rmail::dmarc_report::admin_router(gate_authorizer.clone()))
                .merge(activesync.clone().admin_router(gate_authorizer.clone()))
                .merge(greylist.clone().router(gate_authorizer.clone()))
                .merge(url_policy.clone().router(gate_authorizer.clone()))
                .merge(log_ring.clone().router(gate_authorizer.clone()))
                .merge(remote_domains.clone().router(gate_authorizer.clone()))
                .merge(
                    std::env::var_os("BACKUP_DIR")
                        .and_then(|dir| {
                            rmail::backup_web::BackupWeb::new(
                                layout.root.clone(),
                                dir.into(),
                                gate_authorizer.clone(),
                            )
                        })
                        .map(|backups| {
                            // A failed weekly verification mails every admin notice
                            // address and the limit-notice admin.
                            let to = rmail::submit::LimitNotices::from_lookup(
                                |key| std::env::var(key).ok(),
                                &config.mail_hostname,
                            )
                            .ok()
                            .and_then(|notices| notices.admin);
                            let alert = Some(rmail::backup_web::BackupAlert {
                                mailer: alert_mailer.clone(),
                                hostname: config.mail_hostname.clone(),
                                to,
                                pool: Some(pool.clone()),
                            });
                            let backups = std::sync::Arc::new(backups.with_alert(alert));
                            let lock = instance_lock(rmail::instance_lock::BACKUP_SCHEDULE);
                            services.spawn({
                                let backups = backups.clone();
                                let stop = stop.subscribe();
                                async move {
                                    backups.set_instance_lock(lock).await;
                                    backups.schedule(backup_interval, stop).await
                                }
                            });
                            backups.router()
                        })
                        .unwrap_or_default(),
                );
            let admin_router = admin_router.merge(
                std::sync::Arc::new(rmail::relay_admin::RelayAdmin::new(
                    pool.clone(),
                    smtp_routes.clone(),
                    gate_authorizer.clone(),
                ))
                .router(),
            );
            // Keep runtime admin settings synced across instances sharing Postgres.
            services.spawn({
                let pool = pool.clone();
                let maintenance = maintenance.clone();
                let checks = connection_checks.clone();
                let greylist = greylist.clone();
                let url_policy = url_policy.clone();
                let remote_domains = remote_domains.clone();
                let smtp_routes = smtp_routes.clone();
                let mut stop = stop.subscribe();
                async move {
                    loop {
                        tokio::select! {
                            changed = stop.changed() => {
                                if changed.is_err() || *stop.borrow() {
                                    return Ok(());
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                        }
                        rmail::admin_ops::load(&pool, &maintenance).await;
                        rmail::admin_settings::load_karma(&pool, &checks).await;
                        greylist.load().await;
                        url_policy.load().await;
                        remote_domains.load().await;
                        if let Err(error) = rmail::relay_admin::load(&pool, &smtp_routes).await {
                            eprintln!("rmail: periodic relay route reload failed: {error}");
                        }
                    }
                }
            });
            let admin_router = admin_router.merge(
                std::sync::Arc::new(rmail::admin_audit::AuditAdminState::new(
                    pool.clone(),
                    gate_authorizer.clone(),
                ))
                .router(),
            );
            // Applied at startup, then re-read: other instances change it too.
            // Detached: the startup load waits for the database, not for shutdown.
            tokio::spawn(security.clone().refresh_loop(stop.subscribe()));
            let admin_router = admin_router.merge(security.router());
            let admin_router = rmail::admin_api::with_auth_scoped(
                admin_router,
                gate_authorizer,
                Some(scope_sessions),
            );
            // The allowlist runs inside the guard (client address resolved)
            // and before authentication (sign-in included).
            let admin_router = rmail::admin_security::with_allowlist(admin_router, admin_allowlist);
            router = router.merge(rmail::admin_api::with_guard(admin_router, guard));
        }
        services.spawn(rmail::tls_server::serve_tls_source_published(
            listener,
            rmail::rmail_http::with_security_headers(router, true),
            source,
            reload_interval,
            initial,
            (published, http_settings.health.clone()),
            stop_requested(stop.subscribe()),
        ));
        let health_stop = stop.subscribe();
        let health_pool = pool.clone();
        let health_settings = http_settings.clone();
        services.spawn(async move {
            axum::serve(
                health_listener,
                rmail::http_router(health_pool, health_settings),
            )
            .with_graceful_shutdown(stop_requested(health_stop))
            .await
            .map_err(|_| "loopback health server failed")
        });
        if let Some(listener) = imap_listener {
            services.spawn(rmail::imap::serve(
                listener,
                false,
                config.auth_require_tls,
                passdb.clone(),
                Some(layout.mail.clone()),
                Some(login_audit.clone()),
                home_lookup.clone(),
                Some(dovecot_stats.clone()),
                Some(connections.clone()),
                certificates.clone(),
                spam_learner.clone(),
                Some(auth_throttle.clone()),
                Some(pool.clone()),
                stop.subscribe(),
            ));
        }
        if let Some(listener) = imaps_listener {
            services.spawn(rmail::imap::serve(
                listener,
                true,
                config.auth_require_tls,
                passdb.clone(),
                Some(layout.mail.clone()),
                Some(login_audit.clone()),
                home_lookup.clone(),
                Some(dovecot_stats.clone()),
                Some(connections.clone()),
                certificates.clone(),
                spam_learner.clone(),
                Some(auth_throttle.clone()),
                Some(pool.clone()),
                stop.subscribe(),
            ));
        }
        if let Some(listener) = sieve_listener {
            services.spawn(rmail::managesieve::serve(
                listener,
                certificates.clone(),
                stop.subscribe(),
                config.auth_require_tls,
                Some(dovecot_stats.clone()),
                passdb.clone(),
                sieve_library.clone(),
                // Same per-IP blocking as IMAP, same account throttle as SMTP AUTH.
                Some(login_audit.clone()),
                Some(auth_throttle.clone()),
            ));
        }
        let quota_store = std::env::var_os("QUOTA_STORE_DIR").map(std::path::PathBuf::from);
        if let Some(raw) = std::env::var_os("QUOTA_STATE_INTERVAL_SECS") {
            let Some(store_dir) = quota_store.as_ref() else {
                return Err("QUOTA_STATE_INTERVAL_SECS requires QUOTA_STORE_DIR".to_string());
            };
            let raw = raw
                .to_str()
                .ok_or("QUOTA_STATE_INTERVAL_SECS must be valid Unicode")?;
            let secs: u64 = raw
                .parse()
                .map_err(|_| "invalid QUOTA_STATE_INTERVAL_SECS".to_string())?;
            let interval = Duration::from_secs(secs);
            rmail::quota_cli::validate_refresh_interval(interval).map_err(str::to_owned)?;
            let layout_mail = layout.mail.clone();
            let stop_rx = stop.subscribe();
            let store_dir = store_dir.to_path_buf();
            let lock = instance_lock(rmail::instance_lock::QUOTA_REFRESH);
            services.spawn(async move {
                if let Err(error) = rmail::quota_cli::refresh_loop(
                    store_dir,
                    layout_mail,
                    interval,
                    Some(lock),
                    stop_rx,
                )
                .await
                {
                    eprintln!("quota state refresh loop stopped: {error}");
                    Err("quota state refresh loop stopped")
                } else {
                    Ok(())
                }
            });
        }
        let alias_store = std::env::var_os("ALIAS_STORE_DIR").map(std::path::PathBuf::from);
        let alias_forwarder: Option<
            std::sync::Arc<dyn rmail::alias_forward::AliasForwarder + Send + Sync>,
        > = if alias_store.is_some() {
            let spool = rmail::queue_spool::QueueSpool::create(&layout.queue)
                .map_err(|_| "cannot open the alias forwarding queue spool".to_string())?;
            let forwarder = rmail::alias_forward::QueueForwarder::new(spool, queue_policy)
                .map_err(|_| "invalid alias forwarding policy".to_string())?;
            Some(std::sync::Arc::new(forwarder))
        } else {
            None
        };
        let home = home_delivery.clone();
        let sieve_store = std::env::var_os("SIEVE_STORE_DIR").map(std::path::PathBuf::from);
        // The MX path delivers through the queue worker's local route, using
        // the same Maildir layers (quota, aliases, Sieve, homes) as LMTP.
        let local_route =
            if mx_listener.is_some() || !mail_listeners.is_empty() || lmtp_listener.is_some() {
                Some(rmail::queue_service::LocalRoute {
                    directory: std::sync::Arc::new(rmail::mx::PgDirectory::new(pool.clone())),
                    delivery: std::sync::Arc::new(
                        rmail::lmtp_server::LocalDelivery::open(
                            layout.mail.clone(),
                            alias_store.clone(),
                            alias_forwarder.clone(),
                            sieve_store.clone(),
                            home.clone(),
                        )?
                        .with_sender_lists(sender_lists.clone())
                        .with_dav_root(layout.root.join("dav"))
                        .with_reply_authserv(
                            rmail::mx::ContentFilter::from_lookup(|key| std::env::var(key).ok())?
                                .authserv_id(),
                        )
                        .with_srs(rmail::mx::SrsRewriter::from_lookup(
                            |key| std::env::var(key).ok(),
                            &config.mail_hostname,
                        )?),
                    ),
                })
            } else {
                None
            };
        let outbound =
            rmail::queue_service::QueueService::from_env(&layout.queue, &config.mail_hostname)
                .map_err(|error| format!("invalid outbound queue configuration: {error}"))?;
        let outbound = outbound.map(|service| service.with_smtp_routes(smtp_routes.clone()));
        let queue = match (outbound, local_route.clone()) {
            (Some(service), Some(route)) => Some(service.with_local(route)),
            (Some(service), None) => Some(service),
            (None, Some(route)) => Some(
                rmail::queue_service::QueueService::local_only(
                    rmail::queue_spool::QueueSpool::create(&layout.queue)
                        .map_err(|_| "cannot open the queue spool".to_string())?,
                    rmail::queue_service::QueueServiceConfig::local(&config.mail_hostname),
                    route,
                )
                .map_err(|_| "invalid local queue configuration".to_string())?,
            ),
            (None, None) => None,
        };
        // Bounces of mail we forwarded with SRS reach the original sender;
        // bounces to foreign senders carry no original headers.
        let queue = match queue {
            Some(queue) => Some(
                queue
                    .with_dsn_srs(rmail::mx::SrsRewriter::from_lookup(
                        |key| std::env::var(key).ok(),
                        &config.mail_hostname,
                    )?)
                    .with_dsn_local_domains(
                        local_route.as_ref().map(|route| route.directory.clone()),
                    ),
            ),
            None => None,
        };
        if let (Some(route), Some(queue)) = (local_route, &queue) {
            let spool = rmail::queue_spool::QueueSpool::create(&layout.queue)
                .map_err(|_| "cannot open the SMTP queue spool".to_string())?;
            webmail.enable_scheduled(spool.clone());
            let forwarder: std::sync::Arc<dyn rmail::alias_forward::AliasForwarder + Send + Sync> =
                std::sync::Arc::new(
                    rmail::alias_forward::QueueForwarder::new(spool, queue.config().queue_policy)
                        .map_err(|_| "invalid SMTP queue policy".to_string())?,
                );
            // Quota notice mails at 80 % and 95 % (switched on in the admin center).
            if let Some(store_dir) = std::env::var_os("QUOTA_STORE_DIR") {
                services.spawn(rmail::quota_cli::quota_notice_loop(
                    store_dir.into(),
                    pool.clone(),
                    forwarder.clone(),
                    queue.wake(),
                    config.mail_hostname.clone(),
                    Some(instance_lock(rmail::instance_lock::QUOTA_NOTICE)),
                    stop.subscribe(),
                ));
            }
            let (smtp_max_connections, smtp_max_connections_per_ip) =
                rmail::mx::connection_caps(|key| std::env::var(key).ok())?;
            let inflight_data_bytes =
                rmail::lmtp::inflight_data_budget(|key| std::env::var(key).ok())?;
            let postmaster =
                rmail::mx::postmaster_address(|key| std::env::var(key).ok(), &config.mail_hostname);
            {
                let directory = route.directory.clone();
                let postmaster = postmaster.clone();
                // The directory blocks (Postgres): not on a runtime worker.
                tokio::task::spawn_blocking(move || {
                    rmail::mx::warn_unless_routed(directory.as_ref(), &postmaster)
                });
            }
            if let Some(listener) = lmtp_listener {
                // Accept-then-queue: the queue worker's local route delivers, so
                // an unavailable Maildir cannot lose accepted mail.
                let make_sink = rmail::mx::MxServices {
                    directory: route.directory.clone(),
                    queue: forwarder.clone(),
                    wake: queue.wake(),
                    filter: rmail::mx::ContentFilter::default()
                        .with_authserv_id(&config.mail_hostname),
                    quarantine: None,
                    scan_hold: None,
                    lists: None,
                    checks: None,
                    rules: None,
                    srs: rmail::mx::SrsRewriter::from_lookup(
                        |key| std::env::var(key).ok(),
                        &config.mail_hostname,
                    )?,
                    stats: Some(stats_recorder.clone()),
                    trace: Some(tracer.clone()),
                    greylist: None,
                    known: None,
                    urls: None,
                    postmaster: postmaster.clone(),
                }
                .sink_factory(config.mail_hostname.clone());
                services.spawn(rmail::lmtp_server::serve_with(
                    listener,
                    rmail::lmtp::Config {
                        storage_reserve: Some((
                            layout.queue.clone(),
                            rmail::lmtp::STORAGE_RESERVE_BYTES,
                        )),
                        max_inflight_data_bytes: inflight_data_bytes,
                        ..rmail::lmtp::Config::new(config.mail_hostname.clone())
                    },
                    rmail::lmtp_server::ListenerLimits::default(),
                    config.lmtp_allow.clone(),
                    move || Ok(make_sink()),
                    Some(dovecot_stats.clone()),
                    Some(connections.clone()),
                    stop.subscribe(),
                ));
            }
            if let Some(listener) = mx_listener {
                let mx_filter =
                    rmail::mx::ContentFilter::from_lookup(|key| std::env::var(key).ok())?
                        .with_settings(spam_settings.clone());
                // Mail without a classifier verdict waits here; the scan is
                // retried for up to 24 hours, then it goes to Junk.
                let scan_hold = if mx_filter.has_classifier() {
                    let store = std::sync::Arc::new(
                        rmail::quarantine_store::QuarantineStore::open(
                            &layout.quarantine.join("scan-pending"),
                            forwarder.clone(),
                        )
                        .map_err(|_| "cannot open the antispam scan hold")?,
                    );
                    services.spawn(rmail::mx::scan_retry_loop(
                        mx_filter.clone(),
                        store.clone(),
                        Some(quarantine_store.clone()),
                        Some(instance_lock(rmail::instance_lock::SCAN_RETRY)),
                        stop.subscribe(),
                    ));
                    Some(store)
                } else {
                    None
                };
                let make_mx_sink = rmail::mx::MxServices {
                    directory: route.directory.clone(),
                    queue: forwarder.clone(),
                    wake: queue.wake(),
                    filter: mx_filter,
                    quarantine: Some(quarantine_store.clone()),
                    scan_hold,
                    lists: Some(sender_lists.clone()),
                    checks: Some(connection_checks.clone()),
                    rules: Some(mail_rules.clone()),
                    srs: rmail::mx::SrsRewriter::from_lookup(
                        |key| std::env::var(key).ok(),
                        &config.mail_hostname,
                    )?,
                    stats: Some(stats_recorder.clone()),
                    trace: Some(tracer.clone()),
                    greylist: Some(greylist.clone()),
                    known: Some(known_senders.clone()),
                    urls: Some(url_policy.clone()),
                    postmaster: postmaster.clone(),
                }
                .sink_factory(config.mail_hostname.clone());
                // Full mailboxes are refused at RCPT (operator quotas).
                let mail_root = layout.mail.clone();
                services.spawn(rmail::mx::serve(
                    listener,
                    rmail::lmtp::Config {
                        storage_reserve: Some((
                            layout.queue.clone(),
                            rmail::lmtp::STORAGE_RESERVE_BYTES,
                        )),
                        max_inflight_data_bytes: inflight_data_bytes,
                        max_connections: smtp_max_connections,
                        max_connections_per_ip: smtp_max_connections_per_ip,
                        ..rmail::lmtp::Config::smtp(config.mail_hostname.clone(), true)
                    },
                    rmail::mx::TlsMode::StartTls,
                    move || make_mx_sink().with_mail_root(Some(mail_root.clone())),
                    rmail::connection_diagnostics::Service::Smtp,
                    certificates.clone(),
                    Some(connections.clone()),
                    Some(stats_recorder.clone()),
                    Some(connection_checks.clone()),
                    Some(maintenance.clone()),
                    stop.subscribe(),
                ));
            }
            if let Some(dir) = std::env::var_os("DKIM_KEY_DIR") {
                let report = rmail::dkim::DkimSigner::new(dir).check_all();
                if report.is_empty() {
                    eprintln!("rmail: DKIM_KEY_DIR has no domain keys; mail leaves unsigned");
                }
                for (domain, result) in report {
                    match result {
                        Ok(selector) => {
                            eprintln!("rmail: DKIM key for {domain} (selector {selector}) ok")
                        }
                        Err(error) => eprintln!("rmail: DKIM key for {domain} unusable: {error}"),
                    }
                }
            }
            // On by default: a sender's home or mobile IP stays out of the mail.
            let hide_client_ip = match std::env::var("SUBMISSION_HIDE_CLIENT_IP").as_deref() {
                Err(_) | Ok("true") | Ok("1") => true,
                Ok("false") | Ok("0") => false,
                Ok(_) => return Err("SUBMISSION_HIDE_CLIENT_IP must be true or false".into()),
            };
            // Defer (451 4.7.5) instead of sending unsigned when a key is broken.
            let dkim_required = match std::env::var("DKIM_REQUIRED").as_deref() {
                Err(_) | Ok("false") => false,
                Ok("true") => true,
                Ok(_) => return Err("DKIM_REQUIRED must be true or false".into()),
            };
            if let Some(auth) = auth {
                let submit = rmail::submit::SubmitServices {
                    auth: auth.clone(),
                    directory: route.directory.clone(),
                    queue: forwarder.clone(),
                    wake: queue.wake(),
                    dkim: std::env::var_os("DKIM_KEY_DIR").map(|dir| {
                        std::sync::Arc::new(
                            rmail::dkim::DkimSigner::new(dir).with_required(dkim_required),
                        )
                    }),
                    throttle: auth_throttle.clone(),
                    rules: Some(mail_rules.clone()),
                    quarantine: Some(quarantine_store.clone()),
                    trace: Some(tracer.clone()),
                    mail_root: Some(layout.mail.clone()),
                    known: Some(known_senders.clone()),
                    routes: Some(smtp_routes.clone()),
                    // The admin reject tier also refuses outbound spam.
                    scan: rmail::submit::OutboundScan::from_lookup(|key| std::env::var(key).ok())?
                        .map(|mut scan| {
                            scan.filter = scan.filter.with_settings(spam_settings.clone());
                            scan
                        }),
                    stats: Some(stats_recorder.clone()),
                    notices: Some(rmail::submit::LimitNotices::from_lookup(
                        |key| std::env::var(key).ok(),
                        &config.mail_hostname,
                    )?),
                    authserv_id: rmail::mx::ContentFilter::from_lookup(|key| {
                        std::env::var(key).ok()
                    })?
                    .authserv_id()
                    .unwrap_or_default(),
                    dav_root: Some(layout.root.join("dav")),
                };
                // Webmail sends through the same submission checks.
                webmail.enable_sending(submit.clone());
                activesync.enable_sending(submit.clone());
                dav.enable_sending(submit.clone());
                pim.enable_sending(submit.clone());
                setup_test.enable_sending(submit.clone());
                for (listener, mode) in mail_listeners {
                    let mut session = rmail::lmtp::Config::smtp(config.mail_hostname.clone(), true);
                    session.auth_requires_tls = config.auth_require_tls;
                    session.hide_authenticated_client = hide_client_ip;
                    session.storage_reserve =
                        Some((layout.queue.clone(), rmail::lmtp::STORAGE_RESERVE_BYTES));
                    session.max_connections = smtp_max_connections;
                    session.max_connections_per_ip = smtp_max_connections_per_ip;
                    session.max_inflight_data_bytes = inflight_data_bytes;
                    services.spawn(rmail::mx::serve(
                        listener,
                        session,
                        mode,
                        submit.clone().sink_factory(),
                        rmail::connection_diagnostics::Service::Submission,
                        certificates.clone(),
                        Some(connections.clone()),
                        Some(stats_recorder.clone()),
                        None,
                        Some(maintenance.clone()),
                        stop.subscribe(),
                    ));
                }
            }
        }
        // Spraying alerts are mailed only when a queue worker here delivers
        // the spool and an admin address is set; otherwise they are logged.
        let spray_spool = match &queue {
            Some(_) => {
                let spool = rmail::alias_forward::QueueForwarder::new(
                    rmail::queue_spool::QueueSpool::create(&layout.queue)
                        .map_err(|_| "cannot open the queue spool for security alerts")?,
                    queue_policy,
                )
                .map_err(|_| "invalid security alert queue policy")?;
                let spool: std::sync::Arc<dyn rmail::alias_forward::AliasForwarder + Send + Sync> =
                    std::sync::Arc::new(spool);
                Some(spool)
            }
            None => None,
        };
        tokio::spawn(login_audit.clone().spray_alert_loop(
            spray_spool,
            spray_alert_recipient(&config.mail_hostname),
            config.mail_hostname.clone(),
            stop.subscribe(),
        ));
        if let Some(service) = queue {
            if let Some(alerting) = &alerting_state {
                alerting.queue_running();
            }
            services.spawn(
                service
                    .with_stats(stats_recorder.clone())
                    .with_trace(Some(tracer.clone()))
                    .with_instance_lock(instance_lock(rmail::instance_lock::QUEUE_WORKER))
                    .serve(stop.subscribe()),
            );
        }
        eprintln!(
            "development HTTPS status service listening on {}; loopback health on {}; message acceptance is not ready",
            config.http_bind, config.health_bind
        );
        // Every service is supervised. Never leave a green probe or an orphaned
        // mail listener after another listener or the certificate source fails.
        let first = tokio::select! {
            biased;
            result = services.join_next() => match result {
                Some(Ok(Err(error))) => Err(error),
                _ => Err("a supervised service stopped unexpectedly"),
            },
            _ = shutdown => Ok(()),
        };
        stop.send_replace(true);
        let drained = tokio::time::timeout(Duration::from_secs(12), async {
            let mut result = Ok(());
            while let Some(completed) = services.join_next().await {
                let next = completed.unwrap_or(Err("a supervised service task failed"));
                result = result.and(next);
            }
            result
        })
        .await
        .unwrap_or(Err("service shutdown timed out"));
        // Drop aborts any tasks remaining after the deadline. Runtime shutdown
        // also bounds non-cancellable filesystem/password workers.
        drop(services);
        first.and(drained)
    } else {
        let listener = rmail::startup_hint::listen("HTTP", config.http_bind).await?;
        eprintln!(
            "development HTTP status service listening on {}; mail functionality is not ready",
            config.http_bind
        );
        axum::serve(
            listener,
            rmail::rmail_http::with_security_headers(
                rmail::http_router(pool.clone(), http_settings.clone()),
                false,
            )
            .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|_| "HTTP server failed")
    };
    tokio::time::timeout(Duration::from_secs(3), pool.close())
        .await
        .map_err(|_| "database pool shutdown timed out")?;
    if let Some(dovecot_pool) = dovecot_pool {
        tokio::time::timeout(Duration::from_secs(3), dovecot_pool.close())
            .await
            .map_err(|_| "Dovecot passdb pool shutdown timed out")?;
    }
    result.map_err(str::to_owned)
}

/// Password-spraying alerts go to every admin's notice address and to this
/// one: the limit-notice admin (`LIMIT_NOTICE_ADMIN`, else
/// `OUTBOUND_POSTMASTER`; `off` adds none).
/// An invalid setting only turns the mail off here (logged): submission, which
/// owns `LIMIT_NOTICE_ADMIN`, reports it when it is configured.
fn spray_alert_recipient(hostname: &str) -> Option<String> {
    match rmail::submit::LimitNotices::from_lookup(|key| std::env::var(key).ok(), hostname) {
        Ok(notices) => notices.admin,
        Err(error) => {
            eprintln!("rmail: password-spraying alerts are only logged: {error}");
            None
        }
    }
}

async fn stop_requested(mut receiver: tokio::sync::watch::Receiver<bool>) {
    let _ = receiver.wait_for(|stop| *stop).await;
}

/// The handlers are installed when this is called, not when the future is
/// first polled: until then SIGTERM keeps its default action and kills the
/// process without draining services that are already running.
fn shutdown_signal() -> impl std::future::Future<Output = ()> {
    #[cfg(unix)]
    let handlers = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        )
    };
    async move {
        #[cfg(unix)]
        {
            let (Ok(mut terminate), Ok(mut interrupt)) = handlers else {
                eprintln!("cannot install termination handler; stopping");
                return;
            };
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// What the admin center's component reloads act on.
struct ComponentReloads {
    pool: sqlx::PgPool,
    maintenance: std::sync::Arc<rmail::admin_ops::Maintenance>,
    checks: std::sync::Arc<rmail::connection_checks::ConnectionChecks>,
    greylist: std::sync::Arc<rmail::greylist::Greylist>,
    url_policy: std::sync::Arc<rmail::url_policy::UrlPolicy>,
    remote_domains: std::sync::Arc<rmail::remote_domains::RemoteDomainsAdmin>,
    smtp_routes: rmail::relay_admin::SharedRoutes,
    spam_settings: std::sync::Arc<rmail::spam_policy::SpamSettings>,
    mail_rules: std::sync::Arc<rmail::mail_rules::MailRules>,
    sender_lists: std::sync::Arc<rmail::sender_lists::SenderLists>,
    sieve: Option<std::sync::Arc<rmail::sieve_store::SieveLibrary>>,
    security: std::sync::Arc<rmail::admin_security::SecurityState>,
    dnsbl: Option<std::sync::Arc<rmail::dnsbl_monitor::DnsblMonitor>>,
    alerting: std::sync::Arc<rmail::alerting::AlertState>,
    thresholds: std::sync::Arc<rmail::monitoring_thresholds::ThresholdsWebState>,
}

/// rmail-internal components an admin can reload. The DNS resolver and the
/// rspamd/ClamAV clients keep no state between calls, so they have no entry.
fn component_reloads(parts: ComponentReloads) -> Vec<rmail::admin_ops::Reload> {
    let sieve = parts.sieve.clone();
    let parts = std::sync::Arc::new(parts);
    let mut reloads = vec![rmail::admin_ops::Reload {
        id: "settings",
        label: "Admin settings from the database",
        run: std::sync::Arc::new(move || {
            let parts = parts.clone();
            Box::pin(async move {
                rmail::admin_settings::load_karma(&parts.pool, &parts.checks).await;
                parts.greylist.load().await;
                parts.url_policy.load().await;
                parts.remote_domains.load().await;
                rmail::relay_admin::load(&parts.pool, &parts.smtp_routes)
                    .await
                    .map_err(str::to_owned)?;
                rmail::admin_ops::load(&parts.pool, &parts.maintenance).await;
                parts.spam_settings.invalidate();
                parts.mail_rules.invalidate();
                parts.sender_lists.invalidate();
                parts.security.reload().await?;
                if let Some(dnsbl) = &parts.dnsbl {
                    dnsbl.load_settings().await;
                }
                parts.alerting.reload().await;
                parts.thresholds.load().await;
                Ok("Settings reloaded from the database.".to_owned())
            })
        }),
    }];
    if let Some(library) = sieve {
        reloads.push(rmail::admin_ops::Reload {
            id: "sieve",
            label: "Sieve script library",
            run: std::sync::Arc::new(move || {
                let library = library.clone();
                Box::pin(async move {
                    tokio::task::spawn_blocking(move || library.reload())
                        .await
                        .map_err(|_| "the reload task failed".to_owned())?
                        .map_err(|error| error.to_string())?;
                    Ok("Sieve scripts reloaded.".to_owned())
                })
            }),
        });
    }
    reloads
}

async fn healthcheck(target: Option<&str>) -> Result<(), String> {
    let target_name = target.unwrap_or("server");
    let port_name = if target_name == "managesieve" {
        "sieve"
    } else {
        target_name
    };
    if let Some(check) = PORT_CHECKS.iter().find(|c| c.0 == port_name) {
        return check_port(check).await;
    }
    match target_name {
        "server" => check_server().await,
        "http" => check_http().await,
        "database" => check_database().await,
        "clamav" | "clamd" => rmail::ops_checks::check_clamav().await,
        "rspamd" => rmail::ops_checks::check_rspamd().await,
        "redis" => rmail::ops_checks::check_redis().await,
        "dnsbl" => rmail::ops_checks::healthcheck_dnsbl().await,
        "disk" | "free-space" => rmail::ops_checks::healthcheck_disk(),
        "quota" | "user-quota" => rmail::ops_checks::healthcheck_quota(),
        "syslog" => rmail::syslog::healthcheck().await,
        other => Err(format!(
            "unknown healthcheck target '{other}'; supported targets: server, http, database, smtp, submission, smtps, imap, imaps, sieve, clamav, rspamd, redis, dnsbl, disk, quota, syslog"
        )),
    }
}

async fn probe_tcp(addr: std::net::SocketAddr, service: &str) -> Result<(), String> {
    let probe = async {
        let _stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("{service} connection to {addr} failed: {e}"))?;
        Ok::<(), String>(())
    };
    tokio::time::timeout(Duration::from_secs(2), probe)
        .await
        .map_err(|_| format!("{service} probe to {addr} timed out"))?
}

async fn probe_banner(
    addr: std::net::SocketAddr,
    prefix: &[u8],
    service: &str,
) -> Result<(), String> {
    use tokio::io::AsyncReadExt;
    let probe = async {
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("{service} connection to {addr} failed: {e}"))?;
        let mut buf = [0u8; 128];
        let bytes_read = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("{service} banner read failed: {e}"))?;
        // Maintenance mode (421 4.3.2 at connect) is a deliberate state, not a
        // failure: a restart would only bring it back.
        if buf.starts_with(prefix) || (prefix == b"220" && buf.starts_with(b"421 4.3.2 ")) {
            Ok(())
        } else {
            Err(format!(
                "{service} unexpected greeting: {}",
                String::from_utf8_lossy(&buf[..bytes_read])
            ))
        }
    };
    tokio::time::timeout(Duration::from_secs(2), probe)
        .await
        .map_err(|_| format!("{service} probe to {addr} timed out"))?
}

async fn check_http() -> Result<(), String> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tls = match std::env::var("TLS_CERT_FILE") {
        Ok(path) if !path.trim().is_empty() && !path.chars().any(char::is_control) => true,
        Ok(_) => return Err("TLS_CERT_FILE must be a nonempty path".into()),
        Err(std::env::VarError::NotPresent) => false,
        Err(_) => return Err("TLS_CERT_FILE must be valid Unicode".into()),
    };
    let (field, default) = if tls {
        ("HEALTH_BIND", "127.0.0.1:8081")
    } else {
        ("HTTP_BIND", "127.0.0.1:8080")
    };
    let value = match std::env::var(field) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => default.into(),
        Err(_) => return Err(format!("{field} must be valid Unicode")),
    };
    let mut address: SocketAddr = value
        .parse()
        .map_err(|_| format!("{field} must be an IP address and port"))?;
    if tls && !address.ip().is_loopback() {
        return Err("HEALTH_BIND must be a loopback IP address and port".into());
    }
    if address.ip().is_unspecified() {
        address.set_ip(if address.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }
    let probe = async {
        let mut socket = tokio::net::TcpStream::connect(address)
            .await
            .map_err(|_| "readiness connection failed")?;
        socket
            .write_all(
                format!("GET /readyz HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .map_err(|_| "readiness request failed")?;
        let mut line = Vec::with_capacity(64);
        for _ in 0..128 {
            let byte = socket
                .read_u8()
                .await
                .map_err(|_| "incomplete readiness response")?;
            line.push(byte);
            if byte == b'\n' {
                let text = std::str::from_utf8(&line).map_err(|_| "invalid readiness response")?;
                let mut parts = text.split_ascii_whitespace();
                return if matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0"))
                    && parts.next() == Some("200")
                {
                    Ok(())
                } else {
                    Err("runtime is not ready")
                };
            }
        }
        Err("readiness status line too long")
    };
    tokio::time::timeout(Duration::from_secs(3), probe)
        .await
        .map_err(|_| "readiness probe timed out")?
        .map_err(str::to_owned)
}

async fn check_database() -> Result<(), String> {
    check_http()
        .await
        .map_err(|e| format!("database readiness probe failed: {e}"))?;
    println!("healthcheck database: ready");
    Ok(())
}

/// Listener health probes, in `check_server` order: (service, bind env vars, default, banner).
type PortCheck = (
    &'static str,
    &'static [&'static str],
    &'static str,
    Option<&'static [u8]>,
);
const PORT_CHECKS: &[PortCheck] = &[
    (
        "submission",
        &["SUBMISSION_BIND"],
        "127.0.0.1:587",
        Some(b"220"),
    ),
    ("smtps", &["SMTPS_BIND"], "127.0.0.1:465", None),
    (
        "smtp",
        &["SMTP_BIND", "RMAIL_SMTP_BIND"],
        "127.0.0.1:25",
        Some(b"220"),
    ),
    ("imap", &["IMAP_BIND"], "127.0.0.1:143", Some(b"* OK")),
    ("imaps", &["IMAPS_BIND"], "127.0.0.1:993", None),
    (
        "sieve",
        &["SIEVE_BIND", "MANAGESIEVE_BIND"],
        "127.0.0.1:4190",
        Some(b"\""),
    ),
];

async fn check_port(&(service, vars, default, banner): &PortCheck) -> Result<(), String> {
    let bind_str = vars
        .iter()
        .find_map(|v| std::env::var(v).ok())
        .unwrap_or_else(|| default.into());
    let mut addr: std::net::SocketAddr = bind_str
        .parse()
        .map_err(|_| format!("{} must be an IP address and port", vars[0]))?;
    rmail::ops_checks::normalize_loopback(&mut addr);
    match banner {
        Some(prefix) => probe_banner(addr, prefix, service).await,
        None => probe_tcp(addr, service).await,
    }
}

async fn check_server() -> Result<(), String> {
    check_http()
        .await
        .map_err(|e| format!("http readiness failed: {e}"))?;

    let has_env = |key: &str| {
        std::env::var(key)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    };
    for check in PORT_CHECKS {
        if check.1.iter().any(|v| has_env(v)) {
            check_port(check)
                .await
                .map_err(|e| format!("{} service probe failed: {e}", check.0))?;
        }
    }
    // A sidecar that is down degrades the server (reported on /readyz and in
    // the admin center) but keeps the container healthy: mail still flows.
    let mut degraded = false;
    if !rmail::ops_checks::is_truthy("DISABLE_CLAMAV")
        && (has_env("CLAMAV_HOST") || has_env("CLAMAV_PORT"))
        && let Err(e) = rmail::ops_checks::check_clamav().await
    {
        println!("healthcheck: degraded: clamav service probe failed: {e}");
        degraded = true;
    }
    if !rmail::ops_checks::is_truthy("DISABLE_RSPAMD")
        && (has_env("RSPAMD_HOST") || has_env("RSPAMD_PORT"))
        && let Err(e) = rmail::ops_checks::check_rspamd().await
    {
        println!("healthcheck: degraded: rspamd service probe failed: {e}");
        degraded = true;
    }
    if degraded {
        println!("healthcheck: server is serving (degraded)");
    } else {
        println!("healthcheck: server is healthy");
    }
    Ok(())
}
