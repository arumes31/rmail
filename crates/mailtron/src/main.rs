mod identity_cli;
mod payload_cli;
use mailtron::tls_server::TlsSource;
use mailtron_config::Config;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::{process::ExitCode, sync::Arc, time::Duration};

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("mailtron: cannot start asynchronous runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run());
    // A kernel-blocked filesystem read cannot be cancelled by Tokio. Do not let
    // a stalled operator mount prevent process termination indefinitely.
    runtime.shutdown_timeout(Duration::from_secs(1));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("mailtron: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match (args.first().and_then(|s| s.to_str()), args.len()) {
        (Some("check-config"), 1) => {
            let config = Config::from_env().map_err(|e| e.to_string())?;
            config.database_url.parse::<PgConnectOptions>()
                .map_err(|_| "invalid PostgreSQL connection configuration")?;
            println!("configuration valid (syntax only; no services contacted)");
            Ok(())
        }
        (Some("serve"), 1) => serve().await,
        (Some("reap-payloads"), _) => payload_cli::run(&args).await,
        (Some("migrate"), 1) => {
            let url = std::env::var("MIGRATION_DATABASE_URL")
                .map_err(|_| "MIGRATION_DATABASE_URL is required and must be valid Unicode")?;
            mailtron::migration::run(&url).await.map_err(str::to_owned)?;
            println!("database migrations complete");
            Ok(())
        }
        (Some("inspect-sqlite"), 2) => {
            let inventory = mailtron_legacy::inspect_sqlite(&args[1])
                .map_err(|_| "SQLite inventory failed; use a valid isolated copy")?;
            serde_json::to_writer_pretty(std::io::stdout().lock(), &inventory)
                .map_err(|_| "could not write SQLite inventory".into())
        }
        (Some("capture-identities"), 4) => {
            let url = std::env::var("MIGRATION_DATABASE_URL")
                .map_err(|_| "MIGRATION_DATABASE_URL is required and must be valid Unicode")?;
            let source_key = args[3].to_str().ok_or("invalid identity capture source key")?;
            // Operator supplies an independently reviewed binary descriptor.
            // Never derive or approve it from the candidate being imported.
            let expected = identity_cli::read_descriptor(std::path::Path::new(&args[2]))
                .map_err(|_| "identity descriptor is invalid or unavailable")?;
            let snapshot = mailtron_legacy::snapshot::read_snapshot(
                &args[1], mailtron_legacy::snapshot::SnapshotLimits::default(),
            ).map_err(|_| "identity snapshot failed; use a valid isolated copy")?;
            let validated = mailtron_legacy::descriptor::validate_descriptor(
                &snapshot, &expected, mailtron_legacy::descriptor::DescriptorLimits::default(),
            ).map_err(|_| "identity descriptor does not match isolated copy")?;
            let outcome = mailtron::identity_import::capture_identity_snapshot(
                &url, source_key, &validated, mailtron::identity_import::ImportLimits::default(),
            ).await.map_err(|error| error.to_string())?;
            match outcome {
                mailtron::identity_import::CaptureOutcome::Captured { import_id, tables, rows } => {
                    println!("identity capture stored: id={import_id} tables={tables} rows={rows}");
                }
                mailtron::identity_import::CaptureOutcome::AlreadyCaptured { import_id } => {
                    println!("identity capture already stored: id={import_id}");
                }
            }
            Ok(())
        }
        (Some("stage-identities"), 5) => identity_cli::run(&args, false).await,
        (Some("stage-webauthn"), 5) => identity_cli::run_webauthn(&args).await,
        (Some("activate-identities"), 7) => identity_cli::run(&args, true).await,
        (Some("healthcheck"), 1) => healthcheck().await,
        (Some("--version"), 1) => {
            println!("mailtron {} (development foundation)", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => Err("usage: mailtron serve | migrate | reap-payloads [max-parents max-chunks max-bytes] | check-config | inspect-sqlite <copy> | capture-identities <isolated-copy> <approved-descriptor> <source-key> | stage-identities <isolated-copy> <approved-descriptor> <approved-mapping.json> <source-key> | stage-webauthn <isolated-copy> <approved-descriptor> <approved-webauthn-mapping.json> <source-key> | activate-identities <isolated-copy> <approved-descriptor> <approved-mapping.json> <source-key> <activation-request-v2.json> <approved-webauthn-mapping.json> | healthcheck | --version".into()),
    }
}

async fn serve() -> Result<(), String> {
    let config = Config::from_env().map_err(|e| e.to_string())?;
    let http_settings = mailtron::HttpSettings {
        version: format!("mailtron {} {}", env!("CARGO_PKG_VERSION"), config.mode),
        hostname: config.mail_hostname.clone(),
        monitoring: config.monitoring.clone(),
        storage_path: std::path::PathBuf::from("/data"),
        certificate_file: config.tls.as_ref().map(|tls| tls.cert_file.clone()),
        submission_enabled: config.submission_bind.is_some(),
        smtps_enabled: config.smtps_bind.is_some(),
        imap_enabled: false,
        pop3_enabled: false,
        sieve_enabled: false,
        dav_enabled: false,
        activesync_enabled: false,
        started_at: std::time::Instant::now(),
    };
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy(&config.database_url)
        .map_err(|_| "invalid PostgreSQL connection configuration")?;
    let result = if let Some(files) = config.tls {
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
            tokio::task::spawn_blocking(move || -> Result<_, &'static str> {
                if let Some(npm) = npm_sync {
                    let copier = Arc::new(
                        mailtron_tls::npm::NpmCopier::open(&npm.source_dir, &files)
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
                        Err(_) => return Err("TLS NPM certificate source integrity failed"),
                    };
                    Ok((TlsSource::Npm(copier), initial))
                } else {
                    // Disabled NPM never opens a copier or touches its source/state.
                    let initial = mailtron_tls::load(&files)
                        .map_err(|_| "TLS initial material is invalid or unavailable")?;
                    Ok((TlsSource::File(files), initial))
                }
            }),
        )
        .await
        .map_err(|_| "TLS initial material read timed out")?
        .map_err(|_| "TLS initial material task failed")?
        .map_err(str::to_owned)?;
        let listener = tokio::net::TcpListener::bind(config.http_bind)
            .await
            .map_err(|_| "cannot bind TLS listener")?
            .into_std()
            .map_err(|_| "cannot prepare TLS listener")?;
        let health_listener = tokio::net::TcpListener::bind(config.health_bind)
            .await
            .map_err(|_| "cannot bind loopback health listener")?;
        // Bind every enabled endpoint before starting any task. A collision must
        // fail startup rather than leave a partially running mail/status service.
        let mut mail_listeners = Vec::new();
        for (address, mode) in [
            (
                config.submission_bind,
                mailtron::submission::SubmissionMode::StartTls,
            ),
            (
                config.smtps_bind,
                mailtron::submission::SubmissionMode::ImplicitTls,
            ),
        ] {
            if let Some(address) = address {
                let listener = tokio::net::TcpListener::bind(address)
                    .await
                    .map_err(|_| "cannot bind submission listener")?;
                mail_listeners.push((listener, mode));
            }
        }
        // One backend across all listeners: cloning preserves the shared CPU cap.
        let auth = if mail_listeners.is_empty() {
            None
        } else {
            Some(
                mailtron::smtp_auth::SmtpAuthenticator::new(
                    &config.database_url,
                    mailtron::smtp_auth::SmtpAuthPolicy::default(),
                )
                .map_err(|_| "invalid submission authentication configuration")?,
            )
        };
        let (stop, _) = tokio::sync::watch::channel(false);
        let (published, certificates) = tokio::sync::watch::channel(initial.server_config.clone());
        let mut services = tokio::task::JoinSet::new();
        services.spawn(mailtron::tls_server::serve_tls_source_published(
            listener,
            mailtron::http_router(pool.clone(), http_settings.clone()),
            source,
            reload_interval,
            initial,
            published,
            stop_requested(stop.subscribe()),
        ));
        let health_stop = stop.subscribe();
        let health_pool = pool.clone();
        let health_settings = http_settings.clone();
        services.spawn(async move {
            axum::serve(
                health_listener,
                mailtron::http_router(health_pool, health_settings),
            )
            .with_graceful_shutdown(stop_requested(health_stop))
            .await
            .map_err(|_| "loopback health server failed")
        });
        if let Some(auth) = auth {
            for (listener, mode) in mail_listeners {
                services.spawn(mailtron::submission::serve_with_input_profile(
                    listener,
                    mode,
                    certificates.clone(),
                    auth.clone(),
                    stop.subscribe(),
                    config.smtp_input,
                ));
            }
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
            _ = shutdown_signal() => Ok(()),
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
        let listener = tokio::net::TcpListener::bind(config.http_bind)
            .await
            .map_err(|_| "cannot bind HTTP listener")?;
        eprintln!(
            "development HTTP status service listening on {}; mail functionality is not ready",
            config.http_bind
        );
        axum::serve(
            listener,
            mailtron::http_router(pool.clone(), http_settings.clone()),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|_| "HTTP server failed")
    };
    tokio::time::timeout(Duration::from_secs(3), pool.close())
        .await
        .map_err(|_| "database pool shutdown timed out")?;
    result.map_err(str::to_owned)
}

async fn stop_requested(mut receiver: tokio::sync::watch::Receiver<bool>) {
    let _ = receiver.wait_for(|stop| *stop).await;
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            eprintln!("cannot install termination handler; stopping");
            return;
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn healthcheck() -> Result<(), String> {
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
