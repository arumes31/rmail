use mailtron_config::Config;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::{process::ExitCode, time::Duration};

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
        (Some("healthcheck"), 1) => healthcheck().await,
        (Some("--version"), 1) => {
            println!("mailtron {} (development foundation)", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => Err("usage: mailtron serve | migrate | check-config | inspect-sqlite <copy> | healthcheck | --version".into()),
    }
}

async fn serve() -> Result<(), String> {
    let config = Config::from_env().map_err(|e| e.to_string())?;
    if config.npm_sync.is_some() {
        return Err("NPM synchronization is not implemented yet".into());
    }
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy(&config.database_url)
        .map_err(|_| "invalid PostgreSQL connection configuration")?;
    let result = if let Some(files) = config.tls {
        // Fail before opening even the private probe when initial material is invalid.
        let initial_files = files.clone();
        let initial = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || mailtron_tls::load(&initial_files)),
        )
        .await
        .map_err(|_| "TLS initial material read timed out")?
        .map_err(|_| "TLS initial material task failed")?
        .map_err(|error| error.to_string())?;
        let listener = tokio::net::TcpListener::bind(config.http_bind)
            .await
            .map_err(|_| "cannot bind TLS listener")?
            .into_std()
            .map_err(|_| "cannot prepare TLS listener")?;
        let health_listener = tokio::net::TcpListener::bind(config.health_bind)
            .await
            .map_err(|_| "cannot bind loopback health listener")?;
        let (stop, _) = tokio::sync::watch::channel(false);
        let tls = mailtron::tls_server::serve_tls_preloaded(
            listener,
            mailtron::status_router(pool.clone()),
            files,
            Duration::from_secs(config.tls_reload_interval_secs),
            initial,
            stop_requested(stop.subscribe()),
        );
        let health_stop = stop.subscribe();
        let health_pool = pool.clone();
        let health = async move {
            axum::serve(health_listener, mailtron::status_router(health_pool))
                .with_graceful_shutdown(stop_requested(health_stop))
                .await
                .map_err(|_| "loopback health server failed")
        };
        tokio::pin!(tls, health);
        eprintln!(
            "development HTTPS status service listening on {}; loopback health on {}; mail functionality is not ready",
            config.http_bind, config.health_bind
        );
        // If either listener fails, stop the other too. Never leave a probe green
        // after the externally visible listener has terminated.
        tokio::select! {
            biased;
            result = &mut tls => {
                stop.send_replace(true);
                let drained = tokio::time::timeout(Duration::from_secs(12), &mut health).await;
                result.and(drained.map_err(|_| "health shutdown timed out").and_then(|r| r))
            }
            result = &mut health => {
                stop.send_replace(true);
                let drained = tokio::time::timeout(Duration::from_secs(12), &mut tls).await;
                result.and(drained.map_err(|_| "TLS shutdown timed out").and_then(|r| r))
            }
            _ = shutdown_signal() => {
                stop.send_replace(true);
                tokio::time::timeout(Duration::from_secs(12), async {
                    let (tls_result, health_result) = tokio::join!(&mut tls, &mut health);
                    tls_result.and(health_result)
                }).await.map_err(|_| "status service shutdown timed out").and_then(|r| r)
            }
        }
    } else {
        let listener = tokio::net::TcpListener::bind(config.http_bind)
            .await
            .map_err(|_| "cannot bind HTTP listener")?;
        eprintln!(
            "development HTTP status service listening on {}; mail functionality is not ready",
            config.http_bind
        );
        axum::serve(listener, mailtron::status_router(pool.clone()))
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
