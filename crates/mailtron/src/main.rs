use mailtron_config::Config;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::{process::ExitCode, time::Duration};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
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
    // A configured TLS deployment must never silently fall back to HTTP.
    if config.tls.is_some() || config.npm_sync.is_some() {
        return Err("TLS serving and NPM synchronization are not implemented yet".into());
    }
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy(&config.database_url)
        .map_err(|_| "invalid PostgreSQL connection configuration")?;
    let listener = tokio::net::TcpListener::bind(config.http_bind)
        .await
        .map_err(|_| "cannot bind HTTP listener")?;
    eprintln!(
        "development status service listening on {}; mail functionality is not ready",
        config.http_bind
    );
    let result = axum::serve(listener, mailtron::status_router(pool.clone()))
        .with_graceful_shutdown(shutdown_signal())
        .await;
    pool.close().await;
    result.map_err(|_| "HTTP server failed".into())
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
    let mut address: SocketAddr = std::env::var("HTTP_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .map_err(|_| "HTTP_BIND must be an IP address and port")?;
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
