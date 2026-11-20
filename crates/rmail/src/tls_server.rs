//! HTTPS with validated file rotation and shared protocol-neutral snapshots.
//!
//! Each reload runs the complete bounded loader on a blocking worker. Validated
//! configurations are atomically replaced; existing connections retain theirs.
//! No separate polling task is spawned. On shutdown all normal work is drained
//! within ten seconds, including the server's internally spawned connections.
//!
//! A kernel-blocked filesystem read cannot be cancelled by `spawn_blocking`.
//! The deadline returns an error rather than waiting indefinitely for such work;
//! the owning process must also bound Tokio's runtime shutdown. The worker may
//! finish its read after that deadline, but cannot publish a TLS configuration.
//! In NPM mode, a blocked refresh can also finish filesystem work in this window.

use axum::Router;
use axum_server::{Handle, accept::Accept, tls_rustls::RustlsConfig};
use rmail_config::TlsFiles;
use rmail_tls::{LoadedTls, npm::NpmCopier};
use std::{
    future::Future,
    io,
    net::{SocketAddr, TcpListener},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval_at, sleep, timeout, timeout_at},
};

const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(10);
// Reserve one second of the overall deadline to force-close and drain peers.
const GRACE_PERIOD: Duration = Duration::from_secs(9);
const INITIAL_LOAD_TIMEOUT: Duration = Duration::from_secs(10);

/// The sole source polled by the listener. NPM mode publishes the snapshot from
/// its committed generation directly, without a second target-file watcher.
pub enum TlsSource {
    File(TlsFiles),
    Npm(Arc<NpmCopier>),
}

enum SourceError {
    /// The candidate was refused; the text names why (no key material).
    Rejected(String),
    Fatal,
}

impl TlsSource {
    fn refresh(&self) -> Result<LoadedTls, SourceError> {
        match self {
            Self::File(files) => {
                rmail_tls::load(files).map_err(|error| SourceError::Rejected(error.to_string()))
            }
            Self::Npm(copier) => copier.refresh().map_err(|error| {
                if error.is_fatal() {
                    SourceError::Fatal
                } else {
                    SourceError::Rejected(error.to_string())
                }
            }),
        }
    }
}

type Loads = JoinSet<Result<LoadedTls, SourceError>>;

struct ShutdownOnDrop {
    handle: Handle<SocketAddr>,
    handshakes: watch::Sender<bool>,
}

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        self.handshakes.send_replace(true);
        self.handle.shutdown();
    }
}

#[derive(Clone)]
struct ShutdownAcceptor<A> {
    inner: A,
    stopping: watch::Receiver<bool>,
}

impl<I, S, A> Accept<I, S> for ShutdownAcceptor<A>
where
    A: Accept<I, S>,
    A::Future: Send + 'static,
    A::Stream: 'static,
    A::Service: 'static,
{
    type Stream = A::Stream;
    type Service = A::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let handshake = self.inner.accept(stream, service);
        let mut stopping = self.stopping.clone();
        Box::pin(async move {
            if *stopping.borrow() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "TLS server stopping",
                ));
            }
            tokio::select! {
                biased;
                _ = stopping.changed() => {
                    Err(io::Error::new(io::ErrorKind::Interrupted, "TLS server stopping"))
                }
                result = handshake => result,
            }
        })
    }
}

/// Start from an already validated snapshot without rereading its source files.
/// Listener setup requires no initial asynchronous filesystem work.
pub async fn serve_tls_preloaded(
    listener: TcpListener,
    app: Router,
    files: TlsFiles,
    reload_interval: Duration,
    initial: LoadedTls,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), &'static str> {
    serve_tls_inner(
        listener,
        app,
        TlsSource::File(files),
        reload_interval,
        Some(initial),
        None,
        shutdown,
    )
    .await
}

/// Start from a validated source snapshot and keep polling that source only.
pub async fn serve_tls_source_preloaded(
    listener: TcpListener,
    app: Router,
    source: TlsSource,
    reload_interval: Duration,
    initial: LoadedTls,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), &'static str> {
    serve_tls_inner(
        listener,
        app,
        source,
        reload_interval,
        Some(initial),
        None,
        shutdown,
    )
    .await
}

/// Publish validated, protocol-neutral snapshots from the existing source loop.
/// HTTPS uses its own configuration clone with HTTP ALPN applied afterwards.
pub async fn serve_tls_source_published(
    listener: TcpListener,
    app: Router,
    source: TlsSource,
    reload_interval: Duration,
    initial: LoadedTls,
    published: watch::Sender<Arc<rustls::ServerConfig>>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), &'static str> {
    serve_tls_inner(
        listener,
        app,
        source,
        reload_interval,
        Some(initial),
        Some(published),
        shutdown,
    )
    .await
}

pub async fn serve_tls(
    listener: TcpListener,
    app: Router,
    files: TlsFiles,
    reload_interval: Duration,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), &'static str> {
    serve_tls_inner(
        listener,
        app,
        TlsSource::File(files),
        reload_interval,
        None,
        None,
        shutdown,
    )
    .await
}

async fn serve_tls_inner(
    listener: TcpListener,
    app: Router,
    source: TlsSource,
    reload_interval: Duration,
    initial: Option<LoadedTls>,
    published: Option<watch::Sender<Arc<rustls::ServerConfig>>>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), &'static str> {
    if reload_interval.is_zero() {
        return Err("TLS reload interval must be positive");
    }
    listener
        .set_nonblocking(true)
        .map_err(|_| "TLS listener configuration failed")?;
    let source = Arc::new(source);
    let mut loads = Loads::new();
    tokio::pin!(shutdown);
    let initial = if let Some(initial) = initial {
        initial
    } else {
        start_load(&mut loads, &source);
        tokio::select! {
        biased;
        _ = &mut shutdown => {
            return match timeout(SHUTDOWN_DEADLINE, drain_loads(&mut loads)).await {
                Ok(result) => result,
                Err(_) => {
                    loads.abort_all();
                    Err("TLS shutdown timed out while reading certificate files")
                }
            };
        }
        result = timeout(INITIAL_LOAD_TIMEOUT, loads.join_next()) => {
            match result {
                Ok(Some(Ok(Ok(loaded)))) => loaded,
                Ok(_) => return Err("initial TLS material is invalid or unavailable"),
                Err(_) => {
                    loads.abort_all();
                    return Err("initial TLS material loading timed out");
                }
            }
        }
        }
    };
    let mut fingerprint = initial.fingerprint;
    if let Some(published) = &published {
        published.send_replace(Arc::clone(&initial.server_config));
    }
    let tls = RustlsConfig::from_config(http_config(initial));
    let handle = Handle::new();
    let (handshakes, stopping) = watch::channel(false);
    let shutdown_guard = ShutdownOnDrop {
        handle: handle.clone(),
        handshakes,
    };
    let server = axum_server::from_tcp_rustls(listener, tls.clone())
        .map_err(|_| "TLS listener initialization failed")?
        .map(|inner| ShutdownAcceptor { inner, stopping })
        .handle(handle.clone())
        .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>());
    tokio::pin!(server);

    let first_poll = Instant::now()
        .checked_add(reload_interval)
        .ok_or("TLS reload interval is too large")?;
    let mut poll = interval_at(first_poll, reload_interval);
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut completed_server = None;
    let mut failure = None;
    let mut reload_rejected = false;
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            result = &mut server => {
                completed_server = Some(result);
                break;
            }
            result = loads.join_next(), if !loads.is_empty() => {
                match result {
                    Some(Ok(Ok(loaded))) => {
                        reload_rejected = false;
                        if loaded.fingerprint != fingerprint {
                            fingerprint = loaded.fingerprint;
                            if let Some(published) = &published {
                                published.send_replace(Arc::clone(&loaded.server_config));
                            }
                            tls.reload_from_config(http_config(loaded));
                            eprintln!("TLS certificate configuration reloaded");
                        }
                    }
                    Some(Ok(Err(SourceError::Rejected(reason)))) => {
                        if !reload_rejected {
                            eprintln!("TLS certificate reload rejected ({reason}); retaining the previous valid configuration");
                        }
                        reload_rejected = true;
                    }
                    Some(Ok(Err(SourceError::Fatal))) => {
                        failure = Some("TLS certificate source integrity failed");
                        break;
                    }
                    _ => {
                        failure = Some("TLS certificate loading worker failed");
                        break;
                    }
                }
            }
            _ = poll.tick(), if loads.is_empty() => start_load(&mut loads, &source),
        }
    }

    // No new reader is started from this point. The accept loop and active HTTP
    // connections get a grace period. Cancel incomplete TLS handshakes before
    // draining, including acceptor futures whose first poll has been delayed.
    let deadline = Instant::now() + SHUTDOWN_DEADLINE;
    shutdown_guard.handshakes.send_replace(true);
    handle.graceful_shutdown(Some(GRACE_PERIOD));
    let cleanup = async {
        let server_drain = async {
            match completed_server {
                Some(result) => result,
                None => server.await,
            }
        };
        let (server_result, load_result) = tokio::join!(server_drain, drain_loads(&mut loads));
        // axum-server may return immediately after notifying forced shutdown.
        // Wait for its peer tasks too, always under the same outer deadline.
        handle.shutdown();
        while handle.connection_count() != 0 {
            sleep(Duration::from_millis(1)).await;
        }
        server_result.map_err(|_| "TLS server stopped with an error")?;
        load_result?;
        failure.map_or(Ok(()), Err)
    };
    match timeout_at(deadline, cleanup).await {
        Ok(result) => result,
        Err(_) => {
            handle.shutdown();
            loads.abort_all();
            Err("TLS shutdown deadline exceeded")
        }
    }
}

fn start_load(loads: &mut Loads, source: &Arc<TlsSource>) {
    let source = Arc::clone(source);
    loads.spawn_blocking(move || source.refresh());
}

async fn drain_loads(loads: &mut Loads) -> Result<(), &'static str> {
    while let Some(result) = loads.join_next().await {
        // A rejected candidate is expected; a panicked worker is a service error.
        if matches!(
            result.map_err(|_| "TLS certificate loading worker failed")?,
            Err(SourceError::Fatal)
        ) {
            return Err("TLS certificate source integrity failed");
        }
    }
    Ok(())
}

fn http_config(mut loaded: LoadedTls) -> Arc<rustls::ServerConfig> {
    Arc::make_mut(&mut loaded.server_config).alpn_protocols = vec![b"http/1.1".to_vec()];
    loaded.server_config
}
