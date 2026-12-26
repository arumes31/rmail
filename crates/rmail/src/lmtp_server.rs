//! Served LMTP listener.
//!
//! One bounded TCP listener runs a [`Session`](crate::lmtp::Session) per
//! connection. The server accepts into the durable queue ([`serve_with`] with
//! an MX sink), so an unavailable Maildir cannot lose accepted mail; [`serve`]
//! delivers straight into [`MaildirSink`]. The session owns the LMTP grammar
//! and per-recipient replies; this module owns acceptance, concurrency, idle
//! deadlines, graceful shutdown and the connection counter.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::alias_forward::AliasForwarder;
use crate::alias_store::AliasStore;
use crate::dovecot_stats::{ConnectionGuard, DovecotStats, Service};
use crate::lmtp::{Config, Session};
use crate::mail_home::HomeOverrides;
use crate::maildir::MaildirLimits;
use crate::maildir_sink::MaildirSink;
use crate::sieve_store::SieveLibrary;
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Whole-session cap: a client trickling one byte per idle period would
/// otherwise hold a connection slot forever (SMTP has the same cap).
const SESSION_DEADLINE: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerLimits {
    pub max_connections: usize,
    pub idle_timeout: Duration,
}

impl Default for ListenerLimits {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

impl ListenerLimits {
    pub fn validate(self) -> Result<(), &'static str> {
        if !(1..=1_024).contains(&self.max_connections)
            || self.idle_timeout.is_zero()
            || self.idle_timeout > Duration::from_secs(3_600)
        {
            return Err("invalid LMTP listener limits");
        }
        Ok(())
    }
}

/// Persisted `identity_userdb.home` overrides plus their approved roots.
#[derive(Clone)]
pub struct HomeDelivery {
    pub overrides: Arc<HomeOverrides>,
    pub roots: Vec<PathBuf>,
}

/// Validated local Maildir delivery (quota, aliases, Sieve, home overrides),
/// shared by the LMTP listener and the queue worker's local route.
pub struct LocalDelivery {
    mail_root: PathBuf,
    aliases: Option<Arc<crate::alias_resolver::AliasResolver>>,
    alias_forwarder: Option<Arc<dyn AliasForwarder + Send + Sync>>,
    sieve: Option<Arc<SieveLibrary>>,
    home: Option<HomeDelivery>,
    lists: Option<Arc<crate::sender_lists::SenderLists>>,
    srs: Option<crate::mx::SrsRewriter>,
    dav_root: Option<PathBuf>,
    reply_authserv: Option<String>,
}

impl LocalDelivery {
    /// Load and validate every store once; an invalid store fails startup.
    /// Quotas are the ones installed for `mail_root`
    /// ([`crate::maildir_sink::install_store_quota`]), read per delivery.
    pub fn open(
        mail_root: PathBuf,
        alias_store: Option<PathBuf>,
        alias_forwarder: Option<Arc<dyn AliasForwarder + Send + Sync>>,
        sieve_store: Option<PathBuf>,
        home: Option<HomeDelivery>,
    ) -> Result<Self, &'static str> {
        let aliases = match alias_store {
            Some(path) => {
                let store =
                    AliasStore::open(path).map_err(|_| "LMTP alias store is unavailable")?;
                let resolver = store
                    .resolver()
                    .map_err(|_| "LMTP alias configuration is invalid")?;
                Some(Arc::new(resolver))
            }
            None => None,
        };
        // A script this interpreter cannot run fails startup instead of being ignored.
        let sieve = match sieve_store {
            Some(path) => Some(
                SieveLibrary::shared(&path).map_err(|_| "LMTP sieve configuration is invalid")?,
            ),
            None => None,
        };
        let delivery = Self {
            mail_root,
            aliases,
            alias_forwarder,
            sieve,
            home,
            lists: None,
            srs: None,
            dav_root: None,
            reply_authserv: None,
        };
        delivery.sink()?;
        Ok(delivery)
    }

    /// Apply per-mailbox safe/blocked senders to every sink.
    pub fn with_sender_lists(mut self, lists: Arc<crate::sender_lists::SenderLists>) -> Self {
        self.lists = Some(lists);
        self
    }

    /// SRS for Sieve redirects to outside addresses (same secret as the MX).
    pub fn with_srs(mut self, srs: Option<crate::mx::SrsRewriter>) -> Self {
        self.srs = srs;
        self
    }

    /// Calendar answers (iTIP REPLY) update the organiser's CalDAV events.
    pub fn with_dav_root(mut self, dav_root: PathBuf) -> Self {
        self.dav_root = Some(dav_root);
        self
    }

    /// The CalDAV data root, when calendars are served.
    pub fn dav_root(&self) -> Option<&std::path::Path> {
        self.dav_root.as_deref()
    }

    /// The queue for mail that a delivery creates.
    pub fn forwarder(&self) -> Option<&(dyn AliasForwarder + Send + Sync)> {
        self.alias_forwarder.as_deref()
    }

    /// Calendar answers from outside need DMARC under this authserv-id
    /// (see [`MaildirSink::with_reply_authserv`]).
    pub fn with_reply_authserv(mut self, authserv_id: Option<String>) -> Self {
        self.reply_authserv = authserv_id;
        self
    }

    /// A fresh per-session sink with every configured layer applied.
    pub fn sink(&self) -> Result<MaildirSink, &'static str> {
        let sink = MaildirSink::new(&self.mail_root, MaildirLimits::default())
            .map_err(|_| "LMTP Maildir root is unavailable")?;
        // The live operator quotas, read per delivery: admin edits also
        // reach connections that stay open.
        let sink = sink.with_live_quotas();
        let sink = match &self.aliases {
            Some(resolver) => sink.with_alias_resolver((**resolver).clone()),
            None => sink,
        };
        let sink = match &self.alias_forwarder {
            Some(forwarder) => sink.with_alias_forwarder(forwarder.clone()),
            None => sink,
        };
        // The current scripts: webmail and ManageSieve edits apply to the next session.
        let sink = match &self.sieve {
            Some(library) => sink.with_sieve(library.current()),
            None => sink,
        };
        let sink = match &self.lists {
            Some(lists) => sink.with_sender_lists(lists.clone()),
            None => sink,
        }
        .with_srs(self.srs.clone())
        .with_dav_root(self.dav_root.clone())
        .with_reply_authserv(self.reply_authserv.clone());
        Ok(match &self.home {
            Some(home) => sink
                .with_home_overrides((*home.overrides).clone())
                .with_allowed_home_roots(home.roots.clone()),
            None => sink,
        })
    }
}

/// Accept LMTP connections until `stop` fires.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub async fn serve(
    listener: TcpListener,
    mail_root: PathBuf,
    config: Config,
    limits: ListenerLimits,
    quota_store: Option<PathBuf>,
    alias_store: Option<PathBuf>,
    alias_forwarder: Option<Arc<dyn AliasForwarder + Send + Sync>>,
    sieve_store: Option<PathBuf>,
    home: Option<HomeDelivery>,
    stats: Option<Arc<DovecotStats>>,
    registry: Option<Arc<crate::connection_registry::ConnectionRegistry>>,
    stop: watch::Receiver<bool>,
) -> Result<(), &'static str> {
    if let Some(path) = quota_store {
        let config = crate::quota_store::QuotaStore::open(path)
            .map_err(|_| "LMTP quota store is unavailable")?
            .load_config()
            .map_err(|_| "LMTP quota configuration is invalid")?;
        crate::maildir_sink::install_store_quota(&mail_root, Arc::new(config));
    }
    let delivery = Arc::new(LocalDelivery::open(
        mail_root,
        alias_store,
        alias_forwarder,
        sieve_store,
        home,
    )?);
    serve_with(
        listener,
        config,
        limits,
        None,
        move || delivery.sink(),
        stats,
        registry,
        stop,
    )
    .await
}

/// Accept LMTP connections until `stop` fires, with one sink from `make_sink`
/// per connection (direct Maildir delivery, or accept-then-queue). With
/// `allow` (`LMTP_ALLOW`), peers outside it are refused at accept.
#[allow(clippy::too_many_arguments)]
pub async fn serve_with<S, F>(
    listener: TcpListener,
    config: Config,
    limits: ListenerLimits,
    allow: Option<rmail_config::RelayAcl>,
    make_sink: F,
    stats: Option<Arc<DovecotStats>>,
    registry: Option<Arc<crate::connection_registry::ConnectionRegistry>>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), &'static str>
where
    S: crate::lmtp::RecipientSink + Send + 'static,
    F: Fn() -> Result<S, &'static str> + Send + Sync + 'static,
{
    limits.validate()?;
    Session::new(config.clone(), make_sink()?).map_err(|_| "invalid LMTP session policy")?;
    let make_sink = Arc::new(make_sink);

    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let peer_slots = Arc::new(crate::mx::PeerSlots::default());
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            joined = sessions.join_next(), if !sessions.is_empty() => {
                // A panicked session is contained; the listener keeps serving.
                // Panic text may carry session data, so only the event is logged.
                if matches!(joined, Some(Err(_))) {
                    eprintln!("LMTP session panicked");
                }
            }
            accepted = listener.accept() => {
                // accept() also reports per-connection network errors and
                // EMFILE; one bad client must not stop the listener.
                let Ok((mut stream, peer)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                if allow.as_ref().is_some_and(|acl| !acl.contains(peer.ip())) {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(1),
                        stream.write_all(b"554 5.7.1 Access denied\r\n"),
                    )
                    .await;
                    continue;
                }
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    // Bounded: refuse excess clients instead of queueing, with
                    // a proper 4xx so the client defers instead of seeing a
                    // reset (like the MX listener).
                    let _ = stream.set_nodelay(true);
                    let _ = tokio::time::timeout(
                        Duration::from_secs(1),
                        stream.write_all(b"421 4.3.2 Too many connections\r\n"),
                    )
                    .await;
                    continue;
                };
                let peer_slot = match trusted_network(peer.ip()) {
                    true => None,
                    false => match peer_slots.acquire_client(peer.ip(), crate::mx::MAX_CONNECTIONS_PER_IP, |ip| ip) {
                        Some(slot) => Some(slot),
                        None => {
                            let _ = stream.write_all(b"421 4.7.0 Too many connections from your host\r\n").await;
                            continue;
                        }
                    },
                };
                let make_sink = make_sink.clone();
                let config = config.clone();
                let stats = stats.clone();
                let registry = registry.clone();
                sessions.spawn(async move {
                    let _permit = permit;
                    let _peer_slot = peer_slot;
                    let Ok(sink) = make_sink() else {
                        return;
                    };
                    let deadline = tokio::time::Instant::now() + SESSION_DEADLINE;
                    let _ = handle_connection(
                        stream,
                        sink,
                        config,
                        limits.idle_timeout,
                        deadline,
                        stats,
                        registry,
                    )
                    .await;
                });
            }
        }
    }
    sessions.abort_all();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while sessions.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

/// Loopback and private-network peers (the MTAs LMTP is meant for, e.g. on an
/// internal Docker network) are not held to the per-IP cap.
pub(crate) fn trusted_network(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
        }
    }
}

async fn handle_connection<S: crate::lmtp::RecipientSink + Send + 'static>(
    mut stream: TcpStream,
    sink: S,
    config: Config,
    idle_timeout: Duration,
    deadline: tokio::time::Instant,
    stats: Option<Arc<DovecotStats>>,
    registry: Option<Arc<crate::connection_registry::ConnectionRegistry>>,
) -> Result<(), &'static str> {
    let _guard = stats
        .as_ref()
        .map(|stats| ConnectionGuard::open(stats.clone(), Service::Lmtp));
    let peer = stream
        .peer_addr()
        .map(|address| address.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let _tracked = registry.as_ref().and_then(|registry| {
        registry.open(crate::connection_diagnostics::Service::Lmtp, peer, false)
    });
    let session = Session::new(config, sink).map_err(|_| "LMTP session creation failed")?;
    let mut session = match stats.as_ref() {
        Some(stats) => session.with_stats(stats.clone()),
        None => session,
    };
    stream
        .set_nodelay(true)
        .map_err(|_| "LMTP socket configuration failed")?;
    stream
        .write_all(&session.greeting())
        .await
        .map_err(|_| "LMTP greeting failed")?;
    stream.flush().await.map_err(|_| "LMTP flush failed")?;

    let mut buf = [0u8; 4096];
    loop {
        if session.is_closed() {
            break;
        }
        // The deadline only ends a wait for the client: a feed in flight may
        // be delivering, so it always finishes and its reply is written.
        let read = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => break,
            read = tokio::time::timeout(idle_timeout, stream.read(&mut buf)) => read,
        };
        match read {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(read)) => {
                let replies = if session.in_data_body() && !buf[..read].contains(&b'.') {
                    // Pure in-memory DATA accumulation without a possible end-of-DATA dot.
                    session.feed(&buf[..read])
                } else {
                    // Maildir delivery, quota scans and Sieve run on the blocking
                    // pool; the owned session moves there and back per read.
                    let chunk = buf[..read].to_vec();
                    let fed = tokio::task::spawn_blocking(move || {
                        let replies = session.feed(&chunk);
                        (session, replies)
                    })
                    .await;
                    let Ok((returned, replies)) = fed else {
                        // Session state is lost with the panicked worker; defer
                        // every pending recipient through a transient close.
                        let reply = b"421 4.3.0 Internal error, closing connection\r\n";
                        let _ =
                            tokio::time::timeout(Duration::from_secs(5), stream.write_all(reply))
                                .await;
                        return Ok(());
                    };
                    session = returned;
                    replies
                };
                // Bounded on its own: a peer that never reads must not hold the slot.
                let write = async {
                    if !replies.is_empty() {
                        stream.write_all(&replies).await?;
                    }
                    stream.flush().await
                };
                if !matches!(tokio::time::timeout(idle_timeout, write).await, Ok(Ok(()))) {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn root() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let mail = directory.path().join("mail");
        std::fs::create_dir(&mail).unwrap();
        (directory, mail)
    }

    #[test]
    fn only_public_peers_are_held_to_the_per_ip_cap() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.18.0.1",
            "192.168.1.5",
            "::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(trusted_network(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["192.0.2.7", "2001:db8::1", "::ffff:192.0.2.7"] {
            assert!(!trusted_network(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn a_delivery_in_flight_at_the_deadline_still_gets_its_reply() {
        use crate::lmtp::{DeliveryResult, RcptResult, RecipientSink};
        struct SlowSink;
        impl RecipientSink for SlowSink {
            fn rcpt(&mut self, _address: &str) -> RcptResult {
                RcptResult::Accepted
            }
            fn deliver(&mut self, _address: &str, _message: &[u8]) -> DeliveryResult {
                std::thread::sleep(Duration::from_millis(300));
                DeliveryResult::Delivered
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let server = tokio::spawn(handle_connection(
            stream,
            SlowSink,
            Config::new("mx.test"),
            Duration::from_secs(5),
            deadline,
            None,
            None,
        ));
        client
            .write_all(
                b"LHLO c.example\r\nMAIL FROM:<s@y.test>\r\nRCPT TO:<a@x.test>\r\nDATA\r\n\
Subject: s\r\n\r\nbody\r\n.\r\n",
            )
            .await
            .unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();
        server.await.unwrap().unwrap();
        let after_data = reply.rsplit("354 ").next().unwrap();
        assert!(after_data.contains("\r\n250 "), "{reply}");
    }

    #[tokio::test]
    async fn lmtp_allow_refuses_peers_outside_the_list() {
        let (_root, mail_root) = root();
        let delivery = Arc::new(LocalDelivery::open(mail_root, None, None, None, None).unwrap());
        for (acl, expected) in [("10.0.0.0/8", "554 "), ("127.0.0.1", "220 ")] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (stop_tx, stop_rx) = watch::channel(false);
            let delivery = delivery.clone();
            let server = tokio::spawn(serve_with(
                listener,
                Config::new("mx.test"),
                limits(),
                Some(rmail_config::RelayAcl::parse(acl).unwrap()),
                move || delivery.sink(),
                None,
                None,
                stop_rx,
            ));
            let mut client = TcpStream::connect(address).await.unwrap();
            let reply = read_reply(&mut client).await;
            assert!(reply.starts_with(expected), "{acl}: {reply}");
            stop_tx.send_replace(true);
            let _ = server.await;
        }
    }

    fn limits() -> ListenerLimits {
        ListenerLimits {
            max_connections: 4,
            idle_timeout: Duration::from_secs(2),
        }
    }

    async fn read_line<S: AsyncReadExt + Unpin>(stream: &mut S) -> String {
        let mut buffer = Vec::new();
        let mut byte = [0u8; 1];
        for _ in 0..16_384 {
            match stream.read(&mut byte).await {
                Ok(0) | Err(_) => break,
                Ok(_) => buffer.push(byte[0]),
            }
            if buffer.ends_with(b"\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&buffer).into_owned()
    }

    /// Read one complete SMTP reply, including continuation lines (`250-...`).
    async fn read_reply<S: AsyncReadExt + Unpin>(stream: &mut S) -> String {
        let mut reply = String::new();
        loop {
            let line = read_line(stream).await;
            let continuation = line.as_bytes().get(3) == Some(&b'-');
            reply.push_str(&line);
            if line.is_empty() || !continuation {
                break;
            }
        }
        reply
    }

    async fn send(stream: &mut TcpStream, bytes: &[u8]) {
        stream.write_all(bytes).await.unwrap();
        stream.flush().await.unwrap();
    }

    /// Run one full LMTP transaction and return the final DATA reply.
    async fn lmtp_deliver(client: &mut TcpStream, rcpt: &str, body: &[u8]) -> String {
        send(client, b"MAIL FROM:<sender@example.org>\r\n").await;
        let reply = read_reply(client).await;
        assert!(reply.starts_with("250"), "{reply}");
        send(client, format!("RCPT TO:<{rcpt}>\r\n").as_bytes()).await;
        let reply = read_reply(client).await;
        assert!(reply.starts_with("250"), "{reply}");
        send(client, b"DATA\r\n").await;
        let reply = read_reply(client).await;
        assert!(reply.starts_with("354"), "{reply}");
        let mut data = body.to_vec();
        if !data.ends_with(b"\r\n") {
            data.extend_from_slice(b"\r\n");
        }
        data.extend_from_slice(b".\r\n");
        send(client, &data).await;
        read_reply(client).await
    }

    fn maildir_files(mail_root: &Path, domain: &str, user: &str) -> usize {
        std::fs::read_dir(
            mail_root
                .join(domain)
                .join(user)
                .join("Maildir")
                .join("new"),
        )
        .map(|entries| entries.filter_map(Result::ok).count())
        .unwrap_or(0)
    }

    #[tokio::test]
    async fn delivers_to_maildir_and_counts_connections_and_deliveries() {
        let (_root, mail_root) = root();
        let stats = Arc::new(DovecotStats::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            mail_root.clone(),
            Config::new("mx.test"),
            limits(),
            None,
            None,
            None,
            None,
            None,
            Some(stats.clone()),
            None,
            stop_rx,
        ));

        let mut client = TcpStream::connect(address).await.unwrap();
        let greeting = read_reply(&mut client).await;
        assert_eq!(greeting, "220 mx.test LMTP ready\r\n");
        send(&mut client, b"LHLO client.test\r\n").await;
        let reply = read_reply(&mut client).await;
        assert!(reply.contains("250 "), "{reply}");
        send(&mut client, b"MAIL FROM:<sender@example.org>\r\n").await;
        let reply = read_reply(&mut client).await;
        assert!(reply.starts_with("250 "), "{reply}");
        send(&mut client, b"RCPT TO:<alice@example.test>\r\n").await;
        let reply = read_reply(&mut client).await;
        assert!(reply.starts_with("250 "), "{reply}");
        send(&mut client, b"DATA\r\n").await;
        let reply = read_reply(&mut client).await;
        assert!(reply.contains("354 "), "{reply}");
        send(&mut client, b"Subject: served\r\n\r\nbody\r\n.\r\n").await;
        let reply = read_reply(&mut client).await;
        assert!(
            reply.contains("250 2.1.5 <alice@example.test> Ok"),
            "{reply}"
        );
        send(&mut client, b"QUIT\r\n").await;
        let _ = read_reply(&mut client).await;
        drop(client);

        stop_tx.send_replace(true);
        let _ = server.await;
        assert_eq!(maildir_files(&mail_root, "example.test", "alice"), 1);
        assert_eq!(
            stats.get(Service::Lmtp, crate::dovecot_stats::Counter::Connections),
            1
        );
        assert_eq!(
            stats.get(Service::Lmtp, crate::dovecot_stats::Counter::Delivered),
            1
        );
        assert_eq!(stats.open_connections(Service::Lmtp), 0);
    }

    #[tokio::test]
    async fn invalid_recipient_is_rejected_before_data() {
        let (_root, mail_root) = root();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            mail_root.clone(),
            Config::new("mx.test"),
            limits(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            stop_rx,
        ));
        let mut client = TcpStream::connect(address).await.unwrap();
        let _ = read_reply(&mut client).await;
        send(&mut client, b"LHLO client.test\r\n").await;
        let _ = read_reply(&mut client).await;
        send(&mut client, b"MAIL FROM:<sender@example.org>\r\n").await;
        let _ = read_reply(&mut client).await;
        send(&mut client, b"RCPT TO:<nobody>\r\n").await;
        let reply = read_reply(&mut client).await;
        assert!(reply.starts_with("550 "), "{reply}");
        drop(client);
        stop_tx.send_replace(true);
        let _ = server.await;
        assert!(!mail_root.join("example.test").join("nobody").exists());
    }

    #[tokio::test]
    async fn persisted_quotas_are_applied_to_lmtp_delivery() {
        let (directory, mail_root) = root();
        let store = crate::quota_store::QuotaStore::create(directory.path().join("quota")).unwrap();
        store
            .save_config(&crate::quota_report::QuotaConfig {
                users: vec![("alice@example.test".into(), 10)],
                domains: vec![("example.test".into(), 40)],
                warn_percent: 90,
            })
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            mail_root.clone(),
            Config::new("mx.test"),
            limits(),
            Some(store.root().to_path_buf()),
            None,
            None,
            None,
            None,
            None,
            None,
            stop_rx,
        ));

        let mut client = TcpStream::connect(address).await.unwrap();
        let _ = read_reply(&mut client).await;
        send(&mut client, b"LHLO client.test\r\n").await;
        let reply = read_reply(&mut client).await;
        assert!(reply.starts_with("250"), "{reply}");

        let reply = lmtp_deliver(&mut client, "alice@example.test", b"x").await;
        assert!(
            reply.contains("250 2.1.5 <alice@example.test> Ok"),
            "{reply}"
        );
        let reply = lmtp_deliver(&mut client, "alice@example.test", &[b'x'; 64]).await;
        assert!(reply.contains("452 4.2.2"), "{reply}");
        assert!(reply.contains("Mailbox full"), "{reply}");

        let reply = lmtp_deliver(&mut client, "bob@example.test", b"x").await;
        assert!(reply.contains("250 2.1.5 <bob@example.test> Ok"), "{reply}");
        let mut oversized = Vec::new();
        for _ in 0..10 {
            oversized.extend_from_slice(b"0123456789\r\n");
        }
        let reply = lmtp_deliver(&mut client, "bob@example.test", &oversized).await;
        assert!(reply.contains("452 4.2.2"), "{reply}");
        assert!(reply.contains("Domain full"), "{reply}");

        drop(client);
        stop_tx.send_replace(true);
        let _ = server.await;
        assert_eq!(maildir_files(&mail_root, "example.test", "alice"), 1);
        assert_eq!(maildir_files(&mail_root, "example.test", "bob"), 1);
    }

    #[tokio::test]
    async fn persisted_aliases_apply_to_lmtp_delivery_and_forwarding() {
        let (root, mail_root) = root();
        let alias_dir = root.path().join("aliases");
        let store = crate::alias_store::AliasStore::create(&alias_dir).unwrap();
        store
            .save(&crate::alias_store::AliasConfig {
                mailboxes: vec!["alice@example.test".into()],
                aliases: vec![
                    (
                        "team@example.test".into(),
                        vec!["alice@example.test".into()],
                    ),
                    (
                        "ext@example.test".into(),
                        vec!["outside@example.org".into()],
                    ),
                ],
                catch_all: Vec::new(),
                domain_forward: Vec::new(),
            })
            .unwrap();
        let spool_root = tempfile::tempdir().unwrap();
        let spool =
            crate::queue_spool::QueueSpool::create(spool_root.path().join("queue")).unwrap();
        let forwarder = Arc::new(
            crate::alias_forward::QueueForwarder::new(
                spool.clone(),
                crate::queue_spool::QueuePolicy::default(),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            mail_root.clone(),
            Config::new("mx.test"),
            limits(),
            None,
            Some(alias_dir),
            Some(forwarder),
            None,
            None,
            None,
            None,
            stop_rx,
        ));
        let mut client = TcpStream::connect(address).await.unwrap();
        let _ = read_reply(&mut client).await;
        send(&mut client, b"LHLO client.test\r\n").await;
        let _ = read_reply(&mut client).await;
        let reply = lmtp_deliver(&mut client, "team@example.test", b"x").await;
        assert!(
            reply.contains("250 2.1.5 <team@example.test> Ok"),
            "{reply}"
        );
        let reply = lmtp_deliver(&mut client, "ext@example.test", b"y").await;
        assert!(reply.contains("250 2.1.5 <ext@example.test> Ok"), "{reply}");
        drop(client);
        stop_tx.send_replace(true);
        let _ = server.await;
        assert_eq!(maildir_files(&mail_root, "example.test", "alice"), 1);
        let jobs = spool.list(10).unwrap().jobs;
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].1.sender, "sender@example.org");
        assert_eq!(jobs[0].1.recipients[0].address, "outside@example.org");
    }

    #[tokio::test]
    async fn persisted_sieve_scripts_apply_to_lmtp_delivery() {
        let (root, mail_root) = root();
        let sieve_dir = root.path().join("sieve");
        std::fs::create_dir_all(&sieve_dir).unwrap();
        std::fs::write(
            sieve_dir.join("alice@example.test.sieve"),
            "require [\"fileinto\"];\nif header :contains \"subject\" \"invoice\" { fileinto \"Invoices\"; }\n",
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            mail_root.clone(),
            Config::new("mx.test"),
            limits(),
            None,
            None,
            None,
            Some(sieve_dir),
            None,
            None,
            None,
            stop_rx,
        ));
        let mut client = TcpStream::connect(address).await.unwrap();
        let _ = read_reply(&mut client).await;
        send(&mut client, b"LHLO client.test\r\n").await;
        let _ = read_reply(&mut client).await;
        let reply = lmtp_deliver(
            &mut client,
            "alice@example.test",
            b"Subject: Invoice 42\r\n\r\nbody\r\n",
        )
        .await;
        assert!(
            reply.contains("250 2.1.5 <alice@example.test> Ok"),
            "{reply}"
        );
        drop(client);
        stop_tx.send_replace(true);
        let _ = server.await;
        assert_eq!(maildir_files(&mail_root, "example.test", "alice"), 0);
        let folder = mail_root
            .join("example.test")
            .join("alice")
            .join("Maildir")
            .join(".Invoices")
            .join("new");
        assert_eq!(std::fs::read_dir(folder).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn persisted_home_overrides_apply_to_lmtp_delivery() {
        let (_root, mail_root) = root();
        let legacy_root = mail_root.parent().unwrap().join("legacy");
        std::fs::create_dir_all(legacy_root.join("alice")).unwrap();
        let mut overrides = crate::mail_home::HomeOverrides::default();
        overrides
            .insert("alice@example.test", &legacy_root.join("alice"))
            .unwrap();
        let home = HomeDelivery {
            overrides: Arc::new(overrides),
            roots: vec![legacy_root.clone()],
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            mail_root.clone(),
            Config::new("mx.test"),
            limits(),
            None,
            None,
            None,
            None,
            Some(home),
            None,
            None,
            stop_rx,
        ));
        let mut client = TcpStream::connect(address).await.unwrap();
        let _ = read_reply(&mut client).await;
        send(&mut client, b"LHLO client.test\r\n").await;
        let _ = read_reply(&mut client).await;
        let reply = lmtp_deliver(&mut client, "alice@example.test", b"x").await;
        assert!(
            reply.contains("250 2.1.5 <alice@example.test> Ok"),
            "{reply}"
        );
        drop(client);
        stop_tx.send_replace(true);
        let _ = server.await;
        assert_eq!(
            std::fs::read_dir(legacy_root.join("alice").join("Maildir").join("new"))
                .unwrap()
                .count(),
            1
        );
        assert!(!mail_root.join("example.test").join("alice").exists());
    }

    #[tokio::test]
    async fn live_connections_are_registered_and_removed() {
        let (_root, mail_root) = root();
        let registry = Arc::new(
            crate::connection_registry::ConnectionRegistry::new(
                crate::connection_registry::RegistryLimits::default(),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            mail_root.clone(),
            Config::new("mx.test"),
            limits(),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(registry.clone()),
            stop_rx,
        ));
        let client = TcpStream::connect(address).await.unwrap();
        for _ in 0..100 {
            if !registry.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(registry.len(), 1);
        let observed =
            crate::connection_diagnostics::ConnectionSource::observe(registry.as_ref(), 1)
                .expect("one live connection");
        assert_eq!(
            observed[0].service,
            crate::connection_diagnostics::Service::Lmtp
        );
        drop(client);
        for _ in 0..100 {
            if registry.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(registry.is_empty());
        stop_tx.send_replace(true);
        let _ = server.await;
    }

    #[tokio::test]
    async fn idle_connections_are_closed_and_invalid_inputs_fail_before_accepting() {
        let (_root, mail_root) = root();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let fast = ListenerLimits {
            max_connections: 1,
            idle_timeout: Duration::from_millis(50),
        };
        let server = tokio::spawn(serve(
            listener,
            mail_root.clone(),
            Config::new("mx.test"),
            fast,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            stop_rx,
        ));
        let mut client = TcpStream::connect(address).await.unwrap();
        let _ = read_reply(&mut client).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut byte = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        drop(client);
        stop_tx.send_replace(true);
        let _ = server.await;

        let missing = mail_root.join("missing");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_stop_tx, stop_rx) = watch::channel(true);
        assert_eq!(
            serve(
                listener,
                missing,
                Config::new("mx.test"),
                limits(),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                stop_rx
            )
            .await,
            Err("LMTP Maildir root is unavailable")
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_stop_tx, stop_rx) = watch::channel(true);
        assert_eq!(
            serve(
                listener,
                mail_root.clone(),
                Config::new("mx.test"),
                ListenerLimits {
                    max_connections: 0,
                    idle_timeout: Duration::from_secs(1),
                },
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                stop_rx
            )
            .await,
            Err("invalid LMTP listener limits")
        );
        let empty = tempfile::tempdir().unwrap();
        let store = crate::quota_store::QuotaStore::create(empty.path().join("quota")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_stop_tx, stop_rx) = watch::channel(true);
        assert_eq!(
            serve(
                listener,
                mail_root.clone(),
                Config::new("mx.test"),
                limits(),
                Some(store.root().to_path_buf()),
                None,
                None,
                None,
                None,
                None,
                None,
                stop_rx
            )
            .await,
            Err("LMTP quota configuration is invalid")
        );
        let empty_alias = tempfile::tempdir().unwrap();
        let alias_dir = empty_alias.path().join("aliases");
        crate::alias_store::AliasStore::create(&alias_dir).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_stop_tx, stop_rx) = watch::channel(true);
        assert_eq!(
            serve(
                listener,
                mail_root,
                Config::new("mx.test"),
                limits(),
                None,
                Some(alias_dir),
                None,
                None,
                None,
                None,
                None,
                stop_rx
            )
            .await,
            Err("LMTP alias configuration is invalid")
        );
    }
}
