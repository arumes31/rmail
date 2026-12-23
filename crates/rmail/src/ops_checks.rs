//! Bounded operational checks for the `healthcheck` CLI.
//!
//! No vendor service is contacted. DNSBL zones are operator-supplied; the
//! free-space threshold and per-user quota are operator-supplied. All
//! filesystem walks are bounded and never follow symlinks.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Warning,
    Critical,
    Unknown,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpsError {
    Io,
    Unsupported,
    InvalidLimits,
}

impl std::fmt::Display for OpsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Io => "operation failed",
            Self::Unsupported => "unsupported on this platform",
            Self::InvalidLimits => "invalid usage limits",
        })
    }
}

impl std::error::Error for OpsError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeSpace {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// Read filesystem capacity without `unsafe` (rustix statvfs on Unix).
#[cfg(unix)]
pub fn free_space(path: &Path) -> Result<FreeSpace, OpsError> {
    let stat = rustix::fs::statvfs(path).map_err(|_| OpsError::Io)?;
    let total = u128::from(stat.f_blocks).saturating_mul(u128::from(stat.f_frsize));
    let available = u128::from(stat.f_bavail).saturating_mul(u128::from(stat.f_frsize));
    Ok(FreeSpace {
        total_bytes: u64::try_from(total).unwrap_or(u64::MAX),
        available_bytes: u64::try_from(available).unwrap_or(u64::MAX),
    })
}

#[cfg(not(unix))]
pub fn free_space(_path: &Path) -> Result<FreeSpace, OpsError> {
    Err(OpsError::Unsupported)
}

/// `(total, available)` inodes; Maildir uses one file per message, so inodes
/// can run out long before bytes do.
#[cfg(unix)]
pub fn free_inodes(path: &Path) -> Result<(u64, u64), OpsError> {
    let stat = rustix::fs::statvfs(path).map_err(|_| OpsError::Io)?;
    Ok((stat.f_files, stat.f_favail))
}

#[cfg(not(unix))]
pub fn free_inodes(_path: &Path) -> Result<(u64, u64), OpsError> {
    Err(OpsError::Unsupported)
}

/// Critical below 1% free inodes, warning below 5%. Filesystems without a
/// fixed inode table (btrfs, some overlays) report 0 total: unknown.
pub fn evaluate_free_inodes(total: u64, available: u64) -> CheckStatus {
    if total == 0 {
        CheckStatus::Unknown
    } else if available < total / 100 {
        CheckStatus::Critical
    } else if available < total / 20 {
        CheckStatus::Warning
    } else {
        CheckStatus::Ok
    }
}

pub fn evaluate_free_space(free: FreeSpace, minimum_available: u64) -> CheckStatus {
    if free.total_bytes == 0 {
        return CheckStatus::Unknown;
    }
    if free.available_bytes < minimum_available {
        CheckStatus::Critical
    } else if free.available_bytes < minimum_available.saturating_mul(2) {
        CheckStatus::Warning
    } else {
        CheckStatus::Ok
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsageLimits {
    pub max_entries: u64,
    pub max_depth: u32,
}

impl Default for UsageLimits {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_depth: 16,
        }
    }
}

impl UsageLimits {
    pub fn validate(self) -> Result<(), OpsError> {
        if !(1..=1_000_000).contains(&self.max_entries) || !(1..=64).contains(&self.max_depth) {
            return Err(OpsError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsageSummary {
    pub bytes: u64,
    pub files: u64,
    pub entries: u64,
    pub symlinks_skipped: u64,
    pub truncated: bool,
}

/// Sum regular-file sizes under `root` with entry/depth bounds. Symlinks are
/// skipped entirely and never followed.
pub fn directory_usage(root: &Path, limits: UsageLimits) -> Result<UsageSummary, OpsError> {
    limits.validate()?;
    if !root.is_dir() {
        return Err(OpsError::Io);
    }
    let mut summary = UsageSummary::default();
    walk(root, limits, &mut summary, 0);
    Ok(summary)
}

fn walk(path: &Path, limits: UsageLimits, summary: &mut UsageSummary, depth: u32) {
    if summary.truncated {
        return;
    }
    if depth >= limits.max_depth {
        summary.truncated = true;
        return;
    }
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries {
        if summary.entries >= limits.max_entries {
            summary.truncated = true;
            return;
        }
        let Ok(entry) = entry else {
            continue;
        };
        // The webmail search index: a rebuildable cache, not the user's
        // mail, so it never counts toward a quota.
        if entry
            .file_name()
            .to_str()
            .is_some_and(crate::search_index::is_index_file)
        {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        summary.entries = summary.entries.saturating_add(1);
        if metadata.file_type().is_symlink() {
            summary.symlinks_skipped = summary.symlinks_skipped.saturating_add(1);
            continue;
        }
        if metadata.is_dir() {
            walk(&path, limits, summary, depth.saturating_add(1));
            continue;
        }
        if metadata.is_file() {
            summary.files = summary.files.saturating_add(1);
            summary.bytes = summary.bytes.saturating_add(metadata.len());
        }
    }
}

/// Quota classification: over 100% critical, at/over 90% warning.
pub fn evaluate_quota(used_bytes: u64, limit_bytes: u64) -> CheckStatus {
    if limit_bytes == 0 {
        return CheckStatus::Unknown;
    }
    if used_bytes > limit_bytes {
        CheckStatus::Critical
    } else if used_bytes.saturating_mul(10) >= limit_bytes.saturating_mul(9) {
        CheckStatus::Warning
    } else {
        CheckStatus::Ok
    }
}

/// Return one usage record for every `mail/<domain>/<user>` directory.
pub fn user_usages(
    mail_root: &Path,
    limits: UsageLimits,
    max_users: u64,
) -> Result<Vec<(PathBuf, UsageSummary)>, OpsError> {
    limits.validate()?;
    if !mail_root.is_dir() {
        return Err(OpsError::Io);
    }
    let mut users = Vec::new();
    let domains = std::fs::read_dir(mail_root).map_err(|_| OpsError::Io)?;
    for domain in domains {
        if users.len() as u64 >= max_users {
            break;
        }
        let Ok(domain) = domain else { continue };
        let domain_path = domain.path();
        let Ok(metadata) = std::fs::symlink_metadata(&domain_path) else {
            continue;
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            continue;
        }
        let Ok(children) = std::fs::read_dir(&domain_path) else {
            continue;
        };
        for user in children {
            if users.len() as u64 >= max_users {
                break;
            }
            let Ok(user) = user else { continue };
            let user_path = user.path();
            let Ok(metadata) = std::fs::symlink_metadata(&user_path) else {
                continue;
            };
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                continue;
            }
            if let Ok(summary) = directory_usage(&user_path, limits) {
                users.push((user_path, summary));
            }
        }
    }
    Ok(users)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsblResult {
    Listed,
    NotListed,
    LookupError,
}

/// Build the reversed-octet query name used by DNSBLs.
pub fn reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            format!("{}.{}.{}.{}", octets[3], octets[2], octets[1], octets[0])
        }
        IpAddr::V6(v6) => v6
            .octets()
            .iter()
            .rev()
            .flat_map(|byte| {
                let byte = *byte;
                [format!("{:x}", byte & 0x0f), format!("{:x}", byte >> 4)]
            })
            .collect::<Vec<_>>()
            .join("."),
    }
}

/// Interpret DNSBL answer addresses. Any loopback address lists the client;
/// the conventional 127.255.255.0/24 error range is an error. Non-loopback
/// answers are rejected as untrusted.
pub fn evaluate_dnsbl(addresses: &[IpAddr]) -> DnsblResult {
    if addresses.is_empty() {
        return DnsblResult::NotListed;
    }
    let mut listed = false;
    for address in addresses {
        let IpAddr::V4(v4) = address else {
            return DnsblResult::LookupError;
        };
        let octets = v4.octets();
        if octets[0] != 127 {
            return DnsblResult::LookupError;
        }
        if octets[1] == 255 && octets[2] == 255 {
            return DnsblResult::LookupError;
        }
        listed = true;
    }
    if listed {
        DnsblResult::Listed
    } else {
        DnsblResult::NotListed
    }
}

/// Query every operator-supplied zone at once, through `resolver` (the
/// configured `OUTBOUND_DNS_SERVER`) or else the system resolver. `timeout`
/// is one deadline for all zones; a zone that misses it is a lookup error,
/// while the others keep their answers.
pub async fn check_dnsbl(
    address: IpAddr,
    zones: &[String],
    timeout: Duration,
    resolver: Option<&dyn crate::dns::DnsResolver>,
) -> Vec<(String, DnsblResult)> {
    let reversed = reverse_name(address);
    let deadline = tokio::time::Instant::now() + timeout;
    let lookups = zones.iter().map(|zone| {
        let host = format!("{reversed}.{zone}");
        async move {
            let lookup = tokio::time::timeout_at(deadline, dnsbl_addresses(&host, resolver)).await;
            let result = match lookup {
                Ok(Ok(addresses)) => {
                    warn_refused_once(zone, &addresses);
                    evaluate_dnsbl(&addresses)
                }
                _ => DnsblResult::LookupError,
            };
            (zone.clone(), result)
        }
    });
    futures_util::future::join_all(lookups).await
}

/// Parse `nameserver <ip>` lines from `/etc/resolv.conf` text (bounded).
fn parse_resolv_nameservers(text: &str) -> Vec<std::net::SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let line = line.split(['#', ';']).next()?.trim();
            let rest = line.strip_prefix("nameserver")?.trim();
            let ip: IpAddr = rest.split_whitespace().next()?.parse().ok()?;
            (!ip.is_unspecified()).then_some(std::net::SocketAddr::new(ip, 53))
        })
        .take(4)
        .collect()
}

fn system_dns_resolver() -> Option<std::sync::Arc<dyn crate::dns::DnsResolver>> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    let servers = parse_resolv_nameservers(&text);
    if servers.is_empty() {
        return None;
    }
    let resolvers: Vec<std::sync::Arc<dyn crate::dns::DnsResolver>> = servers
        .into_iter()
        .filter_map(|server| {
            let config = crate::dns::ResolverConfig {
                server,
                ..crate::dns::ResolverConfig::default()
            };
            crate::dns::UdpTcpResolver::new(config)
                .ok()
                .map(|r| std::sync::Arc::new(r) as std::sync::Arc<dyn crate::dns::DnsResolver>)
        })
        .collect();
    if resolvers.is_empty() {
        None
    } else if resolvers.len() == 1 {
        resolvers.into_iter().next()
    } else {
        Some(std::sync::Arc::new(crate::dns::FailoverResolver::new(
            resolvers,
        )))
    }
}

/// A records of one DNSBL name; NXDOMAIN or no data is "not listed".
async fn dnsbl_addresses(
    host: &str,
    resolver: Option<&dyn crate::dns::DnsResolver>,
) -> Result<Vec<IpAddr>, ()> {
    let owned = match resolver {
        Some(_) => None,
        None => system_dns_resolver(),
    };
    let resolver = match (resolver, owned.as_deref()) {
        (Some(r), _) => r,
        (None, Some(r)) => r,
        (None, None) => return Err(()),
    };
    match resolver.lookup(host, crate::dns::RecordType::A).await {
        Ok(records) => Ok(records
            .into_iter()
            .filter_map(|record| match record {
                crate::dns::Record::A(ip) => Some(IpAddr::V4(ip)),
                _ => None,
            })
            .collect()),
        Err(crate::dns::DnsError::NxDomain | crate::dns::DnsError::NoData) => Ok(Vec::new()),
        Err(_) => Err(()),
    }
}

/// 127.255.255.x is the list operator refusing our resolver (for example
/// Spamhaus behind a public resolver): the list then checks nothing, so say
/// so once per process instead of failing open silently.
fn warn_refused_once(zone: &str, addresses: &[IpAddr]) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let refused = addresses
        .iter()
        .any(|address| matches!(address, IpAddr::V4(v4) if v4.octets()[..3] == [127, 255, 255]));
    if refused && !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "rmail: DNSBL {zone} refused our resolver (127.255.255.x); set OUTBOUND_DNS_SERVER to a resolver the list accepts"
        );
    }
}

/// `rmail healthcheck dnsbl`. Requires DNSBL_CHECK_IP and DNSBL_ZONES.
pub async fn healthcheck_dnsbl() -> Result<(), String> {
    let address: IpAddr = std::env::var("DNSBL_CHECK_IP")
        .map_err(|_| "DNSBL_CHECK_IP is required")?
        .parse()
        .map_err(|_| "DNSBL_CHECK_IP must be an IP address")?;
    let zones: Vec<String> = std::env::var("DNSBL_ZONES")
        .map_err(|_| "DNSBL_ZONES is required (comma-separated, no vendor default)")?
        .split(',')
        .map(str::trim)
        .filter(|zone| !zone.is_empty())
        .map(str::to_owned)
        .collect();
    if zones.is_empty() {
        return Err("DNSBL_ZONES must contain at least one zone".into());
    }
    // Same resolver as the runtime checks: a public resolver may be refused.
    let resolver = crate::dns::dnsbl_resolver(|key| std::env::var(key).ok())?;
    let results = check_dnsbl(address, &zones, Duration::from_secs(5), resolver.as_deref()).await;
    let mut failed = false;
    for (zone, result) in results {
        println!("dnsbl {zone}: {:?}", result);
        if result != DnsblResult::NotListed {
            failed = true;
        }
    }
    if failed {
        Err("DNSBL check reported listed or failed zones".into())
    } else {
        Ok(())
    }
}

/// `MIN_FREE_BYTES` (default 1 GiB).
pub fn min_free_bytes() -> Result<u64, String> {
    std::env::var("MIN_FREE_BYTES")
        .unwrap_or_else(|_| (1024_u64 * 1024 * 1024).to_string())
        .parse()
        .map_err(|_| "MIN_FREE_BYTES must be an integer".to_owned())
}

/// Space and inodes of the filesystem holding `root`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskReport {
    pub free: FreeSpace,
    pub status: CheckStatus,
    pub inodes_total: u64,
    pub inodes_free: u64,
    pub inode_status: CheckStatus,
}

pub fn disk_report(root: &Path, minimum: u64) -> Result<DiskReport, OpsError> {
    let free = free_space(root)?;
    let (inodes_total, inodes_free) = free_inodes(root)?;
    Ok(DiskReport {
        free,
        status: evaluate_free_space(free, minimum),
        inodes_total,
        inodes_free,
        inode_status: evaluate_free_inodes(inodes_total, inodes_free),
    })
}

/// `rmail healthcheck disk`. Uses RMAIL_DATA_DIR and MIN_FREE_BYTES.
pub fn healthcheck_disk() -> Result<(), String> {
    let root = std::env::var("RMAIL_DATA_DIR")
        .or_else(|_| std::env::var("DATA_DIR"))
        .unwrap_or_else(|_| "/data".into());
    let minimum = min_free_bytes()?;
    let report = disk_report(Path::new(&root), minimum).map_err(|error| error.to_string())?;
    let (free, status) = (report.free, report.status);
    let (total_inodes, free_inodes, inode_status) =
        (report.inodes_total, report.inodes_free, report.inode_status);
    println!(
        "disk {root}: total={} available={} minimum={} status={}",
        free.total_bytes,
        free.available_bytes,
        minimum,
        status.as_str()
    );
    println!(
        "inodes {root}: total={total_inodes} available={free_inodes} status={}",
        inode_status.as_str()
    );
    if status == CheckStatus::Critical {
        Err("free space below the configured minimum".into())
    } else if inode_status == CheckStatus::Critical {
        Err("free inodes below 1%".into())
    } else {
        Ok(())
    }
}

/// `rmail healthcheck quota`. Scans mail/<domain>/<user> against
/// USER_QUOTA_BYTES; a missing quota is an explicit error, not a default.
pub fn healthcheck_quota() -> Result<(), String> {
    let root = std::env::var("RMAIL_DATA_DIR")
        .or_else(|_| std::env::var("DATA_DIR"))
        .unwrap_or_else(|_| "/data".into());
    let quota: u64 = std::env::var("USER_QUOTA_BYTES")
        .map_err(|_| "USER_QUOTA_BYTES is required")?
        .parse()
        .map_err(|_| "USER_QUOTA_BYTES must be an integer")?;
    if quota == 0 {
        return Err("USER_QUOTA_BYTES must be positive".into());
    }
    let mail_root = std::env::var_os("RMAIL_MAIL_DIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| Path::new(&root).join("mail"));
    let users = user_usages(&mail_root, UsageLimits::default(), 10_000)
        .map_err(|error| error.to_string())?;
    let mut worst = CheckStatus::Ok;
    for (path, usage) in &users {
        let status = evaluate_quota(usage.bytes, quota);
        if status == CheckStatus::Critical {
            println!("quota {}: {} bytes over limit", path.display(), usage.bytes);
            worst = CheckStatus::Critical;
        } else if status == CheckStatus::Warning && worst == CheckStatus::Ok {
            worst = CheckStatus::Warning;
        }
    }
    println!(
        "quota {mail_root:?}: users={} limit={} status={}",
        users.len(),
        quota,
        worst.as_str()
    );
    if worst == CheckStatus::Critical {
        Err("one or more users exceed their quota".into())
    } else {
        Ok(())
    }
}

// Sidecar probes for `rmail healthcheck` and `rmail doctor`.

/// A listener bound to 0.0.0.0 / :: is probed on loopback.
pub fn normalize_loopback(address: &mut std::net::SocketAddr) {
    if address.ip().is_unspecified() {
        address.set_ip(if address.is_ipv4() {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else {
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        });
    }
}

pub fn is_truthy(var: &str) -> bool {
    match std::env::var(var) {
        Ok(v) => {
            let s = v.trim().to_ascii_lowercase();
            !s.is_empty() && s != "0" && s != "false" && s != "no" && s != "off"
        }
        Err(_) => false,
    }
}

pub async fn resolve_probe_addr(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let mut addr = std::net::SocketAddr::new(ip, port);
        normalize_loopback(&mut addr);
        return Ok(addr);
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
    }
    // Service names such as `clamav` or `rspamd` (Compose DNS).
    if crate::smtp_checks::valid_hostname(host) {
        if let Ok(mut addrs) = tokio::net::lookup_host((host, port)).await
            && let Some(addr) = addrs.next()
        {
            return Ok(addr);
        }
        return Err(format!("probe host '{host}' does not resolve"));
    }
    Err(format!("invalid probe host IP or hostname: '{host}'"))
}

async fn probe_clamav_ping(addr: std::net::SocketAddr) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let probe = async {
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("clamav connection to {addr} failed: {e}"))?;
        stream
            .write_all(b"zPING\0")
            .await
            .map_err(|e| format!("clamav write failed: {e}"))?;
        let mut buf = [0u8; 16];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("clamav read failed: {e}"))?;
        if buf.starts_with(b"PONG") {
            Ok(())
        } else {
            Err(format!(
                "clamav unexpected ping reply: {}",
                String::from_utf8_lossy(&buf[..n])
            ))
        }
    };
    tokio::time::timeout(Duration::from_secs(2), probe)
        .await
        .map_err(|_| format!("clamav probe to {addr} timed out"))?
}

async fn probe_http_ping(
    addr: std::net::SocketAddr,
    path: &str,
    service: &str,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let probe = async {
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("{service} connection to {addr} failed: {e}"))?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("{service} request failed: {e}"))?;
        let mut buf = [0u8; 64];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("{service} read failed: {e}"))?;
        let response = std::str::from_utf8(&buf[..n]).unwrap_or("");
        if response.starts_with("HTTP/1.1 200")
            || response.starts_with("HTTP/1.0 200")
            || response.contains("pong")
        {
            Ok(())
        } else {
            Err(format!(
                "{service} unexpected status in ping reply: {response}"
            ))
        }
    };
    tokio::time::timeout(Duration::from_secs(2), probe)
        .await
        .map_err(|_| format!("{service} probe to {addr} timed out"))?
}

async fn probe_redis_ping(
    addr: std::net::SocketAddr,
    password: Option<&str>,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let probe = async {
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("redis connection to {addr} failed: {e}"))?;
        if let Some(pw) = password.filter(|p| !p.is_empty()) {
            let auth = format!("*2\r\n$4\r\nAUTH\r\n${}\r\n{pw}\r\n", pw.len());
            stream
                .write_all(auth.as_bytes())
                .await
                .map_err(|e| format!("redis auth write failed: {e}"))?;
            let mut reply = [0u8; 32];
            let n = stream
                .read(&mut reply)
                .await
                .map_err(|e| format!("redis auth read failed: {e}"))?;
            if !reply[..n].starts_with(b"+OK") {
                return Err("redis auth rejected".to_owned());
            }
        }
        stream
            .write_all(b"PING\r\n")
            .await
            .map_err(|e| format!("redis write failed: {e}"))?;
        let mut buf = [0u8; 16];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("redis read failed: {e}"))?;
        if buf.starts_with(b"+PONG") {
            Ok(())
        } else {
            Err(format!(
                "redis unexpected reply: {}",
                String::from_utf8_lossy(&buf[..n])
            ))
        }
    };
    tokio::time::timeout(Duration::from_secs(2), probe)
        .await
        .map_err(|_| format!("redis probe to {addr} timed out"))?
}

pub async fn check_clamav() -> Result<(), String> {
    if is_truthy("DISABLE_CLAMAV") {
        println!("healthcheck clamav: disabled in environment");
        return Ok(());
    }
    let host = std::env::var("CLAMAV_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("CLAMAV_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3310);
    let addr = resolve_probe_addr(&host, port).await?;
    probe_clamav_ping(addr).await
}

pub async fn check_rspamd() -> Result<(), String> {
    if is_truthy("DISABLE_RSPAMD") {
        println!("healthcheck rspamd: disabled in environment");
        return Ok(());
    }
    let host = std::env::var("RSPAMD_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("RSPAMD_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(11333);
    let addr = resolve_probe_addr(&host, port).await?;
    probe_http_ping(addr, "/ping", "rspamd").await
}

pub async fn check_redis() -> Result<(), String> {
    let host = std::env::var("REDIS_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("REDIS_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(6379);
    let password = std::env::var("REDIS_PASSWORD")
        .ok()
        .filter(|p| !p.is_empty())
        .or_else(|| {
            std::env::var("REDIS_ADMIN_PASSWORD")
                .ok()
                .filter(|p| !p.is_empty())
        });
    let addr = resolve_probe_addr(&host, port).await?;
    probe_redis_ping(addr, password.as_deref()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probe_hosts_accept_ips_and_service_names() {
        assert_eq!(
            resolve_probe_addr("192.0.2.7", 3310).await.unwrap(),
            "192.0.2.7:3310".parse().unwrap()
        );
        assert_eq!(
            resolve_probe_addr("localhost", 11333).await.unwrap().port(),
            11333
        );
        // A Compose service name is resolved, not rejected as before.
        let unknown = resolve_probe_addr("clamav.invalid", 3310)
            .await
            .unwrap_err();
        assert!(unknown.contains("does not resolve"), "{unknown}");
        assert!(
            resolve_probe_addr("bad host!", 3310)
                .await
                .unwrap_err()
                .contains("invalid")
        );
    }

    #[tokio::test]
    async fn dnsbl_resolv_conf_parsing_and_nxdomain_handling() {
        let parsed = parse_resolv_nameservers(
            "# comment\nsearch lan\nnameserver 10.0.0.53 # primary\nnameserver 0.0.0.0\nnameserver 2001:db8::53\n",
        );
        assert_eq!(
            parsed,
            vec![
                "10.0.0.53:53".parse().unwrap(),
                "[2001:db8::53]:53".parse().unwrap(),
            ]
        );
        let mut nx = crate::dns::MemoryResolver::new();
        nx.insert_error(
            "1.2.0.192.zen.test",
            crate::dns::RecordType::A,
            crate::dns::DnsError::NxDomain,
        )
        .unwrap();
        assert_eq!(
            dnsbl_addresses("1.2.0.192.zen.test", Some(&nx)).await,
            Ok(Vec::new())
        );
        let mut err = crate::dns::MemoryResolver::new();
        err.insert_error(
            "1.2.0.192.zen.test",
            crate::dns::RecordType::A,
            crate::dns::DnsError::Timeout,
        )
        .unwrap();
        assert_eq!(
            dnsbl_addresses("1.2.0.192.zen.test", Some(&err)).await,
            Err(())
        );
    }

    #[test]
    fn free_space_and_thresholds_are_bounded() {
        let temp = tempfile::tempdir().unwrap();
        let free = free_space(temp.path()).unwrap();
        assert!(free.total_bytes > 0);
        assert!(free.available_bytes <= free.total_bytes);
        assert_eq!(
            evaluate_free_space(
                FreeSpace {
                    total_bytes: 0,
                    available_bytes: 0
                },
                1
            ),
            CheckStatus::Unknown
        );
        assert_eq!(
            evaluate_free_space(
                FreeSpace {
                    total_bytes: 100,
                    available_bytes: 0
                },
                1
            ),
            CheckStatus::Critical
        );
        assert_eq!(
            evaluate_free_space(
                FreeSpace {
                    total_bytes: 100,
                    available_bytes: 10
                },
                10
            ),
            CheckStatus::Warning
        );
        assert_eq!(
            evaluate_free_space(
                FreeSpace {
                    total_bytes: 100,
                    available_bytes: 30
                },
                10
            ),
            CheckStatus::Ok
        );
    }

    #[test]
    fn inode_thresholds_are_relative_and_zero_total_is_unknown() {
        assert_eq!(evaluate_free_inodes(0, 0), CheckStatus::Unknown);
        assert_eq!(evaluate_free_inodes(1000, 9), CheckStatus::Critical);
        assert_eq!(evaluate_free_inodes(1000, 40), CheckStatus::Warning);
        assert_eq!(evaluate_free_inodes(1000, 50), CheckStatus::Ok);
    }

    #[test]
    fn usage_walk_sums_regular_files_and_skips_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("a"), vec![0u8; 10]).unwrap();
        std::fs::create_dir(temp.path().join("nested")).unwrap();
        std::fs::write(temp.path().join("nested").join("b"), vec![0u8; 20]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(temp.path().join("a"), temp.path().join("link")).unwrap();
        // The search index is not the user's mail.
        std::fs::write(temp.path().join("rmail-search.db"), vec![0u8; 40]).unwrap();
        let usage = directory_usage(temp.path(), UsageLimits::default()).unwrap();
        assert_eq!(usage.bytes, 30);
        assert_eq!(usage.files, 2);
        assert!(!usage.truncated);
        #[cfg(unix)]
        assert_eq!(usage.symlinks_skipped, 1);
    }

    #[test]
    fn quota_thresholds_are_explicit() {
        assert_eq!(evaluate_quota(0, 0), CheckStatus::Unknown);
        assert_eq!(evaluate_quota(50, 100), CheckStatus::Ok);
        assert_eq!(evaluate_quota(90, 100), CheckStatus::Warning);
        assert_eq!(evaluate_quota(101, 100), CheckStatus::Critical);
    }

    #[test]
    fn dnsbl_names_and_answers_are_interpreted_strictly() {
        assert_eq!(reverse_name("192.0.2.1".parse().unwrap()), "1.2.0.192");
        assert_eq!(
            evaluate_dnsbl(&["127.0.0.2".parse().unwrap()]),
            DnsblResult::Listed
        );
        assert_eq!(
            evaluate_dnsbl(&["127.255.255.254".parse().unwrap()]),
            DnsblResult::LookupError
        );
        assert_eq!(evaluate_dnsbl(&[]), DnsblResult::NotListed);
        assert_eq!(
            evaluate_dnsbl(&["192.0.2.1".parse().unwrap()]),
            DnsblResult::LookupError
        );
    }

    /// Answers from a [`crate::dns::MemoryResolver`]; `slow.test` never answers.
    struct Stalling(crate::dns::MemoryResolver);

    impl crate::dns::DnsResolver for Stalling {
        fn query<'a>(
            &'a self,
            name: &'a str,
            record_type: crate::dns::RecordType,
        ) -> crate::dns::DnsFuture<'a, crate::dns::Answer> {
            if name.ends_with("slow.test") {
                return Box::pin(std::future::pending());
            }
            self.0.query(name, record_type)
        }
    }

    #[tokio::test]
    async fn dnsbl_zones_resolve_concurrently_through_the_configured_resolver() {
        use crate::dns::{Record, RecordType};
        let mut memory = crate::dns::MemoryResolver::new();
        let a = |ip: &str| vec![Record::A(ip.parse().unwrap())];
        memory
            .insert("2.0.0.127.listed.test", RecordType::A, a("127.0.0.2"))
            .unwrap();
        memory
            .insert(
                "2.0.0.127.refused.test",
                RecordType::A,
                a("127.255.255.254"),
            )
            .unwrap();
        let zones: Vec<String> = ["listed.test", "clean.test", "slow.test", "refused.test"]
            .map(str::to_owned)
            .into();
        let started = std::time::Instant::now();
        let results = check_dnsbl(
            "127.0.0.2".parse().unwrap(),
            &zones,
            Duration::from_millis(300),
            Some(&Stalling(memory)),
        )
        .await;
        // One deadline for all zones; the stalled zone keeps the others' answers.
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            results,
            vec![
                ("listed.test".to_owned(), DnsblResult::Listed),
                ("clean.test".to_owned(), DnsblResult::NotListed),
                ("slow.test".to_owned(), DnsblResult::LookupError),
                ("refused.test".to_owned(), DnsblResult::LookupError),
            ]
        );
    }

    #[test]
    fn user_usages_cover_domain_user_tree() {
        let temp = tempfile::tempdir().unwrap();
        let user = temp.path().join("example.test").join("alice");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(user.join("message"), vec![0u8; 7]).unwrap();
        let users = user_usages(temp.path(), UsageLimits::default(), 10).unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].1.bytes, 7);
    }
}
