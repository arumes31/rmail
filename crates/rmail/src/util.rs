//! Small helpers shared across modules: clock, randomness, dates, atomic writes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Cross-process advisory exclusive lock on `path` (released on drop).
pub(crate) fn lock_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    file.lock()?;
    Ok(file)
}

/// Seconds since the Unix epoch (0 if the clock is before it).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Fill `buf` from the system CSPRNG; `None` when it is unavailable.
pub fn fill_random(buf: &mut [u8]) -> Option<()> {
    use ring::rand::SecureRandom as _;
    ring::rand::SystemRandom::new().fill(buf).ok()
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// `n_bytes` random bytes as lowercase hex; `None` without randomness.
/// Bearer token from `Authorization` with a case-insensitive `Bearer` scheme.
pub(crate) fn bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, rest) = raw.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(rest.trim())
        .filter(|token| !token.is_empty())
}

pub fn random_hex(n_bytes: usize) -> Option<String> {
    let mut raw = vec![0u8; n_bytes];
    fill_random(&mut raw)?;
    Some(hex(&raw))
}

/// Addresses outbound HTTP/IMAP/SMTP fetches may not reach unless private
/// targets are allowed: loopback, RFC 1918, link-local, CGNAT, ULA,
/// unspecified, multicast, broadcast, `0.0.0.0/8`, benchmarking
/// `198.18.0.0/15` and reserved `240.0.0.0/4`. IPv6 forms carrying IPv4
/// (mapped, compatible, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) are judged by
/// that address; local-use NAT64 `64:ff9b:1::/48` and Teredo `2001:0000::/32`
/// are refused whole.
pub(crate) fn forbidden_ip(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    let v4 = |v4: Ipv4Addr| {
        let [a, b, ..] = v4.octets();
        v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_multicast()
            || a == 0
            || a >= 240
            || (a == 100 && (b & 0xc0) == 64)
            || (a == 198 && (b & 0xfe) == 18)
    };
    match ip {
        IpAddr::V4(ip) => v4(ip),
        IpAddr::V6(ip) => {
            let s = ip.segments();
            let embedded =
                |high: u16, low: u16| v4(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)));
            if ip.is_loopback() || ip.is_unspecified() {
                true
            } else if let Some(mapped) = ip.to_ipv4() {
                v4(mapped)
            } else if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                embedded(s[6], s[7])
            } else if (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1) || (s[0] == 0x2001 && s[1] == 0)
            {
                true
            } else if s[0] == 0x2002 {
                embedded(s[1], s[2])
            } else {
                ip.is_multicast() || ip.is_unique_local() || ip.is_unicast_link_local()
            }
        }
    }
}

/// Howard Hinnant's civil-from-days: days since 1970-01-01 to (year, month, day).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The inverse of [`civil_from_days`].
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Replace `path` atomically with `bytes` at `mode` (Unix): a unique
/// same-directory temp file, fsync, rename, directory fsync. Refuses to
/// replace a symlink or non-regular file (`InvalidInput`); the parent must be
/// a directory (`NotFound`).
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    write_atomic_all(&[(path, bytes, mode)])
}

/// [`write_atomic`] for files that belong together (a certificate and its
/// key): every temp file is written and synced before the first rename, so
/// a full disk or a write error replaces none of them; a rename that fails
/// puts the files already replaced back. The paths must differ.
pub fn write_atomic_all(files: &[(&Path, &[u8], u32)]) -> io::Result<()> {
    write_atomic_all_before_rename(files, || {})
}

fn write_atomic_all_before_rename(
    files: &[(&Path, &[u8], u32)],
    before_rename: impl FnOnce(),
) -> io::Result<()> {
    if files
        .iter()
        .enumerate()
        .any(|(i, (path, _, _))| files[..i].iter().any(|(other, _, _)| other == path))
    {
        return Err(io::Error::other("the same file twice in one atomic write"));
    }
    let mut staged = Vec::with_capacity(files.len());
    let mut backups = Vec::with_capacity(files.len());
    let cleanup = |paths: &[std::path::PathBuf]| {
        for path in paths {
            let _ = fs::remove_file(path);
        }
    };
    for (path, bytes, mode) in files {
        match stage(path, bytes, *mode) {
            Ok(temp) => staged.push(temp),
            Err(error) => {
                cleanup(&staged);
                return Err(error);
            }
        }
    }
    // The old files, kept until every rename is done.
    for (path, _, _) in files {
        let backup = if path.exists() {
            let backup = match temp_path(path, "bak") {
                Ok(backup) => backup,
                Err(error) => {
                    cleanup(&staged);
                    cleanup(&backups.iter().flatten().cloned().collect::<Vec<_>>());
                    return Err(error);
                }
            };
            if let Err(error) =
                fs::hard_link(path, &backup).or_else(|_| fs::copy(path, &backup).map(drop))
            {
                cleanup(&staged);
                cleanup(&backups.iter().flatten().cloned().collect::<Vec<_>>());
                return Err(error);
            }
            Some(backup)
        } else {
            None
        };
        backups.push(backup);
    }
    before_rename();
    let all_backups: Vec<_> = backups.iter().flatten().cloned().collect();
    for (index, (temp, (path, _, _))) in staged.iter().zip(files).enumerate() {
        if let Err(error) = fs::rename(temp, path) {
            for ((done, _, _), backup) in files[..index].iter().zip(&backups) {
                let _ = match backup {
                    Some(backup) => fs::rename(backup, done),
                    None => fs::remove_file(done),
                };
            }
            cleanup(&staged[index..]);
            cleanup(&all_backups);
            return Err(error);
        }
    }
    cleanup(&all_backups);
    for (path, _, _) in files {
        if let Some(parent) = path.parent() {
            sync_dir(parent);
        }
    }
    Ok(())
}

/// A unique hidden name beside `path`: `.<name>.<pid>.<n>.<rand>.<suffix>`.
fn temp_path(path: &Path, suffix: &str) -> io::Result<std::path::PathBuf> {
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nonce = random_hex(8).ok_or_else(|| io::Error::other("randomness unavailable"))?;
    Ok(parent.join(format!(
        ".{name}.{}.{counter}.{nonce}.{suffix}",
        std::process::id()
    )))
}

/// A synced same-directory temp file holding `bytes`, to be renamed to `path`.
fn stage(path: &Path, bytes: &[u8], mode: u32) -> io::Result<std::path::PathBuf> {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    if !parent.is_dir() {
        return Err(io::ErrorKind::NotFound.into());
    }
    let temp = temp_path(path, "tmp")?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(&temp)?;
    let outcome = (|| -> io::Result<()> {
        // The process umask narrows the open mode; set it explicitly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&temp);
    }
    outcome.map(|()| temp)
}

/// Best-effort fsync of a directory, so a rename or create in it is durable.
/// A failure is logged: the data is written, only its durability is in doubt.
#[cfg(unix)]
pub fn sync_dir(path: &Path) {
    if let Err(error) = File::open(path).and_then(|directory| directory.sync_all()) {
        // The path names a mailbox (an address): keep it out of the log.
        eprintln!("rmail: could not fsync a directory: {error}");
    }
}

#[cfg(not(unix))]
pub fn sync_dir(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_later_rename_puts_the_earlier_files_back() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, new) = (
            dir.path().join("cert"),
            dir.path().join("key"),
            dir.path().join("new"),
        );
        fs::write(&cert, "old cert").unwrap();
        fs::write(&key, "old key").unwrap();
        let files: [(&Path, &[u8], u32); 3] = [
            (&cert, b"new cert", 0o644),
            (&new, b"new file", 0o644),
            (&key, b"new key", 0o600),
        ];
        // The key path turns into a non-empty directory: its rename fails.
        let result = write_atomic_all_before_rename(&files, || {
            fs::remove_file(&key).unwrap();
            fs::create_dir(&key).unwrap();
            fs::write(key.join("x"), "x").unwrap();
        });
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&cert).unwrap(), "old cert");
        assert!(!new.exists());
        let leftovers = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .count();
        assert_eq!(leftovers, 0);
        assert!(write_atomic_all(&[(&cert, b"a", 0o644), (&cert, b"b", 0o644)]).is_err());
        assert_eq!(fs::read_to_string(&cert).unwrap(), "old cert");
    }

    #[test]
    fn civil_days_round_trip() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_760), (2024, 2, 7));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        for days in [-800_000, -1, 0, 59, 11_016, 19_782, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m.into(), d.into()), days);
        }
    }

    #[test]
    fn random_hex_has_requested_length() {
        let token = random_hex(16).unwrap();
        assert_eq!(token.len(), 32);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(token, random_hex(16).unwrap());
    }

    #[test]
    fn write_atomic_replaces_and_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        write_atomic(&path, b"one", 0o600).unwrap();
        write_atomic(&path, b"two", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            let error = write_atomic(&link, b"x", 0o600).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        let error = write_atomic(&dir.path().join("missing/f"), b"x", 0o600).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn forbidden_ip_blocks_embedded_and_tunnel_ranges() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        ] {
            assert!(forbidden_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(!forbidden_ip("93.184.216.34".parse().unwrap()));
        assert!(!forbidden_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
    }
}
