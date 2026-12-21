//! One-shot import of a legacy server data copy into rmail. Shipped as its
//! own image to keep legacy migration tooling out of the main server binary.

use std::process::ExitCode;

use rmail_import::legacy_import;

const USAGE: &str = "usage: rmail-import import-legacy <legacy-data-copy> <rmail-dav-root> <sieve-store-dir> <rmail-quarantine-dir> | import-legacy-users <copy-of-users.db>";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // Two rustls providers are linked in; sqlx's verify-ca verifier needs a process default.
    let _ = rmail_tls::crypto_provider().install_default();
    // Imported calendars, contacts and sieve scripts stay private, like the server's files.
    #[cfg(target_os = "linux")]
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.first().and_then(|s| s.to_str()) {
        Some("import-legacy") => legacy_import::run_cli(&args).await,
        Some("import-legacy-users") => legacy_import::run_users_cli(&args).await,
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("rmail-import: {message}");
            ExitCode::FAILURE
        }
    }
}
