# Development

## Technology stack

| Area | Choice |
| --- | --- |
| Language | Rust, edition 2024, toolchain 1.100.0 (`rust-toolchain.toml`), MSRV 1.94 |
| Async runtime | tokio 1.53 |
| HTTP | axum 0.8, axum-server 0.9, hyper-util 0.1 |
| Database | sqlx 0.9 (PostgreSQL, rustls), PostgreSQL 18 |
| TLS | rustls 0.23 (ring), tokio-rustls 0.26, x509-parser 0.18, webpki-roots 1.0 |
| Certificates | instant-acme 0.8 (ACME HTTP-01 / DNS-01), rcgen 0.14 |
| Crypto | ring 0.17, rsa 0.10 (DKIM), sha-crypt 0.6 (SHA512-CRYPT), zeroize 1.9 |
| SQLite | rusqlite 0.43 with bundled SQLite 3.54: the per-account webmail search index (FTS5), and read-only source access in `rmail-import` |
| Spam / virus | rspamd 4.2 (with Redis 8), ClamAV 1.4 |
| Optional antispam sidecars | Laya classifier and llama.cpp (small instruct model) in `lab/antispam`, lab only |
| Container | multi-stage `Dockerfile`: `rust:1.100.0-bookworm` build, `debian:bookworm-slim` runtime, UID 10001 |

All base images are pinned by digest.

## Project architecture

```text
                          Internet / clients
  25 SMTP  587 submission  465 SMTPS  143/993 IMAP  4190 Sieve
       \         |             |            |          /
        +-------------------------------------------------------------+
        |                        rmail serve                          |
        |  SMTP (MX + submission) -> policy (SPF/DKIM/DMARC, rules,   |
        |    greylist, rspamd, ClamAV) -> durable queue -> local      |
        |    Maildir delivery, or queue worker (outbound SMTP, DSN)   |
        |  IMAP / ManageSieve / LMTP  <->  Maildir + Sieve            |
        |  HTTP :8443   /web/ webmail   /adm/ admin   /dav/ DAV       |
        |               ActiveSync   autodiscover / autoconfig        |
        |  HEALTH :8081 /livez /readyz                                |
        +-------------------------------------------------------------+
               |                     |                     |
         PostgreSQL 18        /data (Maildir,        rspamd + Redis,
      (users, aliases,        Sieve, queue,              ClamAV
       queue, quarantine,     quarantine, DAV)
       settings, audit)
```

- **Listeners** are enabled per environment variable (`SMTP_BIND`,
  `SUBMISSION_BIND`, `SMTPS_BIND`, `IMAP_BIND`, `IMAPS_BIND`,
  `MANAGESIEVE_BIND`, `LMTP_BIND`, `HTTP_BIND`, `HEALTH_BIND`)
  and checked for address collisions at start-up. POP3 is not offered;
  `POP3_BIND` and `POP3S_BIND` from older deployments are ignored.
  LMTP has no authentication
  and delivers to any local mailbox: it must bind to loopback or a private
  network unless `LMTP_ALLOW_PUBLIC=true`, and off loopback it needs
  `LMTP_ALLOW`. MX, submission, IMAP,
  ManageSieve and LMTP accept at most 16 connections per client IP (on SMTP,
  LMTP and IMAP before login an IPv6 /64 together at most 64). On IMAP
  that counts only connections not
  yet logged in; after login the limit is 20 per user and IP. Loopback clients
  are exempt, and LMTP and submission also exempt private networks.
  For authenticated senders the `Received` header leaves out the client's name
  and IP (`SUBMISSION_HIDE_CLIENT_IP=false` keeps them).
- **HTTP** serves webmail (`/web/`), the admin center and its API (`/adm/`,
  `/api/`), CalDAV/CardDAV (`/dav/`, `/.well-known/caldav|carddav`),
  ActiveSync (`/Microsoft-Server-ActiveSync`) and autodiscover/autoconfig.
  A reverse proxy is expected in front of it. The webmail list has quick
  filters, jump to date, Undo for move and delete, resizable panes, and on
  phones one pane at a time with swipe to delete or archive. Compose has a
  rich-text editor (HTML sanitised on the server) or plain text, autosaved
  drafts, send later (held in the queue, up to 30 days, cancellable), drag
  and drop attachments, pasted inline images, recipient suggestions and a
  reply-all warning for mailing lists.
- **PostgreSQL roles** are separated: `rmail_bootstrap` creates the database,
  `rmail_migrator` owns the schema and runs `rmail migrate`, `rmail_app` is the
  serving role, `rmail_dovecot` may read only the login views, and
  `rmail_backup` is a read-only dump role. `serve` never migrates.
- **Storage**: mailboxes under `/data/domains/<domain>/<user>/Maildir`, with
  queue, quarantine, Sieve scripts and DAV data under `/data`. SMTP, submission
  and LMTP refuse new mail with `452 4.3.1` (logged at most once a minute)
  while the queue filesystem has less than 256 MiB plus one maximum-size
  message free, so intake never fills the volume. Instances sharing `/data`
  take turns through a PostgreSQL advisory lock: one instance runs the queue
  worker and the antispam scan-hold retry, the others skip them (mail they
  accept waits for that instance's next poll, `QUEUE_POLL_SECS`), and while
  PostgreSQL is unreachable both pause. They need the same outbound delivery
  settings, as any of them may run the queue. The lock is per volume (an id in
  `/data/instance-lock-id`): instances with a `/data` of their own each run
  their own queue.
- **TLS** material is read from files and reloaded on change without a
  restart; ACME and an optional certificate-copy helper are available.

### Webmail search

Status: accepted, 2026-12-03.

Webmail search read every message file again for each query: slow on large
mailboxes, stopped by its 256 MiB read budget, and it missed mail. Messages
over 256 KiB matched on their headers only, matching was a plain
substring test after lowercasing ("muller" missed "Müller", "art" found
"start"), and a second search got 429 while the first still ran.

The fix comes in three steps, each its own pull request:

1. **Matching**. One `fold` (lowercase, NFKD, marks removed,
   ß→ss and a few letters without a decomposition) is applied to the query,
   to the mail and, in the browser, to the reader's highlighting. A term
   matches where a word starts (token prefix), so the later index can
   reproduce exactly the same rule. A new search of an account stops its
   previous one (and a request that goes away stops its own); "All folders"
   leaves Trash and Junk out unless asked. JMAP keeps its own substring rule.
2. **Large mail and paging.** Text parts of large messages are read without
   decoding attachments, and a cursor continues a search past 200 hits or the
   read budget instead of ending it.
3. **Index.** A per-account SQLite FTS5 index (`rmail-search.db`) in the
   account's own Maildir. Searches grow it: mail it lacks is read whole and
   added, up to 64 MiB of mail per search, so a mailbox is indexed over its
   first searches; covered mail is then answered without reading a file.
   Terms in scripts written without spaces, or with no word in them, are
   scanned instead (the index splits text into words; the scan matches
   inside such scripts). Phrases match word for word, punctuation between
   words aside.

Constraints for the index (step 3), decided now so the steps fit:

- **No data across accounts.** One file per account, inside that account's
  Maildir, mode 0600. Only the account's own folders are indexed, never a
  shared mailbox. The index yields `(folder, UIDVALIDITY, UID)` only; every
  hit is re-read from the live mailbox, and dropped when it is gone.
- **No bloat.** Contentless FTS5 (the mail text is not stored again), a size
  cap per account, left out of backups and quota (it is a rebuildable cache),
  deleted with the mailbox.
- **Never wrong, only slower.** Mail the index does not cover (not yet built,
  past the cap, shared folders) is scanned as today. If SQLite cannot use
  the cache, rmail scans without deleting it. For an incompatible or damaged
  cache, stop every instance that uses that Maildir before rebuilding it;
  the next search recreates the absent cache from mail. No WAL: instances may
  share `/data`.

Rejected: PostgreSQL full-text search (one shared table: a `WHERE` clause
would be the only wall between accounts, and it grows every database backup),
an index in the browser (mail text left on shared computers, one copy per
device), and an external engine (another service holding a copy of all mail).
IMAP SEARCH keeps RFC substring semantics and stays on the scan.

## Project structure

```text
crates/rmail/          Server binary and library: protocols, queue, admin, webmail, DAV, ActiveSync
  src/main.rs          CLI entry point and listener wiring
  src/bin/             antispam-eval (offline classifier evaluation)
  migrations/          PostgreSQL schema migrations (sqlx)
  tests/               Integration tests and PostgreSQL contract tests
crates/rmail-import/   One-shot legacy import (`rmail-import` binary/image, the only SQLite user)
crates/rmail-config/   Environment configuration parsing and validation
crates/rmail-tls/      Certificate loading, TLS policy, live reload and certificate copy
web/                   Embedded browser UIs: mail/ (webmail), adm/ (admin), quarantine/, shared/
lab/                   PostgreSQL role init and rspamd config (used by compose.yaml), device and
                       browser test lab, optional antispam sidecars
scripts/               Update, test and benchmark scripts; Playwright tests in scripts/ui/
doc/                   Operations guide, feature reference, this file
LICENSES/              Third-party license notices
compose.yaml           Production stack, built from this checkout
compose.ghcr.yaml      Overlay: the same stack with the published GHCR images
```

## Development workflow

- Work on a branch and open a pull request; never commit directly to `main`.
- Before pushing, run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

- CI (`.github/workflows/ci.yml`) also runs `cargo deny check` (RustSec
  advisories, licences, sources; exceptions with reasons in `deny.toml`), line
  coverage with `cargo llvm-cov` and a floor (`COVERAGE_FLOOR`, raise it when
  coverage grows), the browser smoke tests below and a Trivy scan of the
  runtime image that fails on fixable HIGH/CRITICAL findings. Everything runs on
  GitHub-hosted runners (x64 and arm64).
- After CI passes on `main`, `.github/workflows/publish.yml` pushes
  `ghcr.io/arumes31/rmail` and `ghcr.io/arumes31/rmail-import` for amd64 and arm64,
  tagged `latest` and with the short commit SHA.
- Update the README and `doc/` when a change is significant (new command, setting,
  listener or migration).

### PostgreSQL contract tests

Tests in `crates/rmail/tests/*_pg.rs` are marked `#[ignore]`. They need a
fresh, disposable PostgreSQL database with the rmail roles (see
`lab/postgres-init.sh`) and these variables:

| Variable | Role |
| --- | --- |
| `RMAIL_TEST_BOOTSTRAP_URL` | `rmail_bootstrap` |
| `RMAIL_TEST_MIGRATOR_URL` | `rmail_migrator` (schema owner) |
| `RMAIL_TEST_APP_URL` | `rmail_app` |
| `RMAIL_TEST_DOVECOT_URL` | `rmail_dovecot` |

```sh
cargo test -p rmail --test admin_users_pg -- --ignored --test-threads=1
```

Scanner tests read `RMAIL_TEST_RSPAMD_HOST` and `RMAIL_TEST_CLAMAV_HOST`.
Never point these variables at a database or scanner that holds real data.

## Coding standards

- `rustfmt` formatting and `clippy -D warnings` across all targets.
- `unsafe_code = "forbid"` as a workspace lint.
- Every network input is bounded: line lengths, message sizes, header and
  MIME budgets, connection counts, and timeouts on reads, database calls and
  outbound requests.
- Secrets are never logged or echoed: database URLs, passwords and keys are
  kept out of errors and `Debug` output, and password buffers are zeroized.
- Logins are checked in constant time and failed attempts are throttled with
  one shared budget across SMTP AUTH, IMAP, ManageSieve, DAV and webmail.
  Instances sharing one database count failures and IMAP/ManageSieve
  bans in PostgreSQL too (migration 55), so the limits hold across them; a
  lifted ban is lifted everywhere.
- Service roles get only the privileges they need; migrations run under a
  separate role.
- Dependencies are locked in `Cargo.lock`; container images are pinned by
  digest.

## Testing

- **Unit tests** live next to the code in `crates/*/src`.
- **Integration tests** live in `crates/rmail/tests`,
  `crates/rmail-config/tests` and `crates/rmail-tls/tests`.
- **PostgreSQL contract tests** (`*_pg.rs`, `#[ignore]`) run against a
  disposable database, see above.
- **Device lab**: `lab/compose.device.yaml` with `scripts/device-lab.sh up|down`
  tests phones and mail clients against synthetic accounts; outbound delivery
  stays off. A throwaway CA signs the lab certificate: install `ca.pem` from
  the `rmail-device_device-tls` volume on a test device to try passkeys there.
- **Browser smoke tests** (CI): `sh scripts/test-ui.sh` starts a fresh device
  lab with `lab/compose.ui.yaml` (no published ports) and runs the Playwright tests
  in `scripts/ui/` in Chromium: admin center and webmail sign in and open their
  main views without script errors, CSP violations or failed requests.
- **Antispam lab**: `lab/compose.antispam.yaml` builds the optional Laya and
  llama.cpp sidecars on an internal network without egress, and
  `lab/compose.antispam-tls.yaml` adds an mTLS proxy. See `lab/antispam/README.md`.

```sh
docker compose --project-directory . -f lab/compose.antispam.yaml build
docker compose --project-directory . -f lab/compose.antispam.yaml up
```

- **Performance baseline**: `scripts/bench-smtp.py` sends N messages over C
  parallel SMTP connections to a lab instance and prints messages per second
  plus p50/p95 time per message (standard library only; never point it at a
  production server). Disable outbound delivery on the target first. `--to`
  must be a reserved test domain (`.test`, `.example`, `.invalid`, `localhost`,
  `example.com/net/org`) unless `--i-know-this-is-real` is given.

```sh
python3 scripts/bench-smtp.py --host 127.0.0.1 --port 25 --to alice@example.test --count 500 --concurrency 8
```

## Contributing

1. Create a branch from `main`.
2. Keep changes focused and add tests for new behaviour.
3. Run fmt, clippy and the test suite (see above).
4. Open a pull request and wait for CI to pass.
