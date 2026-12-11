<p align="center">
  <img src="assets/readme/hero.svg?v=2" width="100%" alt="rmail, a self-hosted mail server written in Rust: mail, webmail, calendars, contacts and phone sync from one process">
</p>

<p align="center">
  <a href="https://github.com/arumes31/rmail/actions/workflows/ci.yml"><img src="https://github.com/arumes31/rmail/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://github.com/arumes31/rmail/actions/workflows/publish.yml"><img src="https://github.com/arumes31/rmail/actions/workflows/publish.yml/badge.svg" alt="Image publish status"></a>
</p>

<p align="center">
  <a href="#getting-started">Getting started</a> ·
  <a href="#key-features">Features</a> ·
  <a href="#project-architecture">Architecture</a> ·
  <a href="doc/operations.md">Operations guide</a> ·
  <a href="doc/development.md">Development</a>
</p>

# rmail

rmail runs the mail for your domains in one Rust process. It receives and
sends mail over SMTP, serves IMAP to mail apps, syncs phones over ActiveSync,
CalDAV and CardDAV, and brings its own webmail and admin center. Accounts and
settings live in PostgreSQL, mail in plain Maildir on disk, and rspamd and
ClamAV filter spam and viruses. It ships as a Docker image for amd64 and arm64
and runs as an unprivileged user on a read-only root file system.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/webmail-dark.png">
  <img src="assets/readme/webmail-light.png" width="100%" alt="The rmail webmail: folder list, inbox with eight messages and an open message in the reading pane">
</picture>

<sub>The webmail with synthetic demo data from the device lab.</sub>

## Technology stack

| Area | Choice |
| --- | --- |
| Language | Rust, edition 2024, toolchain 1.100.0, MSRV 1.94, `unsafe` forbidden |
| Async and HTTP | tokio 1.53, axum 0.8, axum-server 0.9 |
| Database | PostgreSQL 18 through sqlx 0.9 |
| TLS and certificates | rustls 0.23 (ring), instant-acme 0.8 for ACME HTTP-01 and DNS-01 |
| Mail storage | Maildir on disk; a per-account SQLite FTS5 index for webmail search |
| Spam and virus | rspamd 4.2 with Redis 8, ClamAV 1.4 |
| Web UIs | plain JavaScript and CSS, embedded in the binary, no CDN |
| Container | multi-stage `Dockerfile`, `debian:bookworm-slim` runtime, UID 10001, images pinned by digest |

The full table is in [doc/development.md](doc/development.md#technology-stack).

## Project architecture

<p align="center">
  <img src="assets/readme/architecture.svg" width="100%" alt="Clients connect to one rmail process. Incoming mail passes SMTP, SPF, DKIM and DMARC, rspamd and ClamAV and the durable queue, then Sieve and Maildir or outbound SMTP. The same process serves IMAP, ManageSieve, JMAP, CalDAV, CardDAV, ActiveSync, webmail, the admin API and autoconfig, backed by PostgreSQL, Maildir under /data, rspamd with Redis, and ClamAV.">
</p>

- Each listener is switched on by an environment variable (`SMTP_BIND`,
  `IMAPS_BIND`, `HTTP_BIND`, ...); a reverse proxy sits in front of the web
  listener.
- Incoming mail passes SPF, DKIM and DMARC, mail flow rules, greylisting,
  rspamd and ClamAV, then a durable queue on disk. A worker delivers it to the
  Maildir (through Sieve) or to other servers, with retries and bounces.
- PostgreSQL holds accounts, aliases, quarantine, settings and the audit log,
  with separate roles for migrations, serving and backups.
- Mail stays in Maildir under `/data/domains/<domain>/<user>/Maildir`, so it
  is readable without rmail.

Details are in [doc/development.md](doc/development.md#project-architecture).

## Getting started

You need Docker with Compose v2, a host name with MX and A records (for example
`mail.example.com`) and a TLS certificate, or ACME (see the `ACME_*` settings).

```sh
git clone https://github.com/arumes31/rmail && cd rmail
cp rmail.compose.env.example rmail.compose.env   # fill in secrets, chmod 600
mkdir -p data backups/files backups/db certs postgres
sudo chown 10001:10001 data backups/files         # = RMAIL_UID:RMAIL_GID
sudo chown 999:999 backups/db                     # pg-backup runs as uid 999
openssl rand -base64 32 > secret.key              # RMAIL_SECRET_KEY
sudo chown 10001:10001 secret.key && chmod 400 secret.key
cp /path/to/fullchain.pem /path/to/privkey.pem certs/
```

Choose where the image comes from, once per shell, and start the stack:

```sh
export COMPOSE_FILE=compose.yaml:compose.ghcr.yaml   # published images from GitHub Container Registry
# export COMPOSE_FILE=compose.yaml                   # or build from this checkout (add --build below)
docker compose --env-file rmail.compose.env up -d
```

`compose.yaml` starts PostgreSQL, a one-shot `migrate` job, rmail, rspamd,
Redis, ClamAV and a daily `pg_dump`. Database and Redis sit on an internal
network. The web listener is published on `127.0.0.1:8443` for a reverse proxy
(`RMAIL_HTTP_PUBLISH`). Every variable is documented in
`rmail.compose.env.example`. All services drop capabilities and set
`no-new-privileges`; rmail, rspamd, Redis and pg-backup also run with a
read-only root filesystem. `compose.ghcr.yaml` only swaps the images
(`RMAIL_VERSION` picks a tag: `latest` or a commit's short SHA).

Create the first admin; the password (12+ characters) is read from stdin:

```sh
docker compose --env-file rmail.compose.env run --rm -T \
  -e MIGRATION_DATABASE_URL="postgresql://rmail_migrator:<password>@postgres:5432/rmail" \
  rmail admin add admin < password.txt
```

Then sign in at `https://mail.example.com/adm/`, add your domain and
mailboxes, and run the DNS check. Update later with
`scripts/update.sh "$COMPOSE_FILE" rmail.compose.env`: it pulls or builds the
new image, migrates, and rolls back if rmail does not come up healthy.

More in the [operations guide](doc/operations.md): production settings,
reverse proxy, MTA-STS, backups and monitoring, updates, import from an
existing server, CLI commands and a
[troubleshooting runbook](doc/operations.md#troubleshooting).

## Project structure

```text
crates/rmail/          Server binary and library: protocols, queue, admin, webmail, DAV, ActiveSync
  src/main.rs          CLI entry point and listener wiring
  migrations/          PostgreSQL schema migrations (sqlx)
  tests/               Integration tests and PostgreSQL contract tests
crates/rmail-config/   Environment configuration parsing and validation
crates/rmail-tls/      Certificate loading, TLS policy, live reload
crates/rmail-import/   One-shot import from an existing server
web/                   Embedded browser UIs: mail/ (webmail), adm/ (admin), quarantine/
lab/                   PostgreSQL role init, rspamd config, device and browser test lab
scripts/               Update, test and benchmark scripts; Playwright tests in scripts/ui/
doc/                   Operations guide, feature reference, development guide
compose.yaml           Production stack, built from this checkout
compose.ghcr.yaml      Overlay: the same stack with the published images
```

## Key features

- **Mail in and out**: MX on 25, submission on 587 and 465, SPF, DKIM,
  DMARC with reports, MTA-STS, and a durable queue with retries and bounces.
- **Spam and virus filtering**: rspamd and ClamAV, greylisting, DNSBLs, mail
  flow rules, and a quarantine that users and admins can release from.
- **Every client**: IMAP with IDLE, CONDSTORE and QRESYNC, ManageSieve,
  ActiveSync for phones, CalDAV and CardDAV, autodiscover and autoconfig, and
  JMAP if you switch it on.
- **Webmail**: conversations, rich-text compose, send later, calendar,
  contacts and tasks, passkey sign-in, English and German.
- **Admin center**: domains, mailboxes, aliases, shared mailboxes, quotas,
  DKIM keys, a DNS check, the queue, quarantine, message trace and an audit
  log, with roles, TOTP and passkeys for admins.
- **Built to run unattended**: TLS reload without restarts, ACME, incremental
  verified file backups (restore a mailbox or a message from the admin
  center), database backups, health checks, alerting, and staged updates that
  roll back on failure.

The full list, protocol by protocol, is in [doc/features.md](doc/features.md).

## Development workflow

Work on a branch and open a pull request; nothing is committed to `main`
directly. Before pushing:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

CI runs the same on x64 and arm64, plus `cargo deny` (advisories and
licences), line coverage with a floor, PostgreSQL contract tests, browser
smoke tests, CodeQL and a vulnerability scan of the image. After CI passes on
`main`, the images `ghcr.io/arumes31/rmail` and `ghcr.io/arumes31/rmail-import`
are published for amd64 and arm64, tagged `latest` and with the short commit
SHA. See [doc/development.md](doc/development.md#development-workflow).

## Coding standards

- `rustfmt` and `clippy -D warnings` on all targets; `unsafe_code = "forbid"`.
- Every network input is bounded: line lengths, message sizes, header and MIME
  budgets, connection counts and timeouts.
- Secrets are never logged or echoed; password buffers are zeroized.
- Logins are checked in constant time and failed attempts are throttled with
  one budget across SMTP AUTH, IMAP, ManageSieve, DAV and webmail.
- Database roles get only the privileges they need; migrations run under their
  own role.
- Dependencies are locked in `Cargo.lock`; container images are pinned by
  digest. JavaScript, CSS and fonts are served by rmail itself.

The full list is in [doc/development.md](doc/development.md#coding-standards).

## Testing

| Kind | Where | Run |
| --- | --- | --- |
| Unit tests | next to the code in `crates/*/src` | `cargo test --workspace --locked` |
| Integration tests | `crates/*/tests` | same command |
| PostgreSQL contract tests | `crates/rmail/tests/*_pg.rs` (`#[ignore]`) | `sh scripts/test-pg-contracts.sh` against a disposable database |
| Browser smoke tests | `scripts/ui/` (Playwright, Chromium) | `sh scripts/test-ui.sh` |
| Update and rollback | a throwaway compose stack | `sh scripts/test-update.sh` |
| Device lab | `lab/compose.device.yaml` | `sh scripts/device-lab.sh up` |

Never point the test variables at a database or scanner that holds real data.
See [doc/development.md](doc/development.md#testing).

## Contributing

1. Create a branch from `main`.
2. Keep the change focused and add a test for new behaviour; the tests next to
   the code you touch show the style.
3. Run fmt, clippy and the tests (see above), and update `doc/` when a command,
   setting, listener or migration changes.
4. Open a pull request and wait for CI to pass.

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 arumes31.

Third-party notices are in `LICENSES/` and are copied into the image under
`/usr/share/doc/rmail/licenses/`:

- Unicode data (CLDR Windows time-zone names) — Unicode License v3
- Selawik font — SIL Open Font License 1.1
- Lucide icons — ISC

The image build also writes `THIRD-PARTY-CRATES.txt` there: the licence
texts of every Rust crate linked into the binaries, generated by
[cargo-about](https://github.com/EmbarkStudios/cargo-about) from `about.toml`
and `Cargo.lock`.
