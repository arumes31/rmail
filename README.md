<p align="center">
  <img src="assets/readme/hero.svg" width="100%" alt="rmail, a self-hosted mail server written in Rust: mail, webmail, calendars, contacts and phone sync from one process">
</p>

<p align="center">
  <a href="https://github.com/arumes31/rmail/actions/workflows/ci.yml"><img src="https://github.com/arumes31/rmail/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://github.com/arumes31/rmail/actions/workflows/publish.yml"><img src="https://github.com/arumes31/rmail/actions/workflows/publish.yml/badge.svg" alt="Image publish status"></a>
</p>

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

## What you get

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
  center), database backups, health checks, and staged updates that roll back on
  failure.

The full list, protocol by protocol, is in [doc/features.md](doc/features.md).

## How it works

<p align="center">
  <img src="assets/readme/architecture.svg" width="100%" alt="Clients connect to one rmail process. Incoming mail passes SMTP, SPF, DKIM and DMARC, rspamd and ClamAV and the durable queue, then Sieve and Maildir or outbound SMTP. The same process serves IMAP, ManageSieve, JMAP, CalDAV, CardDAV, ActiveSync, webmail, the admin API and autoconfig, backed by PostgreSQL, Maildir under /data, rspamd with Redis, and ClamAV.">
</p>

- Each listener is switched on by an environment variable (`SMTP_BIND`,
  `IMAPS_BIND`, `HTTP_BIND`, ...); a reverse proxy sits in front of the web
  listener.
- PostgreSQL holds accounts, aliases, the queue, quarantine, settings and the
  audit log, with separate roles for migrations, serving and backups.
- Mail stays in Maildir under `/data/domains/<domain>/<user>/Maildir`, so it
  is readable without rmail.

Architecture details are in [doc/development.md](doc/development.md#project-architecture).

## Quick start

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

## Documentation

- [Operations guide](doc/operations.md): production settings, reverse proxy,
  MTA-STS, backups and monitoring, migrations, updates, admin accounts,
  passkeys, import from an existing server, CLI commands, and a
  [troubleshooting runbook](doc/operations.md#troubleshooting) (expired
  certificate, disk full, queue growing, blocklisting, restore and more).
- [Features](doc/features.md): everything rmail does, protocol by protocol.
- [Development](doc/development.md): architecture, technology stack, project
  layout, tests and CI.

## Contributing

Create a branch from `main`, keep changes focused, add tests for new
behaviour, run `cargo fmt`, `cargo clippy` and the tests (see
[doc/development.md](doc/development.md#development-workflow)), and open a pull
request. CI must pass.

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
