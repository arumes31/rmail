<div align="center"><a name="readme-top"></a>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="rmail: your own mail server. One Rust process, every client." src=".github/assets/banner-light.svg" width="100%">
</picture>

**Mail, webmail, calendars, contacts and phone sync for your domains, from one Rust process.**

[Quick start](#quick-start) · [Features](#features) · [Docs](doc/operations.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md)

[![CI][ci-badge]][ci] [![Image][publish-badge]][publish] [![GHCR][ghcr-badge]][ghcr] [![Rust][rust-badge]][rust] [![License][license-badge]][license] [![Stars][stars-badge]][stars]

<img src="assets/readme/demo.gif" width="100%" alt="Webmail demo: sign in, read messages, send a message and open it, search, flag, create a calendar event, add a contact and tasks, open settings, then the inbox in dark mode">

<sub>Recorded at 1920×1080 against the device lab with synthetic data. [Full-resolution MP4](assets/readme/demo.mp4) · regenerate with `scripts/record-demo.sh`.</sub>

</div>

<details>
<summary><b>Table of contents</b></summary>

- [Features](#features)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Installation](#installation)
- [Configuration](#configuration)
- [Documentation](#documentation)
- [Development](#development)
- [Contributing](#contributing)
- [Community and support](#community-and-support)
- [Star history](#star-history)
- [License](#license)

</details>

## Features

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/features-dark.svg">
  <img alt="Mail in and out; spam and virus filtering; every client; webmail; admin center; runs unattended" src=".github/assets/features-light.svg" width="100%">
</picture>

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="assets/readme/webmail-dark.png">
        <img src="assets/readme/webmail-light.png" alt="The webmail inbox with an open message">
      </picture>
      <b>Webmail</b><br>Conversations, rich-text compose, send later, search, passkeys, English and German.
    </td>
    <td width="50%" valign="top">
      <img src="assets/readme/calendar.png" alt="The webmail calendar in month view">
      <b>Calendar, contacts and tasks</b><br>The same data your phone syncs over CalDAV, CardDAV and ActiveSync.
    </td>
  </tr>
</table>

- **Mail in and out**: MX on 25, submission on 587 and 465, SPF, DKIM, DMARC
  with reports, MTA-STS, and a durable queue with retries and bounces.
- **Spam and virus filtering**: rspamd and ClamAV, greylisting, DNSBLs, mail
  flow rules, and a quarantine that users and admins can release from.
- **Every client**: IMAP with IDLE, CONDSTORE and QRESYNC, ManageSieve,
  ActiveSync, CalDAV and CardDAV, autodiscover and autoconfig, optional JMAP.
- **Admin center**: domains, mailboxes, aliases, shared mailboxes, quotas,
  DKIM keys, a DNS check, the queue, message trace and an audit log, with
  roles, TOTP and passkeys for admins.
- **Built to run unattended**: TLS reload without restarts, ACME, verified
  incremental backups with per-message restore, health checks, alerting, and
  updates that roll back on failure.

The full list, protocol by protocol, is in [doc/features.md](doc/features.md).

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img alt="Clients connect to one rmail process, which filters mail and stores it in PostgreSQL and Maildir" src=".github/assets/how-it-works-light.svg" width="100%">
</picture>

Every protocol is served by one rmail process; each listener is switched on by
an environment variable. Incoming mail passes SPF, DKIM, DMARC, rspamd and
ClamAV, then a durable queue on disk. Accounts and settings live in
PostgreSQL, and mail stays in plain Maildir, readable without rmail.

<details>
<summary>Architecture diagram</summary>

<img src="assets/readme/architecture.svg" width="100%" alt="Clients connect to one rmail process. Incoming mail passes SMTP, SPF, DKIM and DMARC, rspamd and ClamAV and the durable queue, then Sieve and Maildir or outbound SMTP. The same process serves IMAP, ManageSieve, JMAP, CalDAV, CardDAV, ActiveSync, webmail, the admin API and autoconfig, backed by PostgreSQL, Maildir under /data, rspamd with Redis, and ClamAV.">

Details are in [doc/development.md](doc/development.md#project-architecture).
</details>

## Quick start

You need Docker with Compose v2, a host name with MX and A records (for example
`mail.example.com`) and a TLS certificate, or ACME (`ACME_*` settings).

```sh
git clone https://github.com/arumes31/rmail && cd rmail
cp rmail.compose.env.example rmail.compose.env    # fill in passwords and MAIL_HOSTNAME
COMPOSE_FILE=compose.yaml:compose.ghcr.yaml docker compose --env-file rmail.compose.env up -d
```

Prepare the data directories, secret key and certificates first, as shown
under [Installation](#installation). The web listener is published on
`127.0.0.1:8443`, so put a [reverse proxy](doc/operations.md) in front of it
for port 443. Then create the first admin and sign in at
`https://mail.example.com/adm/`.

## Installation

<details open>
<summary><b>Docker (GHCR), recommended</b></summary>

Images: `ghcr.io/arumes31/rmail` and `ghcr.io/arumes31/rmail-import`, for
`linux/amd64` and `linux/arm64`.

| Tag | Meaning |
| --- | --- |
| `latest` | The newest build from `main` that passed CI |
| `<short-sha>` | One commit, for pinning in production (`RMAIL_VERSION`) |

```sh
cp rmail.compose.env.example rmail.compose.env   # secrets, then chmod 600
mkdir -p data backups/files backups/db certs postgres
sudo chown 10001:10001 data backups/files         # = RMAIL_UID:RMAIL_GID
sudo chown 999:999 backups/db                     # pg-backup runs as uid 999
openssl rand -base64 32 > secret.key              # RMAIL_SECRET_KEY
sudo chown 10001:10001 secret.key && chmod 400 secret.key
cp /path/to/fullchain.pem /path/to/privkey.pem certs/

export COMPOSE_FILE=compose.yaml:compose.ghcr.yaml   # published images
docker compose --env-file rmail.compose.env up -d
```

`compose.yaml` starts PostgreSQL, a one-shot `migrate` job, rmail, rspamd,
Redis, ClamAV and a daily `pg_dump`, each with a health check. There is no
single `docker run` line: rmail needs PostgreSQL, rspamd and ClamAV beside it.
The web listener is published on `127.0.0.1:8443` for a reverse proxy.

Create the first admin; the password (12+ characters) is read from stdin:

```sh
docker compose --env-file rmail.compose.env run --rm -T \
  -e MIGRATION_DATABASE_URL="postgresql://rmail_migrator:<password>@postgres:5432/rmail" \
  rmail admin add admin < password.txt
```

**Update** with `scripts/update.sh "$COMPOSE_FILE" rmail.compose.env`. It
pulls the new image, migrates, and rolls back if rmail does not come up
healthy. Backups run daily; see the [operations guide](doc/operations.md).

<details>
<summary>Troubleshooting</summary>

- `permission denied` under `/data`: the directories must belong to
  `RMAIL_UID:RMAIL_GID` (10001 by default).
- Not healthy: `docker compose logs -f rmail`, then `rmail doctor` in the
  container, or the DNS check in the admin center.
- Everything else: the [troubleshooting runbook](doc/operations.md#troubleshooting).
</details>
</details>

<details>
<summary><b>Build from source</b></summary>

```sh
export COMPOSE_FILE=compose.yaml
docker compose --env-file rmail.compose.env up -d --build
```

Or build the binaries with Rust 1.100 (`rust-toolchain.toml`):
`cargo build --release --locked`.
</details>

## Configuration

Every variable is documented in
[`rmail.compose.env.example`](rmail.compose.env.example). The ones you set first:

| Variable | Default | Required | Description |
| --- | --- | --- | --- |
| `MAIL_HOSTNAME` | `mail.example.com` | yes | Public host name (MX, HELO, TLS) |
| `RMAIL_DB_PASSWORD`, `RMAIL_MIGRATOR_PASSWORD`, `RMAIL_APP_PASSWORD` | — | yes | PostgreSQL roles: owner, migrations, server |
| `RMAIL_SECRET_KEY` | `./secret.key` | yes | Key file that encrypts stored secrets |
| `RSPAMD_PASSWORD`, `REDIS_PASSWORD` | — | yes | Filter sidecar credentials |
| `WEBAUTHN_ORIGIN` | — | for passkeys | `https://mail.example.com` |
| `HTTP_TRUSTED_PROXIES` | — | behind a proxy | Proxies whose `X-Forwarded-For` is trusted |
| `MTA_STS_MODE` | `testing` | no | `testing` or `enforce` |
| `ADMIN_REQUIRE_MFA` | `true` | no | Admins must use TOTP or a passkey |
| `BACKUP_INTERVAL_HOURS` / `BACKUP_KEEP` | `24` / `7` | no | File backup schedule and retention |
| `RMAIL_HTTP_PUBLISH` | `127.0.0.1:8443` | no | Where the web listener is published |

## Documentation

- [Operations guide](doc/operations.md): production settings, reverse proxy,
  MTA-STS, backups, monitoring, updates, import, CLI and runbook
- [Feature reference](doc/features.md): every protocol and option
- [Development guide](doc/development.md): stack, architecture, coding
  standards and tests

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
node scripts/check-webmail-i18n.js
node scripts/check-adm-i18n.js
sh scripts/test-ui.sh          # Playwright browser tests in the device lab
```

CI runs these on x64 and arm64, plus `cargo deny`, a coverage floor,
PostgreSQL contract tests, ACME against Pebble, CodeQL and a Trivy scan of the
image. Rust 2024, `unsafe` forbidden, every network input bounded.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), then pick a
[good first issue](https://github.com/arumes31/rmail/labels/good%20first%20issue).

<a href="https://github.com/arumes31/rmail/graphs/contributors"><img src="https://contrib.rocks/image?repo=arumes31/rmail" alt="Contributors"></a>

## Community and support

- Questions and bugs: [issues](https://github.com/arumes31/rmail/issues/new/choose)
- Vulnerabilities: privately, as described in [SECURITY.md](SECURITY.md)
- Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## Star history

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=arumes31/rmail&type=Date&theme=dark">
  <img alt="Star history" src="https://api.star-history.com/svg?repos=arumes31/rmail&type=Date" width="600">
</picture>

## License

MIT, see [LICENSE](LICENSE). Copyright © 2026 arumes31.

Third-party notices are in `LICENSES/` and in the image under
`/usr/share/doc/rmail/licenses/`: Unicode CLDR data (Unicode License v3), the
Selawik font (SIL OFL 1.1), Lucide icons (ISC), and `THIRD-PARTY-CRATES.txt`
generated by [cargo-about](https://github.com/EmbarkStudios/cargo-about).

<p align="right"><a href="#readme-top">Back to top</a></p>

[ci]: https://github.com/arumes31/rmail/actions/workflows/ci.yml
[ci-badge]: https://img.shields.io/github/actions/workflow/status/arumes31/rmail/ci.yml?branch=main&style=flat-square&labelColor=black&logo=githubactions&logoColor=white&label=CI
[publish]: https://github.com/arumes31/rmail/actions/workflows/publish.yml
[publish-badge]: https://img.shields.io/github/actions/workflow/status/arumes31/rmail/publish.yml?branch=main&style=flat-square&labelColor=black&logo=docker&logoColor=white&label=image
[ghcr]: https://github.com/arumes31/rmail/pkgs/container/rmail
[ghcr-badge]: https://img.shields.io/badge/ghcr.io-arumes31%2Frmail-f07a45?style=flat-square&labelColor=black&logo=github
[rust]: rust-toolchain.toml
[rust-badge]: https://img.shields.io/badge/rust-1.100-f07a45?style=flat-square&labelColor=black&logo=rust
[license]: LICENSE
[license-badge]: https://img.shields.io/github/license/arumes31/rmail?style=flat-square&labelColor=black
[stars]: https://github.com/arumes31/rmail/stargazers
[stars-badge]: https://img.shields.io/github/stars/arumes31/rmail?style=flat-square&labelColor=black&logo=github
