# rmail

[![CI](https://github.com/arumes31/rmail/actions/workflows/ci.yml/badge.svg)](https://github.com/arumes31/rmail/actions/workflows/ci.yml)

rmail is a self-hosted mail server written in Rust. One process serves SMTP
(MX, submission and implicit TLS), IMAP, ManageSieve, LMTP and an HTTP
front end with webmail, an admin center, CalDAV/CardDAV, ActiveSync and client
autoconfiguration. State lives in PostgreSQL, mail in Maildir on disk; rspamd
and ClamAV provide spam and virus scanning. It ships as a Docker image and runs
as an unprivileged user on a read-only root file system.

## Technology stack

| Area | Choice |
| --- | --- |
| Language | Rust, edition 2024, toolchain 1.99.1 (`rust-toolchain.toml`), MSRV 1.94 |
| Async runtime | tokio 1.53 |
| HTTP | axum 0.8, axum-server 0.8, hyper-util 0.1 |
| Database | sqlx 0.9 (PostgreSQL, rustls), PostgreSQL 18 |
| TLS | rustls 0.23 (ring), tokio-rustls 0.26, x509-parser 0.18, webpki-roots 1.0 |
| Certificates | instant-acme 0.8 (ACME HTTP-01 / DNS-01), rcgen 0.14 |
| Crypto | ring 0.17, rsa 0.9 (DKIM), sha-crypt 0.6 (SHA512-CRYPT), zeroize 1.9 |
| Import | rusqlite 0.37 (bundled SQLite, read-only source access), separate `rmail-import` image only |
| Spam / virus | rspamd 3.13 (with Redis 8), ClamAV 1.4 |
| Optional antispam sidecars | Laya classifier and llama.cpp (small instruct model) in `lab/antispam`, lab only |
| Container | multi-stage `Dockerfile`: `rust:1.99.1-bookworm` build, `debian:bookworm-slim` runtime, UID 10001 |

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
  network unless `LMTP_ALLOW_PUBLIC=true`. MX, submission, IMAP,
  ManageSieve and LMTP accept at most 16 connections per client IP. On IMAP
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

## Getting started

### Prerequisites

- Docker with Compose v2
- A host name with MX and A records (for example `mail.example.com`)
- A TLS certificate and key (or ACME, see the `ACME_*` settings)

### Build the image

```sh
docker build -t rmail:latest .
```

### Run with Compose

```sh
cp rmail.compose.env.example rmail.compose.env   # fill in secrets, chmod 600
mkdir -p data backups/files backups/db certs postgres
sudo chown 10001:10001 data backups/files         # = RMAIL_UID:RMAIL_GID
sudo chown 999:999 backups/db                     # pg-backup runs as uid 999
openssl rand -base64 32 > secret.key              # RMAIL_SECRET_KEY
sudo chown 10001:10001 secret.key && chmod 400 secret.key
cp /path/to/fullchain.pem /path/to/privkey.pem certs/
docker compose -f compose.example.yaml --env-file rmail.compose.env up -d --build
```

`compose.example.yaml` starts PostgreSQL, a one-shot `migrate` job, rmail,
rspamd, Redis, ClamAV and a daily `pg_dump`. Database and Redis sit on an
internal network. The web listener is published on `127.0.0.1:8443` for a
reverse proxy (`RMAIL_HTTP_PUBLISH`). Every variable the compose file uses is
documented in `rmail.compose.env.example`. All services drop capabilities and
set `no-new-privileges`; rmail, rspamd, Redis and pg-backup also run with a
read-only root filesystem. rspamd and ClamAV stay on the `front` network
because they need DNS and signature downloads.

### Production settings

- **`OUTBOUND_DNS_SERVER`** (required): resolver for outbound MX lookups,
  FCrDNS, MTA-STS and DNS health. Without it the outbound queue does not start.
  Prefer a local DNSSEC-validating resolver (for example unbound). Use the
  same recursive resolver for rspamd (compose `dns:`): Spamhaus refuses
  lookups that arrive through public or ISP forwarders (answer
  `127.255.255.254`), and then its blocklists silently score nothing. Images
  built before the October 2026 root key rollover need the current trust
  anchors (DS 20326 and 38696 from data.iana.org/root-anchors) in `root.key`.
- **`MX_DNSBL_ZONES`** (optional): IP blocklists checked when a sender
  connects, for example `zen.spamhaus.org`; a listed sender is rejected. The
  shipped rspamd config leaves IP lists to rmail, so without this setting no
  IP blocklist is checked at all.
- **`HTTP_TRUSTED_PROXIES`** (required in the compose example): the reverse
  proxy's address as rmail sees it. Without it every web client shares the
  proxy's IP, so one attacker's failed logins lock everybody out of webmail,
  admin and DAV. rmail logs a warning the first time a private address sends
  `X-Forwarded-For` without being trusted. With the proxy on the host, use the
  gateway of the compose network (`docker network inspect rmail_front`).
  Without a proxy in front, set `HTTP_TRUSTED_PROXIES=127.0.0.1`.
  The mail ports (25, 465, 587, 143, 993, 110, 995, 4190) have no PROXY
  protocol: publish them so rmail sees the real client address (Docker's
  normal port publishing does; a TCP stream proxy, NAT in front, or rootless
  / Desktop networking does not). Otherwise every client shares one address,
  and ten failed logins from one device lock everyone out for 15 minutes.
- **`LIMIT_NOTICE_ADMIN`** (required in the compose example): the admin
  address that gets sending-limit notices, or `off` for none.
- **`RMAIL_SECRET_KEY_FILE`** (required): the compose example mounts
  `./secret.key` as a secret. rmail refuses to start without it (unless
  `RMAIL_ALLOW_PLAINTEXT_SECRETS=true`, for labs and tests only) and when the
  file is accessible by group or others. The key is in no backup; keep a copy off the host together with
  `rmail.compose.env`, or the sealed values in every database dump are lost.
- **Step-up for destructive admin actions**: deleting anything, emptying a
  mailbox, wiping a mobile device or flushing Redis needs the admin's password
  (and TOTP code) proven in the last 5 minutes (`POST
  /api/v1/admin/session/reauth`, also open to domain admins); the admin
  center asks for it and retries. API tokens are not asked. App passwords: at most 20 created per mailbox per
  hour (webmail, device setup and admin center together).
- **`ADMIN_REQUIRE_MFA`** (default `true`): an admin who signs in with a
  password and has no TOTP gets a session that can only turn on TOTP or add a
  passkey; after that they sign in again (with the code, or the passkey). Admins
  with TOTP and passkey sign-ins are unchanged. Unset, the admin center
  (permissions > security) can switch it off and on; `true` keeps it on
  whatever the setting says; `false` makes it off unless the setting turns it
  on. Only an admin whose own account has TOTP or a passkey can turn it on.
- **Admin IP allowlist** (permissions > security): addresses or CIDR networks
  that may use the admin API and sign-in at all (empty: every address). A
  list without your own address is refused. If you get locked out anyway (your
  address changed), start rmail with **`ADMIN_IP_ALLOWLIST=off`**, fix the
  list, and remove the variable again. The same page sets the failed sign-in
  lockout (attempts, window, block time) and lists security alerts; every
  admin change is in the audit log (permissions > audit log). Instances
  sharing the database re-read these settings every 30 s (and on reload >
  settings). Each admin account holds at most 10 sessions (a new sign-in
  ends its oldest), each mailbox at most 20 webmail sessions.
- **App passwords** (mailbox > App passwords): up to five extra passwords per
  mailbox for IMAP, ManageSieve, SMTP submission, CalDAV/CardDAV and
  ActiveSync, shown once and revocable one by one. They never sign in to the
  webmail or the admin center. Users manage their own in the webmail settings
  (creating one asks for the account password; logged in the audit log as
  `user:<address>`). API tokens can be read-only (GET requests only)
  and show when they were last used.
- **rspamd is required for inbound authentication.** rmail itself does not
  check SPF, DKIM or DMARC on inbound mail; without `RSPAMD_HOST` (startup
  warning) spoofed sender domains, including your own, are accepted and DMARC
  `p=reject` is not enforced. `lab/rspamd/local.d/ratelimit.conf` caps each
  authenticated user at 100 recipients per hour: rspamd adds one per envelope
  recipient (rmail passes up to 100 per message), so a single message to 100
  people uses the whole hour; over it submission answers 451. Redis needs
  `REDIS_PASSWORD` (hex, `openssl rand -hex 24`: it goes into a quoted string
  in rspamd's config) and uses `noeviction`, so Bayes data is never dropped
  silently: watch its memory.
- **`JMAP_ENABLED`** (default `false`): `true` serves the minimal JMAP
  endpoint (see Key features) on the web port, under the same per-IP rate
  limit as the webmail API. The Session's URLs use `WEBAUTHN_ORIGIN`
  (default `https://<MAIL_HOSTNAME>`); the reverse proxy must pass
  `/.well-known/jmap` and `/jmap/` to rmail, allow 35 MiB request bodies on
  `/jmap/upload/` and not buffer `/jmap/eventsource/` (rmail sends
  `X-Accel-Buffering: no`).
- **`JMAP_PUSH_CONTACT`** (default `mailto:` + the postmaster address:
  `POSTMASTER_ADDRESS`, `OUTBOUND_POSTMASTER`, else
  `postmaster@<MAIL_HOSTNAME>`): the VAPID `sub` contact on JMAP push
  POSTs, a `mailto:` address or an `https:` URL. An invalid
  `JMAP_PUSH_CONTACT` stops startup; an unusable postmaster address falls
  back to `postmaster@` the `WEBAUTHN_ORIGIN` host.
- **ClamAV** reports files over its scan limits and password-protected
  archives; rmail rejects those with 554. Encrypted PDFs still pass.
- **`LMTP_BIND`** must be a loopback or private address; set
  `LMTP_ALLOW_PUBLIC=true` to bind anything else (LMTP has no authentication).
  `LMTP_ALLOW=<CIDR list>` (e.g. `172.18.0.0/16, 127.0.0.1`) refuses every
  other peer with `554` at connect; unset, any peer that reaches the port is
  served.
- **Quota at RCPT**: the MX refuses a recipient for a full mailbox only when
  every target of that address (all alias and forward targets) is a local
  mailbox at or over its quota; otherwise it accepts and delivery decides.
- **Message trace** keeps sender, recipients and status for 30 days. The
  compose example sets `MESSAGE_TRACE_SUBJECTS=false` (the binary's default is
  `true`). Login audit lines with user names and IPs go to the container log,
  which is rotated (5 x 20 MB per service).

### Reverse proxy, MTA-STS and TLS-RPT

- Let the proxy accept large bodies and stream them: ActiveSync sends up to
  60 MiB, webmail attachments up to 52 MiB (only on send and draft; other
  webmail routes take 1 MiB). rmail gives such a body 120 s plus its declared
  size at 64 KiB/s to arrive, then drops the request. With nginx: `client_max_body_size 64m;` and, for
  `/Microsoft-Server-ActiveSync` and `/dav/`, `proxy_request_buffering off;`.
  Nginx Proxy Manager defaults to 1 MiB: add both to the host's custom config.
- Always pass `X-Forwarded-For` (`proxy_set_header X-Forwarded-For
  $remote_addr;`) and list the proxy in `HTTP_TRUSTED_PROXIES`.
- MTA-STS for your domains: publish `_mta-sts.example.com. TXT "v=STSv1;
  id=20261120"` and serve `https://mta-sts.example.com/.well-known/mta-sts.txt`
  from the proxy (a static file, valid certificate for `mta-sts.<domain>`):

  ```text
  version: STSv1
  mode: testing
  mx: mail.example.com
  max_age: 604800
  ```

  Switch to `mode: enforce` once TLS-RPT reports are clean, and change the
  `id` whenever the file changes.
- TLS-RPT: `_smtp._tls.example.com. TXT "v=TLSRPTv1;
  rua=mailto:tlsrpt@example.com"`.

### Backups and monitoring

- **Database**: `pg-backup` (uid 999, so `backups/db` must be owned by
  `999:999`) dumps daily and prunes dumps older than 14 days
  only after a successful dump, so failing dumps never delete good ones. Each
  good dump touches `backups/db/.last-ok`; the container turns unhealthy when it
  is older than 26 hours. Alert on that (or on the file's age from the host).
- **Files**: with `BACKUP_INTERVAL_HOURS` (compose default 24) rmail backs up
  mail, DKIM keys, DAV, Sieve, TLS files and quarantine into
  `backups/files/rmail-<time>` whenever the newest backup is that old, keeping
  `BACKUP_KEEP` (default 7). Every backup is a full copy (up to 1,000,000
  files and 500 GiB), so size the disk for `BACKUP_KEEP` copies of the mail
  store or lower `BACKUP_KEEP`. Each good run touches `backups/files/.last-ok`;
  the rmail healthcheck fails when it is older than the interval plus 2 hours.
  Files are created under umask 077, so only uid 10001 (`RMAIL_UID`) and root
  can read them. These are not encrypted and the directory is
  writable by rmail, so a compromised host reaches them: copy `backups/` off
  the host with separate credentials (for example `restic` or `age` +
  `rclone` from cron), together with `secret.key` and `rmail.compose.env`.
  Restore-test them regularly (`rmail backup restore`).
- **Health**: the rmail container's healthcheck runs `rmail healthcheck` and
  `rmail healthcheck disk`, which fails below `MIN_FREE_BYTES` free on `/data`
  (compose default 2 GiB) or below 1% free inodes.
- **Push alerts**: set `HEARTBEAT_URL` to an external dead-man's switch (for
  example a healthchecks.io check); rmail pings it every `HEARTBEAT_INTERVAL`
  seconds (default 60) and the service alerts when the pings stop.
- **Pull alerts**: with `MONITORING_ENABLED=true` and `MONITORING_TOKEN`, poll
  `/api/v1/monitoring/health` and `/api/v1/monitoring/metrics`; the admin API
  `GET /api/v1/admin/status/thresholds` reports breaches of the queue
  thresholds (defaults: 1000 active, oldest 24 h, 100 failed, 500 deferred,
  0 skipped, 1000 SMTP rejections today). Also watch certificate expiry and
  RBL listings (`rmail healthcheck dnsbl`).
- **Alerting** (admin center, Reporting > alerting; off by default): every
  minute rmail checks the queue backlog (messages, oldest age), free space on
  the data volume, certificate expiry and whether rspamd and ClamAV answer.
  It notifies once when a condition starts and once when it clears, with a
  cooldown against flapping, by mail (through the queue, null sender) and/or
  an `https://` webhook (JSON POST to a public address only, 10 s timeout, no
  redirects; the URL is sealed with `RMAIL_SECRET_KEY_FILE` when set). The
  classifier/LLM sidecar has no health probe and is not checked.
- **Traffic reports** (Reporting > mail traffic) read the message trace:
  messages in/out per hour (24 h) and per day (30 days), daily reject /
  quarantine / virus shares of inbound attempts, and the top senders,
  recipients, client IPs and domains for 24 h or 7 days (full admins and
  viewers only; junk deliveries are not in the trace).

### Run migrations

Migrations run automatically through the `migrate` service before rmail
starts. To run them by hand:

```sh
docker compose -f compose.example.yaml --env-file rmail.compose.env run --rm migrate
```

`rmail migrate` needs `MIGRATION_DATABASE_URL` (the migrator role) and never
falls back to `DATABASE_URL`. SQL files live in `crates/rmail/migrations/`.

### Updating

`scripts/update.sh [compose-file] [env-file]` (paths relative to the repo
root) updates in stages: it tags the image of the running rmail as
`<image>:previous` (`rmail:previous` with `compose.example.yaml`), builds the new image, stops rmail, dumps the `rmail` schema,
runs the migrations, starts rmail and waits up to 5 minutes until it is healthy
(an `unhealthy` status counts only after `UPDATE_HEALTH_GRACE` seconds, default
120, so a slow first start after a migration is not rolled back). Sending servers
retry while rmail is stopped, so no mail is lost. Run it under `tmux` or
`screen` so a dropped SSH session does not kill it halfway.

Any failure or interruption after the stop rolls back automatically: the
previous image is re-tagged, the `rmail` schema is dropped and restored from the
dump (`pg_restore --exit-on-error`), and rmail is started again. If the
migrations failed before committing anything only the image re-tag matters; the
restore is then a no-op copy. Migrations are forward-only.

The dump goes to `$RMAIL_BACKUPS/db/pre-update-<time>.dump` (read from the env
file, relative to the compose file). With `BACKUP_AGE_RECIPIENT` set it is
encrypted with `age` on the host after a successful update (the script refuses
to start without `age`); after a rollback the plaintext dump stays for manual
use. Pre-update dumps are not pruned: delete them once the new version runs
well.

Upgrade note (calendar answers, 2026-11): a mail answer (iTIP REPLY) now updates
the organiser's event only when our own `Authentication-Results` say
`dmarc=pass`, or when it came through submission from a hosted address
(no results of ours on it). Without rspamd there is no DMARC verdict, so
external answers arriving over the MX or LMTP stay mail and are no longer
applied to calendars. On installs without rspamd, MX mail queued or held
before the 2026-11-18 stamping change carries no stamp of ours and counts as
submitted when delivered; let the queue drain before upgrading if that
matters. `import-legacy` stamps imported quarantine and needs `MAIL_HOSTNAME`
(set in `compose.example.yaml`).

Upgrade note (hardening, 2026-11): the compose example now requires
`OUTBOUND_DNS_SERVER`, `HTTP_TRUSTED_PROXIES`, `REDIS_PASSWORD` and the
`secret.key` file (see "Production settings"). rmail refuses a key file that
group or others can access (`chmod 400`), an `ADMIN_API_TOKEN` shorter than 32
characters, and a public `LMTP_BIND` without `LMTP_ALLOW_PUBLIC=true`. Admins
without TOTP get an enrolment-only session until they add TOTP or a passkey
(`ADMIN_REQUIRE_MFA=false` turns that off).

Upgrade note (ops, 2026-11): the compose example now requires
`LIMIT_NOTICE_ADMIN` (an address, or `off`). `pg-backup` runs as uid 999
instead of root: run `sudo chown -R 999:999 backups/db` before updating, or
dumps fail (its healthcheck turns unhealthy). Redis has a healthcheck and
rspamd waits for it.

`scripts/test-update.sh` exercises both paths against a real PostgreSQL in a
throwaway compose project (needs Docker; removes everything afterwards): a
successful update, and a broken image whose migration changes the schema and
whose rmail never gets healthy, which must be rolled back with the schema and
data restored from the dump.

### Create the first admin

Admin accounts are separate from mailboxes. The password (12+ characters) is
read from stdin, and the command connects as the schema owner:

```sh
docker compose -f compose.example.yaml --env-file rmail.compose.env run --rm -T \
  -e MIGRATION_DATABASE_URL="postgresql://rmail_migrator:<password>@postgres:5432/rmail" \
  rmail admin add admin < password.txt
```

Then sign in at `https://mail.example.com/adm/`. Other subcommands:
`passwd`, `role <username> admin|viewer`,
`role <username> domain <domain>[,<domain>...]`, `disable`, `enable`, `delete`,
`totp-reset` and `list`. A **viewer** can open every admin page but change
nothing. A **domain admin** manages only the mailboxes, aliases, mailbox quotas,
quarantine and message trace of its domains; every other admin route (settings,
admins, API tokens, DKIM, queue, new domains, ...) refuses it. The admin center
can set roles too; changing a role or domain list ends that account's open
sessions, and an account that is no longer a full admin loses the use of its
API tokens (legacy tokens without an owner, created before tokens had owners,
are not tied to any role; delete them under API tokens if unused).

The **queue** page filters by sender, recipient, domain, state and age, retries
or deletes checked messages in bulk, groups deferrals by recipient domain and
reason, and shows each message's delivery attempts (time, answering MX, SMTP
reply, next retry) from the message trace. The **quarantine** page filters by
sender, recipient, reason, score and date, releases or deletes checked
messages (full admins can also release and add the senders to the admin-wide
allow list), and shows why a message was held (spam score, classifier verdict,
SPF/DKIM/DMARC) with a text-only preview, its headers and attachment names.
Bulk actions take up to 100 ids per request and are recorded in the admin
audit log.

### Passkeys

Admins (account menu -> Passkeys, viewers included) and mailbox users (webmail
settings) can register passkeys, confirmed with the current password (plus the
authenticator code when an admin has two-factor sign-in on), and then use
"Sign in with a passkey" on the sign-in page, without user name, password or
authenticator code. The relying party id is
`MAIL_HOSTNAME`; set `WEBAUTHN_ORIGIN` when browsers reach the web UI under
another origin, e.g. `https://mail.example.com:8443` behind a proxy (default
`https://<MAIL_HOSTNAME>`; it must be that host or a subdomain, otherwise
passkeys stay off). A disabled account or mailbox cannot sign in with a
passkey; a password change (by the user or by an admin) deletes the
account's passkeys, and so does deleting the account or mailbox.

### Outbound scanning, limit notices and invitations

Mail from authenticated users (submission on 587/465, webmail, ActiveSync) is
scanned with the inbound rspamd and ClamAV settings before it is queued.
rspamd gets the sender as `User`, so its outbound rules apply. A virus is
refused with `554 5.7.1`, an rspamd `reject` with `550 5.7.1`; `add header` and
`rewrite subject` are sent unchanged and noted in the message trace. When a
sending limit refuses a message, the recipients the limit rule's notify flags
name get a notice saying when the limit resets: the mailbox (`notify box`),
the admin address below (`notify admin`) and `postmaster@<domain>` (`notify
domain admin`). The mailbox gets one per limit and day; the admin copies come
once per domain (relay limits: per route), limit and day. An admin block
without a limit rule notifies the admin only.

| Variable | Default | Meaning |
|---|---|---|
| `OUTBOUND_SCAN` | `on` when rspamd or ClamAV is configured | `off` sends outbound mail unscanned |
| `OUTBOUND_SCAN_FAIL` | `defer` | Scanner down: `defer` answers `451 4.3.0` (the client retries), `accept` sends unscanned |
| `SMTP_MAX_INFLIGHT_DATA_MB` | `250` | Process-wide budget (50–16384) for message bodies being received; one unauthenticated client IP may hold 2 × the maximum message size, one message's worth stays reserved for authenticated and LMTP sessions, and the DATA phase has a 10-minute deadline |
| `POSTMASTER_ADDRESS` | `OUTBOUND_POSTMASTER`, then `postmaster@<MAIL_HOSTNAME>` | Where `postmaster@` and `abuse@` of every hosted domain go when not provisioned; startup warns if that address is refused |
| `IMAP_SEARCH_MAX_BYTES` | `1073741824` (1 GiB) | Bytes one IMAP SEARCH may read; over it the command answers `NO [LIMIT]` |
| `RSPAMD_TIMEOUT_SECS` / `CLAMAV_TIMEOUT_SECS` | `30` | Scanner request timeout (1–300 s); a timeout answers `451` |
| `SMTP_MAX_CONNECTIONS` / `SMTP_MAX_CONNECTIONS_PER_IP` | `128` / `16` | Concurrent SMTP sessions per listener, total and per client IP |
| `DKIM_REQUIRED` | `false` | `true` defers mail (`451 4.7.5`) when signing fails instead of sending it unsigned |
| `OUTBOUND_BIND_V4` / `OUTBOUND_BIND_V6` | unset | Source address for outbound SMTP (must have a matching PTR and SPF) |
| `OUTBOUND_IPV6` | `on` | `off` never delivers over IPv6 |
| `QUEUE_EXPIRY_SECS` / `QUEUE_MAX_RETRY_SECS` | `432000` / `14400` | Outbound queue lifetime and longest retry gap; a "delayed" DSN goes out once after 4 h |
| `ANTISPAM_SUSPECT_THRESHOLD` / `ANTISPAM_SPAM_THRESHOLD` / `ANTISPAM_PHISHING_THRESHOLD` | `0.35` / `0.65` / `0.90` | Local classifier cut-offs; calibrate on your own labelled mail (`antispam-eval`) before relying on them |
| `ANTISPAM_MODE` | `enforce` | `observe` still runs the local classifier (and LLM) on every MX message but only stamps `X-Rmail-Antispam: <label>`, `X-Rmail-Antispam-Mode: observe` and `X-Rmail-Antispam-Score` (numbers only) and logs one `antispam observe:` line per scan; it never adds `X-Spam`, files in Junk, quarantines or holds mail, even when the sidecar is down |
| `LIMIT_NOTICE_ADMIN` | `OUTBOUND_POSTMASTER`, if set | Admin copy of limit notices; `off` sends none |
| `ITIP_CLIENT_AGENTS` | `Thunderbird,Evolution,eM Client` | CalDAV clients (User-Agent substrings, case-insensitive) that mail meeting invitations themselves; the server sends none for their changes. `none` makes the server schedule for every client |

New installs get default sending limits (migration 0047): 500 recipients a
day per mailbox and 2000 per domain; past that, mail is refused for the rest
of the day and the admin is notified. Tune the `*` rows (or add per-mailbox /
per-domain rows) in `rmail.smtp_submission_box_limits` and
`rmail.smtp_submission_domain_limits`. They also get a default inbound rule
(migration 0048) that quarantines executable, script, disk-image and macro
Office attachments and files HTML attachments to Junk; edit it in the admin
center's mail flow rules. These rules, the URL block list and the local
classifier check inbound mail; mail between local mailboxes is scanned by
ClamAV and rspamd only. Spam training (Junk moves over IMAP, webmail and
ActiveSync, and quarantine releases) feeds one shared Bayes database, so any
user's moves train it for everyone; the rspamd Redis data is not part of the
backups (losing it means retraining).

### Import from an existing server

Two commands import from a **copy** of an existing mail server data directory
(users.db SQLite + Maildir layout). The source is opened read-only, and both
commands can be re-run safely. They live in the separate one-shot
`rmail-import` image (Dockerfile target `import`); the server image contains
no SQLite. In `compose.example.yaml` the `import` service has the `tools`
profile, so `up` never starts it:

```sh
# Domains, mailboxes (existing SHA512-CRYPT hashes), forwards, account flags.
# Uses DATABASE_URL and MIGRATION_DATABASE_URL (set by the compose service).
docker compose -f compose.example.yaml --env-file rmail.compose.env \
  --profile tools run --rm import import-legacy-users /data/users.db

# Calendars, address books, sharing, contacts, active Sieve scripts, quarantine,
# and (with DATABASE_URL, set by the compose service) webmail settings.
docker compose -f compose.example.yaml --env-file rmail.compose.env \
  --profile tools run --rm import import-legacy /data /data/dav /data/sieve /data/quarantine
```

Imported password hashes keep their cost (often SHA512-CRYPT with the default
5000 rounds; rmail creates new ones with 100000). They are strengthened only
when the password is changed: rmail does not rehash at login, because a hash
change deletes the account's passkeys. Ask users to change their password.

Webmail settings from the legacy webmail database: the default identity's
name and signature (HTML signatures become plain text) and canned responses
(the `responses` table or the older `compose_responses` preference) fill only
empty rmail settings and add responses by name, so a re-run adds nothing
twice. Not imported, as rmail has no equivalent: further identities (rmail
offers the mailbox address and the aliases that deliver to it), Reply-To,
Bcc, organization and other preferences; the command prints what it left
out. The import refuses an SQLite copy whose `-wal` file still holds changes
(copy while the legacy server is stopped, or checkpoint the copy first).

Calendar and contact items are checked against rmail's collection limits
(4 MiB per item, 20,000 items and 128 MiB per collection; rmail refuses to
list a collection over them rather than show part of it). Items over the
limits are not imported: the command prints a warning for each, reports
`over size limits not imported N` in its summary and exits with a non-zero
status, although everything else was imported. Such items remain in the
legacy copy. Item file names outside rmail's safe characters are renamed
(`-` instead of the other characters; the UID inside the item stays), and
collections with renamed or left-out items lose their legacy sync token, so
clients resync them once.

Mail itself is used in place (same Maildir layout, UIDs from
`dovecot-uidlist`). Set `RMAIL_UID`/`RMAIL_GID` to the owner of the imported
mailbox directory.

A Poste.io data copy needs three fixes before rmail starts on it (all in the
copy, as root; the import does not change them). Delete the symlinks only
**after** `import-legacy`: it finds each mailbox's active Sieve script through
them, and without them it imports none.

- `queue/` is Poste.io's spool, owned by another uid. Check that it holds no
  files, then delete it; rmail creates its own queue there.
- Each mailbox has a `.dovecot.sieve` symlink. rmail uses the imported Sieve
  store instead, and the file backup refuses symlinks, so delete them once
  the import has run:
  `find data -type l -name .dovecot.sieve -delete`.
- `quarantine/` and `roundcube/` belong to other uids; `chown -R` them to
  `RMAIL_UID:RMAIL_GID`, or the file backup cannot read them.

Calendar and contact clients do not need a full resync after the import:

- Each imported item keeps its ETag from the legacy DAV database until it is
  changed in rmail (stored per collection in `.legacy.json`).
- Each collection keeps its legacy sync token: a client that syncs with the
  token it last got sees no changes, an older token gets the logged changes
  (up to 10,000 per collection). Once a collection changes in rmail, a client
  still holding a legacy token is asked to re-list it, which only downloads
  items whose ETag differs.
- Old client URLs under `/dav.php/` (`calendars/`, `addressbooks/`,
  `principals/`) redirect to the same path under `/dav/` (301 for GET/HEAD,
  308 for other methods).
- A calendar shared with someone keeps working at the sharee's old URL
  (`/dav.php/calendars/<sharee>/<share-name>/`): once the client sends the
  sharee's credentials it is redirected to the owner's collection, with the
  same ETags and sync token (mapping in the sharee's
  `calendars/.legacy-shares.json`).
- Import from the final snapshot. If items could not be imported or changed
  on the old server since an earlier import, the collection's legacy token is
  refused and clients re-list it once.

Phones using ActiveSync must sync again from scratch: the previous server kept
device partnerships and sync keys as PHP-serialized state that maps its own
folder and item IDs, which rmail's IDs do not match, so it is not imported.
Most phones start over by themselves after rmail rejects the old sync key; if
one keeps showing a sync error, remove the account on the phone and add it
again once.

### Other commands

| Command | Purpose |
| --- | --- |
| `rmail serve` | Run all configured listeners |
| `rmail check-config` | Validate the configuration without network or file access |
| `rmail healthcheck [target]` | Health check; targets include `http`, `database`, `smtp`, `imap`, `rspamd`, `clamav`, `redis`, `disk`, `quota` |
| `rmail quota ...` | Show and set user and domain quotas |
| `rmail backup create\|restore ...` | File backup and restore of the data directory |
| `rmail --version` | Print the version |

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
lab/                   PostgreSQL role init, rspamd config, nginx lab proxy, antispam sidecars
scripts/               Docker lab test runners (PowerShell) and helper scripts
LICENSES/              Third-party license notices
dependency/            Dependency inventory and CVE audit
```

## Key features

- **SMTP**: inbound MX on 25, authenticated submission on 587 (STARTTLS) and
  465 (implicit TLS), AUTH PLAIN/LOGIN, 50 MiB message limit, sending limits
  with notice mails, rspamd/ClamAV scanning of outbound mail, relay ACLs,
  connection checks (early talker, HELO, FCrDNS, karma) and DNSBL lookups.
- **Sender authentication and policy**: SPF, DKIM signing and verification,
  DMARC with aggregate reports, SRS for forwarded mail, MTA-STS, greylisting,
  sender allow/block lists and mail flow rules.
- **Spam and virus**: rspamd scoring with learning from Junk moves, ClamAV
  scanning, an optional local classifier with LLM review, quarantine with user
  and admin release. When rspamd or ClamAV give no verdict the message is
  deferred with `451`. When the classifier gives none, the message is accepted
  and held; the scan is retried every 5 minutes for up to 24 hours, then the
  message goes to Junk marked `X-Rmail-Antispam: unscanned`. A message the
  classifier can never scan (it exceeds the snapshot limits) goes to Junk
  marked `unscanned` right away. The classifier judges the HTML part when
  there is one (what mail clients show), and it sees rmail's own
  SPF/DKIM/DMARC results.
- **Delivery**: durable PostgreSQL-backed queue, outbound MX planning, DSN
  bounces, aliases, forwards, catch-all and redirect-only addresses, Sieve
  filters.
- **Mail access**: IMAP over Maildir, ManageSieve, LMTP, per-user and
  per-domain quotas. ManageSieve keeps inactive scripts too (under
  `SIEVE_STORE_DIR/managesieve/`); only the active one runs at delivery. A
  stored script that no longer validates is skipped with a log line (that
  mailbox gets plain delivery) instead of stopping the server.
  IMAP extensions: CONDSTORE/QRESYNC (mod-sequences in `rmail-modseq` per
  folder, assigned when a listing sees a flag change or expunge by any
  writer: IMAP, webmail, ActiveSync, delivery, Sieve, admin tools),
  SORT, THREAD=ORDEREDSUBJECT/REFERENCES, QUOTA (the operator's user and
  domain quotas, read-only; a COPY into Trash may go up to a tenth over
  them, so a full mailbox can still delete), METADATA (mailbox and server annotations,
  stored in the folder), ACL read side (MYRIGHTS/GETACL/LISTRIGHTS),
  LIST-EXTENDED, LIST-STATUS, STATUS=SIZE, LITERAL+, plus MOVE, IDLE,
  UIDPLUS, NAMESPACE, ID, ENABLE, SPECIAL-USE and CHILDREN. Mailboxes an
  admin shared with a user appear read-only under `#shared.<address>` (dots
  in the address shown as `_`).
  IMAP4rev2 (RFC 9051) next to IMAP4rev1: after `ENABLE IMAP4rev2` SEARCH
  answers ESEARCH, SELECT adds the mailbox's LIST reply and `[CLOSED]`, and
  RECENT is no longer sent. Also UNSELECT, ESEARCH and SEARCHRES
  (`RETURN (MIN MAX ALL COUNT SAVE)`, `$`), BINARY (decoded `BINARY[part]`,
  `BINARY.SIZE`, and `APPEND ... ~{n}` of messages whose binary body parts
  contain NUL bytes: stored byte for byte, returned as a literal8 by
  `BINARY[]`/`BINARY[part]`, while BODY/RFC822/BODYSTRUCTURE send
  those parts base64-encoded, with RFC822.SIZE matching; a NUL in a header
  is refused with `[UNKNOWN-CTE]`, and a plain `{n}` literal with NUL is
  BAD), SASL-IR,
  UTF8=ACCEPT (UTF-8 mailbox names and `APPEND ... UTF8 (~{n})`; names stay
  modified UTF-7 on disk, as Dovecot keeps them, so older clients see the
  same folders; a stored name that is not canonical modified UTF-7, such as
  `R&D` from the webmail, is shown as stored and opens when no canonical
  `R&-D` exists; with both present, both are listed as `R&D` and UTF-8
  clients open the canonical one; new folders are always created
  canonically),
  COMPRESS=DEFLATE (after sign-in) and NOTIFY. NOTIFY checks the watched
  mailboxes every 20 s (as IDLE does) and sends STATUS for new, expunged and
  re-flagged mail in other mailboxes, EXISTS/EXPUNGE/FETCH for the selected
  one, LIST for created, deleted and (un)subscribed mailboxes (a rename by
  another session as one LIST with OLDNAME, recognised by the folder keeping
  its UIDVALIDITY; children moved along get no event) and METADATA for
  changed annotations. INBOXES means the folders delivery files into: INBOX,
  Junk and the `fileinto` folders of the user's active Sieve script (read on
  every check, so script changes apply at once); for a login without an
  address to find the script by it is PERSONAL, as RFC 5465 6.3 requires.
  AnnotationChange reports another session's per-message annotation changes
  (below): `* n FETCH (UID u ANNOTATION (entry ...))` with the entry names
  only for the selected mailbox, STATUS for others. After `ENABLE IMAP4rev2`
  RENAME also answers the new
  name's LIST with OLDNAME. CONTEXT=SEARCH (RFC 5267): `SEARCH RETURN
  (UPDATE)` keeps up to 8 results per selection current with ESEARCH
  ADDTO/REMOVEFROM (REMOVEFROM before the EXPUNGE, ADDTO after the EXISTS;
  only new and re-flagged messages are re-tested), CANCELUPDATE, `PARTIAL
  m:n` and the CONTEXT hint. ESORT: `SORT RETURN (MIN MAX ALL COUNT SAVE
  PARTIAL m:n)` answers ESEARCH in sort order (MIN/MAX are the first and
  last sorted message). CONTEXT=SORT: `SORT RETURN (UPDATE)` keeps a sorted
  result (up to 50,000 messages) current with ADDTO/REMOVEFROM pairs of
  position and message, a message whose sort place changes (an ANNOTATION
  key) as a REMOVEFROM and an ADDTO.
  ANNOTATE-EXPERIMENT-1 (RFC 5257) per-message annotations, kept in
  PostgreSQL (`rmail.imap_annotations`, keyed by mailbox UIDVALIDITY and
  UID): `STORE ... ANNOTATION (entry (value.priv|value.shared v))` (silent,
  NIL removes, all or nothing), `FETCH ... ANNOTATION (entries attribs)`
  with `*`/`%` wildcards and `value`/`size`, `SEARCH ANNOTATION entry
  value|value.priv|value.shared text` (case-insensitive substring), `SORT
  (ANNOTATION entry value.priv|value.shared)`, `APPEND ... ANNOTATION
  (...)`, `SELECT ... (ANNOTATE)` for unsolicited change reports and the
  `[ANNOTATIONS 65536]` code (READ-ONLY for EXAMINE and shared mailboxes).
  Values are at most 64 KiB (`[ANNOTATE TOOBIG]`), 64 per message and
  16 MiB or 100,000 values per mailbox owner in all (`[ANNOTATE TOOMANY]`);
  `.priv` values belong to the signed-in user, so a
  shared mailbox shows its owner's `.shared` values and the reader's own
  `.priv` ones, never the owner's. COPY and MOVE carry them (a MOVE keeps
  every reader's values; COPY out of a shared mailbox too), and expunges,
  RENAME and DELETE follow the folder, whether through IMAP, webmail, JMAP
  or ActiveSync; values of mail cleanup removed are dropped when an
  IMAP session next lists the folder. An annotation write gives the message
  a new MODSEQ (CONDSTORE STORE reports it; CHANGEDSINCE, SEARCH MODSEQ and
  HIGHESTMODSEQ follow). An
  APPEND with 8-bit header bytes from a client that did not enable
  UTF8=ACCEPT is still accepted (so migrations of old mail keep working).
- **Webmail** at `/web/`: conversation view, inline images, forwarding with
  attachments, all attachments as one ZIP, folder subscriptions shared with
  IMAP, copy to folder, emptying Trash and Junk, contact groups with vCard
  import/export, canned responses, selecting several messages (checkboxes,
  Ctrl/Shift+click, Ctrl+A) to move (also by drag and drop onto a folder),
  delete or flag them together, search in the current folder or all folders
  (operators `from:` `to:` `subject:` `body:` `has:attachment` `is:unread`
  `is:flagged` `before:`/`after:` and "phrases", an advanced search form, text
  attachments searched too (not PDFs), matching contacts, events and tasks
  shown above the mail hits),
  filter settings (spam to Junk, up to 50 inbox rules that can be reordered, turned
  off, filtered, created from a message and run on the mail already in the
  Inbox, or a hand-written Sieve script), passkey sign-in, a list of the account's signed-in browser sessions (browser, IP, last use; sign out one or all others), a sender check
  badge from the MX's own Authentication-Results (with lookalike-sender
  warnings), printing, PDF and image previews, message source and `.eml`
  download, one-click List-Unsubscribe (opened by the browser, never fetched by
  the server) and search hits highlighted in the plain-text view, pinned
  messages (listed first), coloured labels, folder colours and icons, and
  collapsible subfolders whose unread mail counts on the parent. Pins and
  labels are IMAP keywords, stored per folder in Dovecot's `dovecot-keywords`
  format (at most 26 per folder), so IMAP apps and migrated Dovecot mail share them.
  A message can become a To Do task (its note links back to the message) or
  block its sender (an inbox rule "From contains -> Delete" plus a move to
  Junk; refused while a hand-written Sieve script is in use); a banner marks
  the first message from someone who is not a contact, not trusted and not
  in the newest 200 sent messages; invitations show overlapping events of
  your own calendar. New mail arrives by push (`GET /api/v1/user/mail/events`,
  read with `fetch` so the token stays in the Authorization header; at most
  3 streams per account and 200 in all, ended after 10 minutes or when the
  session ends) with polling as the fallback.
  The webmail is an installable app (manifest and a service worker at
  `/web/sw.js`, scope `/web/`). This is safe because the worker caches only
  the static app shell (page, CSS, JS, fonts) under the asset version of the
  deploy, so a deploy replaces it; it never intercepts or stores API
  responses, mail or attachments, so nothing is readable offline. The token
  still lives only in the tab's sessionStorage.
- **Web admin**: admin center at `/adm/` for domains, mailboxes,
  aliases, DKIM, TLS, queue, quarantine, reports and the audit log; TOTP and
  passkeys for admins, and API tokens. Its settings pages show the running configuration
  (secret-free) with the environment variable behind each value; the karma
  defer threshold and per-address karma entries can be changed live. In
  `ANTISPAM_MODE=observe` the LLM antispam page lists the last 500 verdicts
  (sender, recipient, subject unless `MESSAGE_TRACE_SUBJECTS=false`, label,
  scores, latency; in memory, never bodies) with a threshold simulation; the
  spam filter page shows rspamd's Bayes statistics from the controller
  (`RSPAMD_CONTROLLER_PORT`, `RSPAMD_PASSWORD`). Mail flow rules show hit
  counts since start, can be reordered by drag and drop or arrow buttons,
  started from built-in templates and tried on a pasted sample message
  (`POST /api/v1/admin/rules/test`, nothing is delivered). The
  overview page shows tiles for queue, quarantine, certificate expiry, free
  disk space, antispam scanners, today's mail, sign-ins (24 h), open
  connections, maintenance mode and blocklist status (`GET /api/v1/admin/overview`, each tile
  best effort), plus top senders, recipients and client IPs (24 h / 7 days) and a
  live event stream. **Maintenance mode** (servers -> maintenance) makes the MX
  and submission ports answer every new connection with `421 4.3.2 <message>`
  while IMAP and the webmail keep working (the webmail shows the message
  as a banner); it is stored in the database and takes effect without a
  restart. The same page reloads admin settings from the database and the
  Sieve library (`POST /api/v1/admin/reload/{settings|sieve}`). The admin
  center speaks English and German (automatic, or chosen in the settings menu); a DNS lookup tool shows MX, A/AAAA, PTR, SPF and DMARC;
  "Empty" on a mailbox moves all its messages to `deleted-mail/` (kept 30
  days) without removing the mailbox.
- **DNS wizard and domain health** (servers -> DNS health): for each accepted
  domain the records to publish (MX, SPF, DKIM, DMARC, optional
  autoconfig/autodiscover, PTR of the server IPs) with one-click copy, the
  live value and whether it matches, plus a 0-100 score with grade (MX, SPF
  including this server, DKIM, DMARC policy, forward-confirmed reverse DNS,
  blocklists); the grade also shows on the accepted domains list. **Test
  setup** (full admins) runs these checks plus a DKIM test signature verified
  against the key in live DNS and the `MAIL_HOSTNAME` certificate (names,
  expiry within 14 days), and optionally sends a real test message from
  `postmaster@<domain>` to an outside address through normal submission
  (five send attempts per hour per admin, failed attempts included; checks
  without a recipient are unlimited) and follows its delivery in the message trace, all
  from what rmail itself observes (`POST /api/v1/admin/setup-test`). MTA-STS,
  TLS-RPT and DMARC `rua=` are not suggested because rmail serves none of
  them. **Blocklist monitoring** checks the server's public IPs (entered on
  that page, else the A/AAAA records of `MAIL_HOSTNAME`) every 6 hours and on
  "Check now" against zen.spamhaus.org, bl.spamcop.net and
  b.barracudacentral.org (editable); a refused query (127.255.255.x, as
  Spamhaus answers public resolvers) shows as "check not possible", never as
  listed. A listing shows as a banner and tile on the overview. Settings and
  the last result are stored in `rmail.server_settings`; it needs
  `OUTBOUND_DNS_SERVER`.
- **Mailbox administration**: the mailboxes page has checkboxes for bulk
  enable/disable, quota, add to group and delete (typed confirmation, result
  per mailbox), a quota column (warning from 80 %, red from 95 %) and the last
  activity (IMAP/ManageSieve sign-in, webmail, SMTP submission or
  ActiveSync; written at most once a minute per mailbox). "Open" shows a
  detail page with overview, aliases, forwarding, the user's filter script
  (read-only), ActiveSync devices, sign-ins and shared access. **Sign out
  everywhere** ends the mailbox's webmail sessions (on other instances
  sharing the database within a minute, at their next check) and imported
  passkey session passwords; IMAP, SMTP, DAV and ActiveSync apps with a saved
  password keep working until the password changes. **Shared mailboxes**: an
  admin lets other mailboxes open one read-only in their webmail (mailbox
  switcher at the top; no sending as it, no changes to its messages).
  Aliases and groups can get an **expiry date**: afterwards the address is
  refused at RCPT like an unknown one and no longer allows sending as it.
  Optional **quota notice mails** (mailbox usage page) tell a user once when
  the mailbox crosses 80 % and 95 % of its quota; they need `QUOTA_STORE_DIR`
  and use the usage of the last recalculation (`QUOTA_STATE_INTERVAL_SECS`).
- **Groupware**: CalDAV/CardDAV with sharing, ActiveSync for mobile devices,
  autodiscover and autoconfig for mail clients. ActiveSync speaks protocol
  2.5 to 16.1; each request is answered in the version its
  `MS-ASProtocolVersion` header (or base64 request line) names, and clients
  that name none or an unknown one get the 14.1 behaviour. It sets the
  out-of-office reply from the phone: the same vacation setting as webmail
  (refused while a hand-written Sieve script is active), optionally for a
  time window (OofState 2, run by Sieve `currentdate`) and with a separate
  reply for senders outside the user's domain. "Outside" is decided by the
  From header's domain, which a sender can forge. Known and unknown
  external senders cannot be told apart, so outside senders get a reply
  only when every external audience the phone sent is on. Webmail shows
  both settings, keeps them when it saves, drops a window that is over, and
  ends the outside split when the message is changed there. Search covers the address
  book of the user's own domain (up to 100 results). One request answers
  at most 200 Fetches (Sync and ItemOperations) and 50 MiB of their items
  (the first always); the rest fail (ItemOperations status 11, Sync status
  5) for a later request to fetch. Drafts written on the
  phone (Sync Add/Change in Drafts, with attachments added or deleted from
  16.0, or as a whole MIME message, body type 4) are filed like webmail
  drafts. A MIME draft is filed as the phone sent it, every header kept
  and only line ends made CRLF (To, Subject and the like sent beside it are
  ignored: the MIME is the message), so signed and encrypted drafts stay intact
  and are sent unchanged. Attachments added or deleted beside an unsigned
  MIME body are applied to it (the message is rebuilt from its From, To,
  Cc, Bcc, Subject, threading headers, body and files, like a field edit;
  other headers are dropped, and a Delete's file reference is matched to
  the phone's MIME by name and content); beside a signed or encrypted MIME
  body they are refused, as changing it would break the signature. A field
  or attachment edit of a stored signed draft files it unsigned (phones sign
  when they send): the signed part of `multipart/signed`, or the content of
  an S/MIME `signed-data` body, under the draft's headers. An encrypted
  draft cannot be read by the server, so its edits are refused. A sent draft
  goes out as the user: a From that is neither the user's address nor one
  of its send-as identities (the webmail's list: the aliases delivering to
  the mailbox; submission checks it again) becomes the user's, and a Sender
  naming someone else is dropped (outer headers are outside an S/MIME
  signature). Rebuilt drafts keep their From address. An edit files a new copy, but the phone keeps the
  draft's ServerId and gets the copy back as a Change (with its new file
  references) instead of Delete + Add. 16.x
  clients send mail from Drafts (Email2:Send): it goes through the same
  submission as SendMail (sender, limits, outbound spam scan, queue), always
  with a Sent copy (which keeps Bcc) and a fresh Date and Message-ID, and
  the draft is then removed from Drafts (the phone is
  told with the next Sync); when sending fails the draft stays. These
  draft-handling choices are rmail's, the specification leaves them open.
  For 16.x calendars, single occurrences are changed or deleted by
  InstanceId (an edited copy or an EXDATE), elements a phone leaves out of a
  change stay as stored, the server returns the UID of new events, and
  all-day events carry no TimeZone. When a 16.x phone moves a series'
  start without resending its exceptions, cancelled and edited occurrences
  move with the start's time of day and are dropped when they are no
  occurrence of the new start and rule any more. Event times use their
  real time zone: TZID times (tz database or Windows names, or the file's
  own VTIMEZONE) are converted to UTC for the phone and the event's zone
  goes along as its TimeZone (so a series keeps its local time across DST
  changes); a new event from the phone is stored in the zone its TimeZone
  names (matched by name or rules, else UTC), and an edit keeps the stored
  event's zone. A 16.x SmartForward with Forwardees forwards the meeting
  (a synced event or an invitation mail): the phone's mail carries the
  invitation (METHOD:REQUEST, the forwardees added as attendees),
  forwardees it does not reach get the invitation by itself, and when the
  user organises the event, the forwardees are added to its attendees.
  With a Source InstanceId only that occurrence is forwarded (a REQUEST
  with its RECURRENCE-ID, carrying its own changes when it was edited) and
  the organiser's file gets the forwardees on that occurrence only; a
  cancelled occurrence, or a time that is no occurrence of the rule (its
  INTERVAL and COUNT are not checked), answers status 150. When someone else organises
  the meeting, they get a "Meeting Forward Notification" mail listing the
  new attendees (MS-OXOCAL's notification is a MAPI object without an iTIP
  form, so every organiser gets a plain mail). SmartReply/SmartForward mark
  the original answered or forwarded (Email2:LastVerbExecuted for 16.x).
- **JMAP (minimal, off by default)**: with `JMAP_ENABLED=true`, a JMAP
  Core (RFC 8620) + Mail (RFC 8621) endpoint for the signed-in mailbox only:
  `GET /.well-known/jmap` (Session), `POST /jmap/api`,
  `GET /jmap/download/{accountId}/{blobId}/{name}`,
  `POST /jmap/upload/{accountId}/` and `GET /jmap/eventsource/`. Sign-in is
  HTTP Basic with the mailbox address and password or an app password (same
  login throttle as DAV/ActiveSync), or `Bearer` with a webmail session
  token. For HTTP Basic (JMAP, DAV, ActiveSync) a verified password is
  remembered in memory for 5 minutes as a hash, so a syncing phone is not
  hashed again on every request; each request still checks the credential
  (a new password, a revoked app password or a disabled mailbox end it at
  once). When the password store cannot answer (down or busy) the reply is
  `503` with `Retry-After`, never a `401`. Supported: Core/echo, Mailbox/get, Mailbox/set (create,
  (un)subscribe, destroy; `mailboxHasChild`/`mailboxHasEmail` unless
  `onDestroyRemoveEmails`; a folder that cannot be read is never destroyed;
  the Inbox stays; names cannot contain `.`, the folder delimiter; no rename
  or move (`mayRename: false`, `forbidden`): Mailbox ids derive from names
  and must not change, so rename in the webmail), Email/query (filter `inMailbox`, `text`, `from`, `to`, `subject`,
  combined with AND/OR/NOT; sort by `receivedAt`; `position`, not
  `anchor`), Email/get (header, keyword, mailbox, body part and body value
  properties), Email/set (`create` builds a draft with the webmail's
  composer from `from` (one of the user's identities), `to`/`cc`/`bcc`
  (with display names), `subject`,
  `inReplyTo`, `references`, one text/plain and one text/html body value,
  and attachments or inline images from uploaded blobs or parts of existing
  mail, given as `textBody`/`htmlBody`/`attachments` or a `bodyStructure`
  that is flattened to that shape, at most 100 parts, mail read for them
  counting against the request's 256 MiB read budget; `sentAt` and
  `receivedAt` are ignored; HTML is sanitised like the webmail's;
  `keywords` = flags and `mailboxIds` = move, with spam learning into and
  out of Junk like the webmail; `destroy` expunges for good), Email/import
  (an uploaded message into one mailbox; `receivedAt` is ignored; the
  upload is dropped once imported),
  Thread/get (one email per thread), Identity/get (own address and aliases
  delivering to it), EmailSubmission/set (see below), EmailSubmission/get
  and /query (the last 100 submissions per account, in memory; no filter or
  sort), result references (`#`/`resultOf`), creation ids (`#id`,
  `createdIds`), and Mailbox/changes, Email/changes, Thread/changes (only
  "no changes" for the current state, otherwise `cannotCalculateChanges`).
  An email is in exactly one mailbox; its id survives moves (a copy is a
  new email). **Sending**: the `urn:ietf:params:jmap:submission` capability
  is advertised only when sending is configured. EmailSubmission/set
  `create` sends a stored email through the same submission path as the
  webmail and ActiveSync (identity and From checks, sending limits,
  outbound spam scan, DKIM, queue): the identity must be one of the user's,
  the message's From must be the identity's address, an `envelope` must use
  it as `mailFrom` and carry no SMTP parameters (no delayed send), and
  without an envelope the recipients are To/Cc/Bcc; Bcc is removed from the
  sent copy; recipients must be plain addresses (`invalidRecipients`), and
  a refusal or outage of submission is `forbiddenToSend` with its reason.
  Submissions are final (`cannotUnsend`); no Sent copy is filed,
  clients move the draft with `onSuccessUpdateEmail`/`onSuccessDestroyEmail`
  (answered as an extra Email/set response). Sending needs a sign-in with a
  submission grant (Basic, or a webmail password/passkey session).
  **Upload**: up to 35 MiB per blob, 2 concurrent uploads per account,
  40 MiB or 64 blobs per account and 400 MiB server-wide (a declared size
  that does not fit is refused before the body is read); blobs are held in
  memory for an hour (lost on restart) and can be downloaded, imported or
  attached until then. **Push**: EventSource with `types`, `closeafter`
  (`state` or `no`) and `ping` (clamped to 30-300 s). With `closeafter=no`
  it sends the current states of the requested types (Mailbox, Email,
  Thread), then a `StateChange` whenever one of them differs; with
  `closeafter=state` it sends only the first change and closes. Changes are
  noticed through the folders' change tokens (checked every 5 s); at most 3
  streams per account (separate from the webmail's), each ending after 10
  minutes (clients reconnect). **PushSubscription** (RFC 8620 7.2; needs
  the database, stored in `rmail.jmap_push_subscriptions` with the URL and
  keys sealed by the secret box when one is configured): PushSubscription/get
  (never returns `url` or `keys`, nor the verification code before the
  client sent it) and /set. A new subscription gets one `PushVerification`
  POST and nothing more until the client sets its `verificationCode`; then a
  background pass (every 10 s, the same states as EventSource, filtered by
  `types`) POSTs a `StateChange` whenever they move, claimed in PostgreSQL so
  several web instances never send one at the same time; a claim whose POST
  was never confirmed (the instance stopped) is sent again after 15 minutes,
  so delivery is at least once and a receiver can see a duplicate. `expires` is lowered to at most
  7 days (null means 7 days) and expired subscriptions are deleted. Each
  subscription is bound to the credential that created it (the main
  password, one app password, or the password/passkey behind a webmail
  session; only row ids and auth versions are stored, never a secret):
  /get and /set only see that credential's subscriptions (RFC 8620 7.2.1),
  and the pass deletes them once it changes or is revoked (password
  changed, app password deleted, mailbox disabled or deleted, a newly
  activated identity generation; checked every minute). Like webmail
  sessions, they do not come back when a disabled mailbox is re-enabled. One
  created with a webmail session is also bound to that session: only it
  sees the subscription, which expires with it (at most an hour), and
  signing out, ending the session from the session list, a password change
  ending the other sessions or the admin's "sign out everywhere" delete it
  in PostgreSQL, so every instance stops pushing (should the database be
  unreachable then, it still ends with the session's expiry). A grantless
  sign-in cannot create any. Upgrading to migration 53 drops subscriptions made before it. The URL
  must be `https` and resolve to public addresses only (loopback, private,
  link-local, CGNAT and ULA targets are refused when created and at every
  POST, and the vetted address is the one connected to); POSTs time out
  after 10 s, read only the answer's status line, carry `TTL: 3600`, run at
  most 16 at once and never hold up a request or the pass. 404/410 delete the
  subscription; other failures (429 included) pause it for 5 minutes. At most
  10 subscriptions per user and 20 creates per user and hour (fixed hourly
  windows). The pause and the create count are kept in PostgreSQL, so they
  hold across web instances. With `keys`
  (`p256dh`, `auth`), every POST is encrypted per RFC 8291 (`aes128gcm`, one
  4096-byte record). Every POST carries VAPID (RFC 8292): `Authorization:
  vapid t=<ES256 JWT>, k=<public key>` with `aud` the push URL's origin,
  `exp` 12 hours ahead and `sub` from `JMAP_PUSH_CONTACT`. The server's
  P-256 key is made on first use and kept in `rmail.jmap_vapid_key` (sealed
  by the secret box when one is configured, shared by every instance); the
  Session advertises it as `urn:ietf:params:jmap:webpush-vapid` →
  `applicationServerKey` (RFC 9749, base64url uncompressed point), which
  Web Push clients pass to `PushManager.subscribe`. A stored key that cannot
  be decrypted is neither replaced nor advertised (POSTs then go unsigned).
  Not supported:
  Mailbox/query, Email/copy, Email/parse, SearchSnippet, `bodyStructure`
  on get, `headers` and `header:*`, shared mailboxes. Limits: 1 MiB
  requests, 16 calls, 256 objects per get, 128 per set, 256 query results,
  1 MiB body values, 16 MiB responses, 4 concurrent requests or downloads
  per account. `text` searches headers and text parts of messages up to
  256 KiB (larger ones by header only); one request reads at most 256 MiB
  of mail for filters and Email/get bodies together, and answers
  `serverFail` (search) or `requestTooLarge` (get) past that rather than a
  partial result. An Email/set update that fails part-way puts the keywords
  back. Downloads ignore `?accept=`: they are always
  `application/octet-stream` attachments, so mail content never renders on
  the web origin. `POST /jmap/api` needs `Content-Type: application/json`,
  and cross-site browser requests (`Origin` other than the web origin, or
  `Sec-Fetch-Site: cross-site`) are refused on every endpoint, uploads
  included. Each request that needs email ids lists every folder, so very
  large mailboxes answer slowly.
- **Device setup with QR codes**: the mailbox detail page (admins, and domain
  admins for their domains) and the webmail settings (own mailbox) show a QR
  code for an iPhone/iPad configuration profile (.mobileconfig) with IMAP +
  SMTP + CalDAV/CardDAV, or one Exchange ActiveSync account, plus the manual
  settings and a QR code of them for Android. The QR code opens
  `/device-setup/<token>` at `WEBAUTHN_ORIGIN` (default
  `https://<MAIL_HOSTNAME>`): a random link that works once and for 10
  minutes (stored in `rmail.device_setup_links` as a hash of the token, the
  profile sealed with a key derived from it, so restarts keep open links and
  the database never holds a readable profile). The profile has no
  password (the device asks for it) unless "Create an app password for this
  device" is ticked: then a new app password is made and put only into that
  one-time profile. It is signed (CMS) with the server's TLS certificate
  (`TLS_CERT_FILE`), so iOS shows it as "Verified" when the certificate is
  publicly trusted; if signing fails it is served unsigned. Admin-created links are audited (`mailbox.device_setup`).
- **Meeting invitations (iMIP)**: saving or deleting an event you organise
  over CalDAV mails the attendees an invitation, update or cancellation
  (iTIP REQUEST/CANCEL, RFC 6047) through normal submission, with your
  sending limits and outbound rules; saving it unchanged, moving it to
  another calendar or importing meetings that are already over sends
  nothing. Mails go out after the save; a temporary refusal is retried once,
  refusals show in the message trace. Attendee answers (REPLY) arriving by
  mail update their status in events you organise (only from the attendee's
  own From address, proven by DMARC (needs rspamd) or submitted from a
  domain hosted here; never from spam). Invitations you receive stay in the
  inbox; webmail offers Accept / Tentative / Decline, which answers the
  organiser and adds the event to your calendar (refused for invitations
  claiming you as organiser or reusing the ID of another organiser's event).
  This is iMIP only, not RFC 6638 server scheduling (`calendar-auto-schedule`
  is not advertised): clients that mail invitations themselves are skipped by
  User-Agent (`ITIP_CLIENT_AGENTS`, default Thunderbird, Evolution and eM
  Client) or per `SCHEDULE-AGENT=CLIENT`; Apple Calendar/iOS and DAVx5 rely
  on the server to send them.
- **Certificates**: file-based TLS with live reload; ACME with HTTP-01 or
  DNS-01 (Cloudflare, deSEC, DigitalOcean, Hetzner, or an external command).
  The certificates page shows expiry, issuer, names and, with ACME, the last
  attempt, its result and the next check; "Renew now" is audited and refused
  within 10 minutes of the last request or attempt and during failure backoff.
- **Operations**: liveness/readiness endpoints, token-protected monitoring
  API, syslog, log retention, heartbeat pings, message trace (subjects can be
  left out with `MESSAGE_TRACE_SUBJECTS=false`), login audit, backup/restore
  and encrypted secrets at rest (`RMAIL_SECRET_KEY_FILE`). The key file is
  required: without it rmail does not start, unless
  `RMAIL_ALLOW_PLAINTEXT_SECRETS=true` (labs and tests), which stores admin
  TOTP seeds and relay passwords as plaintext and logs a warning. Create one
  with `openssl rand -base64 32`, mount it as in `compose.example.yaml` and keep
  a copy apart from the database backups; existing plaintext values keep working
  and are sealed the next time they are saved.

## Development workflow

- Work on a branch and open a pull request; never commit directly to `main`.
- Before pushing, run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

- The `test` stage of the `Dockerfile` runs the same clippy check and compiles
  all tests, so the checks also work without a local Rust toolchain.
- CI (`.github/workflows/ci.yml`) also runs `cargo deny check` (RustSec
  advisories, licences, sources; exceptions with reasons in `deny.toml`), line
  coverage with `cargo llvm-cov` and a floor (`COVERAGE_FLOOR`, raise it when
  coverage grows), the browser smoke tests below and a Trivy scan of the
  runtime image that fails on fixable HIGH/CRITICAL findings.
- Update this README when a change is significant (new command, setting,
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
- **Docker lab**: `compose.lab.yaml` runs rmail, PostgreSQL 18, rspamd, Redis,
  ClamAV and an nginx proxy on an internal network with synthetic data only.

```powershell
docker build -t rmail:lab .
pwsh -File scripts/test-lab.ps1                       # readiness, DB outage/recovery, roles, SIGTERM
pwsh -NoProfile -File scripts/test-tls-container.ps1  # workspace tests in the Linux test stage
pwsh -NoProfile -File scripts/test-npm-mounts.ps1     # certificate copy and rotation
pwsh -NoProfile -File scripts/test-smtp-recovery.ps1  # SMTP contract test on a fresh PostgreSQL
```

- **Device lab**: `compose.device.yaml` with `scripts/device-lab.sh up|down`
  tests phones and mail clients against synthetic accounts; outbound delivery
  stays off. A throwaway CA signs the lab certificate: install `ca.pem` from
  the `rmail-device_device-tls` volume on a test device to try passkeys there.
- **Passkey browser test**: `sh scripts/test-passkeys.sh` starts a fresh
  device lab (`compose.device.yaml` plus `compose.passkeys.yaml`) and, in
  Chromium and Firefox with WebDriver virtual authenticators, signs in to the
  webmail with a password, adds a passkey, signs out and signs in with it.
  It deletes the lab afterwards and is not part of CI. Safari and real devices
  still need a manual check (WebKit has no virtual authenticator on Linux).
- **Browser smoke tests** (CI): `sh scripts/test-ui.sh` starts a fresh device
  lab with `compose.ui.yaml` (no published ports) and runs the Playwright tests
  in `scripts/ui/` in Chromium: admin center and webmail sign in and open their
  main views without script errors, CSP violations or failed requests.
- **Antispam lab**: `compose.antispam.yaml` builds the optional Laya and
  llama.cpp sidecars on an internal network without egress, and
  `compose.antispam-tls*.yaml` add an mTLS proxy. See `lab/antispam/README.md`.

```sh
docker compose -f compose.antispam.yaml build
docker compose -f compose.antispam.yaml up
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
