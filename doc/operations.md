# Operations guide

Settings, reverse proxy, backups, migrations, updates, admin accounts,
passkeys, outbound scanning, import and CLI commands. The quick start is in
the [README](../README.md#quick-start).

The commands below name `-f compose.yaml`, the stack built from the checkout.
With the published images use `-f compose.yaml -f compose.ghcr.yaml`, or set
`COMPOSE_FILE=compose.yaml:compose.ghcr.yaml` and leave out the `-f` options.

## Production settings

- **`OUTBOUND_DNS_SERVER`** (required): resolver for outbound MX lookups,
  FCrDNS, MTA-STS and DNS health; a comma-separated list (`ip` or
  `ip:port`) is tried in order. Cloudflare `1.1.1.1` is appended as a
  built-in last fallback unless listed; `OUTBOUND_DNS_FALLBACK=off` disables
  it. A server that times out, answers SERVFAIL/REFUSED or cannot be reached
  is tried last for 30 s. DNSBL lookups (`MX_DNSBL_ZONES`, blocklist
  monitoring, `rmail healthcheck dnsbl`) and FCrDNS use only the first listed
  server, never the fallback: blocklists refuse or poison public resolvers,
  so a failing primary makes them fail open. Without it the outbound queue does not start.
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
  address that gets sending-limit notices and password-spraying alerts (at
  most one an hour; also sent to every admin's notice address), or `off`.
  The alerts are mailed only by an instance whose queue worker runs (they
  go through the spool); otherwise, or with no address at all, they are
  written to the log
  (`login audit: password spraying: ...`). Spraying blocks (24 h, every mail
  login) key on the real client address, so set `HTTP_TRUSTED_PROXIES` for
  webmail/DAV behind a proxy and publish the mail ports directly (above);
  addresses with a successful login in the last 30 days (table
  `rmail.login_known_ips`, migration 57) are never blocked. Lift a block on
  Reporting > sign-in log.
- **Quarantine digest links** need `RMAIL_SECRET_KEY_FILE` (below): the
  release-link key is derived from it, so changing the key voids links sent
  before. Without it digests carry only the sign-in link. Used links are
  remembered in memory; after a restart a used link can open the confirm
  page again, but the released message is gone, so it releases nothing.
- **`RMAIL_SECRET_KEY_FILE`** (required): the compose example mounts
  `./secret.key` as a secret. rmail refuses to start without it (unless
  `RMAIL_ALLOW_PLAINTEXT_SECRETS=true`, for labs and tests only) and when the
  file is accessible by group or others. The key is in no backup; keep a copy off the host together with
  `rmail.compose.env`, or the sealed values in every database dump are lost.
  Without a key rmail is degraded (`secrets_plaintext`) and `rmail doctor`
  warns. Once a key is set, the next start seals the admin two-factor seeds,
  relay passwords and the VAPID private key that were stored as plaintext;
  the doctor counts what is still unsealed.
- **Step-up for destructive admin actions**: deleting anything, emptying a
  mailbox, wiping a mobile device, flushing Redis or signing in as a user
  (full admin accounts only), and what would outlive a stolen session:
  creating or changing an admin account, creating an API token, uploading a
  TLS certificate and saving the security settings, needs the admin's password
  (and TOTP code) proven in the last 5 minutes (`POST
  /api/v1/admin/session/reauth`, also open to domain admins); the admin
  center asks for it and retries. API tokens are not asked. Deleting,
  disabling, demoting or re-keying an admin ends that admin's other sessions
  at once on the instance that handled it (within a minute elsewhere). A wrong
  authenticator code after a right password is counted per account (5 per 15
  minutes, any address), recorded (`session.login.failed`) and listed under
  security alerts, as are new admin accounts and API tokens. A successful
  mailbox sign-in no longer clears an address's failed-login count. App passwords: at most 20 created per mailbox per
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
  other peer with `554` at connect. It is required unless `LMTP_BIND` is a
  loopback address (startup fails without it): LMTP mail skips the spam and
  virus scanners, sender lists and mail rules.
- **`SRS_HASH_MIN`** (4 to 8, default 8): the shortest hash accepted in a
  bounce to one of our SRS addresses. New addresses are signed with 8
  characters; releases before this one signed with 4. Set it to 4 temporarily
  for 21 days (the SRS lifetime) if upgrading directly from a release that
  signed with 4.
- **Connection limits per client** apply per address; an IPv6 /64 together may use 4 times the per-address limit.
- **Admin-wide allow entries**: an IP or network entry lowers the spam score
  and skips greylisting. A sender or domain entry matches the envelope
  sender, which any client can forge, so it lowers the score only when SPF
  passed for that sender and never skips greylisting.
- **Quota at RCPT**: the MX refuses a recipient for a full mailbox only when
  every target of that address (all alias and forward targets) is a local
  mailbox at or over its quota; otherwise it accepts and delivery decides.
- **Message trace** keeps sender, recipients and status for 30 days. The
  compose example sets `MESSAGE_TRACE_SUBJECTS=false` (the binary's default is
  `true`). Login audit lines with user names and IPs go to the container log,
  which is rotated (5 x 20 MB per service).

## Reverse proxy, MTA-STS and TLS-RPT

- Let the proxy accept large bodies and stream them: ActiveSync sends up to
  60 MiB, webmail attachments up to 52 MiB (only on send and draft; other
  webmail routes take 1 MiB). rmail gives such a body 120 s plus its declared
  size at 64 KiB/s to arrive, then drops the request. Large request bodies
  on the signed-in surfaces (webmail, JMAP, DAV, ActiveSync) share one
  256 MiB server-wide budget for the bytes being received at once. The first
  1 MiB of every body is free, so sign-ins and other small requests never
  wait. Past that, a body with a `Content-Length` takes the rest of its size
  at once (at most the whole budget) and never waits again, so uploads that
  do not fit together run one after another; a chunked body is charged as
  its bytes arrive. The charge is given back when the body has arrived in
  full or the request ends. When the budget is full, further uploads wait
  (within their read deadline) instead of failing. It does not count what a
  handler keeps after reading; each surface's own limit on concurrent large
  bodies covers that. With nginx: `client_max_body_size 64m;` and, for
  `/Microsoft-Server-ActiveSync` and `/dav/`, `proxy_request_buffering off;`.
  Nginx Proxy Manager defaults to 1 MiB: add both to the host's custom config.
- Always pass `X-Forwarded-For` (`proxy_set_header X-Forwarded-For
  $remote_addr;`) and list the proxy in `HTTP_TRUSTED_PROXIES`.
- MTA-STS for your domains: rmail serves the policy itself at
  `/.well-known/mta-sts.txt` on any host name. Point `mta-sts.<domain>`
  (CNAME to `MAIL_HOSTNAME`, or the proxy forwarding that path to rmail)
  and make sure the certificate (rmail's or the proxy's) covers
  `mta-sts.<domain>`, or senders cannot fetch the policy. Publish the TXT
  record the DNS wizard shows, `_mta-sts.example.com. TXT "v=STSv1;
  id=<id>"`: the id is derived from the policy, so it changes by itself when
  `MTA_STS_MODE` or `MAIL_HOSTNAME` changes (republish it then). The policy:

  ```text
  version: STSv1
  mode: testing
  mx: mail.example.com
  max_age: 86400
  ```

  Set `MTA_STS_MODE=enforce` (max_age 604800) once TLS-RPT reports are
  clean; `none` withdraws the policy.
- TLS-RPT: `_smtp._tls.example.com. TXT "v=TLSRPTv1;
  rua=mailto:postmaster@example.com"` (the wizard suggests it).

## Backups and monitoring

- **Database**: `pg-backup` (uid 999, so `backups/db` must be owned by
  `999:999`) dumps daily and prunes dumps older than 14 days
  only after a successful dump, so failing dumps never delete good ones. Each
  good dump touches `backups/db/.last-ok`; the container turns unhealthy when it
  is older than 26 hours. Alert on that (or on the file's age from the host).
- **Files**: with `BACKUP_INTERVAL_HOURS` (compose default 24) rmail backs up
  mail, DKIM keys, DAV, Sieve, TLS files and quarantine into
  `backups/files/rmail-<time>` whenever the newest backup is that old, keeping
  `BACKUP_KEEP` (default 7), up to 1,000,000 files and 500 GiB each.
  Backups are incremental and content-addressed (format `rmail-backup 2`):
  file contents live once in the shared store `backups/files/objects/<aa>/<sha256>`
  and each `rmail-<time>/` holds only a manifest naming them, so every backup
  still restores on its own (given `objects/`). A file whose device, inode, size and
  mtime match the previous backup is not read again; mail is written once and
  only renamed, so nothing is missed (a file rewritten in place with its old
  size and mtime kept would be). Disk use is about one copy of the mail store
  plus the mail received and deleted within the kept backups, and each
  manifest (about 300 bytes per file, ~60 MB for 200,000 files). After a good
  backup and pruning, objects no complete manifest references are deleted
  (every directory next to `objects/` holding a manifest counts, whatever
  its name; backup names may not start with a dot); an interrupted run
  leaves no manifest, and an unreadable manifest stops the collection.
  Backups, collection and mailbox restores take `objects/.lock`, also across
  processes (`rmail backup create`). Older full-copy backups (`rmail-backup 1`, own `objects/`) are
  still restored, verified and pruned, and age out with `BACKUP_KEEP`; the
  first incremental backup after the upgrade stores everything once more.
  Do not copy the backup directory file by file while a backup runs
  (`objects/.lock` is held then). Each good run touches `backups/files/.last-ok`;
  when it is older than the interval plus 2 hours (or there has been none for
  that long since rmail started) rmail reports **degraded**
  and mails the admins (a critical alert), but the container stays healthy.
  Once a week (and with "Verify this backup" on the admin backup page or
  `rmail backup verify <backup>`) rmail re-reads every object of the newest
  backup and checks its SHA-256; the result is in `backups/files/.last-verify`
  and on the backup page, and a failure mails every admin notice address and `LIMIT_NOTICE_ADMIN`
  (else `OUTBOUND_POSTMASTER`) as a critical alert. The server also renames an
  object whose contents no longer match its name to `<hash>.bad` (never on
  a read error), so the next backup stores that file again; the collection
  then deletes the `.bad` copy. The weekly check runs even
  without `BACKUP_INTERVAL_HOURS` (backups then only on request).
  **Restore into live mailboxes**: on the backup page pick a backup, then a
  mailbox and folder; restore the whole mailbox, a folder, or messages picked
  from the list (search From/To/Subject). Messages go back into their original
  folders through a Maildir drop (`tmp/` then `new/` or `cur/` with their
  flags); a message whose Maildir unique name or Message-ID is still in the
  folder is skipped, so a restore can be repeated. Missing folders are
  created and subscribed. `dovecot-uidlist`, keywords, mod-sequence and search
  index files are never restored over live ones; restored messages get new
  UIDs. Restores need a full admin, run one at a time with backups, and are in
  the admin audit log (`backup.restore`). A mailbox whose home moved since the
  backup is restored to its old path.
  Files are created under umask 077, so only uid 10001 (`RMAIL_UID`) and root
  can read them. These are not encrypted and the directory is
  writable by rmail, so a compromised host reaches them: copy `backups/` off
  the host with separate credentials (for example `restic` or `age` +
  `rclone` from cron), together with `secret.key` and `rmail.compose.env`.
  Restore-test them regularly (`rmail backup restore`).
- **Health**: the rmail container's healthcheck runs `rmail healthcheck` and
  `rmail healthcheck disk`, which fails below `MIN_FREE_BYTES` free on `/data`
  (compose default 2 GiB) or below 1% free inodes. An rspamd or ClamAV
  sidecar that does not answer is printed as degraded and does not fail it.
- **Degraded**: rmail serves mail but needs an operator when the certificate
  has expired or expires within 7 days, rspamd or ClamAV do not answer, the
  file backup is overdue, it runs without a secret key, or the stored data
  of a deleted mailbox cannot be removed. `/readyz` still
  answers 200 with `"status":"degraded"`; with the monitoring token
  (`Authorization: Bearer ...`) it adds `"degraded_reasons"`
  (`certificate_expired`, `certificate_expiring`, `rspamd_down`,
  `clamav_down`, `backup_overdue`, `secrets_plaintext`,
  `mailbox_cleanup_pending`), which are not shown to anonymous callers;
  `/api/v1/monitoring/health` adds `degraded` and `degraded_reasons`, the
  metrics `rmail_degraded`, and the admin dashboard shows a banner.
- **Admin notices** (always on, independent of the alerting settings): give
  each admin a notice address (admin center, Permissions > admin accounts >
  Notice address, or `rmail admin notify <username> <address>|off`). From 7
  days before the certificate expires, and every day while it is expired,
  every enabled admin with an address gets one mail a day, and one more when
  a renewed certificate is in place. Critical alerts (file backup overdue,
  free space below `MIN_FREE_BYTES`) go to the same addresses, once when they
  start and once when they clear. With no admin address they go to
  `LIMIT_NOTICE_ADMIN`, else `OUTBOUND_POSTMASTER`, else
  `postmaster@MAIL_HOSTNAME`. The state is kept in `/data/alert-state.json`,
  so a restart does not send them again. The dashboard shows a red banner
  "Alerts are not reaching anyone" when alerting sends nowhere and no admin
  has a notice address, or when recent alert mails could not be queued.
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
  A sidecar notice is sent only after 5 minutes of silence, so a restart
  during patching sends nothing (the admin page shows it at once).
  It notifies once when a condition starts and once when it clears, with a
  cooldown against flapping, by mail (through the queue, null sender) and/or
  an `https://` webhook (JSON POST to a public address only, 10 s timeout, no
  redirects; the URL is sealed with `RMAIL_SECRET_KEY_FILE` when set). The
  classifier/LLM sidecar has no health probe and is not checked.
- **Traffic reports** (Reporting > mail traffic) read the message trace:
  messages in/out per hour (24 h) and per day (30 days), daily reject /
  quarantine / virus shares of inbound attempts, and the top senders,
  recipients, client IPs and domains for 24 h or 7 days (full admins and
  viewers only; junk deliveries are not in the trace). Refusals at RCPT
  (unknown recipient, relay denied, mailbox full, ...) and greylisting count
  as inbound rejections too; past 20 per client address and minute they are
  stored as one "N more rejections suppressed" row, so a dictionary attack
  cannot flood the table.
- **ClamAV verdict cache**: clean verdicts by SHA-256 of the whole message,
  in memory, per process, 10,000 entries, 24 h; rmail sends clamd one
  `VERSION` request every 10 minutes while mail flows and drops the cache
  when the signature version changes or cannot be read.

## Run migrations

Migrations run automatically through the `migrate` service before rmail
starts. To run them by hand:

```sh
docker compose -f compose.yaml --env-file rmail.compose.env run --rm migrate
```

`rmail migrate` needs `MIGRATION_DATABASE_URL` (the migrator role) and never
falls back to `DATABASE_URL`. SQL files live in `crates/rmail/migrations/`.

## Updating

`scripts/update.sh [compose-files] [env-file]` (paths relative to the repo
root) updates in stages: it tags the image of the running rmail as
`<image>:previous` (`rmail:previous` with `compose.yaml`), builds the new image
(or pulls it when rmail runs a registry image: pass
`compose.yaml:compose.ghcr.yaml`), stops rmail, dumps the `rmail` schema,
runs the migrations, starts rmail and waits up to 5 minutes until it is healthy
(an `unhealthy` status counts only after `UPDATE_HEALTH_GRACE` seconds, default
120, so a slow first start after a migration is not rolled back). Sending servers
retry while rmail is stopped, so no mail is lost. Run it under `tmux` or
`screen` so a dropped SSH session does not kill it halfway.

With the registry images (`compose.ghcr.yaml`), set `RMAIL_VERSION=<short SHA>`
in the env file instead of leaving it at `latest`: the update then installs
exactly the commit you chose, and a later `latest` cannot change what runs.
The published images carry build provenance (the commit and workflow that
built them): `docker buildx imagetools inspect ghcr.io/arumes31/rmail:<short SHA> --format '{{ json .Provenance }}'`.

Any failure or interruption after the stop rolls back automatically: the
previous image is re-tagged, the `rmail` schema is dropped and restored from the
dump (`pg_restore --exit-on-error`), and rmail is started again. If the
migrations failed before committing anything only the image re-tag matters; the
restore is then a no-op copy. Migrations are forward-only.

A rollback does not lose mail that rmail accepted while the new version was
starting. Every path that answers "accepted" (MX, submission, LMTP, webmail,
JMAP and ActiveSync sends, send later, scan hold and quarantine) first writes
the message to its spool under `/data` or straight into the Maildir, and the
rollback restores only the database. It does undo what lives only in
PostgreSQL and changed during the health wait: admin and account changes
(a mailbox created then is gone again, though its Maildir and any mail in it
stay on disk), passwords, passkeys and settings, message trace and audit rows,
sending-limit counters and DMARC report data. Make no admin changes while an
update runs.

The dump goes to `$RMAIL_BACKUPS/db/pre-update-<time>.dump` (read from the env
file, relative to the compose file). With `BACKUP_AGE_RECIPIENT` set it is
encrypted with `age` on the host after a successful update (the script refuses
to start without `age`); when that fails the update ends with an error and
names the plaintext dump. A rollback first saves what the new version wrote
as `failed-update-<time>.dump` next to it, restores the pre-update dump in one
transaction and then encrypts both. A good update deletes pre-update and
failed-update dumps older than `UPDATE_DUMP_KEEP_DAYS` (default 30).

Upgrade note (calendar answers, 2026-11): a mail answer (iTIP REPLY) now updates
the organiser's event only when our own `Authentication-Results` say
`dmarc=pass`, or when it came through submission from a hosted address
(no results of ours on it). Without rspamd there is no DMARC verdict, so
external answers arriving over the MX or LMTP stay mail and are no longer
applied to calendars. On installs without rspamd, MX mail queued or held
before the 2026-11-18 stamping change carries no stamp of ours and counts as
submitted when delivered; let the queue drain before upgrading if that
matters. `import-legacy` stamps imported quarantine and needs `MAIL_HOSTNAME`
(set in `compose.yaml`).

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

The build carries a version, `0.1.<commits on main>+<short sha>`, shown by
`rmail --version`, `/version`, the admin center footer and system page and
the webmail settings. `scripts/update.sh` sets it on its own (compose passes
`RMAIL_BUILD_VERSION` as the `RMAIL_VERSION` build arg); for a hand-made build
run, in a full clone (not shallow):

```sh
docker build --build-arg RMAIL_VERSION=$(scripts/version.sh) --target runtime -t rmail:<sha> .
```

Without the argument the version reads `0.1.0-dev`. Published images carry it
too, also as the `org.opencontainers.image.version` label.

`scripts/test-update.sh` exercises both paths against a real PostgreSQL in a
throwaway compose project (needs Docker; removes everything afterwards): a
successful update, and a broken image whose migration changes the schema and
whose rmail never gets healthy, which must be rolled back with the schema and
data restored from the dump.

## Create the first admin

Admin accounts are separate from mailboxes. The password (12+ characters) is
read from stdin, and the command connects as the schema owner:

```sh
docker compose -f compose.yaml --env-file rmail.compose.env run --rm -T \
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

## Passkeys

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

## Outbound scanning, limit notices and invitations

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
| `SMTP_MAX_INFLIGHT_DATA_MB` | `250` | Process-wide budget (50–16384) for message bodies being received; one unauthenticated client address may hold 2 × the maximum message size (an IPv6 /64 together 8 ×), one message's worth stays reserved for authenticated and LMTP sessions, a message that can only be refused holds nothing, the DATA phase has a 10-minute deadline, and such a client holding more than 1 MiB must send 64 KiB per 30 seconds and is cut off after 30 seconds of silence |
| `POSTMASTER_ADDRESS` | `OUTBOUND_POSTMASTER`, then `postmaster@<MAIL_HOSTNAME>` | Where `postmaster@` and `abuse@` of every hosted domain go when not provisioned; startup warns if that address is refused |
| `IMAP_SEARCH_MAX_BYTES` | `1073741824` (1 GiB) | Bytes one IMAP SEARCH may read; over it the command answers `NO [LIMIT]` |
| `RSPAMD_TIMEOUT_SECS` / `CLAMAV_TIMEOUT_SECS` | `30` | Scanner request timeout (1–300 s); a timeout answers `451` |
| `SMTP_MAX_CONNECTIONS` / `SMTP_MAX_CONNECTIONS_PER_IP` | `128` / `16` | Concurrent SMTP sessions per listener, total and per client IP |
| `DKIM_REQUIRED` | `false` | `true` defers mail (`451 4.7.5`) when signing fails instead of sending it unsigned |
| `OUTBOUND_BIND_V4` / `OUTBOUND_BIND_V6` | unset | Source address for outbound SMTP (must have a matching PTR and SPF) |
| `OUTBOUND_IPV6` | `on` | `off` never delivers over IPv6 |
| `OUTBOUND_ALLOW_PRIVATE_MX` | `off` | Mail for a domain whose MX hosts resolve only to private, shared (100.64/10), reserved, unique-local or multicast addresses (DNS lookups that failed defer instead) bounces with `5.4.4`; `on` delivers there (split DNS with internal MX hosts). Relay routes are not affected |
| `QUEUE_EXPIRY_SECS` / `QUEUE_MAX_RETRY_SECS` | `432000` / `14400` | Outbound queue lifetime and longest retry gap; a "delayed" DSN goes out once after 4 h |
| `ANTISPAM_SUSPECT_THRESHOLD` / `ANTISPAM_SPAM_THRESHOLD` / `ANTISPAM_PHISHING_THRESHOLD` | `0.35` / `0.65` / `0.90` | Local classifier cut-offs; calibrate on your own labelled mail (`antispam-eval`) before relying on them |
| `ANTISPAM_MODE` | `enforce` | `observe` still runs the local classifier (and LLM) on every MX message but only stamps `X-Rmail-Antispam: <label>`, `X-Rmail-Antispam-Mode: observe` and `X-Rmail-Antispam-Score` (numbers only) and logs one `antispam observe:` line per scan; it never adds `X-Spam`, files in Junk, quarantines or holds mail, even when the sidecar is down |
| `LIMIT_NOTICE_ADMIN` | `OUTBOUND_POSTMASTER`, if set | Admin copy of limit notices; `off` sends none |
| `ITIP_CLIENT_AGENTS` | `Thunderbird,Evolution,eM Client` | CalDAV clients (User-Agent substrings, case-insensitive) that mail meeting invitations themselves; the server sends none for their changes. `none` makes the server schedule for every client |

Resource mailboxes (rooms, equipment; migration 0059, `rmail.mailbox_resources`)
are created in the admin center like any mailbox, with **Resource** set to
Room or Equipment. They book themselves from invitations submitted by
signed-in users of their domain (see features); their answers are queued as
mail from the resource to the organiser. A resource's calendar lives under
`<data>/dav/<address>/calendars/` like any other. Users' opt-in to show their
free/busy to other domains is the marker file
`<data>/dav/<address>/.freebusy-other-domains`.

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

## Import from an existing server

Two commands import from a **copy** of an existing mail server data directory
(users.db SQLite + Maildir layout). The source is opened read-only, and both
commands can be re-run safely. They live in the separate one-shot
`rmail-import` image (Dockerfile target `import`); the server image contains
no SQLite. In `compose.yaml` the `import` service has the `tools`
profile, so `up` never starts it:

```sh
# Domains, mailboxes (existing SHA512-CRYPT hashes), forwards, account flags.
# Uses DATABASE_URL and MIGRATION_DATABASE_URL (set by the compose service).
docker compose -f compose.yaml --env-file rmail.compose.env \
  --profile tools run --rm import import-legacy-users /data/users.db

# Calendars, address books, sharing, contacts, active Sieve scripts, quarantine,
# and (with DATABASE_URL, set by the compose service) webmail settings.
docker compose -f compose.yaml --env-file rmail.compose.env \
  --profile tools run --rm import import-legacy /data /data/dav /data/sieve /data/quarantine
```

Keep this order when upgrading in the middle of an import: the upgrade to
schema version 62 removes, once, webmail settings and per-mailbox allow/block
lists whose mailbox does not exist at that moment.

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
list a collection over them rather than show part of it) and against the
total for all of one mailbox's collections together (1 GiB, a limit on
writes and imports only: reading is not affected). Items over the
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

A legacy mail data copy needs three fixes before rmail starts on it (all in the
copy, as root; the import does not change them). Delete the symlinks only
**after** `import-legacy`: it finds each mailbox's active Sieve script through
them, and without them it imports none.

- `queue/` is the legacy server's spool, owned by another uid. Check that it
  holds no files, then delete it; rmail creates its own queue there.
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

## Troubleshooting

A short runbook for the usual incidents. Commands assume the compose example
in the repository root; `dc` stands for
`docker compose --env-file rmail.compose.env`. First steps every time:
`dc ps` (health), `dc logs --tail 200 rmail` (startup errors and login audit
lines), and the admin center overview (tiles for queue, certificate, disk,
blocklists, scanners).

### Expired certificate

What rmail does: it reloads `TLS_CERT_FILE`/`TLS_KEY_FILE` every
`TLS_RELOAD_INTERVAL` seconds (with `NPM_CERT_SYNC_ENABLED=true` it copies
Nginx Proxy Manager's certificate every `NPM_CERT_SYNC_INTERVAL` seconds
instead). A new file is used only when it is complete and valid now; an
expired or broken one is rejected and the previous certificate keeps
serving. At startup there is no previous one: rmail exits with "TLS initial
material is invalid or unavailable" (`InvalidValidity` in the log for an
expired certificate). Alerting and the certificates page warn before expiry.

1. See what clients get (SMTP, IMAP, HTTPS):

   ```sh
   openssl s_client -connect mail.example.com:465 -servername mail.example.com </dev/null 2>/dev/null | openssl x509 -noout -subject -enddate
   openssl s_client -starttls smtp -connect mail.example.com:25 </dev/null 2>/dev/null | openssl x509 -noout -enddate
   openssl s_client -connect mail.example.com:993 </dev/null 2>/dev/null | openssl x509 -noout -enddate
   openssl x509 -in certs/fullchain.pem -noout -enddate -ext subjectAltName
   ```

2. Renew at the source:
   - **ACME in rmail**: servers > certificates shows the last attempt and its
     error; fix the cause (port 80 reachable for HTTP-01, DNS API token for
     DNS-01) and press "Renew now" (refused within 10 minutes of the last
     attempt and during failure backoff).
   - **Nginx Proxy Manager**: renew the certificate in NPM. With
     `NPM_CERT_SYNC_ENABLED` rmail picks it up within one sync interval;
     with a host copy job (for example a certsync cron/script), run it and
     check that `certs/` (`RMAIL_CERTS`) holds the new `fullchain.pem` and
     `privkey.pem`, readable by uid 10001.
   - **Files**: copy the new `fullchain.pem` (leaf plus chain) and
     `privkey.pem` into `certs/`.
3. Wait one reload interval (or `dc restart rmail`) and repeat step 1.

### rmail does not start

1. `dc logs --tail 100 rmail`: rmail names the setting it refuses
   (`<NAME> must ...`, missing `RMAIL_SECRET_KEY_FILE`, a key file readable by
   group/others, TLS material, `cannot bind ...`).
2. `dc run --rm rmail check-config` validates the environment without
   network or file access.
3. `dc ps`: rmail waits for `migrate`; when `migrate` failed, read
   `dc logs migrate` (database reachable, `MIGRATION_DATABASE_URL`,
   `RMAIL_MIGRATOR_PASSWORD`).
4. After an update that does not come up, `scripts/update.sh` rolls back on
   its own; otherwise start the previous image:
   `docker tag rmail:previous rmail:latest && dc up -d --no-build rmail`.

### Port already in use

"cannot bind ..." in the log, or `docker compose up` failing with "address
already in use":

```sh
sudo ss -ltnp | grep -E ':(25|80|143|443|465|587|993|4190|8080)\b'
```

Stop the other service (often a host Postfix/Exim on 25, a host Dovecot on
143/993, or a second rmail stack), or change the published port in
`compose.yaml`. Inside the container the `*_BIND` variables pick the
addresses; ports below 1024 work because compose grants rmail
`NET_BIND_SERVICE`, so keep that `cap_add`.

### Database unreachable

Symptoms: readiness `503`, "database unavailable" answers, `rmail healthcheck
database` failing, the admin system page showing the database as not
reachable.

```sh
dc ps postgres
dc logs --tail 100 postgres
dc exec rmail rmail healthcheck database
dc exec postgres pg_isready -U postgres
```

Common causes: PostgreSQL out of disk (see below), a changed
`RMAIL_APP_PASSWORD` in `rmail.compose.env` that no longer matches the role
(set it back or `ALTER ROLE rmail_app PASSWORD ...`), too many connections
(the system page lists them). Mail is not lost meanwhile: the MX answers
`451` and senders retry; accepted mail is in the spool under `/data`.

### Disk full

`rmail healthcheck disk` fails (container unhealthy, alert "free space")
below `MIN_FREE_BYTES` free on `/data` (compose default 2 GiB) or below 1 %
free inodes.

```sh
df -h data backups postgres; df -i data
du -xsh data/* | sort -h | tail
docker system df
```

- `/data`: large mailboxes (quota page), `deleted-mail/` (archived mailboxes,
  purged after 30 days; delete older ones by hand if needed), the queue
  spool (see "Queue growing").
- Backup disk: `backups/files` keeps `BACKUP_KEEP` full copies; lower it or
  move old ones off the host. `backups/db/pre-update-*.dump` are deleted
  after 30 days by the next update.
- Docker: old images (`docker image prune` removes dangling ones only; keep
  `rmail:previous`).

Raise `MIN_FREE_BYTES` rather than lower it: it is the margin that keeps
delivery from failing halfway.

### Queue growing

Admin center: queue (filter by state, domain, age; open a job for its last
error), overview tile, alert "queue backlog". The queue page's deferred
reason is the remote server's answer or the local error.

- Many jobs for one domain with `4xx`: the remote side throttles or
  greylists; they retry on their own. Check that domain's MX with the DNS
  lookup tool.
- DNS errors for every domain: `OUTBOUND_DNS_SERVER` is down or wrong; test
  with `dig @<resolver> mx gmail.com`.
- Connection timeouts everywhere: outbound port 25 blocked by the provider,
  or the IP is blocklisted (next section).
- "Retry" makes a job due now; delete only spam that should not leave.
  A spam wave from one account fills the queue too: see "Spam wave".

### Outbound IP blocklisted

Blocklist monitoring (servers > DNS health, every 6 hours or "Check now")
shows a banner and overview tile when a server IP is listed; `rmail
healthcheck dnsbl` checks from the CLI. "Check not possible" means the
resolver is refused (Spamhaus refuses public resolvers): use your own
`OUTBOUND_DNS_SERVER`.

1. Find and stop the cause first: a compromised account (message trace by
   sender, sending limits, sign-ins), an open form relaying through
   submission, or a forwarding rule sending spam on.
2. Request delisting at the list's own lookup page (Spamhaus:
   check.spamhaus.org; SpamCop expires on its own after 24 h; Barracuda:
   barracudacentral.org/rbl/removal-request).
3. Check reverse DNS and DNS health (PTR, SPF, DKIM, DMARC) so the IP looks
   like a mail server.

### Spam wave / password spraying

- **Inbound spam wave**: the quarantine page and traffic reports show it; add
  the senders/domains to the block lists, tighten rspamd scores, and set
  `MX_DNSBL_ZONES` if no IP list is checked yet.
- **Outbound spam from an account**: in the mailbox, "Sign out everywhere",
  change the password, revoke app passwords, disable the mailbox if needed;
  delete its queued spam (queue, filter by sender). Its sending limits and
  the message trace show the volume.
- **Password spraying**: failed sign-ins are throttled per client and
  account (permissions > security: attempts, window, block time) for SMTP,
  IMAP, webmail, DAV and ActiveSync; the sign-ins page and the login audit
  lines (`dc logs rmail | grep -i auth`) show the sources. Make sure
  `HTTP_TRUSTED_PROXIES` is right, or one attacker locks out everyone behind
  the proxy. Restrict the admin center with the admin IP allowlist and
  require TOTP/passkeys (`ADMIN_REQUIRE_MFA`). Block persistent source
  networks at the firewall.

### Restore from backup

Files (mail, DKIM keys, DAV, Sieve, TLS, quarantine) come from the file
backups in `backups/files/rmail-<time>`; accounts and settings from the
PostgreSQL dumps in `backups/db`. The outbound queue spool (`data/queue`:
accepted mail not yet delivered) lives only on the filesystem and is in
neither backup: keep the old `data/queue` whenever the old data directory
still exists, because mail that was queued when the data was lost cannot be
recovered (its senders saw it accepted). File backups are a manifest plus
hashed objects, so always restore into a new directory first:

```sh
mkdir restore && sudo chown 10001:10001 restore
dc run --rm -v "$PWD/restore:/restore" rmail backup restore /backups/rmail-<time> /restore/data
```

(`rmail backup restore <backup-dir> <new-data-dir>` refuses an existing
target and checks every hash.)

- **Whole server**: keep rmail stopped until both the database and the
  files are back.

  ```sh
  dc down
  dc up -d postgres
  until dc exec -T postgres pg_isready -U rmail_bootstrap -d rmail; do sleep 2; done
  dc exec -T postgres psql -v ON_ERROR_STOP=1 -U rmail_bootstrap -d rmail -c 'DROP SCHEMA IF EXISTS rmail CASCADE'
  dc exec -T postgres pg_restore --exit-on-error -U rmail_bootstrap -d rmail < backups/db/<newest>.dump
  mv data data.old && mv restore/data data
  # Queued, undelivered mail is not in any backup: carry it over if it survived.
  [ -d data.old/queue ] && rm -rf data/queue && mv data.old/queue data/queue
  sudo chown -R 10001:10001 data
  dc up -d
  ```

  (An `age`-encrypted dump: `age -d -i <key> <dump>.age | dc exec -T postgres
  pg_restore ...`.)
- **One mailbox**: copy `restore/data/domains/<domain>/<user>/Maildir`
  over the live one's folders while the mailbox is not in use (or into a
  new folder such as `.Restored/` with its own `cur/new/tmp`); IMAP and the
  webmail see the files on the next refresh.
- **One message**: find it in the restored Maildir (`grep -rl
  'Message-ID: <...>' restore/data/domains/<domain>/<user>/Maildir`) and
  copy the file into the live `Maildir/new/` (owner 10001).
- A mailbox deleted in the admin center within 30 days is still under
  `data/deleted-mail/`; move its folder back to `data/domains/<domain>/<user>`
  after re-creating the mailbox.
- A delete removes everything kept for the address (preferences, push
  subscriptions, shares, app passwords, allow/block lists, calendars,
  contacts, filters, device partnerships). If the stored mail or those files
  cannot be removed (a full disk), the delete answers 500 and the address
  stays reserved: no mailbox or alias takes it until rmail has finished the
  cleanup, which it retries at start and every five minutes. While one is
  pending rmail is degraded (`mailbox_cleanup_pending`); list them with
  `SELECT * FROM rmail.mailbox_pending_cleanup` and, after removing
  `data/domains/<domain>/<user>` and the address's DAV data by hand, free the
  address with `DELETE FROM rmail.mailbox_pending_cleanup WHERE address = '...'`.

### DNS records missing

Servers > DNS health (DNS wizard) lists, per domain, the records to publish
(MX, SPF, DKIM, DMARC, optional autoconfig/autodiscover, PTR) with the live
value and whether it matches; "Test setup" also verifies a DKIM signature
against live DNS and can send a real test message. Publish what is marked
missing at your DNS provider, wait for the TTL, and check again. The PTR
record is set at the provider of the server's IP, not in the domain's zone.

### Alerts not arriving

1. Reporting > alerting: alerting is off by default; check it is on, the
   channels are filled in, and press "Send test alert"
   (`POST /api/v1/admin/alerts/test`).
2. Mail alerts go through the queue with a null sender: look for them in the
   queue and message trace; a remote server that refuses null senders or
   a blocklisted IP stops them.
3. Webhooks must be `https://` to a public address, answer within 10 s and
   not redirect.
4. The container itself dying cannot alert from inside: set `HEARTBEAT_URL`
   to an external dead-man's switch, and alert on `backups/db/.last-ok` and
   the container health from the host.

## Other commands

| Command | Purpose |
| --- | --- |
| `rmail serve` | Run all configured listeners |
| `rmail check-config` | Validate the configuration without network or file access |
| `rmail doctor` | All server checks as one OK/WARN/FAIL list with hints; exit 1 on any FAIL (`docker compose exec rmail rmail doctor`) |
| `rmail healthcheck [target]` | Health check; targets include `http`, `database`, `smtp`, `imap`, `rspamd`, `clamav`, `redis`, `disk`, `quota` |
| `rmail quota ...` | Show and set user and domain quotas |
| `rmail backup create\|restore\|verify ...` | File backup, full restore into a new data directory, and verification of the data directory backups |
| `rmail admin notify <username> <address>\|off` | Set or remove an admin's notice address |
| `rmail --version` | Print the version |

## Troubleshooting

Fatal startup errors name the cause, the file or address, a fix and the
section below.

### Expired certificate

rmail starts anyway with an expired certificate (log line `warning:
certificate ... expired on ...`), serves it, reports degraded and mails the
admins every day. Clients warn or refuse to connect until it is renewed. Renew
the certificate where it is issued and put the new files in place (`/certs`);
rmail reloads them within `TLS_RELOAD_INTERVAL` without a restart. A key
that does not match, a broken chain or unreadable files still stop startup.

### rmail does not start

Read the last `rmail:` line of `docker compose logs rmail`: it names the
setting or file and the fix. Configuration errors name the variable in
`rmail.compose.env`; TLS errors name the certificate or key file (missing
mount, wrong path, key that does not match, incomplete chain).

### Port already in use

`cannot open the ... listener on <address>: the port is already in use`:
another process (often an old mail server or a second rmail) holds the port.
Stop it, or change the matching bind setting (`SMTP_BIND`, `IMAP_BIND`,
`HTTP_BIND`, ...).

### Database unreachable

`the database is unreachable`: check that the PostgreSQL container runs and
that `DATABASE_URL` (host, password) is right. `the database schema does not
match`: run the migrations (`docker compose run --rm migrate`) and start
again.
