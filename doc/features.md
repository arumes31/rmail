# Features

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
  Clean ClamAV verdicts are cached by the SHA-256 of the exact message
  bytes for 24 hours (at most 10,000 in memory; infected mail and errors
  never; all forgotten when the ClamAV signature version changes), so one
  message to many recipients or a resend is scanned once. Attachments are
  not cached on their own: ClamAV has mail-context signatures, so a clean
  verdict for a file alone does not clear the message it travels in.
  A quarantine digest lists the newest 100 new held messages and says how
  many more there are. Digests give each item the spam filter held (marked
  `X-Rmail-Hold: spam` at hold time) a one-click release link
  (valid 7 days, signed with a key derived from `RMAIL_SECRET_KEY_FILE`). It
  opens a confirm page (opening it changes nothing); its button releases
  that one message to that recipient, trains it as ham, and works once.
  Phishing verdicts, mail-rule (admin policy) holds, imported entries and
  entries held before this marker existed get no link and the endpoint
  refuses them; mail-rule holds show as reason `policy`. The same holds for
  a signed-in user: they release their own spam-filter holds and can see
  and delete the others, which only an administrator releases.
- **Login protection**: failed logins count per client and account
  (throttle) and per address (IMAP/ManageSieve bans). Password spraying is
  detected over IMAP, SMTP AUTH, webmail, ManageSieve, DAV and ActiveSync:
  one real client address (behind the web proxy: the forwarded address)
  failing for 5 or more different accounts within 10 minutes, or 20 or more
  accounts failing from 5 or more addresses within 10 minutes, blocks those
  addresses from every mail login for 24 hours and mails the admins (notice addresses and the limit-notice
  admin; at most one mail an hour, listing every detection). Addresses with
  a successful login in the last 30 days are never blocked (shared NAT,
  families); bans show and can be lifted on the sign-in log page.
- **Delivery**: durable PostgreSQL-backed queue, outbound MX planning, DSN
  bounces, aliases, forwards, catch-all and redirect-only addresses, Sieve
  filters.
- **Mail access**: IMAP over Maildir, ManageSieve, LMTP, per-user and
  per-domain quotas. ManageSieve keeps inactive scripts too (under
  `SIEVE_STORE_DIR/managesieve/`); only the active one runs at delivery. A
  stored script that no longer validates is skipped with a log line (that
  mailbox gets plain delivery) instead of stopping the server. A script
  whose `redirect` target is not an address, or that nests deeper than
  delivery can run, is refused on upload. Oversized message headers are cut
  for the filter (1000 fields, 64 KiB each), so the script still runs.
  A mailbox holds at most 64 folders: `CREATE` beyond that is refused, and a
  `fileinto` to a new folder beyond it is kept in INBOX. Mail to an alias
  reaches every member that can take it. If a member fails, the message as
  a whole is deferred (when any member failed temporarily) or refused, and
  a retry stores no second copy for the members that already have it. A quota can only be set for an address a
  mailbox can have, and a stored entry that is not one is skipped with a
  log line. A safe sender does not exempt mail this server found forged
  (`dmarc=fail`).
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
  SEARCH BODY and TEXT look at the decoded text: text parts decoded from
  base64/quoted-printable and their charset (TEXT also the RFC 2047-decoded
  header fields), case-insensitive substrings as RFC 9051 defines them
  ("port" finds "report"), within the same `max_search_bytes` read budget;
  the webmail's word-start index is not used for IMAP.
- **Webmail** at `/web/`: conversation view, inline images, forwarding with
  attachments, all attachments as one ZIP, folder subscriptions shared with
  IMAP, copy to folder, emptying Trash and Junk, contact groups with vCard
  import/export, canned responses, selecting several messages (checkboxes,
  Ctrl/Shift+click, Ctrl+A) to move (also by drag and drop onto a folder),
  delete or flag them together, search in the current folder, all folders
  (without Trash and Junk) or all folders with Trash and Junk (operators
  `from:` `to:` `cc:` (To or Cc, like `to:`) `subject:` `body:`
  `has:attachment` `is:unread` `is:flagged` `before:`/`after:`
  `larger:`/`smaller:` (`200K`, `5M`, `1G`), `in:<folder>` (searches that
  folder) and "phrases", listed by the `?` next to the search box, with
  contact and recent-correspondent suggestions while typing `from:`, `to:`
  or `cc:`; words match from their start,
  ignoring case and accents, so "muller" finds "Müller" and "invoic" finds
  "invoices" but "port" does not find "report"; an advanced search form, text
  attachments searched too (not PDFs), the text of large mail too (up to
  64 MiB, attachments not decoded; the first 1 MiB of text and of text
  attachments each), newest first across folders, 200 hits a
  page with "Search older mail" going on from the last one, matching
  contacts, events and tasks shown above the mail hits; a new search cancels
  the one still running; a per-account index in the account's own Maildir,
  grown by searches and left out of backups and quota, answers mail it has
  seen without reading it again),
  filter settings (spam to Junk, up to 50 inbox rules that can be reordered, turned
  off, filtered, created from a message and run on the mail already in the
  Inbox, or a hand-written Sieve script), passkey sign-in, a list of the account's signed-in browser sessions (browser, IP, last use; sign out one or all others), a sender check
  badge from the MX's own Authentication-Results (with lookalike-sender
  warnings), printing, attachment previews (PDF and images; text, logs and
  code by file name up to 2 MiB as plain text; CSV as a table of at most 500
  rows; an attached `.eml` as its decoded headers and plain text, never its
  HTML; MP3/OGG/WAV/MP4/WebM up to 50 MiB in `<audio>`/`<video>` from a
  `blob:` URL; SVG and HTML are never previewed), message source and `.eml`
  download, List-Unsubscribe (a `mailto:` link opens a prefilled message, an
  `https:` link opens in the browser; RFC 8058 one-click when the message has
  `List-Unsubscribe-Post: List-Unsubscribe=One-Click`, our own
  Authentication-Results say `dkim=pass` and `dmarc=pass` and a DKIM-Signature of the From
  domain (or a parent domain) lists both List-Unsubscribe fields in `h=`:
  after a confirmation the server POSTs `List-Unsubscribe=One-Click` itself,
  https only, to public addresses only (checked again after DNS), no
  redirects, no cookies, 10 s, only the status line read, 10 per account and
  hour, then offers "Block sender" and "Move to Junk". Before the POST the
  server verifies that covering signature itself with the key in DNS (via
  `OUTBOUND_DNS_SERVER`; simple or relaxed canonicalization, no `l=`); a
  DNS failure means no one-click for that request, and the reader falls
  back to the unsubscribe page or mailto link) and search hits highlighted in the plain-text view, pinned
  messages (listed first), coloured labels, folder colours and icons, and
  collapsible subfolders whose unread mail counts on the parent. The folder
  right-click menu also adds a folder to Favorites (listed at the top), moves
  it up or down among its siblings, shows the unread or the total count, and
  sets archive and retention policies: move mail to Archive after 1 or 5 years
  (or a custom number of days), delete it after a week to 5 years (to Trash; in
  Trash and Junk for good, counted from when the mail entered the folder),
  "never delete", or "use the parent folder's
  policy". The server applies policies hourly by arrival date (at most 10,000
  messages per mailbox and run); they are stored with the webmail preferences
  and follow a folder when it is renamed or deleted; an ID file
  (`rmail-folder-id` in the folder's Maildir directory) ties each policy to its
  folder, so a recreated folder of the same name gets none. Pins and
  labels are IMAP keywords, stored per folder in Dovecot's `dovecot-keywords`
  format (at most 26 per folder), so IMAP apps and migrated Dovecot mail share them.
  A message can become a To Do task (its note links back to the message) or
  block its sender (an inbox rule "From contains -> Delete" plus a move to
  Junk; refused while a hand-written Sieve script is in use); a banner marks
  the first message from someone who is not a contact, not trusted and not
  in the newest 200 sent messages; invitations show overlapping events of
  your own calendar. Sending holds every message 10 s in the queue (its Date
  header is the end of the hold; the queue is woken then) with "Sent — Undo"
  for those 10 s: Undo cancels it like a scheduled send (back to Drafts, the
  Sent copy removed) and reopens it in the compose pane, Bcc included. Send
  later offers "In 1 hour", "Tomorrow 8:00", "Monday 8:00" (local time) or a
  picked time. Snooze (later today = 3 hours, tomorrow 8:00, next Monday
  8:00 or a picked time, up to a year) moves mail to a "Snoozed" folder,
  visible to IMAP apps, and records the time in `rmail-snooze.json` in the
  account's own Maildir, keyed by the Maildir file name so it survives
  restarts and moves; a once-a-minute sweep moves due mail back to the Inbox
  unread, and mail an IMAP app moved out of Snoozed just loses its entry.
  The reader shows "Snoozed until …" with "Unsnooze"; shared mailboxes are
  never snoozed. New mail arrives by push (`GET /api/v1/user/mail/events`,
  read with `fetch` so the token stays in the Authorization header; at most
  3 streams per account and 200 in all, ended after 10 minutes or when the
  session ends) with polling as the fallback.
  The webmail is an installable app (manifest and a service worker at
  `/web/sw.js`, scope `/web/`). This is safe because the worker caches only
  the static app shell (page, CSS, JS, fonts) under the asset version of the
  deploy, so a deploy replaces it; it never intercepts or stores API
  responses, mail or attachments, so nothing is readable offline. The token
  still lives only in the tab's sessionStorage.
  Web Push (opt-in per browser in Settings): when a new message appears in
  the Inbox, the server sends a push without any payload (VAPID only, the
  P-256 key JMAP push uses, kept sealed in PostgreSQL), so the push service
  learns nothing about the mail; the service worker shows a generic "New
  mail" notification that opens webmail. Subscriptions are stored per
  account in `rmail.webmail_push_subscriptions` (endpoint only, at most 10
  browsers), checked every 15 s, at most one push per browser and minute
  across instances, and deleted when the push service answers 404 or 410;
  push service URLs must be https and resolve to public addresses.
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
- **Doctor** (`rmail doctor`, `GET /api/v1/admin/doctor`, "Doctor" card on
  the overview): one OK/WARN/FAIL list with a hint per problem: configuration,
  database reachable and schema version, TLS certificate (expiry, host name,
  key matches), DNS records and DKIM key vs DNS per hosted domain (up to 20),
  PTR and blocklist listing of the server IPs, free space and inodes of
  `/data` and `BACKUP_DIR`, age of the newest complete backup and the last
  verification in `BACKUP_DIR/.last-verify` (free text; "ok"/"fail" words
  decide), queue (waiting, deferred, oldest), rspamd/ClamAV/Redis, alerting
  recipients. The CLI exits 1 when any check fails, 0 otherwise.
- **MTA-STS policy**: rmail serves `/.well-known/mta-sts.txt` (RFC 8461,
  CRLF, `text/plain`) for every host name, so `mta-sts.<domain>` only needs
  to reach rmail's HTTPS listener: `mode` from `MTA_STS_MODE`
  (`testing` default, `enforce`, `none`), `mx: MAIL_HOSTNAME`, `max_age`
  604800 for enforce, else 86400.
- **DNS wizard and domain health** (servers -> DNS health): for each accepted
  domain the records to publish (MX, SPF, DKIM, DMARC, optional
  autoconfig/autodiscover, MTA-STS `_mta-sts` TXT with the exact `id` of the
  policy rmail serves and the `mta-sts` CNAME, TLS-RPT `_smtp._tls` TXT, SRV
  `_imaps`/`_submission`/`_submissions`/`_caldavs`/`_carddavs`/`_autodiscover`
  (shown, not checked), PTR of the server IPs) with one-click copy, the
  live value and whether it matches, plus a 0-100 score with grade (MX, SPF
  including this server, DKIM, DMARC policy, forward-confirmed reverse DNS,
  blocklists); the grade also shows on the accepted domains list. **Test
  setup** (full admins) runs these checks plus a DKIM test signature verified
  against the key in live DNS and the `MAIL_HOSTNAME` certificate (names,
  expiry within 14 days), and optionally sends a real test message from
  `postmaster@<domain>` to an outside address through normal submission
  (five send attempts per hour per admin, failed attempts included; checks
  without a recipient are unlimited) and follows its delivery in the message trace, all
  from what rmail itself observes (`POST /api/v1/admin/setup-test`). With
  "Also test receiving" (preselected by **Test mail flow** on the overview)
  it also sends an inbound probe to the domain's own public MX on port 25 the
  way an outside sender would (verified STARTTLS required, EHLO
  `MAIL_HOSTNAME`, `MAIL FROM:<postmaster@domain>`, DKIM signed) to a random
  single-use `rmail-probe-<hex>@domain`; the MX skips greylisting for that
  name, runs its usual checks and filter, records the SPF/DKIM/DMARC and spam
  verdict and deletes the probe, so no mailbox sees it. The result lists the
  steps (MX/STARTTLS, SPF, DKIM, DMARC, spam, acceptance) next to the
  outbound ones; an unreachable own MX is reported as a warning (hairpin NAT:
  test from outside). Same five-per-hour limit. DMARC `rua=` is not suggested
  because rmail does not process aggregate reports. **Blocklist monitoring** checks the server's public IPs (entered on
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
  password keep working until the password changes. **Sign in as this
  user** (full admin accounts only: not domain admins or API tokens, after
  a fresh password/TOTP step-up) opens the webmail in a new tab with a
  one-time code (60 s, in the URL fragment, exchanged by `POST
  /api/v1/user/session/impersonate`) for a session of at most one hour that
  is never renewed and counts toward the mailbox's 20 sessions. It reads and
  sends mail like the user (an explicit grant without the password) but
  cannot change the password, passkeys, app passwords, phone setup links or
  other sessions; the webmail shows a red "Signed in as ... by admin ..."
  banner with "End session", and the user's session list names the admin.
  The audit log records the start (`mailbox.impersonate`: admin, mailbox,
  IP) and an ended session (`mailbox.impersonate.end`); the user is not
  notified. Disabled mailboxes are refused. **Shared mailboxes**: an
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
  64 MiB (attachments not decoded; larger ones by header only); one request reads at most 256 MiB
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
  Answering someone else's invitation in a CalDAV client (changing your own
  status, or a single instance's) mails the organiser a REPLY as you, the same
  way, also for a meeting already over; deleting an invitation you had not
  declined declines it. Nothing is sent for a re-save without a new answer,
  or when your ATTENDEE has `SCHEDULE-AGENT=CLIENT` or `NONE`.
  This is iMIP only, not RFC 6638 server scheduling (`calendar-auto-schedule`,
  schedule inbox and outbox are not advertised, because RFC 6638 clients would
  then stop mailing themselves and expect Schedule-Tag, invitations delivered
  into the calendar and SCHEDULE-STATUS): clients that mail invitations
  themselves are skipped by
  User-Agent (`ITIP_CLIENT_AGENTS`, default Thunderbird, Evolution and eM
  Client) or per `SCHEDULE-AGENT=CLIENT`; Apple Calendar/iOS and DAVx5 rely
  on the server to send them. The web calendar invites too: a new event takes
  attendees and a room or equipment, and its later changes and deletion send
  updates and cancellations the same way.
- **Free/busy**: users see when mailboxes of their own domain (and its
  resources) are busy, as time ranges with BUSY or BUSY-TENTATIVE only, never
  titles or details. Transparent and cancelled events do not count; recurring
  events are expanded within the asked range (the rules the web calendar
  expands; a series using other rule parts, such as BYMONTHDAY, BYSETPOS,
  monthly or yearly BYDAY or RDATE, counts as busy from its first instance to
  the end of the asked range, so it may over-report but never misses one).
  Mailboxes of other domains
  on the same server show their free/busy only when their owner ticked "Share
  my free/busy with users of other domains on this server" in the web
  calendar settings (off by default). Everything else (no such address, an
  alias, an external address, an other-domain mailbox that did not opt in)
  answers the same "unknown", so free/busy never tells whether an address
  exists. The web invite dialog shows it for the attendees and the domain's
  rooms ("Check availability"; `GET /api/v1/user/calendar/freebusy`, at most
  31 days and 20 addresses, 30 queries a minute per user). CalDAV clients
  get it for their own (or shared) calendars with the `free-busy-query`
  REPORT (RFC 4791 7.10, at most 366 days). RFC 6638 scheduling (schedule
  outbox POST of a VFREEBUSY for other users) is not implemented and not
  advertised.
- **Resources (rooms, equipment)**: the admin center marks a mailbox as a
  room or equipment (optional capacity). A new resource gets a random password
  nobody knows, so it cannot sign in (an admin who sets a password can sign in
  as it, e.g. to read its mail). When a user of the resource's domain invites
  it (web calendar, CalDAV, ActiveSync or a client that mails invitations
  itself through submission), the resource answers: a free slot is filed in
  its calendar and accepted, a taken one is declined with a comment naming
  only the time of the booking in the way. Every instance of the request is
  checked against every booking over the request's whole span, and a booking
  always occupies the resource, even one marked "show as free". Updates move
  the booking (or give it up when the new time is taken), cancellations
  remove it. Requests the check cannot cover completely are declined with a
  comment instead of guessed: no end or nothing ahead, an open-ended series
  (no COUNT or UNTIL), a series reaching more than five years past its start
  or over 500 instances, recurrence the expander cannot handle (BYMONTHDAY,
  BYSETPOS, monthly or yearly BYDAY, RDATE: "Recurrence rule not supported by
  automatic booking; please book single occurrences or contact the resource
  manager"), or a resource calendar too full to read for that span. Such a
  series already in a resource calendar blocks every slot from its first
  instance on, so a resource is never double-booked. Check and write hold a
  file lock in the resource's calendar folder, also across instances sharing
  the data directory. Only mail sent by the signed-in organiser (or one of
  its send-as aliases) of the same domain books, decided by the submission
  login, never by a header. Immediate sends book in submission; scheduled
  sends ("Send later", and the undo-send hold) book when the queue releases
  them, as the mailbox that scheduled them, so a send cancelled in time books
  nothing. Invitations from other domains or from outside, and any delivered
  mail, are just filed in the resource's mailbox and change nothing. Anyone
  in the domain can book. A REQUEST for single instances only is left as
  mail.
- **Version**: `0.1.<commits on main>+<short sha>`, computed by CI
  (`scripts/version.sh`) and built in as `RMAIL_VERSION`; shown by
  `rmail --version`, `/version`, the admin center footer and system page,
  the webmail settings and the image label `org.opencontainers.image.version`
  (`<crate version>-dev` for builds without it).
- **Certificates**: file-based TLS with live reload; ACME with HTTP-01 or
  DNS-01 (Cloudflare, deSEC, DigitalOcean, Hetzner, or an external command).
  The certificates page shows expiry, issuer, names and, with ACME, the last
  attempt, its result and the next check; "Renew now" is audited and refused
  within 10 minutes of the last request or attempt and during failure backoff.
  An expired file certificate does not stop startup: rmail serves it, reports
  degraded and mails the admins daily until a renewed one is reloaded (a key
  mismatch, broken chain or unreadable file still does).
- **Degraded health and admin notices**: `/readyz`, the monitoring API and
  the dashboard report "degraded" with reasons (expired or soon expiring
  certificate, rspamd/ClamAV down, file backup overdue) while the container
  stays healthy. Each admin account can have a notice address; certificate
  expiry mails (from 7 days ahead, once a day) and critical alerts (backup
  overdue, free space below `MIN_FREE_BYTES`) go to all of them even with
  alerting off, falling back to `LIMIT_NOTICE_ADMIN`, `OUTBOUND_POSTMASTER`
  or `postmaster@`. A red dashboard banner says when alerts reach nobody.
  Fatal startup errors name the file or address, the fix and a runbook
  section in `doc/operations.md`.
- **Operations**: liveness/readiness endpoints, token-protected monitoring
  API, syslog, log retention, heartbeat pings, message trace (subjects can be
  left out with `MESSAGE_TRACE_SUBJECTS=false`; refusals at RCPT and
  greylisting are traced with the client address, at most 20 per client and
  minute plus one "N more suppressed" row; a "why" column explains each
  refusal in plain English; filters by sender, recipient, Message-ID, client
  IP and time; a row opens a timeline of every event of that message, done
  only once every recipient was delivered, bounced or refused, else
  `partial`), login audit, backup/restore
  (incremental, content-addressed file backups with a weekly SHA-256
  verification and critical alert mail; mailboxes, folders or single messages
  restored from the admin center back into their original folders, skipping
  messages still there) and encrypted secrets at rest (`RMAIL_SECRET_KEY_FILE`). The key file is
  required: without it rmail does not start, unless
  `RMAIL_ALLOW_PLAINTEXT_SECRETS=true` (labs and tests), which stores admin
  TOTP seeds and relay passwords as plaintext and logs a warning. Create one
  with `openssl rand -base64 32`, mount it as in `compose.yaml` and keep
  a copy apart from the database backups; existing plaintext values keep working
  and are sealed the next time they are saved.
