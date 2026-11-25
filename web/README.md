# Rmail web and admin surfaces

Rmail serves three browser surfaces from the binary.

| Surface | Route | Source | Asset prefix |
| --- | --- | --- | --- |
| Web client | `/web/` | `web/mail/` | `/assets/web.*` |
| Admin center | `/adm/` | `web/adm/` | `/assets/adm.*` |
| Quarantine | `/quarantine/` | `web/quarantine/` | `/assets/quarantine.js` |

`/webmail` and `/admin` are compatibility redirects to `/web/` and `/adm/`.
`/` also redirects to `/web/`. The Rust router that embeds these files lives in
`crates/rmail/src/web_ui.rs`.

## Assets and licensing

- **Selawik** (`web/shared/fonts/selawik-*.ttf`) is the text font.
  OFL-1.1. License: `web/shared/fonts/OFL-Selawik.txt`.
- **Lucide** (`web/shared/fonts/lucide.woff2`, lucide-static 1.63.0) is the
  icon font. ISC. License: `web/shared/fonts/LICENSE-lucide.txt`.
  `web/shared/icons.css` maps each `icon--Name` class to a Lucide glyph.
- Everything else is written for Rmail.

The font stack prefers a locally installed system font and falls back to the
bundled Selawik files. No external CDN is used.

## Admin center: real admin API

The admin center is the product UI for the authenticated admin API mounted by
`main.rs` (`crates/rmail/src/admin_api.rs`). It ships no data and no
credentials; nothing is shown until the operator signs in.

Sign-in flow:

1. `POST /api/v1/admin/session` with `{"username","password"}` returns
   `{"token","role","username","expires_at"}`. Admin users are dedicated
   accounts created with `rmail admin add <username>` (stored in
   `rmail.admin_users`); usernames never contain `@`, and mailbox
   credentials are never accepted. When sign-in fails or is unavailable the
   form tells the operator to create an admin with `rmail admin add
   <username>`. There is no token-entry fallback: `ADMIN_API_TOKEN` is a
   machine credential for automation that sends it as `Authorization:
   Bearer` directly.
2. The token is kept in a JavaScript variable only (no `localStorage`,
   `sessionStorage` or cookies) and sent as `Authorization: Bearer` on every
   call. Reloading the page signs out.
3. Any `401` returns to the sign-in screen. "Sign out" calls
   `DELETE /api/v1/admin/session`.

Pages wired to endpoints (all under `/api/v1/admin`):

| Page | Endpoints |
| --- | --- |
| dashboard | `GET /status`, `GET /status/thresholds` |
| mail flow > queue | `GET /queue`, `GET /queue/{id}`, `POST /queue/{id}/retry`, `DELETE /queue/{id}` |
| protection > quarantine | `GET /quarantine?limit=&before=`, `GET /quarantine/{id}`, `POST /quarantine/{id}/release`, `DELETE /quarantine/{id}` |
| reporting > mailbox usage | `GET /quota`, `POST /quota/user`, `DELETE /quota/user/{address}`, `POST /quota/domain`, `DELETE /quota/domain/{domain}`, `POST /quota/warn`, `POST /quota/refresh` |
| reporting > server status | `GET /status`, `GET /status/thresholds` |
| servers > connections | `GET /diagnostics/connections` |
| servers > certificates | `POST /tls` |
| servers > Redis | `POST /redis/flush` |

Optional routers exist only when configured (quota: `QUOTA_STORE_DIR`;
certificates: TLS files; Redis: `REDIS_ADMIN_URL`;
quarantine: application database pool). An unmounted route answers `404`
without a JSON error body, and the page then shows "Not configured".
Remove, delete, release, certificate replacement and Redis flush ask for
confirmation first.

Every navigation entry has a backend; "Not available yet" only appears for an
unknown route. Organization > sharing lists and changes the calendar and
address book shares of all mailboxes (`/api/v1/admin/sharing`); recipients >
migration copies a remote IMAP account into a mailbox (`/api/v1/admin/migration`,
folders and flags, reruns copy only new mail, the remote password is dropped
when a run ends). No sample data is rendered anywhere.

## Web client

The web client signs in with a mailbox address and password. It shows
folders, the message list and a reading pane, and supports compose, reply,
forward, drafts, flags, search and attachments. Settings cover identities,
automatic replies, inbox rules and the password. Calendar, contacts and tasks
use the same session. All calls go to `/api/v1/user/*`. The session token
lives in the tab's `sessionStorage` and is cleared on sign-out or a `401`.

## Security

- Pages and assets are embedded in the binary; no CDN.
- Documents carry a CSP with `script-src 'self'` (no `unsafe-inline`),
  `frame-ancestors 'none'`, plus `X-Frame-Options: DENY`, `nosniff` and
  `Referrer-Policy: same-origin`.
- All server values are rendered with `textContent`/`createElement`; the
  scripts contain no `innerHTML`. Dialog strings are always text.
- Admin API responses carry `Cache-Control: no-store`.

## Layout files

```text
web/
  mail/index.html          web client shell
  mail/web.css             web client styles
  mail/web.js              web client entry module: imports mail/js/*, then runs each boot()
  mail/js/web-*.js         ES modules by area: core (helpers, API, state), signin, folders,
                           list, reader, commands, compose, settings, folderadmin, calendar,
                           todo, contacts, shell (notifications, shortcuts, start). They
                           import each other by "/assets/web-*.js"; the server versions
                           those URLs (?v=) like the page's. Top-level side effects live in
                           each module's boot(), which web.js calls in a fixed order.
  adm/index.html           admin shell
  adm/adm.css              admin styles
  adm/adm.js               admin sign-in, admin API calls, pages
  quarantine/              end-user quarantine page
  shared/base.css          tokens, controls, dialogs, toasts, avatars
  shared/icons.css         icon classes (Lucide glyphs) and font faces
  shared/fonts/            Selawik and Lucide fonts plus licenses
```
