# Security policy

## Supported versions

Only the latest image (`ghcr.io/arumes31/rmail:latest`, built from `main`)
receives fixes. Update with `scripts/update.sh`; it rolls back on failure.

## Reporting a vulnerability

Please do **not** open a public issue. Report it privately through
[GitHub private vulnerability reporting](https://github.com/arumes31/rmail/security/advisories/new).

Include the affected version (`rmail --version` or the image tag), the steps to
reproduce, and the impact you see. You get an answer within 7 days. A fix is
released as soon as it is ready, and the advisory is published with credit
unless you ask otherwise.

## Scope

In scope: the `rmail` and `rmail-import` binaries, the web UIs under `web/`,
the container image and the compose files in this repository. Third-party
services in the stack (PostgreSQL, rspamd, Redis, ClamAV) should be reported
upstream.
