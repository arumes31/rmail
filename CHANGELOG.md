# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Images are published
from `main` and tagged with the short commit SHA, so entries are grouped by
date until versioned releases start.

## [Unreleased]

### Added

- README demo of the webmail (recorded by `scripts/record-demo.sh`), animated
  banner and feature graphics, contributing guide, security policy, code of
  conduct, issue and pull request templates.
- Playwright accessibility test for the app launcher and dialog focus handling.

### Changed

- Playwright 1.66.0 for the UI lab image and both test clients.
- The antispam LLM image uses Qwen3.5-4B instead of 9B and runs without the
  server's prompt cache, which Rmail never used. With 4 threads it needs less
  than half the CPU time per message of the 9B with 8, and less memory, but it
  called 2 of 49 genuine messages fraud (9B: none), which matters with
  `ANTISPAM_MODE=enforce`. Lower `LLAMA_THREADS` in your own compose file too.

### Fixed

- Mail from the server's own users and apps to a forward-only address goes to
  its target, like mail from outside. It bounced with "Filter forwarding is not
  configured" or stayed in a mailbox nobody reads.
- Filters that forward and vacation replies work without the undocumented
  `ALIAS_STORE_DIR`. Check old filter scripts before you update: their forwards
  and replies start to work.
- Own mail to a disabled mailbox bounces with 5.2.1, like mail from outside.
  Outside mail to a list with a disabled member is still stored there, but the
  member's filter no longer runs.
- A SIGTERM or SIGINT that arrives while `serve` is still starting, after its
  services began running, now shuts them down gracefully instead of killing
  the process.
- Backup restore rejects folder entries such as `..` that would escape the
  Maildir.
- Webmail dialogs keep keyboard focus inside and return it to the opener, also
  when one dialog opens from another; the
  app launcher reports its state; the message list shows a focus outline.
- Admin passkey rename and removal use the app's own dialogs and translations.
- Directory fsync and ActiveSync state write failures are logged instead of
  dropped; the greylist is saved atomically; panics log only their location.
- The contact favorite star keeps 3:1 contrast on dark rows.

## 2026-12-12

### Changed

- rustls 0.23.48 through one provider helper; dependency updates for
  PostgreSQL 18, Playwright 1.65.2, Rust 1.100.1 and Alpine 3.25.

### Fixed

- Audit fixes across mailbox lifecycle, mail flow, IMAP sync, webmail, admin,
  operations, updates and backups (#171–#177).

[Unreleased]: https://github.com/arumes31/rmail/compare/5dd9272...HEAD
