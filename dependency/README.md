# Dependency Inventory: Rmail

Generated from `Cargo.toml` files, `Cargo.lock` (261 packages), `rust-toolchain.toml`, `Dockerfile`, `compose.lab.yaml` and `codec/components.json`.

## Languages & runtimes

| Runtime | Version | Source |
| --- | --- | --- |
| Rust | 1.99.1 (MSRV `rust-version = 1.94`, edition 2024) | `rust-toolchain.toml`, `Cargo.toml` |
| Rust build image | `rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8` | `Dockerfile` |
| Runtime image | `debian:bookworm-slim@sha256:7ff6ba31527b9e336162fa061746c366c4b2032f4d2cff2078bea43f78efe3f8` | `Dockerfile` |
| Node (codec worker) | 24.22.1 (linux-x86_64, ABI 137) | `codec/components.json` |
| PostgreSQL (lab) | 18 (`postgres:18-bookworm@sha256:bbf83594798e144bff365a9c191c5d779f181fb3135902064ab8ff11918020fc`) | `compose.lab.yaml` |
| nginx (lab) | `nginx:stable-trixie@sha256:a7675fcee220f59b4a99f7098c06a0d5d999c2c0ee37c0211efb780536e5cb20` | `compose.lab.yaml` |

## Direct Rust dependencies (production)

| Name | Resolved | Declared | purl | Scope | Direct? | Crate |
| --- | --- | --- | --- | --- | --- | --- |
| tokio | 1.54.1 | `1.53.3` | `pkg:cargo/tokio@1.54.1` | production | yes | rmail |
| axum | 0.8.9 | `0.8.9` | `pkg:cargo/axum@0.8.9` | production | yes | rmail |
| axum-server | 0.8.0 | `0.8.0` | `pkg:cargo/axum-server@0.8.0` | production | yes | rmail |
| sqlx | 0.9.0 | `0.9.0` (postgres, rustls-ring) | `pkg:cargo/sqlx@0.9.0` | production | yes | rmail |
| rustls | 0.23.46 | `0.23.46` | `pkg:cargo/rustls@0.23.46` | production | yes | rmail, rmail-tls |
| tokio-rustls | 0.26.6 | `0.26.4` | `pkg:cargo/tokio-rustls@0.26.6` | production | yes | rmail |
| sha-crypt | 0.6.0 | `=0.6.0` | `pkg:cargo/sha-crypt@0.6.0` | production | yes | rmail |
| sha2 | 0.11.0 / 0.10.9 | `=0.11.0` / `0.10.9` | `pkg:cargo/sha2@0.11.0` | production | yes | rmail, legacy / tls |
| md-5 | 0.11.0 | `=0.11.0` | `pkg:cargo/md-5@0.11.0` | production | yes | rmail |
| zeroize | 1.9.1 | `=1.9.1` | `pkg:cargo/zeroize@1.9.1` | production | yes | rmail |
| base64 | 0.22.1 | `=0.22.1` | `pkg:cargo/base64@0.22.1` | production | yes | rmail |
| idna / idna_adapter | 1.1.0 / 1.2.1 | `=1.1.0` / `=1.2.1` | `pkg:cargo/idna@1.1.0` | production | yes | rmail |
| url | 2.5.8 | `=2.5.8` | `pkg:cargo/url@2.5.8` | production | yes | rmail |
| tempfile | 3.27.0 | `=3.27.0` | `pkg:cargo/tempfile@3.27.0` | production | yes | rmail |
| serde / serde_json | 1.0.229 / 1.0.154 | `1.0` | `pkg:cargo/serde@1.0.229` | production | yes | all |
| libc (Linux) | 0.2.191 | `=0.2.191` | `pkg:cargo/libc@0.2.191` | production | yes | rmail |
| rusqlite | 0.37.0 | `0.37` (bundled) | `pkg:cargo/rusqlite@0.37.0` | production | yes | rmail-import |
| rustls-pemfile | 2.2.0 | `2.2.0` | `pkg:cargo/rustls-pemfile@2.2.0` | production | yes | rmail-tls |
| x509-parser | 0.18.1 | `0.18.1` | `pkg:cargo/x509-parser@0.18.1` | production | yes | rmail-tls |
| instant-acme | 0.8.5 | `=0.8.5` (ring, rcgen; no default features) | `pkg:cargo/instant-acme@0.8.5` | production | yes | rmail (ACME client) |
| hyper-util | 0.1.21 | `0.1.21` (client-legacy, http1, tokio) | `pkg:cargo/hyper-util@0.1.21` | production | yes | rmail (ACME + DNS-01 HTTPS client) |
| hyper-rustls | 0.27.10 | `=0.27.10` (ring, http1, tls12; no default features) | `pkg:cargo/hyper-rustls@0.27.10` | production | yes | rmail (HTTPS connector) |
| http-body-util | 0.1.5 | `0.1.5` | `pkg:cargo/http-body-util@0.1.5` | production | yes | rmail (bounded response bodies) |
| rcgen | 0.14.10 | `0.14.10` (ring, pem, crypto) | `pkg:cargo/rcgen@0.14.10` | production | yes | rmail (ACME placeholder certificate; also used by instant-acme CSR) |
| time | 0.3.55 | `0.3.55` | `pkg:cargo/time@0.3.55` | production | yes | rmail (placeholder validity) |

Dev-only: rcgen 0.14.10 (rmail-tls tests), rsa 0.9.10, p256 0.13, rand 0.8, time 0.3.55, tower 0.5, rusqlite (tests). Full transitive set: `Cargo.lock` (261 packages).

## Codec bundle (`codec/components.json`)

node 24.22.1, iconv-lite 0.7.3, safer-buffer 2.1.2, iconv 3.0.1, libqp 2.1.3 (MIT), plus glibc/libstdc++/libgcc runtime notices (`codec/notices`).

## CVE check status

Last audit: 2026-11-06T02:00Z, osv-scanner 2.2.4 (Docker) on `Cargo.lock`.

| Advisory | Package@version | Severity | Fixed in | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| RUSTSEC-2026-0385 | ctutils@0.4.2 | n/a (timing) | 0.4.4 | open | Non-constant-time mask generation and u128 comparisons; pulled in by `digest`/`sha-crypt` (production password verification path) |
| RUSTSEC-2025-0134 | rustls-pemfile@2.2.0 | informational (unmaintained) | — | open | Direct dependency of rmail-tls; migrate to `rustls-pki-types` PEM APIs |
| RUSTSEC-2026-0387 | crypto-bigint@0.5.5 | n/a (timing) | 0.7.6 | open (dev-only) | Via p256/elliptic-curve test dependency of rmail-tls |
| RUSTSEC-2026-0459 / CVE-2026-119375 | libsqlite3-sys@0.35.0 (bundled SQLite <3.54) | 6.8 (medium, local) | 0.39.0 | open (not reachable) | Only in the `rmail-import` image. sqlx 0.9.0 caps libsqlite3-sys <0.38 via sqlx-sqlite, which its `json`/`migrate` features pull into any graph with rmail (also with the crate outside the workspace); Debian bookworm/trixie libsqlite3 is unfixed. The import opens copies with `immutable=1` (never reads `-wal`) and refuses a non-empty `-wal` or `-journal` |
| RUSTSEC-2023-0071 / CVE-2023-49092 | rsa@0.9.10 | 5.9 (medium) | none | open (dev-only) | Marvin attack; rsa is only a dev-dependency of rmail-tls tests |
