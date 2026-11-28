FROM rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY web ./web
RUN cargo build --locked --release -p rmail -p rmail-import

# Local verification only. Cargo's artifact messages let the host test runner
# execute the compiled unit/integration tests without writable Cargo caches.
FROM build AS test
RUN rustup component add clippy
RUN cargo clippy --workspace --all-targets --locked -- -D warnings
RUN cargo test --workspace --locked --no-run --message-format=json-render-diagnostics > /build/test-artifacts.json
LABEL io.rmail.local-test="workspace"
USER 10001:10001
ENV HOME=/tmp TMPDIR=/tmp
# Use scripts/test-tls-container.ps1; no tests or services start implicitly.
CMD ["/bin/false"]

# Licence notices of the linked Rust crates (cargo-about), kept out of the build
# stage so the tool install stays cached across source changes.
FROM rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8 AS notices
RUN cargo install --locked --features cli cargo-about@0.9.3
WORKDIR /build
COPY Cargo.toml Cargo.lock about.toml about.hbs ./
COPY crates ./crates
RUN cargo fetch --locked && cargo about generate --frozen --fail -o THIRD-PARTY-CRATES.txt about.hbs

# One-shot legacy import (`docker compose --profile tools run --rm import ...`).
# Separate image so the server image carries no SQLite.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS import
LABEL org.opencontainers.image.title="Rmail import" \
      org.opencontainers.image.description="One-shot import of a legacy mail server data copy into rmail"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /build/target/release/rmail-import /usr/local/bin/rmail-import
COPY LICENSE /usr/share/doc/rmail/LICENSE
COPY LICENSES/ /usr/share/doc/rmail/licenses/
COPY --from=notices /build/THIRD-PARTY-CRATES.txt /usr/share/doc/rmail/licenses/
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 rmail \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /data --shell /usr/sbin/nologin rmail
USER 10001:10001
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/rmail-import"]

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime-base
LABEL org.opencontainers.image.title="Rmail" \
      org.opencontainers.image.description="Self-hosted mail server written in Rust"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /build/target/release/rmail /usr/local/bin/rmail
COPY LICENSE /usr/share/doc/rmail/LICENSE
COPY LICENSES/ /usr/share/doc/rmail/licenses/
COPY --from=notices /build/THIRD-PARTY-CRATES.txt /usr/share/doc/rmail/licenses/
# Debian security fixes published after the pinned base image (Trivy gate).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 rmail \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /data --shell /usr/sbin/nologin rmail \
    && mkdir /data \
    && chown 10001:10001 /data
USER 10001:10001
WORKDIR /data
ENV HTTP_BIND=0.0.0.0:8080
# Mail, web and admin ports.
EXPOSE 8080 8081 25 80 143 443 465 587 993 4190
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/rmail", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/rmail"]
CMD ["serve"]

FROM runtime-base AS runtime
