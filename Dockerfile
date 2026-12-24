FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY web ./web
# Version shown by --version, /version and the admin center: 0.1.<commits>+<sha>
# from scripts/version.sh (CI passes it); empty builds report <crate>-dev.
ARG RMAIL_VERSION=
ENV RMAIL_VERSION=$RMAIL_VERSION
RUN cargo build --locked --release -p rmail -p rmail-import

# Licence notices of the linked Rust crates (cargo-about), kept out of the build
# stage so the tool install stays cached across source changes.
FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS notices
RUN cargo install --locked --features cli cargo-about@0.9.3
WORKDIR /build
COPY Cargo.toml Cargo.lock about.toml about.hbs ./
COPY crates ./crates
RUN cargo fetch --locked && cargo about generate --frozen --fail -o THIRD-PARTY-CRATES.txt about.hbs

# One-shot legacy import (`docker compose --profile tools run --rm import ...`).
# Kept as a separate image to isolate legacy migration code and dependencies.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS import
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
ARG RMAIL_VERSION=
LABEL org.opencontainers.image.version="$RMAIL_VERSION"
ENTRYPOINT ["/usr/local/bin/rmail-import"]

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime-base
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
ARG RMAIL_VERSION=
LABEL org.opencontainers.image.version="$RMAIL_VERSION"
