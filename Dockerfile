FROM rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY codec ./codec
COPY web ./web
RUN cargo build --locked --release -p rmail

# Local verification only. Cargo's artifact messages let the host test runner
# execute the compiled unit/integration tests without writable Cargo caches.
FROM build AS test
COPY --from=codec-runtime / /usr/local/lib/rmail/codec/
RUN chmod 755 /usr/local/lib/rmail/codec/runtime/*
RUN rustup component add clippy
RUN cargo clippy --workspace --all-targets --locked -- -D warnings
RUN cargo test --workspace --locked --no-run --message-format=json-render-diagnostics > /build/test-artifacts.json
LABEL io.rmail.local-test="workspace"
USER 10001:10001
ENV HOME=/tmp TMPDIR=/tmp
# Use scripts/test-tls-container.ps1; no tests or services start implicitly.
CMD ["/bin/false"]

FROM debian:bookworm-slim@sha256:7ff6ba31527b9e336162fa061746c366c4b2032f4d2cff2078bea43f78efe3f8 AS runtime-base
LABEL org.opencontainers.image.title="Rmail" \
      org.opencontainers.image.description="Rust mail server foundation; incomplete the legacy server replacement"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /build/target/release/rmail /usr/local/bin/rmail
COPY LICENSES/ /usr/share/doc/rmail/licenses/
RUN groupadd --gid 10001 rmail \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /data --shell /usr/sbin/nologin rmail \
    && mkdir /data \
    && chown 10001:10001 /data
USER 10001:10001
WORKDIR /data
ENV HTTP_BIND=0.0.0.0:8080
# The the legacy server surface is reserved here even while the corresponding listeners
# are not implemented yet. Only 8080/8081 bind in the current foundation.
EXPOSE 8080 8081 25 80 110 143 443 465 587 993 995 4190
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/rmail", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/rmail"]
CMD ["serve"]

# Explicit local input only: pass --build-context codec-runtime=<reviewed bundle>.
# No binary dependency is downloaded or discovered from the workspace implicitly.
# This target is for private isolated verification while the component inventory
# still records unresolved source/build correspondence for distribution.
FROM runtime-base AS runtime-codecs
USER 0:0
COPY --from=codec-runtime / /usr/local/lib/rmail/codec/
RUN chmod 755 /usr/local/lib/rmail/codec/runtime/*
USER 10001:10001

# Preserve the standalone default image without a required codec input context.
FROM runtime-base AS runtime
