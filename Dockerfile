FROM rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --locked --release -p mailtron

FROM debian:bookworm-slim@sha256:7ff6ba31527b9e336162fa061746c366c4b2032f4d2cff2078bea43f78efe3f8 AS runtime
LABEL org.opencontainers.image.title="Mailtron" \
      org.opencontainers.image.description="Rust mail server foundation; incomplete the legacy server replacement"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /build/target/release/mailtron /usr/local/bin/mailtron
RUN groupadd --gid 10001 mailtron \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /data --shell /usr/sbin/nologin mailtron \
    && mkdir /data \
    && chown 10001:10001 /data
USER 10001:10001
WORKDIR /data
ENV HTTP_BIND=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/mailtron", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/mailtron"]
CMD ["serve"]
