# CPU-only llama.cpp server for the synthetic Rmail antispam lab.
#
# Build context is lab/antispam, not the repository root: the root .dockerignore
# is an allowlist that excludes this directory, and the GGUF must be visible as
# models/${MODEL_FILE}.
#
#   docker build -f lab/antispam/llama.Dockerfile -t rmail-llama:lab lab/antispam
#
# The local lab/antispam/.dockerignore keeps `models/` in this context (needed
# by the COPY below) while excluding `secrets/`, keys and `__pycache__/`.
#
# ---------------------------------------------------------------------------
# Digest-pinned base image: build b12182, commit
# fd27b2034905f8dadd8bd6d2cc44595f4929d391, created 2026-11-07. This is a
# rolling upstream `:server` build, not a tagged release such as v0.9.0. The
# digest decides which llama-server flags and /health semantics exist, so
# re-verify the flags in entrypoint-llama.sh after any digest change.
# ---------------------------------------------------------------------------
ARG LLAMA_CPP_IMAGE=ghcr.io/ggml-org/llama.cpp:server@sha256:6d581c788abba2dfa23ff78dba37ea0abfc7d838c49bcc98f4be2103df9772b3

FROM ${LLAMA_CPP_IMAGE}

# Upstream `server` stage (.devops/cpu.Dockerfile) is Ubuntu based, installs
# curl, ships /app/llama-server and runs as root (no USER directive). Ubuntu
# provides groupadd/useradd, so the fixed unprivileged account below is
# supported and the image can drop root.
#
# LAB ONLY: this server has no API key and no TLS by default. Publish no port
# beyond an isolated lab network; add --api-key and a TLS proxy for anything
# else. A missing GGUF fails the COPY below; there is no download fallback.
ARG MODEL_FILE=qwen2.5-0.5b-instruct-q4_k_m.gguf
# SHA-256 of the exact upstream LFS object for MODEL_FILE (see NOTICE-llama.md).
# The COPY only proves a file exists; the RUN below proves it is the reviewed
# bytes. Update this value and the NOTICE together when MODEL_FILE changes.
ARG MODEL_SHA256=74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db

LABEL org.opencontainers.image.title="Rmail antispam lab llama.cpp server" \
      org.opencontainers.image.description="CPU-only llama.cpp server with Qwen2.5-0.5B-Instruct for the synthetic Rmail antispam lab" \
      org.opencontainers.image.version="0.0.0-lab" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.base.name="ghcr.io/ggml-org/llama.cpp:server" \
      org.opencontainers.image.base.digest="sha256:6d581c788abba2dfa23ff78dba37ea0abfc7d838c49bcc98f4be2103df9772b3" \
      io.rmail.lab.component="llama.cpp server + Qwen2.5-0.5B-Instruct GGUF" \
      io.rmail.lab.model-license="Apache-2.0" \
      io.rmail.lab.license-note="llama.cpp itself is MIT; the copied GGUF model has its own Apache-2.0 license, see NOTICE-llama.md"

# Build-time setup only; the final image runs as 10001:10001 below.
USER 0:0

# The upstream image has no USER directive and therefore runs as root. Create
# the fixed account explicitly instead of relying on the base image's ids.
# /tmp stays world-writable so the process also works under an arbitrary
# `docker run --user UID:GID`. A read-only rootfs is still recommended; provide
# a writable tmpfs at /tmp. No other writable path is required here.
RUN groupadd --gid 10001 llama \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin llama \
    && install -d -m 0755 -o 0 -g 0 /models \
    && chmod 1777 /tmp

COPY entrypoint-llama.sh /usr/local/bin/entrypoint-llama.sh
COPY NOTICE-llama.md /usr/share/doc/rmail-llama/NOTICE-llama.md
RUN chmod 0755 /usr/local/bin/entrypoint-llama.sh

# Local build input only: lab/antispam/models/${MODEL_FILE} is downloaded by the
# operator (see NOTICE-llama.md) and is never committed. Docker fails this
# instruction when the file is absent, and the next RUN fails the build unless
# its SHA-256 equals MODEL_SHA256.
COPY models/${MODEL_FILE} /models/model.gguf
RUN echo "${MODEL_SHA256}  /models/model.gguf" | sha256sum -c -

USER 10001:10001

# Relative writes (if any) land in the writable temp path, never in /app.
WORKDIR /tmp

# The upstream image already exports LLAMA_ARG_HOST=0.0.0.0 and
# LLAMA_ARG_PORT=8080; the entrypoint passes both explicitly anyway.
# LLAMA_THREADS must match the container cpuset and be a positive integer.
ENV HOME=/tmp \
    TMPDIR=/tmp \
    LLAMA_THREADS=4 \
    LD_LIBRARY_PATH=/app \
    PATH=/app:${PATH}

EXPOSE 8080

# Probe /health (public, no API key). Upstream `server` images include curl
# (.devops/cpu.Dockerfile); this probe still selects the first available client
# at container start -- curl, else wget, else a python3 one-liner -- so a
# compatible base image without curl keeps working. python3 is only the last
# resort and may be absent from a minimal or derived base image. The endpoint
# returns 503 until the model is loaded; that counts as unhealthy on purpose.
# --start-period is generous enough for a cold CPU load of a 0.5B Q4_K_M GGUF.
HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=3 \
    CMD if command -v curl >/dev/null 2>&1; then exec curl -fsS --max-time 5 http://127.0.0.1:8080/health >/dev/null; fi; \
        if command -v wget >/dev/null 2>&1; then exec wget -q -T 5 -O /dev/null http://127.0.0.1:8080/health; fi; \
        exec python3 -c 'import sys,urllib.request; sys.exit(urllib.request.urlopen(sys.argv[1], timeout=5).getcode() != 200)' http://127.0.0.1:8080/health

ENTRYPOINT ["/usr/local/bin/entrypoint-llama.sh"]
