# Laya 0.4.28 decision server (CPU only) for the Rmail antispam lab.
#
# The checkpoint is downloaded in a separate build stage and baked into the final image;
# nothing is fetched from the Hub at runtime (HF_HUB_OFFLINE=1 enforces that).
#
# Build (context is lab/antispam, since the repository root .dockerignore is an allowlist
# that excludes this directory):
#   docker build \
#     --build-arg LAYA_REVISION=<40 lowercase hex commit sha> \
#     --secret id=hf_token,src=<path to a Hugging Face token> \
#     -f lab/antispam/laya.Dockerfile -t rmail-laya:lab lab/antispam
#
# The local lab/antispam/.dockerignore excludes `secrets/`, keys and
# `__pycache__/` from this context; `models/` stays allowed because
# llama.Dockerfile copies its GGUF from there. This image never reads models/
# from the context.
#
# The `hf_token` secret is optional (the checkpoint is public): it exists for rate limits or
# a private mirror. It is a BuildKit secret mount, never an ARG/ENV, so it cannot land in a
# layer or in the image history.
#
# ---------------------------------------------------------------------------
# Supply-chain status: both stages pin `python:3.12-slim-bookworm` by digest, the
# fetch tool is pinned (`huggingface_hub==2.4.0`), `LAYA_REVISION` must be exactly
# 40 lowercase hex characters, and `multilingual/model.safetensors` is verified
# against LAYA_WEIGHTS_SHA256 below. The transitive set pulled in by
# `laya[serve]==0.4.28` is still resolved at build time, so the image is NOT
# bit-reproducible; see NOTICE-laya.md for the remaining lock/TODO.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Stage 1: fetch the checkpoint into a Hugging Face hub cache.
# ---------------------------------------------------------------------------
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df AS model-fetch

ARG LAYA_REPO=convaiinnovations/laya
# Deliberately no default: a moving `main` would make every build a different model.
# Must be exactly 40 lowercase hex characters; both stages enforce that below.
ARG LAYA_REVISION
# SHA-256 of `multilingual/model.safetensors` at LAYA_REVISION (643_835_514 B,
# reviewed 2026-11-08). The fetch script streams the file through sha256 and
# fails the build on mismatch; update this value and NOTICE-laya.md together.
ARG LAYA_WEIGHTS_SHA256=9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204

ENV HF_HOME=/models/hf \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONUNBUFFERED=1

RUN case "${LAYA_REVISION:-}" in \
        ""|*[!0-9a-f]*) \
            echo "error: LAYA_REVISION must be exactly 40 lowercase hex characters; pass --build-arg LAYA_REVISION=<commit sha>" >&2; \
            exit 1 ;; \
    esac; \
    if [ "${#LAYA_REVISION}" -ne 40 ]; then \
        echo "error: LAYA_REVISION must be exactly 40 lowercase hex characters; pass --build-arg LAYA_REVISION=<commit sha>" >&2; \
        exit 1; \
    fi

RUN python -m pip install --no-cache-dir huggingface_hub==2.4.0

# laya 0.4.28 loads `convaiinnovations/laya` with subfolder="multilingual" and downloads
# exactly these four patterns itself (laya/agent.py). They are spelled out instead of
# "multilingual/*" so a file added upstream later is not silently baked into the image.
COPY <<'PY' /tmp/fetch_model.py
import hashlib
import os
import sys

from huggingface_hub import snapshot_download

repo = os.environ["LAYA_REPO"]
revision = os.environ["LAYA_REVISION"]
patterns = [
    "multilingual/rl_agent_config.json",
    "multilingual/model.safetensors",
    "multilingual/tokenizer/*",
    "multilingual/encoder/*",
]
required = [
    "rl_agent_config.json",
    "model.safetensors",
    "tokenizer/tokenizer.json",
    "tokenizer/tokenizer_config.json",
    "encoder/config.json",
]

# No local_dir: the `$HF_HOME/hub/snapshots/<sha>` cache layout is what the runtime's
# offline `snapshot_download` resolves against.
token = None
secret = "/run/secrets/hf_token"
if os.path.exists(secret):
    with open(secret, "r", encoding="utf-8") as handle:
        token = handle.read().strip() or None

path = snapshot_download(
    repo_id=repo,
    revision=revision,
    allow_patterns=patterns,
    token=token,
)
missing = [name for name in required
           if not os.path.isfile(os.path.join(path, "multilingual", name))]
if missing:
    sys.exit("error: %s@%s is missing %s" % (repo, revision, ", ".join(missing)))

expected = os.environ["LAYA_WEIGHTS_SHA256"].lower()
weights = os.path.join(path, "multilingual", "model.safetensors")
digest = hashlib.sha256()
with open(weights, "rb") as handle:
    while True:
        chunk = handle.read(1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
actual = digest.hexdigest()
if actual != expected:
    sys.exit("error: multilingual/model.safetensors sha256 %s does not match LAYA_WEIGHTS_SHA256 %s"
             % (actual, expected))
print("fetched %s@%s into %s" % (repo, revision, path))
print("verified multilingual/model.safetensors sha256 %s" % actual)
PY

RUN --mount=type=secret,id=hf_token,required=false \
    LAYA_REPO="$LAYA_REPO" LAYA_REVISION="$LAYA_REVISION" \
    LAYA_WEIGHTS_SHA256="$LAYA_WEIGHTS_SHA256" \
    python /tmp/fetch_model.py

# ---------------------------------------------------------------------------
# Stage 2: CPU runtime.
# ---------------------------------------------------------------------------
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df AS runtime

ARG LAYA_REVISION

LABEL org.opencontainers.image.title="laya" \
      org.opencontainers.image.description="Laya 0.4.28 CPU decision server for Rmail antispam lab use" \
      org.opencontainers.image.version="0.4.28-lab" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/NandhaKishorM/laya" \
      io.rmail.lab.component="laya 0.4.28 (multilingual, CPU)" \
      io.rmail.lab.model-license="Apache-2.0" \
      io.rmail.lab.license-note="Laya code and the multilingual weights are Apache-2.0, see NOTICE-laya.md"

# Re-checked here so `--target runtime` cannot silently produce an unpinned image.
RUN case "${LAYA_REVISION:-}" in \
        ""|*[!0-9a-f]*) \
            echo "error: LAYA_REVISION must be exactly 40 lowercase hex characters; pass --build-arg LAYA_REVISION=<commit sha>" >&2; \
            exit 1 ;; \
    esac; \
    if [ "${#LAYA_REVISION}" -ne 40 ]; then \
        echo "error: LAYA_REVISION must be exactly 40 lowercase hex characters; pass --build-arg LAYA_REVISION=<commit sha>" >&2; \
        exit 1; \
    fi

# torch from the CPU-only index: the default PyPI wheel is the CUDA build and is several
# hundred MB larger. That index also mirrors torch's pure-Python dependencies, so it can be
# the only index for this step; `laya[serve]` then comes from PyPI as usual.
RUN python -m pip install --no-cache-dir \
        --index-url https://download.pytorch.org/whl/cpu \
        torch==2.14.0 \
    && python -m pip install --no-cache-dir "laya[serve]==0.4.28"

RUN groupadd --gid 10001 laya \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin laya

# The whole Hub cache is copied: blobs, snapshots and refs. Snapshot entries are relative
# symlinks into blobs/, so both halves have to arrive together.
COPY --from=model-fetch --chown=10001:10001 /models/hf /models/hf

# Apache-2.0 notice for the code and the weights. The only file taken from the build
# context; no model data ever comes from there.
COPY NOTICE-laya.md /usr/share/doc/rmail-laya/NOTICE-laya.md

# laya-serve 0.4.28 reads `LAYA_API_KEY` only; its environment table has no
# `LAYA_API_KEY_FILE`. This wrapper adds the file form: it reads the file, exports the
# value, and execs laya-serve, so the server still replaces the shell and stays PID 1.
# It fails closed when LAYA_API_KEY_FILE is set but empty, or when the named file is
# unreadable or empty, rather than starting an unauthenticated API. If the file and
# LAYA_API_KEY are both set, the file wins.
RUN cat > /usr/local/bin/laya-entrypoint.sh <<'ENTRYPOINT'
#!/bin/sh
set -eu

# `${VAR+x}` distinguishes "unset" (fall back to LAYA_API_KEY) from "set to the
# empty string" (a misconfiguration that must not silently disable the file).
if [ -n "${LAYA_API_KEY_FILE+x}" ]; then
    if [ -z "${LAYA_API_KEY_FILE:-}" ]; then
        echo "laya-entrypoint: LAYA_API_KEY_FILE is set but empty" >&2
        exit 1
    fi
    if [ ! -f "$LAYA_API_KEY_FILE" ] || [ ! -r "$LAYA_API_KEY_FILE" ]; then
        echo "laya-entrypoint: LAYA_API_KEY_FILE is not a readable file: $LAYA_API_KEY_FILE" >&2
        exit 1
    fi
    # Command substitution drops trailing newlines; tr drops CRLF artefact from mounted files.
    key=$(tr -d '\r' < "$LAYA_API_KEY_FILE") || {
        echo "laya-entrypoint: cannot read LAYA_API_KEY_FILE: $LAYA_API_KEY_FILE" >&2
        exit 1
    }
    # Surrounding whitespace is invisible in `docker run -e` and silently breaks bearer
    # auth; strip it from both ends. Nothing is stripped from the middle of the key.
    while :; do
        case $key in
            [[:space:]]*) key=${key#?} ;;
            *[[:space:]]) key=${key%?} ;;
            *) break ;;
        esac
    done
    if [ -z "$key" ]; then
        echo "laya-entrypoint: LAYA_API_KEY_FILE is empty: $LAYA_API_KEY_FILE" >&2
        exit 1
    fi
    LAYA_API_KEY=$key
    export LAYA_API_KEY
    unset key
fi

exec laya-serve "$@"
ENTRYPOINT

RUN sh -n /usr/local/bin/laya-entrypoint.sh \
    && chmod 0755 /usr/local/bin/laya-entrypoint.sh

ENV HF_HOME=/models/hf \
    HF_HUB_OFFLINE=1 \
    LAYA_DEVICE=cpu \
    LAYA_PRELOAD=1 \
    LAYA_MODELS=multilingual \
    LAYA_JEV_STRICT=1 \
    LAYA_PORT=8000 \
    PYTHONUNBUFFERED=1 \
    TORCH_DISABLE_NATIVE_JIT=1 \
    HOME=/models/hf

# laya resolves `LAYA_REVISION` at load time (laya/revisions.py), so baking it in makes the
# runtime load exactly the snapshot this build downloaded, by path, with no mutable branch
# or cache ref involved.
ENV LAYA_REVISION=$LAYA_REVISION

WORKDIR /models/hf
USER 10001:10001
EXPOSE 8000

# /health answers 200 {"status":"ok"} without a credential even when an API key is set, so
# this probe needs no secret. LAYA_PRELOAD=1 builds the checkpoint during app creation,
# before uvicorn binds, so a healthy container has already loaded the model.
HEALTHCHECK --interval=30s --timeout=5s --start-period=180s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"]

# ENTRYPOINT ["laya-serve"] is the documented form; the wrapper is used only because 0.4.28
# cannot read LAYA_API_KEY_FILE. It execs laya-serve, so the running process is identical.
ENTRYPOINT ["/usr/local/bin/laya-entrypoint.sh"]
