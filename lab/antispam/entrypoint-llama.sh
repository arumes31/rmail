#!/bin/sh
# CPU-only llama.cpp server for the synthetic Rmail antispam lab.
# Lab defaults only: one slot, no TLS, no API key. Keep the port on an isolated
# network and add --api-key/a proxy when the environment is not disposable.
set -eu

# Upstream `:server` images keep llama-server in /app and do not add /app to
# PATH. The image sets PATH accordingly; this fallback keeps the script usable
# if an equivalent base image differs only in PATH.
if ! command -v llama-server >/dev/null 2>&1 && [ -x /app/llama-server ]; then
    PATH="/app:${PATH}"
    export PATH
fi

# --cache-ram 0: Rmail sends every request with cache_prompt false, so the
# server's prompt cache (8 GiB by default) would only fill memory.
#
# Fixed lab defaults come first; "$@" is appended unchanged so an operator can
# add or override options explicitly. Nothing is parsed or rewritten here.
#
# Flag spellings were verified against upstream tools/server/README.md on
# 2026-11-08: --no-webui (alias --no-ui) and --no-warmup are valid, /health is
# the readiness endpoint. Re-check them after pinning the base image digest.
exec llama-server \
    --model /models/model.gguf \
    --host 0.0.0.0 \
    --port 8080 \
    --ctx-size 16384 \
    --parallel 1 \
    --threads "${LLAMA_THREADS:-4}" \
    --cache-ram 0 \
    --no-webui \
    --no-warmup \
    "$@"
