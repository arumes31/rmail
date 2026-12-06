# NOTICE — Laya 0.4.28 sidecar (`lab/antispam/laya.Dockerfile`)

This image is a CPU-only HTTP sidecar around the Laya decision model, used by the Rmail
antispam lab to score mail. It is a lab component, not part of the Rmail binary, and it is
not started by the main image. A copy of this file is placed at
`/usr/share/doc/rmail-laya/NOTICE-laya.md` inside the image.

Everything below was verified on **2026-11-08** by static inspection of the
`laya-0.4.28-py3-none-any.whl` distribution and of public PyPI/Hugging Face metadata. **No
container was built or run**, so the first build may still surface packaging issues.

## Upstream

| Item | Value |
| --- | --- |
| Source repository | https://github.com/NandhaKishorM/laya |
| Package | https://pypi.org/project/laya/ (`laya[serve]==0.4.28`) |
| Model (bundle) | https://huggingface.co/convaiinnovations/laya |
| Model (standalone mirror of the same checkpoint) | https://huggingface.co/convaiinnovations/laya-multilingual |
| Demo | https://huggingface.co/spaces/convaiinnovations/laya-demo |

The code repository and the weights live under different names: the source is the individual
repository `NandhaKishorM/laya`, while the weights are published by the `convaiinnovations`
organisation. That is upstream's arrangement, not a mirror here, but it means provenance
should be re-checked (repository owner, release, and model commit) before any redistribution.

## License

- **Laya code: Apache-2.0.** PyPI 0.4.28 metadata reports `License: Apache-2.0`.
- **Model weights: Apache-2.0.** The `convaiinnovations/laya` model card declares
  `license: apache-2.0` and carries the `commercial-use` tag.
- The image therefore sets `org.opencontainers.image.licenses="Apache-2.0"`.

Apache-2.0 requires preserving the upstream copyright and license notice when redistributing
the image or the weights. This file records the provenance; it is not a substitute for
shipping the upstream `LICENSE` text with any redistribution. The full license text is at
<https://www.apache.org/licenses/LICENSE-2.0>. The standard notice:

```text
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

The image also contains the Python packages installed by pip (torch under a BSD-style
license, `transformers`, `fastapi`, `uvicorn`, `vegaml` and their transitive dependencies),
each under its own license. Those are not enumerated here; the built image's package
inventory and license files must be reviewed before the image is distributed.

## Why exactly 0.4.28, and why it stays pinned

- `0.4.28` was the newest release on PyPI on 2026-11-08 (uploaded 2026-11-07T14:58Z).
- The `serve` extra is what provides the `laya-serve` console entry point
  (`laya-serve = laya.serve:main`). The image pins `laya[serve]==0.4.28`, so the server, the
  model loader and the routing code all come from one reviewed release.
- This project needs an exact pin rather than a floor: the entire server contract is
  environment-driven (`LAYA_DEVICE`, `LAYA_PRELOAD`, `LAYA_MODELS`, `LAYA_JEV_STRICT`, ...),
  Laya publishes very frequently (dozens of 0.3.x/0.4.x releases), and a patch release can
  change env semantics. Upgrading is a deliberate review step: re-read the env table in
  `laya/serve.py`, `laya/revisions.py`, and the model file list, then update this file.
- `torch==2.14.0` is available for CPython 3.15 (`manylinux_2_28_x86_64`, `+cpu`) on
  `https://download.pytorch.org/whl/cpu`. Laya's own documentation is written against torch
  2.14. The CPU index also serves torch's pure-Python dependencies, so the torch step needs no
  second index.

### Not pinned yet (reproducibility gap)

Pinned by the Dockerfile: both `python:3.15-slim-bookworm` stages by digest,
`huggingface_hub==2.4.0` in the model-fetch stage, and the multilingual
`model.safetensors` by `LAYA_WEIGHTS_SHA256` at fetch time. The following are
still resolved at build time and can change between two builds of this Dockerfile:

- the transitive set of `laya[serve]==0.4.28`, notably `transformers>=5.17` (raised by
  `vegaml`), `huggingface_hub<3.0`, `fastapi`, `uvicorn`, `numpy`, and `vegaml` itself.

Consequence: the image is **not** bit-reproducible, and two builds on different days may
resolve different `transformers`/`huggingface_hub` versions. Before anyone treats it as a
pinned runtime, the resolved dependency set must be locked (constraints file or
hash-locked requirements) and reviewed.

## Model revision pinning

The build requires `--build-arg LAYA_REVISION=<40-character lowercase commit sha>`; an
empty or malformed value fails the build in both stages, and the value is baked into the
runtime as `LAYA_REVISION` so the server resolves the exact snapshot the build downloaded,
in offline mode.

Two candidate revisions, both public facts recorded here rather than chosen silently:

- `55cf4c4ebb4ebe31b2550e8bdf3bd21b99753851` — the SHA that `laya/revisions.py` in 0.4.28
  lists as its reviewed pin for `convaiinnovations/laya` (`LAYA_REVISION=reviewed` resolves to
  it).
- `7b928d828b7b0e022f929d9bd2e44165aa270148` — `main` as returned by the Hugging Face API on
  2026-11-08, i.e. the newer, unreviewed option.

The build pins one commit for the whole image and verifies
`multilingual/model.safetensors` against `LAYA_WEIGHTS_SHA256` while fetching it. **TODO
before any runtime claim:** choose one revision, record it in the deployment manifest, and
add artifact digests for the other four required files.

Laya supports digest pinning itself: `LAYA_SHA256_DIGESTS` accepts a model-keyed JSON map
(e.g. `{"multilingual": {"model.safetensors": "<sha256>", "tokenizer/tokenizer.json": "<sha256>"}}`)
and the loader verifies it before parsing any weights. TODO: compute the SHA-256 of the five
fetched files (`rl_agent_config.json`, `model.safetensors`, `tokenizer/tokenizer.json`,
`tokenizer/tokenizer_config.json`, `encoder/config.json`) at one chosen revision, commit the
map to the deployment config, and set `LAYA_SHA256_DIGESTS`. That closes the gap that a commit
SHA alone leaves (a re-uploaded or tampered file under the same commit). The build-time
`LAYA_WEIGHTS_SHA256` check already covers `model.safetensors`; the loader-side map covers
the remaining files at load time.

Also outstanding: pin the image digest of `rmail-laya:lab` (or the tag you publish) once it
is built.

## Model weights are not in this repository

No model weights are committed to Rmail. The Dockerfile downloads only the `multilingual`
subfolder of `convaiinnovations/laya` in the `model-fetch` stage and copies the resulting
Hugging Face cache into the runtime stage. The weights exist only inside the built image;
`/models` is never taken from the build context, the only context file the image copies is
this notice, and `HF_HUB_OFFLINE=1` prevents the runtime from downloading anything. As with
`llama.Dockerfile`, the build context must be `lab/antispam`, because the repository root
`.dockerignore` allowlist excludes that directory. Model data is not tracked by git: do not
`git add` downloaded weights or a local `models/` directory. The multilingual tree is
about 647 MiB (`model.safetensors` alone is 643,835,514 bytes; `tokenizer/tokenizer.json` is
34,363,188 bytes), and the torch CPU runtime adds several hundred MB more, so this is a large
image by design.

## What the image actually runs

- The fetched files are exactly the ones `laya.Agent` asks for when loading
  `convaiinnovations/laya` with `subfolder="multilingual"`: `rl_agent_config.json`,
  `model.safetensors`, `tokenizer/*`, `encoder/*`. The multilingual checkpoint is declared as
  322M parameters, `max_len=1024`, `head_max_len=256` in `rl_agent_config.json`.
- `encoder/config.json` is present locally, so the loader builds the encoder from the local
  config instead of fetching `jhu-clsp/mmBERT-base` from the Hub.
- `LAYA_PRELOAD=1` builds the checkpoint during app creation, before uvicorn binds the port.
  A container that answers `GET /health` has already loaded the model.
- `LAYA_JEV_STRICT=1` enables the strict Jev wire contract. The client must speak that schema;
  set it to `0` if Rmail expects the looser payload.
- `LAYA_THREADS` is left unset, so torch uses its default intra-op thread count (the host's
  cores). Set it at runtime to match a container cpuset.
- `GET /health` always answers `200 {"status":"ok"}` to an unauthenticated caller, even when
  an API key is set; the detailed payload requires the bearer token. This is why the
  `HEALTHCHECK` needs no secret.
- `LAYA_API_KEY_FILE` does not exist in 0.4.28 (only `LAYA_API_KEY`), so
  `/usr/local/bin/laya-entrypoint.sh` reads the file into `LAYA_API_KEY` and execs
  `laya-serve`. It exits 1 if the variable names an unreadable or empty file. If neither the
  file nor `LAYA_API_KEY` is set, the API starts **unauthenticated** — that is upstream's
  default, and this image preserves it rather than inventing a failure mode.

## Known risks and open items

1. **English traffic will not be served (high).** The image ships only `multilingual`, but
   `Router` routes text it identifies as English to the `english` checkpoint (the repo root
   of `convaiinnovations/laya`), which is not in the image. With `HF_HUB_OFFLINE=1` that load
   fails instead of downloading. `LAYA_MODELS=multilingual` only controls preloading; it does
   not disable the `english` route. **Mitigation:** every Rmail request must send
   `"model": "multilingual"` explicitly. The alternative is to add the root checkpoint
   patterns to the build (another ~804 MiB) — a deliberate decision, not a silent default.
2. **The `vega` lane is enabled by accident of packaging (medium).** `vegaml` is a hard
   dependency of `laya`, and `Router(vega="auto")` is the default, so the lane is on. Text
   estimated above 8192 tokens (roughly 32 KB of characters, easily reached by an HTML mail
   body) or any image/audio/video input routes to `nandakishorm/vega-U`, which is not in the
   image and cannot be fetched offline. 0.4.28 exposes no env switch for this.
   **Mitigation:** truncate the state Rmail sends below that threshold, or add the vega
   model to the image later.
3. **Transitive dependencies are unpinned (medium).** In particular `vegaml` forces
   `transformers>=5.17`, which is a major-version jump over Laya's own `>=4.48.0` floor; the
   first build resolves the newest 5.x. This is why the image must be built once, tested, and
   then locked, rather than rebuilt ad hoc. The base image digest, `huggingface_hub`, and the
   `model.safetensors` hash are pinned by the Dockerfile; the resolved runtime set is not.
4. **Digest pinning is still incomplete (medium).** Base image, fetch tool and
   `model.safetensors` are pinned; the other four model files, the locked transitive Python
   set, and the final `rmail-laya:lab` image digest remain open. Until those are closed,
   "we run laya 0.4.28" is a statement about version strings plus one verified weights file,
   not a byte-for-byte reproduction.
5. **The entrypoint is version-specific (low).** It exists only because 0.4.28 lacks
   `LAYA_API_KEY_FILE`. If a later release adds native support, the wrapper still works (it
   sets `LAYA_API_KEY`), but the precedence rule (file wins over `LAYA_API_KEY`) should be
   re-checked before upgrading.
6. **Build requirements (low).** The Dockerfile uses heredocs, which need BuildKit
   (Dockerfile frontend 1.4+). The repository's main `Dockerfile` already requires BuildKit
   for its named `codec-runtime` context, so this is not a new requirement in practice.
7. **Port coupling (low).** `LAYA_PORT=8000` is set to match `EXPOSE 8000` and the
   healthcheck URL. Changing the port at runtime requires overriding the healthcheck too.
8. **Health is liveness, not correctness (low).** A healthy container has loaded the model,
   but the probe does not exercise a prediction. Exercise `POST /v1/systemone` (or
   `POST /v1/route`) with a real request in deployment smoke tests.
