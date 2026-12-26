# Third-party notices: antispam lab llama.cpp image

Scope: `lab/antispam/llama.Dockerfile`, `lab/antispam/entrypoint-llama.sh` and the image they
build. This is a disposable synthetic lab component, not a Rmail runtime artifact and not
production-ready. The Dockerfile copies this file to
`/usr/share/doc/rmail-llama/NOTICE-llama.md` inside the image.

## llama.cpp

- Upstream: <https://github.com/ggml-org/llama.cpp>
- Image used as base:
  `ghcr.io/ggml-org/llama.cpp:server@sha256:bb30a85b3f1963cb1b731c0dc989a6762a5e9cfbb19005796aa0ee9cd8e01ba1`
  (CPU build, upstream `.devops/cpu.Dockerfile`, stage `server`; build identity below)
- License: MIT
- Copyright (c) 2023-2026 The ggml authors

The image uses the upstream base image unmodified and only adds an entrypoint, a notice
file, a fixed unprivileged account and the model file. The MIT text below is the upstream
`LICENSE` as of 2026-11-08:

```text
MIT License

Copyright (c) 2023-2026 The ggml authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

The base image additionally contains Ubuntu packages (Ubuntu 24.04 at the time of writing,
for example libgomp1, curl and ffmpeg) under their own licenses. Those are not enumerated
here; the pinned base image and its package inventory must be reviewed before the image is
distributed.

## Base image pin

The Dockerfile default is pinned to
`ghcr.io/ggml-org/llama.cpp:server@sha256:bb30a85b3f1963cb1b731c0dc989a6762a5e9cfbb19005796aa0ee9cd8e01ba1`.
Identity of that upstream build:

- Build: 13409
- Commit: `e2dd959de`
- Created: 2026-12-17
- Kind: rolling `:server` build of llama.cpp, not a tagged release such as v0.9.0

The digest, not the `:server` tag, is the reproducible input. Any digest change can change
the available `llama-server` flags and `/health` semantics, so the entrypoint flags must be
re-verified against the new build before use. This document records the pin; it does not
claim that the image was built or run locally.

## Qwen3.5-4B GGUF

- Base model: <https://huggingface.co/Qwen/Qwen3.5-4B>
- GGUF repository: <https://huggingface.co/unsloth/Qwen3.5-4B-GGUF>
- License: Apache-2.0, <https://www.apache.org/licenses/LICENSE-2.0>
- Exact model file: `Qwen3.5-4B-Q4_K_M.gguf`
- Quantization: Q4_K_M
- File size: 2740937888 bytes
- Expected SHA-256:
  `00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4`
- Chosen on 2026-12-26 to save CPU: with 4 threads it needs less than half the CPU time per
  message of Qwen3.5-9B with 8 threads. In the comparison on real mail of 2026-12-18 it called
  2 of 49 genuine messages fraud (9B: none) and 17 of 30 unwanted ones (9B: 15). Qwen3.5-2B
  needs less than half the CPU time of the 4B, but called 3 of 24 genuine messages fraud.

Apache-2.0 notice for the weights:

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

The upstream GGUF repository as listed on 2026-11-08 contains no separate `NOTICE` file.
This document does not replace the attribution and notice obligations of Apache-2.0
section 4 when the weights or an image containing them are redistributed. Before any such
distribution, ship the full Apache-2.0 text next to the weights and preserve any upstream
`NOTICE` that appears later.

## SHA-256 requirement for the GGUF

The GGUF is never downloaded by the Dockerfile. The operator must place the exact file in
`lab/antispam/models/` and verify its SHA-256 **before every build**:

```sh
sha256sum lab/antispam/models/Qwen3.5-4B-Q4_K_M.gguf
# expected: 00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4
```

```powershell
Get-FileHash -Algorithm SHA256 lab\antispam\models\Qwen3.5-4B-Q4_K_M.gguf
```

- A missing file fails `COPY models/${MODEL_FILE} /models/model.gguf`; a present but wrong
  file does **not** fail the build. There is no checksum gate in the Dockerfile, so the hash
  check is a mandatory operator step, not an automatic guarantee.
- The digest above pins one exact upstream LFS object. It is not a signature and not a trust
  anchor: the Hugging Face metadata used to obtain it is not authenticated by this file.
  If the local file differs, do not build; do not "fix" the hash.
- The file is baked into an image layer as `/models/model.gguf`. Such an image contains the
  model weights and must not be published without reviewing the Apache-2.0 obligations
  above.

## The GGUF is not committed

- The GGUF is supplied from the local `lab/antispam/models/` directory and is never
  committed to git. The image build context must be `lab/antispam`, because the repository
  root `.dockerignore` allowlist excludes that directory.
- The repository `.gitignore` currently has no `*.gguf` rule. Do not `git add` the file; a
  future ignore rule is still advisable.
- Downloaded model data, GGUF files, and derived images are lab inputs, not source
  artifacts.

## Runtime assumptions and limits

- CPU only: the pinned `:server` build is the CPU variant. `LLAMA_THREADS` (default 4) must
  match the container cpuset; the server is started with one slot, `--ctx-size 16384` and no
  prompt cache.
- No authentication and no TLS are configured. Binding `0.0.0.0:8080` is only acceptable on
  an isolated lab network or behind a loopback-only proxy.
- `GET /health` returns 503 while the model is loading and 200 when it is ready. The
  `HEALTHCHECK` treats 503 as unhealthy by design; `--no-warmup` skips the empty warmup run,
  so the first real request may be slower.
- The base image is pinned by digest (see "Base image pin"). A digest change requires
  re-verifying the entrypoint flags and `/health` behavior before any runtime, performance,
  safety or parity claim.
