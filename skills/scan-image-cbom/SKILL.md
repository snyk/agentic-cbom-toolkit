---
name: scan-image-cbom
description: Analyze a container image for the cryptography the application can actually use, and write a reachable CBOM under data/images/<name>.json. Use when asked to scan an image, produce a CBOM, or refresh an existing image CBOM.
---

# Scan an image into a reachable CBOM

> **Agent-agnostic skill.** This is a plain Markdown procedure, not tied to any one tool. Any coding agent or LLM that can run shell commands and edit files (Claude Code, Codex, Cursor, Gemini CLI, a custom harness, or a human) can follow it. The only requirements are Docker, `uv`, and file read/write access to this repository. If your agent has its own skill or rules mechanism, point it at this file or copy it in (for example `.claude/skills/`, `AGENTS.md`).
>
> Set the `agent` field in the output to the agent and model you actually used (e.g. `Claude Sonnet`, `Codex`), so runs can be compared across agents.

Read `data/README.md` and `data/cbom.schema.json` before writing anything. They are the file contract; this skill explains how to gather the evidence and fill it in. Use `scripts/cbom_lib.py` for node helpers and algorithm tagging. Create a per-image generator under `workspaces/<NAME>/build_cbom.py`.

## Safety (non-negotiable)

Treat every image as **untrusted**.

- Pull and export the filesystem; do **not** run anything from inside `workspaces/<name>/rootfs/`.
- Any runtime probe of the image itself must use `docker run --network none` (and prefer `--read-only` / drop capabilities when practical).
- Never copy secrets, tokens, private keys, or environment variable **values** into a CBOM. Paths and non-secret config keys are fine; redact values.
- Prefer read-only inspection (`find`, `grep`, `strings`, `ldd`, `file`, package databases) over execution.

## Inputs

- **IMAGE**: full image reference (registry/repo/name:tag or digest).
- **NAME**: short stem for `data/images/<NAME>.json` and `workspaces/<NAME>/`. Derive from the image name when not given (lowercase, `[a-z0-9._-]` only).

## Workflow

### 1. Pull, digest, export rootfs

```sh
mkdir -p workspaces/<NAME>
docker pull --platform linux/amd64 "$IMAGE"
DIGEST=$(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE" | sed -n 's/.*@//p')
# fall back to Id if RepoDigests is empty
docker create --platform linux/amd64 --name "cbom-<NAME>" "$IMAGE"
rm -rf workspaces/<NAME>/rootfs
mkdir -p workspaces/<NAME>/rootfs
docker export "cbom-<NAME>" | tar -C workspaces/<NAME>/rootfs -xf -
docker rm "cbom-<NAME>"
```

Record `image`, `digest` (`sha256:…`) and `platform: linux/amd64`. Apple Silicon hosts must always pass `--platform linux/amd64`.

### 2. Inventory the image

From `workspaces/<NAME>/rootfs/` (host-side only):

- OS release and package databases (`var/lib/dpkg`, `var/lib/rpm`, `apk`, …).
- Language runtimes (CPython under `usr/local`, Node, Go, JVM, …) and app install roots (`/app`, `/srv`, …).
- Native crypto libraries (`libssl`, `libcrypto`, BoringSSL/aws-lc markers, GnuTLS, …).
- Entrypoint / CMD / `WORKDIR` from `docker image inspect`.
- When a Dockerfile or base-image repo is available, trace the base-image chain and note which layer introduced each crypto stack.

### 3. Identify each crypto stack and version

For every crypto-bearing binary or `.so`:

- Dynamic: `docker run --rm --network none --entrypoint ldd …` (or run `ldd` against copied binaries with a matching loader).
- Static / bundled: `strings`, and the library's own version API when present (`OpenSSL_version`, `backend.openssl_version_text()`, Go `crypto/tls` build info, …).
- Record ecosystem (`deb`, `pypi`, `native`, …) and exact version strings.

### 4. Runtime load probe (`--network none`)

Import or start the application **without** binding its server (e.g. `python -c 'import app.main'`), then read `/proc/self/maps` (and `ldd` of the process) to see which crypto libraries actually map. Prefer:

```sh
docker run --rm --network none --entrypoint … "$IMAGE" …
```

Do not open listening ports or reach the network.

### 5. Trace call sites, flags, hand-rolled crypto

- Grep application and dependency source for crypto APIs (`ssl`, `hashlib`, `hmac`, `cryptography`, `crypto/tls`, …).
- Check shipped config / Helm values / feature flags for conditional paths (mTLS, SigV4, alternate auth). Mark those nodes `conditional` or `unreachable` as appropriate.
- Scan for hand-rolled S-boxes, XOR "ciphers", and well-known hash/cipher constants. Note absences under a dedicated node when relevant.

### 6. Capture a real TLS ClientHello

When the app makes outbound TLS, drive one handshake against a local `openssl s_server -trace` (still isolating the client with care) and record:

- offered cipher suites
- supported groups / key shares
- signature algorithms
- negotiated version

Attach evidence pointing at `(runtime capture)` with a short note. Do not record certificate private material.

### 7. Write `workspaces/<NAME>/build_cbom.py`

- Import `n`, `alg`, `ev`, `unsure`, `tag` from `scripts/cbom_lib`.
- Build the tree: image → application → packages/runtimes → libraries → protocols/modules → **tagged** algorithm leaves.
- Follow naming and reachability rules in `data/README.md`.
- Disclose uncertainty (see below).
- Call `tag(root)` before emit; it must fail if any algorithm leaf is unrecognized.
- Write `data/images/<NAME>.json` with `"$schema": "../cbom.schema.json"`.

### Disclosing uncertainty

Readers need to see where the analysis may be incomplete. Whenever you could not establish something, record it in the file:

- On the node, add `uncertainty=[unsure(aspect, note)]` with one of `identity`, `version`, `reachability`, `algorithms`, `parameters` or `other`, and a one-sentence note on what is unknown, why, and what would resolve it. Typical cases: a stripped static binary whose TLS library you inferred from strings (`identity`), a vendored library without version metadata (`version`), a code path gated by config or environment you could not see (`reachability`), a library whose call sites you could not fully trace (`algorithms`), and key sizes taken from defaults instead of observed (`parameters`).
- Keep your best guess in the node itself (name, version, reachability), so the tree stays usable, and put the doubt in `uncertainty`.
- In the top-level `limitations` list, record gaps that affect the whole scan: a probe that failed or was skipped, an architecture you could not run, missing source, or a time budget you ran out of.
- Mention the uncertain nodes and limitations in `summary` and in your final reply to the user.

### 8. Validate

```sh
make validate FILES="data/images/<NAME>.json"
```

Fix every error. Algorithm leaves missing `primitive`, `family` or `roles`, or asymmetric/symmetric leaves missing `keySize`, are rejected.

## After a scan

`make ui` hot-reloads new files; the image appears in the selector. The generator and JSON stay local: `workspaces/` and `data/images/` are ignored by Git. Review both for internal information before any deliberate publication.
