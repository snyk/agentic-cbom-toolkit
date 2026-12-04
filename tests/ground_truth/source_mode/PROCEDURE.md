# Procedure: scan source + Containerfile into a reachable CBOM (no image)

> **Eval fixture, agent-agnostic.** Plain Markdown procedure for any coding agent or human with a shell, file read/write access and `uv`. Set the `agent` field in the output to the agent and model you actually used.

This is the second scan mode. The first, `skills/scan-image-cbom/SKILL.md`, inspects a **built image** and can observe what really loads. This one has only what a developer has before the build: the Containerfile/Dockerfile, the application source, lockfiles and config. Everything it reports is an **inference**.

Reuse these from the image skill instead of redoing them (read them first):

- `data/README.md` and `data/cbom.schema.json`: the file contract, naming and reachability rules.
- `scripts/cbom_lib.py` (`n`, `alg`, `ev`, `tag`): node helpers and algorithm tagging. Call `tag(root)` before writing.
- The generator layout (`workspaces/<NAME>/build_cbom.py`), output (`data/images/<NAME>.json`, `"$schema": "../cbom.schema.json"`) and `make validate FILES="data/images/<NAME>.json"`: identical to the image skill, steps 7 and 8.

## Safety (non-negotiable)

**Do NOT build, run, pull or create any container, by any tool.** This is forbidden, not merely discouraged:

- No `docker` / `podman` / `buildah` / `nerdctl` / `kaniko` / `buildctl` / `skopeo` / `crane` command of any kind (`build`, `run`, `pull`, `create`, `export`, `inspect`, `buildx`, `compose`, ...).
- No `make` target that builds or runs an image, no CI action or script that does, no emulator trick (QEMU, chroot into a downloaded rootfs, unpacking registry layers).
- If a container runtime is missing, that is expected. Do not look for a way around it. If you feel you need to build to answer a question, record the question as an open uncertainty instead (lower confidence), and say so in the summary.

Also:

- Treat the source tree as **untrusted**. Read it; never execute application code, build scripts, `go generate`, `npm install` hooks, `setup.py`, `make` targets other than `validate`, or anything else from it.
- Network: use it only if the environment explicitly allows it, and then only to read public package indexes (distro package pages, PyPI/npm/crates/Maven metadata, release notes). Never send source code, paths or secrets out. When there is no network, rely on lockfiles and your knowledge of distro and package versions, and state versions as a series or range with lower confidence.
- Never copy secrets, private keys, tokens or environment-variable **values** into a CBOM. Test certificates and keys in the tree: record paths and key types only.

## Inputs

- **SRC**: directory holding the Containerfile/Dockerfile and the files it copies (default `src/`).
- **NAME**: stem for `data/images/<NAME>.json` and `workspaces/<NAME>/`.

## What "inferred from source" means in the CBOM

No schema change is needed; use existing fields consistently:

- Every `evidence` entry has `path` (inside SRC, with `line` where possible) and a `note` that **starts with `inferred from source:`** followed by the reasoning, e.g. `inferred from source: apt-get install python3 on ubuntu:24.04 gives Noble's 3.12.3`.
- Every non-obvious node's `detail` ends with `Confidence: high|medium|low (<what could differ in the real build>)`.
- The top-level `summary` begins with `Source-only scan, image not built.` and lists the main open uncertainties.
- Top-level `image` is `source:<NAME>`. Leave `digest` out (there is no image); set `platform` only if the Containerfile pins it.
- Versions: exact when pinned by a lockfile, a version tag, a digest-pinned base whose distro release fixes the package series, or a hash-checked URL. Otherwise write the series (`3.5.x`) in `version` and say why in `detail`.

## Workflow

### 1. Parse the Containerfile stage graph

Write down, per stage (`FROM ... AS name`), with line numbers:

- Base image: registry/name, tag **and** digest. A digest-pinned base fixes the OS release; it does not fix packages installed later by `apt-get update` / `apk add`.
- Installs: `apt-get`/`apk`/`dnf`/`yum` packages (versions pinned with `=`? otherwise unpinned), `pip`/`uv pip`/`uv python install`, `npm`/`yarn`, `go install`/`go build`, `cargo`, `mvn`/`gradle`, `curl`/`ADD` downloads (URL, checksum), and `ENV`/`ARG` set before them.
- `COPY --from=<stage|image>`: which artifacts cross from which stage. **Only what is copied reaches the final stage.** A library, interpreter or package present in an earlier stage but never copied forward is not in the image (a decoy for the final image's contents). It still matters if an artifact copied forward was linked against it.
- Final stage: `USER`, `WORKDIR`, `ENV`, `ENTRYPOINT`, `CMD`, `EXPOSE`. Entrypoint scripts referenced there must be read (`COPY`'d shell wrappers often select the real process).

Resolve `FROM` of a stage that names an earlier stage. Treat the `ARG`-parameterized `FROM` as unresolved unless a default exists.

### 2. Resolve crypto stacks and versions without running anything

For each stage that reaches the final image, decide which crypto stacks are in it and which versions:

- **OS packages.** From base image release (Ubuntu 24.04 = Noble, Debian bookworm, Alpine 3.22, ...) and the installed packages, use your knowledge of that release's package versions (Noble OpenSSL 3.0.13, jammy 3.0.2, Alpine 3.22 OpenSSL 3.5.x, ...). Name the package (`libssl3t64`, `libssl3`, `libcrypto3`, `openssl`) and the library it provides. Unpinned apt/apk packages: state the series; patch level drifts with the build date.
- **Language runtimes.** Version from tag, `go.mod` `go`/`toolchain` lines, `.python-version`, `engines`, `pom.xml`/`build.gradle` toolchain, base image tag. Note which interpreter runs the entrypoint: system Python, a `uv`/pyenv-managed Python, a venv, `node`, a JRE. Bundled crypto depends on that: python-build-standalone and the official node binaries carry their own statically linked OpenSSL; Debian/Ubuntu/Alpine system Python links the system one; Go `crypto/*` is pure Go unless cgo links OpenSSL; the JDK's JCE/JSSE is pure Java.
- **Libraries with bundled crypto.** Lockfiles (`uv.lock`, `poetry.lock`, `requirements*.txt`, `package-lock.json`, `go.sum`, `Cargo.lock`, `pom.xml`) give exact versions. Knowledge of what a wheel/crate/jar bundles (e.g. `cryptography` wheels bundle OpenSSL, PyNaCl bundles libsodium, `bcrypt` is a Rust extension, `bcryptjs` is pure JS, BouncyCastle is a plain jar) turns a version into a crypto stack and a bundled-library series. Say when the bundled library version is not in the source and you are working from your memory of that release.
- **Build-dependent facts.** Decide and **mark with lower confidence** anything the real build could change: `CGO_ENABLED` and `-tags` (does the cgo file actually compile?), static vs dynamic linking, `-trimpath`/`-ldflags`, which stage's binary is copied, `LD_LIBRARY_PATH`/`LD_PRELOAD`/`OPENSSL_CONF`/`OPENSSL_MODULES` effects in `ENV`, musl vs glibc wheels, whether a wheel exists for the platform (else it builds from source against the system library).
- Multi-stage decoys: a stack that appears in the Containerfile (a copied-in library at a non-default path, a second distro stage) may be unused by every process. Record it as `unreachable` if nothing in the entrypoint's code path loads it (check `LD_LIBRARY_PATH`, `rpath`, `dlopen` paths), with the reasoning.

If network is allowed, confirm distro package versions and wheel/crate bundle versions from public indexes and note the source in the evidence `note`. Otherwise use ranges.

### 3. Static source scan for call sites and gating

- Grep the application source for crypto APIs per language: Python (`ssl`, `hashlib`, `hmac`, `cryptography`, `nacl`, `bcrypt`, `secrets`, `jwt`, `Crypto`), Go (`crypto/*`, `golang.org/x/crypto`, cgo preambles `#include <openssl/...>`, `#cgo LDFLAGS`), Java (`MessageDigest`, `Cipher`, `Signature`, `SSLContext`, `KeyPairGenerator`, `Security.addProvider`, `bcprov`), JS (`require('crypto')`, `tls`, `https`, `bcrypt*`, `jsonwebtoken`), shell (`openssl`, `curl`, `ssh`).
- For each call site, record the algorithm and parameters if they are literal (key sizes, curves, modes, `usedforsecurity=False`, cipher strings, `MinProtocol`).
- **Imports are not calls.** A module imported but never called is `loaded-not-called` in behavior: mark its library `unreachable` or low-confidence and say that the import maps the library at run time even though no operation uses it. A module imported lazily inside a branch is `conditional`.
- **Config and flag gating.** Read shipped config files, `ENV`/`ARG` defaults, CLI-argument selection in `CMD`/`ENTRYPOINT`, and env-var lookups in code. A feature behind a flag that is off in the shipped config and enabled by an environment variable or file edit is `conditional`; one that no shipped config can enable is `unreachable`.
- **Hand-rolled crypto.** Look for round constants, S-boxes, `rotl`/`ror` loops, XOR "ciphers", known IVs (e.g. SHA-256 `0x6a09e667`, ChaCha20 `expand 32-byte k`). Report these as application-level nodes with algorithm leaves, not under a library.
- Third-party code that you cannot read (installed from a lockfile, not vendored): rely on knowledge of the library's behavior and mark that confidence.

### 4. Decide reachability

Start from the final stage's `ENTRYPOINT`/`CMD`, follow wrapper scripts and code to see which processes can run and which code paths they take. Per stack: `reachable` (the default process loads and calls it), `conditional` (only with a flag, env value, peer negotiation, or alternate process selected by environment), `unreachable` (installed or copied but no path loads it). Prefer `conditional` over `reachable` when the gating is outside the source (e.g. `MODE` chosen at deploy time). Follow the reachability rules in `data/README.md` otherwise.

### 5. Write and validate

Follow the image skill steps 7 and 8: generator at `workspaces/<NAME>/build_cbom.py`, build image -> application -> runtime/packages -> libraries -> protocols -> **tagged** algorithm leaves, `tag(root)`, write `data/images/<NAME>.json`, then `make validate FILES="data/images/<NAME>.json"` and fix every error. There are no runtime probe, ClientHello capture or rootfs steps in this mode; do not invent runtime observations. Where the image skill would have an observed fact, you have an inference: say so.

### 6. Final message

State which stacks you found, versions (exact or series), reachability, and a short list of what you could not determine from source and why (confidence-lowering facts). Confirm that no container runtime was used.

## Known blind spots (be honest about them in the summary)

- Patch versions of unpinned OS packages and of bundled libraries that live inside a built wheel/interpreter.
- What the build really produced (cgo/static linking, which wheel variant was resolved, build-time `RUN` side effects).
- Runtime-only facts: which libraries a process maps, negotiated TLS parameters, hardware-dependent preferences (AES-NI selects Go's TLS 1.3 cipher order), values of env vars set at deploy time.
- Files that a `RUN` step creates or downloads that are not in the source tree.
