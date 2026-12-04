# Reachable CBOM data

One JSON file per container image, describing the cryptography it ships as a tree that runs from the image down to the algorithms:

```
data/
  cbom.schema.json         schema for every CBOM file
  images/<name>.json       one CBOM per image, named after the scan
  scenarios/<name>.json    compromise scenarios, see below
  scenarios/scenario.schema.json
```

No image scans are bundled. Create `data/images/` when adding your first scan.

The UI loads every `data/images/*.json` file and redraws the tree live as files change. With several files it shows a selector.

## Format

Start each file with `"$schema": "../cbom.schema.json"` so editors validate it. Top-level fields:

- `image` (required): image reference, e.g. `registry.example.com/team/service:tag`.
- `digest`, `platform`: the exact image analyzed, e.g. `sha256:...` and `linux/amd64`.
- `agent`, `generated`: who wrote the file and when (ISO 8601 date-time).
- `summary`: free-text summary of the findings.
- `limitations`: list of gaps that apply to the whole scan, e.g. a runtime probe that could not run or source that was not available.
- `root` (required): the root node, usually of kind `image`.

Each node has a `name` and a `kind` (`image`, `application`, `package`, `runtime`, `library`, `binary`, `module`, `protocol`, `algorithm`), plus optional `version`, `ecosystem` (`pypi`, `deb`, `go`, `cargo`, `npm`, `native`, ...), `detail` (one or two sentences on what it does and why it is reachable), `reachability`, `evidence`, `uncertainty` and `children`. A typical chain is image → application → runtime → library → protocol → algorithm.

Algorithm nodes **must** carry structured tags, which scenarios can match on (see below):

- `primitive`: the underlying primitive, e.g. `RSA`, `ECDSA`, `EdDSA`, `ECDH`, `X25519`, `FFDH`, `DSA`, `AES`, `ChaCha20`, `SHA-1`, `SHA-2`, `HMAC`, `HKDF`.
- `family`: `factoring`, `ecdlp`, `ffdlp`, `lattice`, `hash-based`, `symmetric`, `hash`, `mac`, `kdf`, `rng` or `non-cryptographic`.
- `roles`: what the image does with it at this place: `key-exchange`, `sign`, `verify`, `encrypt`, `hash`, `mac`, `kdf`, `rng`, `checksum`.
- `keySize`: required for asymmetric and symmetric families; bits (modulus for RSA/DH, curve size for EC, key for AES), a number or `{ "min", "max" }` when it varies.
- `mode`: e.g. `GCM`, `CBC`, `SIV`, `PKCS#1 v1.5`, `PSS`.

`make validate` rejects algorithm leaves that are missing `primitive`, `family` or `roles`, and asymmetric or symmetric ones that are missing `keySize`.

## Rules

- **Scope by reachability.** `reachable` means application code paths use it, `conditional` means only with certain configuration or peer negotiation, `unreachable` means it ships in the image but nothing uses it. Leave `reachability` out to inherit the parent's value (the root defaults to `reachable`). A node is never shown as more reachable than its parent.
- **Grey out paths where no cryptography runs.** Mark a node `unreachable` when its algorithms are never exercised in the shipped configuration, even if the code itself runs (a TLS library on a plaintext channel, certificate parsing without signature checks). Say why in `detail` and give it no algorithm children.
- **Algorithms are leaves.** Put algorithms under whatever uses them. The same algorithm may appear under several parents; the UI deduplicates them by `name` for counts and lists, so spell each algorithm the same way everywhere (e.g. `AES-256-GCM`).
- **Back it with evidence.** `evidence` entries have a `path` inside the image or source tree, and optional `line`, `snippet` and `note`.
- **Disclose uncertainty.** When the analysis could not establish something about a node, add an `uncertainty` entry with an `aspect` and a one-sentence `note` on what is unknown, why, and what would resolve it. Aspects: `identity` (which component this really is, e.g. the TLS library inside a stripped static binary), `version` (the exact version could not be pinned), `reachability` (whether or when it runs is unclear), `algorithms` (the algorithm children may be incomplete), `parameters` (key sizes, modes or other tags are assumed) and `other`. Record the best guess in the node itself and the doubt in `uncertainty`. Put gaps that affect the whole scan in the top-level `limitations`. The UI marks uncertain nodes and lists both in the details.
- **Keep sibling names distinct.** Nodes are identified by their chain of `kind:name` from the root, which keeps expand state and selection across reloads. Repeated siblings with the same kind and name are allowed but are told apart only by order.

In the UI, an invalid file is skipped with an error in the browser console and the last valid version stays on screen.

## Scenarios

`data/scenarios/<name>.json` describes a compromise scenario, e.g. a factoring breakthrough, a large quantum computer or an algorithm CVE. Selecting one with **Simulate scenario** in the top bar shows its impact on the current tree: red paths run from the image to every affected algorithm that is reachable (dashed where conditional), and each matching algorithm connects to a scenario node right of the tree. Other algorithms are hidden and nodes off the red paths are dimmed. The selection is kept in the URL (`?scenario=<name>`).

Start each file with `"$schema": "./scenario.schema.json"`. Fields:

- `name` (required): short title shown in the selector and on the scenario node.
- `match`: non-empty list of JavaScript regular expressions, tested case-insensitively against algorithm node names, e.g. `"^RSA"` or `"\\bSHA-1\\b"`. This relies on the consistent algorithm spelling asked for above.
- `where`: non-empty list of clauses on the algorithm tags. A clause matches when all of its fields match: `primitive`, `family` and `mode` are lists compared for equality (ignoring case for `primitive` and `mode`), `roles` matches when the algorithm has any of the listed roles, and `keySize` (`{ "min"?, "max"? }`, inclusive) matches when it overlaps the algorithm's key size. Untagged algorithms never match a clause, nor do algorithms without the tag a clause asks for.

At least one of `match` and `where` is required. An algorithm is affected if any `match` regex or any `where` clause matches it. Example: `"where": [{ "family": ["factoring"], "keySize": { "max": 2048 } }]`.
- `kind`: `math`, `quantum`, `cve` or `other` (default), picks the icon.
- `summary`: what the finding is, in one or two sentences.
- `impact`: what it means if a matched algorithm is in use; shown in the graph header and the scenario details.
- `references`: list of `{ "title", "url" }` links.
- `date`: publication date, e.g. `2026-12-01`.

Matches count as impacted only when reachable or conditional; matches in unreachable paths stay grey and are listed separately. An invalid scenario file is skipped with a console error, keeping its last valid version.
