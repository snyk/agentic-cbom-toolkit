"""Shared helpers for reachable CBOM generators.

Import from a workspace generator:

    from scripts.cbom_lib import n, alg, ev, unsure, tag

Build the tree with `n` / `alg` / `ev` (and `unsure` for uncertainty entries), then call `tag(root)` before writing
JSON. `tag` fills primitive / family / roles / keySize from the algorithm name
and fails with SystemExit if any algorithm leaf is unrecognized.
"""

from __future__ import annotations

import re
from typing import Any

# SECLEVEL=2 floor for RSA, DH and DSA when the exact size is unknown.
ASYM_MIN = {"min": 2048}

NAME_TAGS: list[tuple[str, Any]] = [
    (r"^RSA-PSS", lambda m: dict(primitive="RSA", family="factoring", mode="PSS", keySize=ASYM_MIN)),
    (r"^RSA PKCS#1 v1\.5 .*\(RS256\)", lambda m: dict(primitive="RSA", family="factoring", mode="PKCS#1 v1.5", keySize=2048)),
    (r"^RSA PKCS#1 v1\.5", lambda m: dict(primitive="RSA", family="factoring", mode="PKCS#1 v1.5", keySize=ASYM_MIN)),
    (r"^ECDSA P-(\d+)", lambda m: dict(primitive="ECDSA", family="ecdlp", keySize=int(m[1]))),
    (r"^ECDSA with", lambda m: dict(primitive="ECDSA", family="ecdlp", keySize={"min": 224})),
    (r"^ECDH P-(\d+)", lambda m: dict(primitive="ECDH", family="ecdlp", keySize=int(m[1]))),
    (r"^X25519Kyber768", lambda m: dict(primitive="Kyber", family="lattice", keySize=768)),
    (r"^X25519MLKEM768", lambda m: dict(primitive="ML-KEM", family="lattice", keySize=768)),
    (r"^X25519$", lambda m: dict(primitive="X25519", family="ecdlp", keySize=255)),
    (r"^X448$", lambda m: dict(primitive="X448", family="ecdlp", keySize=448)),
    (r"^Ed25519$", lambda m: dict(primitive="EdDSA", family="ecdlp", keySize=255)),
    (r"^Ed448$", lambda m: dict(primitive="EdDSA", family="ecdlp", keySize=448)),
    (r"^FFDHE-(\d+)", lambda m: dict(primitive="FFDH", family="ffdlp", keySize=int(m[1]))),
    (r"^Finite-field DHE", lambda m: dict(primitive="FFDH", family="ffdlp", keySize=ASYM_MIN)),
    (r"^DSA", lambda m: dict(primitive="DSA", family="ffdlp", keySize=ASYM_MIN)),
    (r"^AES-(\d+)-GCM", lambda m: dict(primitive="AES", family="symmetric", mode="GCM", keySize=int(m[1]))),
    (r"^AES-(\d+)-CBC", lambda m: dict(primitive="AES", family="symmetric", mode="CBC", keySize=int(m[1]))),
    (r"^ChaCha20-Poly1305", lambda m: dict(primitive="ChaCha20", family="symmetric", mode="Poly1305", keySize=256)),
    (r"^CTR-DRBG", lambda m: dict(primitive="CTR-DRBG", family="rng", keySize=256)),
    (r"getrandom", lambda m: dict(primitive="ChaCha20", family="rng")),
    (r"^HKDF", lambda m: dict(primitive="HKDF", family="kdf")),
    (r"^TLS 1\.2 PRF", lambda m: dict(primitive="TLS-PRF", family="kdf")),
    (r"^HMAC", lambda m: dict(primitive="HMAC", family="mac")),
    (r"^SHA-256$", lambda m: dict(primitive="SHA-2", family="hash")),
    (r"^SHA-1$", lambda m: dict(primitive="SHA-1", family="hash")),
    (r"^MurmurHash3", lambda m: dict(primitive="MurmurHash3", family="non-cryptographic")),
    (r"^Mersenne Twister", lambda m: dict(primitive="MT19937", family="non-cryptographic")),
    (r"^CRC-32", lambda m: dict(primitive="CRC-32", family="non-cryptographic")),
]

FAMILY_ROLE = {"symmetric": "encrypt", "kdf": "kdf", "mac": "mac", "hash": "hash", "rng": "rng"}


def n(name: str, kind: str, children: list | None = None, **kw):
    """Build a generic tree node. Omits kwargs whose value is None."""
    node = {"name": name, "kind": kind, **{k: v for k, v in kw.items() if v is not None}}
    if children:
        node["children"] = children
    return node


def alg(name: str, detail: str | None = None, **kw):
    """Shortcut for an algorithm leaf."""
    return n(name, "algorithm", detail=detail, **kw)


def ev(path: str, line: int | None = None, snippet: str | None = None, note: str | None = None):
    """Evidence entry pointing at a path inside the image or source tree."""
    e: dict[str, object] = {"path": path}
    if line:
        e["line"] = line
    if snippet:
        e["snippet"] = snippet
    if note:
        e["note"] = note
    return e


UNCERTAINTY_ASPECTS = ("identity", "version", "reachability", "algorithms", "parameters", "other")


def unsure(aspect: str, note: str):
    """Uncertainty entry for a node's `uncertainty` list, e.g. n(..., uncertainty=[unsure("version", "...")])."""
    if aspect not in UNCERTAINTY_ASPECTS:
        raise SystemExit(f"unknown uncertainty aspect {aspect!r}; use one of {', '.join(UNCERTAINTY_ASPECTS)}")
    return {"aspect": aspect, "note": note}


def role_for(node: dict, ancestors: tuple) -> list[str]:
    """Infer roles from the algorithm's family and where it sits in the tree."""
    names = " / ".join(a["name"] for a in ancestors)
    fam, name = node["family"], node["name"]
    if fam in ("factoring", "ecdlp", "ffdlp"):
        if node["primitive"] in ("ECDH", "X25519", "X448", "FFDH"):
            return ["key-exchange"]
        if "mTLS" in names or "RS256" in name:
            return ["sign"]  # the pod's own SVID key, or the service-account key
        return ["verify"]  # server handshake signatures and certificate chains
    if fam == "lattice" and node["primitive"] in ("Kyber", "ML-KEM"):
        return ["key-exchange"]
    if fam == "non-cryptographic":
        return {"MT19937": ["rng"], "CRC-32": ["checksum"]}.get(node["primitive"], ["hash"])
    return [FAMILY_ROLE[fam]]


def tag(node: dict, ancestors: tuple = ()) -> None:
    """Walk the tree and tag every algorithm leaf. Raises SystemExit if untagged."""
    if node["kind"] == "algorithm":
        for pat, make in NAME_TAGS:
            if m := re.search(pat, node["name"]):
                node.update(make(m))
                break
        else:
            raise SystemExit(f"untagged algorithm: {node['name']}")
        node["roles"] = role_for(node, ancestors)
    for c in node.get("children", []):
        tag(c, (*ancestors, node))
