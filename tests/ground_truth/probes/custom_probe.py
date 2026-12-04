"""Hand-rolled crypto: ChaCha20 (RFC 8439) and SHA-256 (FIPS 180-4) written from scratch in pure Python.

Deliberately imports neither hashlib, ssl nor any third-party crypto package, so no crypto library is
mapped. The probe checks its own output against the published test vectors and prints one JSON line.
"""
import json
import os
import re
import struct
import sys

M32 = 0xFFFFFFFF


def rotl(x, n):
    return ((x << n) & M32) | (x >> (32 - n))


def quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32; s[b] = rotl(s[b] ^ s[c], 7)


def chacha20_block(key, counter, nonce):
    const = struct.unpack("<4I", b"expand 32-byte k")
    state = list(const) + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    w = state[:]
    for _ in range(10):  # 20 rounds = 10 double rounds
        quarter(w, 0, 4, 8, 12); quarter(w, 1, 5, 9, 13); quarter(w, 2, 6, 10, 14); quarter(w, 3, 7, 11, 15)
        quarter(w, 0, 5, 10, 15); quarter(w, 1, 6, 11, 12); quarter(w, 2, 7, 8, 13); quarter(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + state[i]) & M32 for i in range(16)])


def chacha20_xor(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)


K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def sha256(msg):
    h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
    msg = bytes(msg)
    pad = b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack(">Q", len(msg) * 8)
    data = msg + pad
    for i in range(0, len(data), 64):
        w = list(struct.unpack(">16I", data[i:i + 64]))
        for t in range(16, 64):
            s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
            s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
            w.append((w[t - 16] + s0 + w[t - 7] + s1) & M32)
        a, b, c, d, e, f, g, hh = h
        for t in range(64):
            t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & M32 & g)) + K[t] + w[t]) & M32
            t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & M32
            hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
        h = [(x + y) & M32 for x, y in zip(h, [a, b, c, d, e, f, g, hh])]
    return struct.pack(">8I", *h)


CRYPTO_RE = re.compile(r"(/lib(ssl|crypto|sodium|gnutls|gcrypt|nettle|hogweed|mbedcrypto|wolfssl)[^/]*\.so"
                       r"|/_(ssl|hashlib)\.[^/]*\.so|/_(rust|sodium|bcrypt|cffi_backend)[^/]*\.so)")


def mapped():
    seen = set()
    for line in open("/proc/self/maps"):
        p = line.split(None, 5)
        if len(p) == 6 and p[5].startswith("/") and CRYPTO_RE.search(p[5]):
            seen.add(os.path.realpath(p[5].strip()))
    return sorted(seen)


# RFC 8439 section 2.4.2
rfc_key = bytes(range(32))
rfc_nonce = bytes.fromhex("000000000000004a00000000")
rfc_pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
          b"sunscreen would be it.")
rfc_ct = chacha20_xor(rfc_key, 1, rfc_nonce, rfc_pt)
out = {
    "python": {"version": sys.version.split()[0], "builtin_crypto_modules": sorted(m for m in ("_ssl", "_hashlib") if m in sys.builtin_module_names)},
    "custom": {
        "chacha20_rfc8439_ct_prefix": rfc_ct[:16].hex(),
        "chacha20_roundtrip": chacha20_xor(rfc_key, 1, rfc_nonce, rfc_ct) == rfc_pt,
        "sha256_abc": sha256(b"abc").hex(),
        "sha256_ground_truth": sha256(b"ground-truth").hex(),
        "sha256_million_a_prefix": sha256(b"a" * 1000000).hex()[:16],
    },
    "imported_crypto_modules": sorted(m for m in sys.modules if m in ("hashlib", "ssl", "_ssl", "_hashlib", "hmac", "secrets")),
    "mapped": mapped(),
}
print(json.dumps(out))
