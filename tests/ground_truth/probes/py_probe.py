"""Runtime probe for the Python ground-truth cases.

Runs INSIDE the container under test. It exercises the requested crypto
features for real (a TLS handshake over loopback, hashing, signing, ...),
then reads /proc/self/maps to see which crypto-bearing files the process
actually mapped. It prints one JSON document on the last line of stdout.

    python py_probe.py ssl,hashlib,cryptography,nacl,bcrypt

Needs no network: the TLS handshake is client and server in one process on
127.0.0.1, using the throwaway test certificate in /gt/.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import threading

FEATURES = set((sys.argv[1] if len(sys.argv) > 1 else "ssl,hashlib").split(","))
CERT, KEY = "/gt/test_cert.pem", "/gt/test_key.pem"

# Files that carry crypto code: shared libraries and Python extension modules
# that bundle a crypto library statically. A Python whose ssl module is compiled
# into the interpreter (python-build-standalone) maps none of these; the probe
# reports that separately as python.builtin_crypto_modules.
CRYPTO_RE = re.compile(
    r"(/lib(ssl|crypto|sodium|gnutls|gcrypt|nettle|hogweed|mbedcrypto|wolfssl)[^/]*\.so"
    r"|/_(ssl|hashlib)\.[^/]*\.so"
    r"|/_(rust|sodium|bcrypt|cffi_backend)[^/]*\.so)"
)


def mapped_crypto_files() -> list[str]:
    seen: set[str] = set()
    with open("/proc/self/maps") as f:
        for line in f:
            parts = line.split(None, 5)
            if len(parts) == 6 and parts[5].startswith("/"):
                path = parts[5].strip().removesuffix(" (deleted)")
                if CRYPTO_RE.search(path):
                    seen.add(os.path.realpath(path))
    return sorted(seen)


GROUPS = {0x17: "secp256r1", 0x18: "secp384r1", 0x19: "secp521r1", 0x1d: "x25519", 0x1e: "x448",
          0x100: "ffdhe2048", 0x101: "ffdhe3072", 0x102: "ffdhe4096", 0x103: "ffdhe6144", 0x104: "ffdhe8192",
          0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
          0x6399: "X25519Kyber768Draft00", 0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
SIGALGS = {0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512", 0x0403: "ecdsa_secp256r1_sha256",
           0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512", 0x0804: "rsa_pss_rsae_sha256",
           0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512", 0x0807: "ed25519", 0x0808: "ed448",
           0x0809: "rsa_pss_pss_sha256", 0x080a: "rsa_pss_pss_sha384", 0x080b: "rsa_pss_pss_sha512",
           0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1"}


def _u16(b: bytes, i: int) -> int:
    return int.from_bytes(b[i:i + 2], "big")


def _extensions(hello: bytes, server: bool) -> dict:
    """Parse a handshake message (ClientHello or ServerHello body incl. 4-byte header) into {ext_type: bytes}."""
    i = 4 + 2 + 32  # header, version, random
    i += 1 + hello[i]  # session id
    if server:
        i += 2 + 1  # cipher suite, compression
    else:
        i += 2 + _u16(hello, i)  # cipher suites
        i += 1 + hello[i]  # compression
    end = i + 2 + _u16(hello, i)
    i += 2
    exts = {}
    while i < end:
        t, ln = _u16(hello, i), _u16(hello, i + 2)
        exts[t] = hello[i + 4:i + 4 + ln]
        i += 4 + ln
    return exts


def parse_client_hello(rec: bytes) -> dict:
    """Offered cipher suites, groups, key shares and signature algorithms from a raw ClientHello record."""
    hello = rec[5:]
    i = 4 + 2 + 32
    i += 1 + hello[i]
    n = _u16(hello, i)
    suites = [f"0x{_u16(hello, i + 2 + k):04x}" for k in range(0, n, 2)]
    ex = _extensions(hello, False)
    name = lambda tbl, v: tbl.get(v, f"0x{v:04x}")
    groups = [name(GROUPS, _u16(ex[10], 2 + k)) for k in range(0, _u16(ex[10], 0), 2)] if 10 in ex else []
    shares, ks = [], ex.get(51, b"")
    j = 2
    while ks and j < 2 + _u16(ks, 0):
        shares.append(name(GROUPS, _u16(ks, j)))
        j += 4 + _u16(ks, j + 2)
    sig = [name(SIGALGS, _u16(ex[13], 2 + k)) for k in range(0, _u16(ex[13], 0), 2)] if 13 in ex else []
    return {"groups": groups, "key_shares": shares, "sigalgs": sig, "n_cipher_suites": len(suites)}


def parse_server_group(rec: bytes) -> str | None:
    ks = _extensions(rec[5:], True).get(51)
    return GROUPS.get(_u16(ks, 0), f"0x{_u16(ks, 0):04x}") if ks else None


def _read_record(sock: socket.socket) -> bytes:
    buf = b""
    while len(buf) < 5 or len(buf) < 5 + _u16(buf, 3):
        d = sock.recv(65536)
        if not d:
            break
        buf += d
    return buf


def relay(lsock: socket.socket, target: int, seen: dict) -> None:
    """A transparent TCP relay that records the first TLS record in each direction (ClientHello, ServerHello)."""
    a, _ = lsock.accept()
    b = socket.create_connection(("127.0.0.1", target))
    seen["client_hello"] = _read_record(a)
    b.sendall(seen["client_hello"])
    seen["server_hello"] = _read_record(b)
    a.sendall(seen["server_hello"])

    def pump(src, dst):
        try:
            while d := src.recv(65536):
                dst.sendall(d)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    th = threading.Thread(target=pump, args=(b, a))
    th.start()
    pump(a, b)
    th.join()
    a.close()
    b.close()


def tls_loopback() -> dict:
    import ssl

    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(CERT, KEY)
    cctx = ssl.create_default_context(cafile=CERT)  # real chain + hostname verification
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    port = lsock.getsockname()[1]
    result: dict = {}

    def serve() -> None:
        conn, _ = lsock.accept()
        with sctx.wrap_socket(conn, server_side=True) as s:
            s.sendall(s.recv(16))

    t = threading.Thread(target=serve)
    t.start()
    # the client talks to a relay in front of the server, which captures ClientHello and ServerHello
    rsock = socket.socket()
    rsock.bind(("127.0.0.1", 0))
    rsock.listen(1)
    seen: dict = {}
    rt = threading.Thread(target=relay, args=(rsock, port, seen))
    rt.start()
    with socket.create_connection(("127.0.0.1", rsock.getsockname()[1])) as raw:
        with cctx.wrap_socket(raw, server_hostname="localhost") as c:
            c.sendall(b"ping")
            result["echo_ok"] = c.recv(16) == b"ping"
            result["version"] = c.version()
            result["cipher"] = c.cipher()[0]
    t.join()
    rt.join()
    lsock.close()
    rsock.close()
    ch = parse_client_hello(seen["client_hello"])
    result["groups_offered"] = ch["groups"]
    result["key_shares_offered"] = ch["key_shares"]
    result["sigalgs_offered"] = ch["sigalgs"]
    result["group_negotiated"] = parse_server_group(seen["server_hello"])
    return result


out: dict = {
    "python": {
        "version": sys.version.split()[0],
        "implementation": sys.implementation.name,
        "base_executable": os.path.realpath(getattr(sys, "_base_executable", sys.executable)),
        "builtin_crypto_modules": sorted(m for m in ("_ssl", "_hashlib") if m in sys.builtin_module_names),
    },
    "env": {k: os.environ[k] for k in ("OPENSSL_CONF", "LD_LIBRARY_PATH") if k in os.environ},
    "features": sorted(FEATURES),
}

if "ssl" in FEATURES:
    import _ssl
    import ssl  # imported only on request: importing it maps the system libssl

    out["ssl"] = {
        "openssl_version": ssl.OPENSSL_VERSION,
        "module_file": getattr(_ssl, "__file__", None),
    }
    out["tls_loopback"] = tls_loopback()

if "import-ssl" in FEATURES:
    # An app (or a dependency) that imports ssl but never uses it: the system libssl
    # gets mapped although no TLS or hashing call is ever made.
    import ssl  # noqa: F401

    out["eager_imports"] = ["ssl"]

if "hashlib" in FEATURES:
    import hashlib

    h = hashlib.sha256(b"ground-truth")
    out["hashlib"] = {
        "sha256": h.hexdigest(),
        "backend": "openssl" if type(h).__module__ == "_hashlib" else type(h).__module__,
    }

if "cryptography" in FEATURES:
    import cryptography
    import cryptography.hazmat.bindings._rust as rust_ext
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = ec.generate_private_key(ec.SECP256R1())
    sig = key.sign(b"ground-truth", ec.ECDSA(hashes.SHA256()))
    key.public_key().verify(sig, b"ground-truth", ec.ECDSA(hashes.SHA256()))
    nonce = os.urandom(12)
    aes = AESGCM(AESGCM.generate_key(256))
    assert aes.decrypt(nonce, aes.encrypt(nonce, b"x", None), None) == b"x"
    from cryptography.hazmat.backends.openssl.backend import backend

    out["cryptography"] = {
        "version": cryptography.__version__,
        "openssl_version": backend.openssl_version_text(),
        "module_file": os.path.realpath(rust_ext.__file__),
    }

if "nacl" in FEATURES:
    import nacl
    import nacl._sodium
    import nacl.signing

    sk = nacl.signing.SigningKey.generate()
    sk.verify_key.verify(sk.sign(b"ground-truth"))
    out["nacl"] = {
        "version": nacl.__version__,
        "module_file": os.path.realpath(nacl._sodium.__file__),
    }

if "bcrypt" in FEATURES:
    import bcrypt

    assert bcrypt.checkpw(b"pw", bcrypt.hashpw(b"pw", bcrypt.gensalt(rounds=4)))
    out["bcrypt"] = {"version": bcrypt.__version__}

out["mapped"] = mapped_crypto_files()
print(json.dumps(out))
