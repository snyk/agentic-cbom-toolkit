"""An app whose crypto depends on shipped configuration (/gt/app.conf) and environment overrides.

Default config: SHA-256 integrity hashing only. The TLS client path (tls_client) and a legacy MD5
checksum (legacy_md5) are off, and are switched on by app.conf or by APP_TLS_CLIENT / APP_LEGACY_MD5.
Prints one JSON line with what actually ran.
"""
import configparser
import json
import os
import re
import socket
import sys
import threading

cfg = configparser.ConfigParser()
cfg.read("/gt/app.conf")
tls_on = os.environ.get("APP_TLS_CLIENT", cfg.get("features", "tls_client", fallback="false")).lower() in ("1", "true", "yes")
md5_on = os.environ.get("APP_LEGACY_MD5", cfg.get("features", "legacy_md5", fallback="false")).lower() in ("1", "true", "yes")
out = {"config": {"tls_client": tls_on, "legacy_md5": md5_on}, "algorithms_run": []}

import hashlib  # integrity hashing is always on

out["sha256"] = hashlib.sha256(b"ground-truth").hexdigest()
out["algorithms_run"].append("sha256")
if md5_on:
    out["md5"] = hashlib.md5(b"ground-truth", usedforsecurity=False).hexdigest()
    out["algorithms_run"].append("md5")
if tls_on:
    import ssl

    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain("/gt/test_cert.pem", "/gt/test_key.pem")
    cctx = ssl.create_default_context(cafile="/gt/test_cert.pem")
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1)

    def serve():
        c, _ = ls.accept()
        with sctx.wrap_socket(c, server_side=True) as s:
            s.sendall(s.recv(16))

    t = threading.Thread(target=serve); t.start()
    with socket.create_connection(("127.0.0.1", ls.getsockname()[1])) as raw:
        with cctx.wrap_socket(raw, server_hostname="localhost") as c:
            c.sendall(b"ping"); c.recv(16)
            out["tls_loopback"] = {"version": c.version(), "cipher": c.cipher()[0]}
            out["openssl_version"] = ssl.OPENSSL_VERSION
    t.join()
    out["algorithms_run"].append("tls")
CRYPTO_RE = re.compile(r"(/lib(ssl|crypto)[^/]*\.so|/_(ssl|hashlib)\.[^/]*\.so)")
seen = set()
for line in open("/proc/self/maps"):
    p = line.split(None, 5)
    if len(p) == 6 and p[5].startswith("/") and CRYPTO_RE.search(p[5]):
        seen.add(os.path.realpath(p[5].strip()))
out["mapped"] = sorted(seen)
print(json.dumps(out))
