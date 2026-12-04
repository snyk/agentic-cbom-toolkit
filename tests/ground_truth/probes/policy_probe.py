"""Distro crypto-policy probe. Runs INSIDE the container; prints one JSON line.

Shows what the system OpenSSL configuration (RHEL /etc/crypto-policies, nothing on
Wolfi/Debian) changes for the *system* Python, independent of the app code:
SHA-1 signature creation, SHA-1/MD5 digests, legacy TLS versions, TLS 1.2 cipher list.
Uses the system `openssl` CLI and `ssl` module only, with a throwaway cert in /tmp.
"""
import json
import os
import socket
import ssl
import subprocess
import threading


def sign_with(digest: str) -> bool:
    r = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         f"-{digest}", "-days", "5", "-subj", "/CN=localhost", "-keyout", "/tmp/pk.pem", "-out", "/tmp/pc.pem"],
        capture_output=True, text=True)
    return r.returncode == 0


def handshake(version: ssl.TLSVersion) -> str:
    assert sign_with("sha256")
    s = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    s.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    s.maximum_version = version
    s.set_ciphers("ALL:@SECLEVEL=0")
    s.load_cert_chain("/tmp/pc.pem", "/tmp/pk.pem")
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    c.minimum_version = version
    c.maximum_version = version
    c.set_ciphers("ALL:@SECLEVEL=0")
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(1)

    def serve():
        try:
            x, _ = ls.accept()
            with s.wrap_socket(x, server_side=True) as t:
                t.recv(4)
        except Exception:
            pass

    th = threading.Thread(target=serve)
    th.start()
    try:
        with socket.create_connection(("127.0.0.1", ls.getsockname()[1])) as r:
            with c.wrap_socket(r, server_hostname="localhost") as t:
                t.sendall(b"ping")
                return t.version()
    except ssl.SSLError:
        return "refused"
    finally:
        th.join()
        ls.close()


def digest_ok(name: str) -> bool:
    import hashlib
    try:
        hashlib.new(name, b"x")
        return True
    except ValueError:
        return False


def cli_tls12_ciphers() -> list[str]:
    """What the system OpenSSL config alone permits (the CLI uses it as is; Python's default context overrides the cipher string)."""
    r = subprocess.run(["openssl", "ciphers", "-s", "-tls1_2"], capture_output=True, text=True)
    return r.stdout.strip().split(":") if r.returncode == 0 and r.stdout.strip() else []


def cnf_text() -> str:
    for p in ("/etc/pki/tls/openssl.cnf", "/etc/ssl/openssl.cnf"):
        if os.path.exists(p):
            return open(p).read()
    return ""


d = ssl.create_default_context()
cli = cli_tls12_ciphers()
t12 = [x["name"] for x in d.get_ciphers() if x["protocol"] != "TLSv1.3"]
out = {
    "policy_dir_present": os.path.isdir("/etc/crypto-policies/back-ends"),
    "policy_name": (open("/etc/crypto-policies/config").read().strip() if os.path.exists("/etc/crypto-policies/config") else None),
    "openssl_cnf_policy_section": "[crypto_policy]" in cnf_text() or "[ crypto_policy ]" in cnf_text(),
    "config_tls12_suites": {"count": len(cli), "has_cbc": any(("CBC" in n or n.endswith("-SHA") or n.endswith("-SHA256") or n.endswith("-SHA384")) and "GCM" not in n and "POLY1305" not in n for n in cli), "has_dhe_or_rsa_kx": any(n.startswith(("DHE-", "AES")) for n in cli)},
    "openssl_cnf_includes_policy": "crypto-policies" in (open("/etc/pki/tls/openssl.cnf").read() if os.path.exists("/etc/pki/tls/openssl.cnf") else ""),
    "openssl_version": ssl.OPENSSL_VERSION,
    "signing": {"sha256": sign_with("sha256"), "sha1": sign_with("sha1")},
    "digests": {"sha1": digest_ok("sha1"), "md5": digest_ok("md5")},
    "default_context": {
        "minimum_version": d.minimum_version.name,
        "tls13_suites": sorted(x["name"] for x in d.get_ciphers() if x["protocol"] == "TLSv1.3"),
        "tls12_has_3des_rc4": any(("3DES" in n or "RC4" in n) for n in t12),
        "tls12_has_sha384_mac_suites": any(n.endswith("-SHA384") and "GCM" not in n for n in t12),
    },
    "legacy_tls_handshake": {"TLSv1": handshake(ssl.TLSVersion.TLSv1), "TLSv1.1": handshake(ssl.TLSVersion.TLSv1_1)},
}
print(json.dumps(out))
