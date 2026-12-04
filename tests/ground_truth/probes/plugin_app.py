"""An app that loads native crypto only on demand, through ctypes (dlopen), never at import time.

Default: no plugin is configured (/gt/plugin.conf: plugin = none), so nothing crypto-related is loaded.
APP_PLUGIN=openssl-hash (or plugin = openssl-hash in plugin.conf) makes the app CDLL() the installed
libcrypto.so.3 and compute a SHA-256 digest through it. libsodium is installed too but no code path loads it.
Prints one JSON line with what actually ran and which crypto libraries are mapped.
"""
import configparser
import ctypes
import json
import os
import re

cfg = configparser.ConfigParser()
cfg.read("/gt/plugin.conf")
plugin = os.environ.get("APP_PLUGIN", cfg.get("app", "plugin", fallback="none")).strip().lower()
out = {"config": {"plugin": plugin}, "algorithms_run": []}

if plugin == "openssl-hash":
    lib = ctypes.CDLL("libcrypto.so.3")  # dlopen at run time, only when the plugin is selected
    lib.OpenSSL_version.restype = ctypes.c_char_p
    lib.SHA256.restype = ctypes.c_void_p
    buf = ctypes.create_string_buffer(32)
    msg = b"ground-truth"
    lib.SHA256(msg, len(msg), buf)
    out["openssl_version"] = lib.OpenSSL_version(0).decode()
    out["sha256"] = buf.raw.hex()
    out["algorithms_run"].append("sha256")

CRYPTO_RE = re.compile(r"(/lib(ssl|crypto|sodium|gcrypt)[^/]*\.so|/_(ssl|hashlib)\.[^/]*\.so)")
seen = set()
for line in open("/proc/self/maps"):
    p = line.split(None, 5)
    if len(p) == 6 and p[5].startswith("/") and CRYPTO_RE.search(p[5]):
        seen.add(os.path.realpath(p[5].strip()))
out["mapped"] = sorted(seen)
print(json.dumps(out))
