"""Ground truth: uv-managed musl Python (static OpenSSL) next to the apk Python on Alpine 3.22."""

from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)
PROBE = "/gt/py_probe.py"
CONF = {"OPENSSL_CONF": "/gt/openssl-tls13-chacha.cnf"}
UV_PY = "/opt/uv-python/cpython-3.12.11-linux-x86_64-musl/bin/python3.12"

# process id -> (command run inside the container, extra env). Expectations live in ground_truth.json.
PROCESSES = {
    "uv-ssl": ([UV_PY, PROBE, "ssl,hashlib"], None),
    "uv-venv-bcrypt": (["/opt/uv-venv/bin/python", PROBE, "ssl,bcrypt"], None),
    "system-python-same-image": (["/usr/bin/python3", PROBE, "ssl,hashlib"], None),
}


@pytest.fixture(scope="module")
def image() -> str:
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid", PROCESSES)
def test_py_uv_alpine_runtime(image, pid):
    cmd, env = PROCESSES[pid]
    observed = harness.run_probe(image, cmd, env)
    harness.assert_matches(observed, TRUTH["processes"][pid])


def test_py_uv_alpine_inventory(image):
    harness.check_inventory(image, TRUTH["inventory"])
