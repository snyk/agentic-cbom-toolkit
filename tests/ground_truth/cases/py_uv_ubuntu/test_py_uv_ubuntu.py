"""Ground truth: uv-managed Python (static OpenSSL) next to the apt Python and a wheel-bundled OpenSSL on Ubuntu 24.04."""

from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)
PROBE = "/gt/py_probe.py"
CONF = {"OPENSSL_CONF": "/gt/openssl-tls13-chacha.cnf"}
UV_PY = "/opt/uv-python/cpython-3.12.11-linux-x86_64-gnu/bin/python3.12"

# process id -> (command run inside the container, extra env). Expectations live in ground_truth.json.
PROCESSES = {
    "uv-ssl": ([UV_PY, PROBE, "ssl,hashlib"], None),
    "uv-ssl-with-chacha-config": ([UV_PY, PROBE, "ssl,hashlib"], CONF),
    "uv-venv-mixed": (["/opt/uv-venv/bin/python", PROBE, "ssl,hashlib,cryptography,nacl,bcrypt"], None),
    "system-python-same-image": (["/usr/bin/python3", PROBE, "ssl,hashlib"], None),
}


@pytest.fixture(scope="module")
def image() -> str:
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid", PROCESSES)
def test_py_uv_ubuntu_runtime(image, pid):
    cmd, env = PROCESSES[pid]
    observed = harness.run_probe(image, cmd, env)
    harness.assert_matches(observed, TRUTH["processes"][pid])


def test_py_uv_ubuntu_inventory(image):
    harness.check_inventory(image, TRUTH["inventory"])
