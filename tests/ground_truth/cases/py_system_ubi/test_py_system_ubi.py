"""Ground truth: py_system_ubi (see ground_truth.json); probes run inside the container."""

from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)
PROBE = "/gt/py_probe.py"
CONF = {"OPENSSL_CONF": "/gt/openssl-tls13-chacha.cnf"}

# process id -> (command run inside the container, extra env). Expectations live in ground_truth.json.
PROCESSES = {
    "system-ssl": (["/usr/bin/python3", PROBE, "ssl,hashlib"], None),
    "system-ssl-with-chacha-config": (["/usr/bin/python3", PROBE, "ssl,hashlib"], CONF),
    "venv-wheels-only": (["/opt/venv/bin/python", PROBE, "cryptography,nacl,bcrypt"], None),
    "venv-wheels-eager-ssl-import": (["/opt/venv/bin/python", PROBE, "cryptography,nacl,bcrypt,import-ssl"], None),
    "crypto-policy-default": (["/usr/bin/python3", "/gt/policy_probe.py"], None),
    "venv-mixed": (["/opt/venv/bin/python", PROBE, "ssl,hashlib,cryptography,nacl,bcrypt"], None),
}


@pytest.fixture(scope="module")
def image() -> str:
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid", PROCESSES)
def test_py_system_ubi_runtime(image, pid):
    cmd, env = PROCESSES[pid]
    observed = harness.run_probe(image, cmd, env)
    harness.assert_matches(observed, TRUTH["processes"][pid])


def test_py_system_ubi_inventory(image):
    harness.check_inventory(image, TRUTH["inventory"])
