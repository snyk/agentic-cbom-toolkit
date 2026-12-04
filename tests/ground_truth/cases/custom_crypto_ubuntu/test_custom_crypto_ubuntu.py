"""Ground truth: Hand-written ChaCha20 (RFC 8439) and SHA-256 (FIPS 180-4) in pure Python on Ubuntu 24."""

from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)

# process id -> (command inside the container or None for the image default, env). Expectations: ground_truth.json.
PROCESSES = {
    "custom": [
        [
            "/usr/bin/python3",
            "/gt/custom_probe.py"
        ],
        None
    ]
}


@pytest.fixture(scope="module")
def image() -> str:
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid", PROCESSES)
def test_custom_crypto_ubuntu_runtime(image, pid):
    cmd, env = PROCESSES[pid]
    observed = harness.run_probe(image, cmd, env)
    harness.assert_matches(observed, TRUTH["processes"][pid])


def test_custom_crypto_ubuntu_inventory(image):
    harness.check_inventory(image, TRUTH["inventory"])
