"""Ground truth: Go + cgo on the system OpenSSL, with a decoy libcrypto off the loader path."""

from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)

PROCESSES = {
    "default-loader-path": (None, None),
    "decoy-via-ld-library-path": (None, {"LD_LIBRARY_PATH": "/opt/decoy"}),
}


@pytest.fixture(scope="module")
def image() -> str:
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid", PROCESSES)
def test_go_cgo_ubuntu_runtime(image, pid):
    cmd, env = PROCESSES[pid]
    observed = harness.run_probe(image, cmd, env)
    harness.assert_matches(observed, TRUTH["processes"][pid])


def test_go_cgo_ubuntu_inventory(image):
    harness.check_inventory(image, TRUTH["inventory"])
