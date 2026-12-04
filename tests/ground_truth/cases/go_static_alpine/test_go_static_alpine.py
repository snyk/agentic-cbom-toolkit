"""Ground truth: pure-Go crypto on Alpine with an unused system OpenSSL."""

from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)

# process id -> (command inside the container, env). The image entrypoint is the probe.
PROCESSES = {
    "goprobe": (None, None),
    "goprobe-tlsmlkem-off": (None, {"GODEBUG": "tlsmlkem=0"}),
}


@pytest.fixture(scope="module")
def image() -> str:
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid", PROCESSES)
def test_go_static_alpine_runtime(image, pid):
    cmd, env = PROCESSES[pid]
    observed = harness.run_probe(image, cmd, env)
    harness.assert_matches(observed, TRUTH["processes"][pid])


def test_go_static_alpine_inventory(image):
    harness.check_inventory(image, TRUTH["inventory"])
