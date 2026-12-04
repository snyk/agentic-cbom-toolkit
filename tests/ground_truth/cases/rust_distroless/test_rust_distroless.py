"""Ground truth: statically linked Rust (rustls + ring) in distroless/static with an unused libssl."""

from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)

# process id -> (command inside the container, env). The image entrypoint is the probe.
PROCESSES = {
    "rustprobe": (None, None),
}


@pytest.fixture(scope="module")
def image() -> str:
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid", PROCESSES)
def test_rust_distroless_runtime(image, pid):
    cmd, env = PROCESSES[pid]
    observed = harness.run_probe(image, cmd, env)
    harness.assert_matches(observed, TRUTH["processes"][pid])


def test_rust_distroless_inventory(image):
    # No shell in the image: inspect the exported filesystem (nothing is executed).
    harness.check_rootfs(image, TRUTH["inventory"])
