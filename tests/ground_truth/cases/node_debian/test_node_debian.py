"""Ground truth: Node 22."""

from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)

# process id -> (command inside the container or None for the image default, env). Expectations: ground_truth.json.
PROCESSES = {
    "node-hash-tls": [
        [
            "node",
            "/gt/node_probe.js",
            "hash,tls"
        ],
        None
    ],
    "node-bcryptjs-only": [
        [
            "node",
            "/gt/node_probe.js",
            "bcryptjs"
        ],
        None
    ],
    "node-mixed": [
        [
            "node",
            "/gt/node_probe.js",
            "hash,tls,bcryptjs"
        ],
        None
    ]
}


@pytest.fixture(scope="module")
def image() -> str:
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid", PROCESSES)
def test_node_debian_runtime(image, pid):
    cmd, env = PROCESSES[pid]
    observed = harness.run_probe(image, cmd, env)
    harness.assert_matches(observed, TRUTH["processes"][pid])


def test_node_debian_inventory(image):
    harness.check_inventory(image, TRUTH["inventory"])
