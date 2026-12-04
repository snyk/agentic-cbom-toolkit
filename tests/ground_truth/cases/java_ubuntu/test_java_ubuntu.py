"""Ground truth: Temurin 21."""

from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)

# process id -> (command inside the container or None for the image default, env). Expectations: ground_truth.json.
PROCESSES = {
    "jce-jsse": [
        [
            "java",
            "-cp",
            "/gt:/gt/bcprov.jar",
            "Probe",
            "jsse,sha256"
        ],
        None
    ],
    "bouncycastle": [
        [
            "java",
            "-cp",
            "/gt:/gt/bcprov.jar",
            "Probe",
            "bc"
        ],
        None
    ],
    "jce-jsse-bc": [
        None,
        None
    ]
}


@pytest.fixture(scope="module")
def image() -> str:
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid", PROCESSES)
def test_java_ubuntu_runtime(image, pid):
    cmd, env = PROCESSES[pid]
    observed = harness.run_probe(image, cmd, env)
    harness.assert_matches(observed, TRUTH["processes"][pid])


def test_java_ubuntu_inventory(image):
    harness.check_inventory(image, TRUTH["inventory"])
