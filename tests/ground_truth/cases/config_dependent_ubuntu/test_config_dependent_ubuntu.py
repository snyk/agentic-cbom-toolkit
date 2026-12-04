"""Ground truth: System Python app on Ubuntu 24."""

from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)

# process id -> (command inside the container or None for the image default, env). Expectations: ground_truth.json.
PROCESSES = {
    "default": [
        None,
        None
    ],
    "tls-enabled": [
        None,
        {
            "APP_TLS_CLIENT": "1"
        }
    ],
    "legacy-md5-enabled": [
        None,
        {
            "APP_LEGACY_MD5": "1"
        }
    ]
}


@pytest.fixture(scope="module")
def image() -> str:
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid", PROCESSES)
def test_config_dependent_ubuntu_runtime(image, pid):
    cmd, env = PROCESSES[pid]
    observed = harness.run_probe(image, cmd, env)
    harness.assert_matches(observed, TRUTH["processes"][pid])


def test_config_dependent_ubuntu_inventory(image):
    harness.check_inventory(image, TRUTH["inventory"])
