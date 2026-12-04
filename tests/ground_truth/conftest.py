import shutil
import subprocess

import pytest


def pytest_collection_modifyitems(config, items):
    """Skip the container cases (tests that use the `image` fixture) when no Docker daemon is reachable."""
    ok = shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0
    if not ok:
        skip = pytest.mark.skip(reason="docker daemon not available")
        for item in items:
            if "image" in item.fixturenames:
                item.add_marker(skip)
