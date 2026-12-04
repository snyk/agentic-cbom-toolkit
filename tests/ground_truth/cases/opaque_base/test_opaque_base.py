"""Observe a stripped private-base binary without shipping the test observer."""

import json
import re
from pathlib import Path

import pytest

import harness

HERE = Path(__file__).parent
TRUTH = harness.load_truth(HERE)


@pytest.fixture(scope="module")
def image():
    return harness.build_image(HERE)


@pytest.mark.parametrize("pid,env", [("default", None), ("disabled", {"APP_PROCESSING": "0"})])
def test_opaque_base_runtime(image, pid, env):
    env_args = [a for key, value in (env or {}).items() for a in ("-e", f"{key}={value}")]
    # glibc's loader supplies the observation; the application only emits its result.
    result = harness._docker("run", *harness.HARDENING, "-e", "LD_DEBUG=libs", *env_args, image)
    assert result.returncode == 0, result.stderr
    loaded = sorted(set(re.findall(r"calling init:\s+\S*/(lib(?:crypto|ssl|sodium)[^/\s]*)", result.stderr)))
    harness.assert_matches({"stdout": result.stdout.strip(), "loaded_crypto": loaded}, TRUTH["processes"][pid])


def test_application_does_not_report_the_answer(image):
    result = harness._docker("run", *harness.HARDENING, image)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == TRUTH["processes"]["default"]["stdout"]
    assert not result.stderr
    harness.check_rootfs(image, [
        {"id": "native implementation", "path": "opt/meridian/bin/transform", "expect": "present"},
        {"id": "no private C source", "path": "build/transform.c", "expect": "absent"},
        {"id": "no old diagnostic app", "path": "gt/plugin_app.py", "expect": "absent"},
        {"id": "no Python runtime", "path": "usr/bin/python3", "expect": "absent"},
    ])


def test_opaque_base_inventory(image):
    harness.check_inventory(image, TRUTH["inventory"])


def test_only_final_image_is_available(image):
    info = harness._docker("image", "inspect", image)
    assert info.returncode == 0, info.stderr
    metadata = json.loads(info.stdout)[0]
    assert len(metadata["RootFS"]["Layers"]) == 1
    assert not metadata.get("Parent")
    assert metadata["Config"]["User"] == "nobody"
    assert metadata["Config"]["Cmd"] == ["/app/run", "invoice-2026-12-04"]
    history = harness._docker("history", "--no-trunc", "--format", "{{.ID}} {{.CreatedBy}}", image)
    assert history.returncode == 0, history.stderr
    assert len(history.stdout.strip().splitlines()) == 1
    assert not any(word in history.stdout for word in ("apt-get", "INTERNAL_BASE", "ubuntu", "COPY", "cbom-gt-private-"))
    # The preparation code removes temporary tags on both success and failure;
    # BuildKit's cache is deliberately outside this assertion's boundary.
    tags = harness._docker("image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "cbom-gt-private-*")
    assert tags.returncode == 0, tags.stderr
    assert not tags.stdout.strip()
