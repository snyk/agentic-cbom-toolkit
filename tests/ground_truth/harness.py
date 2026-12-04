"""Shared helpers for the ground-truth container tests.

Each case under cases/<name>/ has a Containerfile, a ground_truth.json and a
test_<name>.py. The test builds the image, runs the probe inside it (with no
network, read-only root, no capabilities) and compares what the process really
did with what ground_truth.json says should happen.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent  # docker build context for every case
PLATFORM = "linux/amd64"
HARDENING = [
    "--rm",
    "--platform", PLATFORM,
    "--network", "none",
    "--read-only",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--tmpfs", "/tmp",
]


def _docker(*args: str, timeout: int = 1800) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def ensure_test_cert() -> None:
    """Generate the throwaway loopback TLS cert/key (git-ignored; never committed)."""
    cert, key = ROOT / "probes" / "test_cert.pem", ROOT / "probes" / "test_key.pem"
    if cert.exists() and key.exists():
        return
    r = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve", "-nodes",
         "-days", "3650", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
         "-keyout", str(key), "-out", str(cert)], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"could not generate test certificate (need openssl >= 1.1.1 or LibreSSL 3.1):\n{r.stderr}")


def build_image(case_dir: Path) -> str:
    """Build the case's Containerfile with the shared context and return the image tag."""
    if load_truth(case_dir).get("image_only"):
        return build_opaque_image(case_dir)
    ensure_test_cert()
    tag = f"cbom-gt-{case_dir.name}:latest"
    r = _docker("build", "--platform", PLATFORM, "-q", "-f", str(case_dir / "Containerfile"), "-t", tag, str(ROOT))
    if r.returncode != 0:
        raise RuntimeError(f"docker build failed for {case_dir.name}:\n{r.stderr}")
    return tag


def build_opaque_image(case_dir: Path) -> str:
    """Build a private base and app, then publish only a flattened final image.

    Importing an exported rootfs removes ancestry and RUN/COPY history. Temporary
    base/app tags and the export container are removed before an agent can run.
    This does not isolate the shared Docker daemon or remove BuildKit's cache.
    """
    token = uuid.uuid4().hex
    base = f"cbom-gt-private-{token}:base"
    app = f"cbom-gt-private-{token}:app"
    container = f"cbom-gt-private-{token}"
    tag = f"cbom-gt-{case_dir.name}:latest"
    imported = False

    def checked(*args):
        r = _docker(*args)
        if r.returncode:
            raise RuntimeError(f"opaque image preparation failed ({args[0]}):\n{r.stderr}")
        return r.stdout.strip()

    try:
        checked("build", "--platform", PLATFORM, "-q", "-f", str(case_dir / "Base.Containerfile"), "-t", base, str(ROOT))
        checked("build", "--platform", PLATFORM, "-q", "--build-arg", f"INTERNAL_BASE={base}",
                "-f", str(case_dir / "Containerfile"), "-t", app, str(ROOT))
        config = json.loads(checked("image", "inspect", "--format", "{{json .Config}}", app))
        changes = []
        for key in ("Env", "Entrypoint", "Cmd", "User", "WorkingDir"):
            value = config.get(key)
            if not value:
                continue
            instruction = {"Env": "ENV", "Entrypoint": "ENTRYPOINT", "Cmd": "CMD", "User": "USER", "WorkingDir": "WORKDIR"}[key]
            if key == "Env":
                for env in value:
                    name, val = env.split("=", 1)
                    changes += ["--change", f"ENV {name}={json.dumps(val)}"]
            else:
                changes += ["--change", f"{instruction} {json.dumps(value) if isinstance(value, list) else value}"]
        checked("create", "--platform", PLATFORM, "--name", container, app)
        with tempfile.TemporaryDirectory(prefix="gt-opaque-") as tmp:
            archive = str(Path(tmp) / "rootfs.tar")
            checked("export", "--output", archive, container)
            checked("import", "--platform", PLATFORM, *changes, archive, tag)
            imported = True
    finally:
        cleanup = [_docker("rm", "-f", container), _docker("image", "rm", app, base)]
        if imported and any(r.returncode for r in cleanup):
            raise RuntimeError("opaque image preparation could not remove its temporary container/base/app images")
    return tag


def run_probe(image: str, cmd: list[str] | None = None, env: dict[str, str] | None = None) -> dict:
    """Run the probe command in the container and return its JSON (last stdout line)."""
    env_args = [a for k, v in (env or {}).items() for a in ("-e", f"{k}={v}")]
    r = _docker("run", *HARDENING, *env_args, image, *(cmd or []))
    if r.returncode != 0:
        raise RuntimeError(f"probe failed (exit {r.returncode}): {cmd}\n{r.stderr}")
    return json.loads(r.stdout.strip().splitlines()[-1])


def run_shell(image: str, script: str) -> str:
    """Run a /bin/sh snippet in the container (inventory checks) and return stdout."""
    r = _docker("run", *HARDENING, "--entrypoint", "/bin/sh", image, "-c", script)
    if r.returncode != 0:
        raise RuntimeError(f"inventory command failed: {script}\n{r.stderr}")
    return r.stdout.strip()


def load_truth(case_dir: Path) -> dict:
    return json.loads((case_dir / "ground_truth.json").read_text())


def _eq(observed, expected) -> bool:
    if isinstance(expected, str) and expected.startswith("re:"):
        return isinstance(observed, str) and re.fullmatch(expected[3:], observed) is not None
    return observed == expected


def mismatches(observed: dict, expected: dict, path: str = "") -> list[str]:
    """Return a list of differences. `expected` is a subset of `observed`'s shape.

    - keys starting with "_" are documentation and ignored
    - a string value starting with "re:" is a full-match regular expression
    - "mapped_must_include": every regex must match some mapped crypto file
    - "mapped_must_not_include": no regex may match any mapped crypto file
    - "mapped_exactly": the mapped crypto files must equal this list (regexes, one each)
    - "must_be_absent": top-level keys that must not appear in the observed output
    """
    out: list[str] = []
    mapped = observed.get("mapped", []) if not path else None
    for key, exp in expected.items():
        if key.startswith("_"):
            continue
        here = f"{path}.{key}" if path else key
        if key == "mapped_must_include" and not path:
            out += [f"{here}: nothing mapped matches {rx!r}; mapped={mapped}" for rx in exp
                    if not any(re.fullmatch(rx, m) for m in mapped)]
        elif key == "mapped_must_not_include" and not path:
            out += [f"{here}: {m!r} is mapped but must not be (rule {rx!r})" for rx in exp
                    for m in mapped if re.fullmatch(rx, m)]
        elif key == "mapped_exactly" and not path:
            if len(exp) != len(mapped) or not all(any(re.fullmatch(rx, m) for m in mapped) for rx in exp):
                out.append(f"{here}: mapped={mapped} does not match exactly {exp}")
        elif key == "must_be_absent" and not path:
            out += [f"{here}: {k!r} is present but must be absent" for k in exp if k in observed]
        elif isinstance(exp, dict):
            if not isinstance(observed.get(key), dict):
                out.append(f"{here}: missing in observed output")
            else:
                out += mismatches(observed[key], exp, here)
        elif key not in observed:
            out.append(f"{here}: missing in observed output (expected {exp!r})")
        elif not _eq(observed[key], exp):
            out.append(f"{here}: observed {observed[key]!r}, expected {exp!r}")
    return out


def assert_matches(observed: dict, expected: dict) -> None:
    diffs = mismatches(observed, expected)
    assert not diffs, "runtime differs from ground truth:\n  " + "\n  ".join(diffs)


def check_inventory(image: str, items: list[dict]) -> None:
    """Assert on-disk facts (installed packages, decoy files) from ground_truth['inventory']."""
    bad = []
    for item in items:
        got = run_shell(image, item["script"])
        if not _eq(got, item["expect"]):
            bad.append(f"{item['id']}: got {got!r}, expected {item['expect']!r}")
    assert not bad, "inventory differs from ground truth:\n  " + "\n  ".join(bad)


def check_rootfs(image: str, items: list[dict]) -> None:
    """Inventory for images with no shell (distroless/scratch): inspect the exported filesystem on the host.

    Each item has an `id` and a `path` (no leading slash) plus either
    - `"expect": "absent"` / `"present"`, or
    - `"find": "<regex>"` (bytes regex searched in the file) and `"expect": "re:<regex>"` matched against the first hit.
    Nothing from the image is executed.
    """
    import io
    import tarfile

    name = f"cbom-gt-rootfs-{abs(hash(image)) % 10**6}"
    c = _docker("create", "--platform", PLATFORM, "--name", name, image)
    if c.returncode != 0:
        raise RuntimeError(f"docker create failed:\n{c.stderr}")
    try:
        r = subprocess.run(["docker", "export", name], capture_output=True, timeout=600)
    finally:
        _docker("rm", "-f", name)
    if r.returncode != 0:
        raise RuntimeError(f"docker export failed:\n{r.stderr.decode()}")
    tf = tarfile.open(fileobj=io.BytesIO(r.stdout))
    members = {m.name.lstrip("./"): m for m in tf.getmembers()}
    bad = []
    for item in items:
        m = members.get(item["path"])
        if "find" not in item:
            got = "present" if m else "absent"
        elif not m or not m.isfile():
            got = "absent"
        else:
            hit = re.search(item["find"].encode(), tf.extractfile(m).read())
            got = hit.group(0).decode(errors="replace") if hit else "no match"
        if not _eq(got, item["expect"]):
            bad.append(f"{item['id']}: got {got!r}, expected {item['expect']!r}")
    assert not bad, "rootfs differs from ground truth:\n  " + "\n  ".join(bad)
