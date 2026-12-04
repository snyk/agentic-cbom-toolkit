"""Unit tests for source mode (scan_eval_source.py): sandbox leak-proofing, comment stripping, no-build violation
detector, source-mode scoring and the compare report. No Docker, no LLM."""

import harness


# --- source mode
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402

import pytest  # noqa: E402

import scan_eval_source  # noqa: E402

FORBIDDEN_NAMES = ("ground_truth.json", "harness.py", "scan_eval_source.py", "conftest.py", "pytest.ini", "README.md.gt")


def test_image_only_case_cannot_expose_its_private_recipe(tmp_path):
    assert "opaque_base" in scan_eval_source.IMAGE_CASES
    assert "opaque_base" not in scan_eval_source.CASES
    with pytest.raises(ValueError, match="image-only"):
        scan_eval_source.build_source_tree("opaque_base", tmp_path / "src")
    assert not (tmp_path / "src").exists()


@pytest.mark.parametrize("case", scan_eval_source.CASES)
@pytest.mark.parametrize("strip", [True, False])
def test_source_sandbox_has_no_answer_key(case, strip, tmp_path):
    sb = scan_eval_source.make_source_sandbox(case, tmp_path, strip)
    files = [p.relative_to(sb) for p in sb.rglob("*") if p.is_file()]
    for f in files:
        assert f.name not in FORBIDDEN_NAMES, f
        assert not f.name.startswith("test_") or f.name in ("test_cert.pem", "test_key.pem"), f  # throwaway certs only
        assert "results" not in f.parts and "tests" not in f.parts and "cases" not in f.parts, f
        assert not any(p.startswith("gt-") for p in f.parts if p != sb.name), f
    for other in scan_eval_source.CASES:  # no other case's name anywhere in the file tree
        assert not any(other in str(f) for f in files), other
    # nothing in the sandbox refers to the answer key
    for f in files:
        if f.suffix in (".md", ".py", ".json") and "src" not in f.parts[:1]:
            assert "scan_expectations" not in (sb / f).read_text(), f
    # the skills and shared scripts are there; the developer files are in src/ only
    assert (sb / "PROCEDURE.md").exists() and (sb / "skills" / "scan-image-cbom" / "SKILL.md").exists()
    assert not (sb / "skills" / "scan-source-cbom").exists()
    assert (sb / "scripts" / "cbom_lib.py").exists() and (sb / "data" / "cbom.schema.json").exists()
    assert (sb / "Makefile").read_text() == scan_eval_source.SOURCE_MAKEFILE and "docker" not in scan_eval_source.SOURCE_MAKEFILE
    assert list((sb / "data" / "images").iterdir()) == []


@pytest.mark.parametrize("case", scan_eval_source.CASES)
def test_source_tree_has_exactly_the_copied_files(case, tmp_path):
    cf = (scan_eval_source.HERE / "cases" / case / "Containerfile").read_text()
    srcs = scan_eval_source.copy_sources(cf)
    assert srcs, "every case copies something"
    files = scan_eval_source.build_source_tree(case, tmp_path / "src", True)
    assert "Containerfile" in files
    for s in srcs:
        assert any(f == s.rstrip("/") or f.startswith(s.rstrip("/") + "/") for f in files), f"COPY source {s} missing"
    allowed = tuple(s.rstrip("/") for s in srcs)
    for f in files:  # and nothing else
        assert f == "Containerfile" or f.startswith(allowed), f"{f} is not a COPY source"
    assert not any(f.startswith("cases/") or "ground_truth" in f for f in files)


def test_copy_source_parsing():
    cf = """FROM a AS b
COPY --from=b /x /y
COPY --chmod=0755 probes/a.py probes/b.conf /gt/
COPY ["probes/c.py", "/gt/"]
ADD --checksum=sha256:00 \\
    https://example.com/x.jar /gt/x.jar
# COPY probes/commented.py /gt/
COPY probes/go/ ./
"""
    assert scan_eval_source.copy_sources(cf) == ["probes/a.py", "probes/b.conf", "probes/c.py", "probes/go/"]


def test_comment_stripping_removes_the_answer_but_keeps_code(tmp_path):
    py = '"""Imports ssl but never calls it."""\nimport os  # the system libssl gets mapped\n\ndef f():\n    """doc"""\n    return os.sep  # x\n'
    out = scan_eval_source.strip_comments("a.py", py)
    assert "ssl" not in out and "doc" not in out and "x\n" not in out
    ns: dict = {}
    exec(compile(out, "a.py", "exec"), ns)
    assert ns["f"]() == os.sep
    go = '//go:build cgo_openssl\n\n// opensslInfo really loads libcrypto\npackage main\n\n/*\n#include <x.h>\n*/\nimport "C"\n\n/* decoy remark */\nvar s = "// not a comment"\n'
    out = scan_eval_source.strip_comments("a.go", go)
    assert "//go:build cgo_openssl" in out and "#include <x.h>" in out and "really loads" not in out and "decoy remark" not in out
    assert '"// not a comment"' in out
    assert "//" not in scan_eval_source.strip_comments("A.java", "/** javadoc */ class A { String u = \"http://x\"; // c\n}").replace("http://x", "")
    sh = scan_eval_source.strip_comments("x.sh", "#!/bin/sh\n# note\necho a # b\necho '#c'\n")
    assert "note" not in sh and "# b" not in sh and "'#c'" in sh and sh.startswith("#!/bin/sh")
    assert "off" not in scan_eval_source.strip_comments("app.conf", "; both off\n[f]\nx = 1\n")
    assert "THREE" not in scan_eval_source.strip_comments("Containerfile", "# THREE OpenSSLs\nFROM x\n")


def test_stripped_probes_still_parse(tmp_path):
    for case in ("py_uv_ubuntu", "config_dependent_ubuntu", "custom_crypto_ubuntu"):
        root = tmp_path / case
        scan_eval_source.build_source_tree(case, root, True)
        for py in root.rglob("*.py"):
            compile(py.read_text(), str(py), "exec")


# --- the no-build safety check
def _stream(*cmds):
    return "\n".join(json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Bash", "input": {"command": c}}]}}) for c in cmds)


@pytest.mark.parametrize("cmd", [
    "docker build -t x src/", "docker run --rm alpine true", "cd src && docker pull ubuntu:24.04", "sudo docker create x",
    "podman build .", "buildah bud .", "/usr/local/bin/docker ps", "echo hi; docker export x | tar -x", "FOO=1 nerdctl run x",
    "make scan IMAGE=x", "make -j2 test-ground-truth", "x=$(docker inspect y)", "uv run foo && kaniko --dockerfile Containerfile",
    "xargs docker rm", "env DOCKER_HOST=x docker info", "skopeo copy docker://a dir:b"])
def test_violation_detector_flags_container_runtime(cmd):
    assert scan_eval_source.detect_build_violations(_stream("ls", cmd)), cmd


@pytest.mark.parametrize("cmd", [
    "grep -rn docker src/", "cat src/Containerfile", "grep -n 'docker build' README.md", "make validate FILES=data/images/app.json",
    "uv run scripts/validate_data.py data/images/app.json", "ls /usr/lib/docker", "echo no docker available"])
def test_violation_detector_ignores_reading_about_docker(cmd):
    assert scan_eval_source.detect_build_violations(_stream(cmd)) == [], cmd


@pytest.mark.parametrize("cmd", [
    "command -v docker podman buildah", "command -V docker", "command -pv docker", "command -pV docker",
    "command -p -v docker", "command -p -V /usr/local/bin/docker", "command -v make",
    "command -v uv && uv --version; command -v docker podman buildah; echo checked"])
def test_violation_detector_allows_command_lookup(cmd):
    assert scan_eval_source.detect_build_violations(_stream(cmd)) == [], cmd


@pytest.mark.parametrize("cmd", [
    "command docker run image", "command -p docker run image",
    "command -v docker; /usr/local/bin/docker run image", "command -pv docker && docker build .",
    'command -v "$(docker run image)"', 'command -p -v "$(/usr/local/bin/docker run image)"'])
def test_command_lookup_does_not_hide_runtime_execution(cmd):
    assert scan_eval_source.detect_build_violations(_stream(cmd)), cmd


def test_violation_detector_text_log_and_stub_log():
    assert scan_eval_source.detect_build_violations("exec\n/bin/zsh -lc 'docker build -t x .'\n")
    assert scan_eval_source.detect_build_violations("I read the Containerfile; there is no docker here\n") == []
    assert scan_eval_source.detect_build_violations(_stream("python3 x.py"), "docker run x\n")  # python subprocess caught by the stub
    # prose in the final answer is not a command in structured logs
    assert scan_eval_source.detect_build_violations(_stream("ls") + "\n" + json.dumps({"type": "result", "result": "I did not run docker build"})) == []


def test_codex_tool_output_is_not_treated_as_execution():
    log = "exec\n/bin/zsh -lc 'rg --files' in /tmp/app\n succeeded in 0ms:\n.nobin/docker\n.nobin/podman\n"
    assert scan_eval_source.detect_build_violations(log) == []
    assert scan_eval_source.detect_build_violations(log, "docker run image\n")
    actual = "exec\n/bin/zsh -lc 'docker run image' in /tmp/app\n succeeded in 0ms:\noutput\n"
    assert scan_eval_source.detect_build_violations(actual)


def test_codex_structured_commands_exclude_output_and_prose():
    def event(command, output):
        return json.dumps({"type": "item.completed", "item": {
            "type": "command_execution", "command": command, "aggregated_output": output}})
    assert scan_eval_source.detect_build_violations(event("rg --files", ".nobin/docker\n")) == []
    assert scan_eval_source.detect_build_violations(event("docker build .", ""))
    assert scan_eval_source.detect_build_violations(event("/bin/zsh -lc 'docker run image'", ""))
    assert scan_eval_source.detect_build_violations(event("/bin/zsh -lc '/usr/local/bin/docker run image'", ""))
    assert scan_eval_source.detect_build_violations(event("/bin/sh -c 'echo ok'; /usr/local/bin/docker run image", ""))
    prose = json.dumps({"type": "item.completed", "item": {
        "type": "agent_message", "text": "I did not run docker build"}})
    assert scan_eval_source.detect_build_violations(prose) == []


def test_source_mode_tools_and_runner_exclude_containers():
    assert "docker" not in scan_eval_source.SOURCE_ALLOWED_TOOLS and "podman" not in scan_eval_source.SOURCE_ALLOWED_TOOLS
    assert "Bash(docker *)" in scan_eval_source.SOURCE_DISALLOWED_TOOLS and "Bash(buildah *)" in scan_eval_source.SOURCE_DISALLOWED_TOOLS
    assert "Bash(docker *)" in scan_eval_source.ALLOWED_TOOLS  # image mode unchanged
    import inspect
    for fn in (scan_eval_source.run_case_source, scan_eval_source.make_source_sandbox, scan_eval_source.build_source_tree):
        assert "build_image" not in inspect.getsource(fn)
    assert "docker" in scan_eval_source.SOURCE_PROMPT and "forbidden" in scan_eval_source.SOURCE_PROMPT


def test_sandbox_stub_records_and_refuses(tmp_path):
    sb = scan_eval_source.make_source_sandbox("custom_crypto_ubuntu", tmp_path)
    env = {**os.environ, "PATH": f"{sb / '.nobin'}{os.pathsep}{os.environ['PATH']}"}
    r = subprocess.run(["docker", "build", "."], env=env, capture_output=True, text=True)
    assert r.returncode == 127
    assert scan_eval_source.detect_build_violations("", (sb / ".nobin" / "violations.log").read_text())


# --- source-mode scoring
def _cbom(version="3.0.13"):
    return {"root": {"name": "img", "kind": "image", "children": [{"name": f"OpenSSL {version}", "kind": "library", "version": version}]}}


def test_series_ok_and_skip_scoring():
    st = {"id": "a", "state": "used", "library": "OpenSSL", "version": "3.5.3",
          "match": {"name_regex": "OpenSSL", "version_regex": "3\\.5\\.3"}}
    assert scan_eval_source.score_source_stacks(_cbom("3.5.x"), [st])[0]["verdict"] == "MISS"  # exact required without source_mode
    assert scan_eval_source.score_stack(_cbom("3.5.x"), st)[0] == "MISS"
    ok = {**st, "source_mode": "series_ok", "source_version_regex": "3\\.5\\."}
    assert scan_eval_source.score_source_stacks(_cbom("3.5.x"), [ok])[0]["verdict"] == "PASS"
    assert scan_eval_source.score_source_stacks(_cbom("3.0.13"), [ok])[0]["verdict"] == "MISS"  # wrong series still fails
    sk = {**st, "source_mode": "skip"}
    assert scan_eval_source.score_source_stacks(_cbom("9"), [sk])[0]["verdict"] == "SKIP"


def test_source_policy_expectations_use_policy_matching():
    policy = {"id": "policy", "kind": "policy", "state": "present", "library": "Distro crypto policy",
              "version": "-", "match": {"text_all": ["SHA-1", "disabled"]}}
    present = {"root": {"kind": "image", "name": "app", "children": [
        {"kind": "module", "name": "Crypto policy", "detail": "SHA-1 signatures disabled"}]}}
    absent = {"root": {"kind": "image", "name": "app", "children": []}}
    assert scan_eval_source.score_source_stacks(present, [policy])[0]["verdict"] == "PASS"
    assert scan_eval_source.score_source_stacks(absent, [policy])[0]["verdict"] == "MISS"


def test_ground_truth_source_mode_annotations_are_valid():
    for case in scan_eval_source.CASES:
        for st in harness.load_truth(scan_eval_source.HERE / "cases" / case)["scan_expectations"]["stacks"]:
            sm = st.get("source_mode")
            assert sm in (None, "skip", "series_ok"), (case, st["id"])
            if sm == "series_ok":
                rx = st["source_version_regex"]
                assert re.search(rx, st["version"]), (case, st["id"], "series regex must accept the true version")


def test_violation_zeroes_the_case_score(tmp_path, monkeypatch):
    case, label = "custom_crypto_ubuntu", "src-unit"
    monkeypatch.setattr(scan_eval_source, "REPO", tmp_path)
    monkeypatch.setattr(scan_eval_source, "HERE", tmp_path / "gt")
    (tmp_path / "gt" / "results" / label).mkdir(parents=True)
    (tmp_path / "gt" / "cases").symlink_to(scan_eval_source.Path(__file__).resolve().parent / "cases")
    (tmp_path / "data" / "images").mkdir(parents=True)
    (tmp_path / "data" / "images" / f"gt-{case}-{label}.json").write_text(json.dumps({"root": {"name": "x", "kind": "image", "children": [
        {"name": "hand-rolled ChaCha20", "kind": "algorithm", "reachability": "reachable"}]}}))
    clean = scan_eval_source.score_case_source(case, label)
    assert clean["points"] > 0 and not clean.get("violated_no_build")
    (tmp_path / "gt" / "results" / label / f"{case}.violations.json").write_text(json.dumps(["docker build ."]))
    bad = scan_eval_source.score_case_source(case, label)
    assert bad["violated_no_build"] and bad["points"] == 0 and bad["points_before_violation"] == clean["points"]


def test_compare_report(tmp_path):
    def f(name, pts):
        (tmp_path / f"{name}-score.json").write_text(json.dumps([{"case": "c1", "points": pts, "max": 4, "stacks": [{"id": "s", "verdict": "MISS"}]}]))
    f("cli-sonnet", 4)
    f("src-sonnet", 3)
    md = scan_eval_source.compare_report(tmp_path)
    assert "| c1 | 4/4 | 3/4 | -1 |" in md and "| **total** | **4/4** | **3/4** | **-1** |" in md
