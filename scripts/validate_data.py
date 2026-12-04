# /// script
# requires-python = ">=3.11"
# dependencies = ["jsonschema>=4.23", "rfc3339-validator", "rfc3987"]
# ///
"""Validate reachable CBOM images and compromise scenarios under data/.

Usage:
    uv run scripts/validate_data.py            # validate everything under data/
    uv run scripts/validate_data.py FILE...    # report only on these files

Checks images against data/cbom.schema.json and scenarios against
data/scenarios/scenario.schema.json. Algorithm leaves must carry
primitive, family and roles tags; asymmetric and symmetric algorithms
must also carry keySize. Exits 1 when any error is found.
"""

from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
CBOM_KINDS = {  # folder under data/ -> (schema, expected "$schema" value)
    "images": (DATA / "cbom.schema.json", "../cbom.schema.json"),
    "scenarios": (DATA / "scenarios" / "scenario.schema.json", "./scenario.schema.json"),
}
NAME = re.compile(r"^[A-Za-z0-9._-]+$")
# Families that represent key material and therefore require keySize.
KEYED_FAMILIES = frozenset({"factoring", "ecdlp", "ffdlp", "lattice", "symmetric"})


@dataclass
class Report:
    errors: dict[Path, list[str]] = field(default_factory=lambda: defaultdict(list))
    warnings: dict[Path, list[str]] = field(default_factory=lambda: defaultdict(list))

    def error(self, path: Path, msg: str) -> None:
        self.errors[path].append(msg)

    def warn(self, path: Path, msg: str) -> None:
        self.warnings[path].append(msg)


def rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def json_path(parts) -> str:
    out = ""
    for p in parts:
        out += f"[{p}]" if isinstance(p, int) else (f".{p}" if out else p)
    return out or "(root)"


def check_algorithm_tags(node: dict, path: Path, trail: list[str | int], report: Report) -> None:
    """Require tags on algorithm leaves; keySize on asymmetric/symmetric families."""
    kind = node.get("kind")
    loc = json_path(trail)
    if kind == "algorithm":
        for field_name in ("primitive", "family", "roles"):
            if field_name not in node:
                report.error(path, f"{loc}: algorithm leaf is missing required tag '{field_name}'")
        family = node.get("family")
        if family in KEYED_FAMILIES and "keySize" not in node:
            report.error(path, f"{loc}: algorithm with family '{family}' is missing required tag 'keySize'")
    for i, child in enumerate(node.get("children") or []):
        if isinstance(child, dict):
            check_algorithm_tags(child, path, [*trail, "children", i], report)


def check_cbom(report: Report) -> list[Path]:
    """Validate data/images/*.json and data/scenarios/*.json against their schemas."""
    checked: list[Path] = []
    for path in sorted(DATA.rglob("*.json")):
        if path.name.endswith(".schema.json"):
            continue
        try:
            rel_parts = path.relative_to(DATA).parts
        except ValueError:
            continue
        kind = CBOM_KINDS.get(rel_parts[0]) if len(rel_parts) == 2 else None
        if kind is None:
            report.error(
                path,
                "CBOM files live at data/images/<name>.json, scenarios at data/scenarios/<name>.json",
            )
            continue
        if not NAME.match(path.stem):
            report.error(path, "file names may only contain letters, digits, '.', '_' and '-'")
        checked.append(path)
        schema_path, expected = kind
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError as e:
            report.error(path, f"invalid JSON: {e.msg} (line {e.lineno}, column {e.colno})")
            continue
        validator = Draft202012Validator(json.loads(schema_path.read_text()), format_checker=FormatChecker())
        for err in sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path)):
            report.error(path, f"{json_path(err.absolute_path)}: {err.message}")
        if isinstance(data, dict) and data.get("$schema") != expected:
            report.warn(path, f'set "$schema": "{expected}" so editors validate the file')
        if rel_parts[0] == "images" and isinstance(data, dict) and isinstance(data.get("root"), dict):
            check_algorithm_tags(data["root"], path, ["root"], report)
        if rel_parts[0] == "scenarios" and isinstance(data, dict):
            for i, pattern in enumerate(data.get("match") or []):
                try:
                    re.compile(pattern)
                except re.error as e:
                    report.error(path, f"match[{i}]: invalid regex: {e}")
    return checked


def main(argv: list[str]) -> int:
    for schema_path, _ in CBOM_KINDS.values():
        Draft202012Validator.check_schema(json.loads(schema_path.read_text()))

    report = Report()
    cbom_files = check_cbom(report)
    known = {p.resolve() for p in cbom_files}

    for arg in argv:
        p = Path(arg).resolve()
        if not p.exists():
            report.error(p, "file does not exist")
        elif p not in known:
            report.error(p, "not a CBOM file; expected data/images/<name>.json or data/scenarios/<name>.json")

    selected = {Path(a).resolve() for a in argv}
    shown = lambda p: not selected or p.resolve() in selected  # noqa: E731

    n_errors = 0
    for path in sorted(set(report.errors) | set(report.warnings)):
        if not shown(path):
            continue
        for msg in report.errors.get(path, []):
            print(f"error   {rel(path)}: {msg}")
            n_errors += 1
        for msg in report.warnings.get(path, []):
            print(f"warning {rel(path)}: {msg}")

    checked = len([p for p in cbom_files if shown(p)])
    n_warnings = sum(len(v) for p, v in report.warnings.items() if shown(p))
    print(f"\n{checked} file(s) checked: {n_errors} error(s), {n_warnings} warning(s)")
    return 1 if n_errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
