#!/usr/bin/env python3
"""Controlled inventory and validation for versioned InfraOps upgrade scripts.

Existing deploy tooling expects scripts named ``upgrades/upgrade-infraops-vNNN.py``.
This module does **not** replace those scripts; it provides a single discovery,
ordering, and integrity surface so new migrations stay controlled.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPGRADES = ROOT / "upgrades"
SCRIPT_RE = re.compile(r"^upgrade-infraops-v(\d+)\.py$")


@dataclass(frozen=True)
class Migration:
    version: int
    path: Path
    label: str

    @property
    def semver(self) -> str:
        major = self.version // 100
        minor = self.version % 100
        return f"{major}.{minor}"


def discover_migrations(root: Path | None = None) -> list[Migration]:
    base = (root or ROOT) / "upgrades"
    found: list[Migration] = []
    for path in sorted(base.glob("upgrade-infraops-v*.py")):
        match = SCRIPT_RE.match(path.name)
        if not match:
            continue
        version = int(match.group(1))
        found.append(Migration(version=version, path=path, label=path.name))
    return sorted(found, key=lambda m: m.version)


def validate_migration_source(path: Path) -> list[str]:
    """Parse-check a migration and require a runnable main/apply surface."""
    errors: list[str] = []
    try:
        source = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return [f"{path.name}:read_error:{exc}"]
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        return [f"{path.name}:syntax:{exc}"]
    names = {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    if "main" not in names and "apply" not in names and "__main__" not in source:
        # Historical upgrades use `if __name__ == "__main__"` without def main.
        if not any(
            isinstance(node, ast.If) and "main" in ast.dump(node.test)
            for node in tree.body
        ):
            errors.append(f"{path.name}:missing_entry_point")
    return errors


def migration_plan(
    *,
    from_version: int | None = None,
    to_version: int | None = None,
    root: Path | None = None,
) -> list[Migration]:
    rows = discover_migrations(root)
    if from_version is not None:
        rows = [m for m in rows if m.version > from_version]
    if to_version is not None:
        rows = [m for m in rows if m.version <= to_version]
    return rows


def validate_all(root: Path | None = None) -> list[str]:
    errors: list[str] = []
    rows = discover_migrations(root)
    if not rows:
        return ["no_migrations_discovered"]
    versions = [m.version for m in rows]
    if versions != sorted(set(versions)):
        errors.append("duplicate_or_unsorted_versions")
    for migration in rows:
        errors.extend(validate_migration_source(migration.path))
    return errors


def main() -> int:
    import json
    import sys

    plan = [
        {"version": m.version, "semver": m.semver, "script": f"upgrades/{m.label}"}
        for m in discover_migrations()
    ]
    errors = validate_all()
    payload = {"ok": not errors, "migrations": plan, "errors": errors}
    print(json.dumps(payload, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
