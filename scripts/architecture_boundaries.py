#!/usr/bin/env python3
"""Architecture boundary + freeze checks for Phase XXXVI quality gates."""
from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESOLVER = ROOT / "resolver"


def _iter_py_files(base: Path):
    for path in base.rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        yield path


def check_domain_imports() -> list[str]:
    sys.path.insert(0, str(ROOT))
    from resolver.architecture.layers import DOMAIN_APPLICATION_MODULES, FORBIDDEN_DOMAIN_IMPORTS

    violations = []
    for mod in sorted(DOMAIN_APPLICATION_MODULES):
        rel = Path(*mod.split("."))
        path = ROOT / f"{rel}.py"
        if not path.is_file():
            # package module
            path = ROOT / rel / "__init__.py"
        if not path.is_file():
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        for name in imported:
            top = name.split(".", 1)[0]
            if top in FORBIDDEN_DOMAIN_IMPORTS:
                violations.append(f"{mod}:forbidden_import:{name}")
    return violations


def check_freeze() -> list[str]:
    sys.path.insert(0, str(ROOT))
    from resolver.architecture.production_freeze import production_freeze_snapshot

    snap = production_freeze_snapshot()
    if not snap.freeze_intact:
        return list(snap.blockers)
    return []


def check_lifecycle() -> list[str]:
    sys.path.insert(0, str(ROOT))
    from resolver.architecture.remediation_lifecycle import RemediationLifecycleRegistry

    reg = RemediationLifecycleRegistry()
    if not reg.require_complete():
        return ["lifecycle_incomplete"]
    return []


def check_phase_named_modules_removed() -> list[str]:
    sys.path.insert(0, str(ROOT))
    from resolver.architecture.module_map import FORBIDDEN_PRODUCTION_BASENAMES

    errors = []
    for name in sorted(FORBIDDEN_PRODUCTION_BASENAMES):
        path = RESOLVER / f"{name}.py"
        if path.is_file():
            errors.append(f"phase_named_module_present:{name}")
    # Production packages must not import forbidden basenames.
    for path in _iter_py_files(RESOLVER):
        if path.name == "module_map.py":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for name in FORBIDDEN_PRODUCTION_BASENAMES:
            if (
                f"from resolver.{name} " in text
                or f"from resolver.{name} import" in text
                or f"from .{name} import" in text
                or f"import resolver.{name}" in text
            ):
                errors.append(f"{path.relative_to(ROOT)}:imports_forbidden:{name}")
    return errors


def main() -> int:
    errors = []
    errors.extend(check_domain_imports())
    errors.extend(check_freeze())
    errors.extend(check_lifecycle())
    errors.extend(check_phase_named_modules_removed())
    if errors:
        print("ARCHITECTURE_BOUNDARY_FAIL")
        for err in errors:
            print(err)
        return 1
    print("ARCHITECTURE_BOUNDARY_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
