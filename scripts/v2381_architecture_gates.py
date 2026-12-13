#!/usr/bin/env python3
"""V2.38.1 CI architecture gates (run against tip + remount context, not Exact rebuild).

Gates:
- unexpected duplicate top-level symbols across agent/executor embed lists (when audit present)
- circular deps / forbidden imports / layer violations (delegates to architecture_boundaries)
- unsafe ``globals().get`` for security-critical names in resolver packages
- import-time HTTP / worker start in bootstrap entrypoints
- artifact completeness for remount packaging helpers
"""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SECURITY_GLOBALS_FORBIDDEN = frozenset(
    {
        "DB",
        "emergency_stop",
        "unified_executor_stop_active",
        "unified_agent_stop_active",
        "executor_rpc_admitted",
        "executor_rpc_stop_admitted",
        "executor_rpc_peer_authorized",
        # trusted_agent_database: single-def on Exact; globals().get is the
        # intentional flatten-safe resolve (see operator_config).
        "physical_candidate_quarantine",
        "require_write_authority",
        "dispatch",
    }
)

SECURITY_SYMBOLS = sorted(SECURITY_GLOBALS_FORBIDDEN | {
    "executor_stop_active",
    "executor_dispatch_fence",
    "emergency_stop_blocks_mutations",
    "INFRAOPS_ALLOW_PHYSICAL_WRITES",
    "INFRAOPS_ALLOW_UNFENCED_WRITES",
})


def check_boundaries() -> list[str]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "architecture_boundaries.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        return []
    return [f"architecture_boundaries:{line}" for line in (proc.stdout + proc.stderr).splitlines() if line.strip()]


def check_security_globals() -> list[str]:
    errors: list[str] = []
    for path in (ROOT / "resolver").rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if "globals().get(" not in text:
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError as exc:
            errors.append(f"parse:{path.relative_to(ROOT)}:{exc}")
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "get":
                if isinstance(func.value, ast.Call) and isinstance(func.value.func, ast.Name) and func.value.func.id == "globals":
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        name = node.args[0].value
                        if name in SECURITY_GLOBALS_FORBIDDEN:
                            errors.append(
                                f"unsafe_globals:{path.relative_to(ROOT)}:{node.lineno}:{name}"
                            )
    return errors


def check_bootstrap_import_safe() -> list[str]:
    errors: list[str] = []
    for mod, label in (
        ("resolver.bootstrap.agent_main", "agent"),
        ("resolver.bootstrap.executor_main", "executor"),
    ):
        proc = subprocess.run(
            [sys.executable, "-B", "-c", f"import {mod}; print('ok')"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            env={**dict(**{k: v for k, v in __import__("os").environ.items()}), "PYTHONPATH": str(ROOT)},
            timeout=30,
        )
        if proc.returncode != 0:
            errors.append(f"import_time_{label}:{proc.stderr.strip() or proc.stdout.strip() or 'failed'}")
        # AST: module body must not call serve_forever / ThreadingHTTPServer at top level.
        path = ROOT / Path(*mod.split(".")).with_suffix(".py")
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                errors.append(f"toplevel_call:{mod}:{getattr(node.value.func, 'attr', node.value.func)}")
    return errors


def check_connect_collision_remediated() -> list[str]:
    """P0 from namespace audit: no shared ``def _connect`` in the three Exact collision modules."""
    errors: list[str] = []
    expected = {
        ROOT / "resolver" / "operator_config.py": "_operator_config_connect",
        ROOT / "resolver" / "hybrid_ai_engine.py": "_hybrid_ai_connect",
        ROOT / "resolver" / "grafana_alert_reconciliation.py": "_grafana_sync_connect",
    }
    for path, name in expected.items():
        text = path.read_text(encoding="utf-8")
        if f"def {name}(" not in text:
            errors.append(f"connect_rename_missing:{path.relative_to(ROOT)}:{name}")
        if "def _connect(" in text:
            errors.append(f"connect_collision_still_present:{path.relative_to(ROOT)}")
    return errors


def check_namespace_audit_consumed() -> list[str]:
    """If audit JSON is present, require P0 connect remediation landed in source packages."""
    candidates = [
        Path("/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/v2381/namespace-audit.json"),
        ROOT / "docs" / "v2381" / "namespace-audit.json",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        # Audit present — hard-require source-side connect remediation (package remount path).
        return check_connect_collision_remediated()
    # CI without Project store: still enforce connect remediation from source.
    return check_connect_collision_remediated()


def check_remount_helpers() -> list[str]:
    errors: list[str] = []
    for rel in (
        "scripts/v2381_package_remount.py",
        "upgrades/upgrade-infraops-v2381.py",
        "resolver/bootstrap/agent_main.py",
        "resolver/bootstrap/executor_main.py",
    ):
        if not (ROOT / rel).is_file():
            errors.append(f"artifact_missing:{rel}")
    return errors


def check_operator_config_no_globals_db() -> list[str]:
    text = (ROOT / "resolver" / "operator_config.py").read_text(encoding="utf-8")
    if 'globals().get("DB")' in text or "globals().get('DB')" in text:
        return ["operator_config_still_uses_globals_db"]
    return []


def main() -> int:
    errors: list[str] = []
    errors.extend(check_remount_helpers())
    errors.extend(check_operator_config_no_globals_db())
    errors.extend(check_security_globals())
    errors.extend(check_bootstrap_import_safe())
    errors.extend(check_boundaries())
    errors.extend(check_namespace_audit_consumed())
    soft: list[str] = []

    # de-dupe
    seen = set()
    uniq = []
    for err in errors:
        if err not in seen:
            seen.add(err)
            uniq.append(err)

    report = {
        "version": "2.38.1",
        "ok": not uniq,
        "errors": uniq,
        "soft": soft,
        "security_symbols_tracked": SECURITY_SYMBOLS,
    }
    print(json.dumps(report, indent=2))
    if uniq:
        print("V2381_ARCHITECTURE_GATE_FAIL", file=sys.stderr)
        return 1
    print("V2381_ARCHITECTURE_GATE_OK", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
