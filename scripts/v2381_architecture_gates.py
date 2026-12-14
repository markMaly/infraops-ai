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
    """Require repo-canonical audit + package remediations beyond selected _connect renames."""
    errors: list[str] = []
    audit = ROOT / "docs" / "v2381" / "namespace-audit.json"
    if not audit.is_file():
        errors.append("repo_namespace_audit_missing")
    else:
        text = audit.read_text(encoding="utf-8", errors="ignore")
        for needle in ("/cursor/", "/agent/repos/", "/home/ubuntu"):
            if needle in text:
                errors.append("namespace_audit_absolute_path:" + needle)
        errors.extend(check_connect_collision_remediated())
        # Beyond _connect — remount-safe qualified helpers for other incompatible owners.
        beyond = {
            ROOT / "resolver" / "network_protocol_transports.py": "transport_normalize_mac",
            ROOT / "resolver" / "http_security.py": "_http_security_env_int",
            ROOT / "resolver" / "enrollment_lifecycle.py": "_enrollment_finite",
        }
        for path, symbol in beyond.items():
            if f"def {symbol}(" not in path.read_text(encoding="utf-8"):
                errors.append(f"incompatible_remediation_missing:{path.relative_to(ROOT)}:{symbol}")
    return errors


def check_package_native_defaults() -> list[str]:
    errors: list[str] = []
    agent = (ROOT / "resolver" / "bootstrap" / "agent_main.py").read_text(encoding="utf-8")
    executor = (ROOT / "resolver" / "bootstrap" / "executor_main.py").read_text(encoding="utf-8")
    if "DEFAULT_HANDLER_MODULE" not in agent or "agent_handler_module_required" in agent:
        errors.append("agent_still_requires_handler_module_env")
    if "DEFAULT_DISPATCH_MODULE" not in executor or "executor_dispatch_module_required" in executor:
        errors.append("executor_still_requires_dispatch_module_env")
    for rel in (
        "resolver/bootstrap/agent_handler.py",
        "resolver/bootstrap/executor_dispatch.py",
    ):
        if not (ROOT / rel).is_file():
            errors.append(f"artifact_missing:{rel}")
    return errors


def check_remount_helpers() -> list[str]:
    errors: list[str] = []
    for rel in (
        "scripts/v2381_package_remount.py",
        "scripts/v2381_namespace_collision_gates.py",
        "scripts/v2381_materialize_runtime.py",
        "scripts/v2381_prod_container_e2e.py",
        "upgrades/upgrade-infraops-v2381.py",
        "resolver/bootstrap/agent_main.py",
        "resolver/bootstrap/executor_main.py",
        "resolver/bootstrap/agent_handler.py",
        "resolver/bootstrap/executor_dispatch.py",
        "resolver/bootstrap/runtime_loader.py",
        "docs/v2381/namespace-audit.json",
        "docs/v2381/endpoint-parity-matrix.json",
        "docs/v2381/worker-parity-matrix.json",
        "docs/v2381/executor-ops-parity-matrix.json",
    ):
        if not (ROOT / rel).is_file():
            errors.append(f"artifact_missing:{rel}")
    # Mandatory real agent_main container E2E must remain wired in CI (not import-safe only).
    prod_e2e = (ROOT / "scripts" / "v2381_prod_container_e2e.py").read_text(encoding="utf-8")
    if "INFRAOPS_REQUIRE_V2381_PROD_CONTAINER_E2E" not in prod_e2e:
        errors.append("prod_container_e2e_missing_require_env_contract")
    if "real_http_server" not in prod_e2e or "real_agent_main" not in prod_e2e:
        errors.append("prod_container_e2e_missing_real_server_evidence_flags")
    if "check_import_safe\": False" not in prod_e2e and "check_import_safe': False" not in prod_e2e:
        errors.append("prod_container_e2e_missing_explicit_non_import_safe_launch")
    if "resolver.bootstrap.agent_main" not in prod_e2e:
        errors.append("prod_container_e2e_missing_agent_main")
    # The E2E argv must not pass --check-import-safe for the production launch.
    if "agent_main\",\n                    \"--check-import-safe\"" in prod_e2e or (
        "agent_main', '--check-import-safe'" in prod_e2e
    ):
        errors.append("prod_container_e2e_launches_import_safe_instead_of_http")
    wf = (ROOT / ".github" / "workflows" / "resolver-tests.yml").read_text(encoding="utf-8")
    if "v2381_prod_container_e2e.py" not in wf:
        errors.append("ci_missing_prod_container_e2e_script_invocation")
    if "INFRAOPS_REQUIRE_V2381_PROD_CONTAINER_E2E" not in wf:
        errors.append("ci_missing_prod_container_e2e_require_env")
    if "v2381-prod-container-e2e-evidence.json" not in wf:
        errors.append("ci_missing_prod_container_e2e_evidence_assert")
    # Placeholder UI must not remain the production Handler body.
    handler = (ROOT / "resolver" / "bootstrap" / "agent_handler.py").read_text(encoding="utf-8")
    if "accepted_shadow" in handler or "Package-native agent {" in handler:
        errors.append("agent_handler_still_placeholder_ui")
    if "runtime bundle" not in handler.lower() and "runtime_loader" not in handler:
        errors.append("agent_handler_not_runtime_facade")
    dispatch = (ROOT / "resolver" / "bootstrap" / "executor_dispatch.py").read_text(encoding="utf-8")
    if 'note": "ui_bridge_noop_under_estop_or_shadow"' in dispatch or "note': 'ui_bridge_noop_under_estop_or_shadow'" in dispatch:
        errors.append("executor_dispatch_still_has_placeholder_noop")
    # Remount recipe must fail hard on pip and default to functional entrypoint.
    remount = (ROOT / "scripts" / "v2381_package_remount.py").read_text(encoding="utf-8")
    if "|| true" in remount and "pip install" in remount:
        # Allow only non-dep cleanup comments; hard-fail if deps line uses || true.
        for line in remount.splitlines():
            if "pip install" in line and "|| true" in line:
                errors.append("remount_dockerfile_masks_pip_failures")
    if 'CMD ["-m", "resolver.bootstrap.agent_main", "--check-import-safe"]' in remount:
        errors.append("remount_default_cmd_still_check_import_safe_only")
    if 'CMD ["-m", "resolver.bootstrap.agent_main"]' not in remount:
        errors.append("remount_default_cmd_missing_functional_entrypoint")
    # FIX-102 / FIX-103 / FIX-104 contracts.
    loader = (ROOT / "resolver" / "bootstrap" / "runtime_loader.py").read_text(encoding="utf-8")
    if "complete module isolation" in loader.lower() and "does **not** provide" not in loader:
        errors.append("runtime_loader_claims_complete_isolation")
    if "assert_runtime_namespace_safety" not in loader:
        errors.append("runtime_loader_missing_namespace_safety_assert")
    if "infraops_v2381_agent_runtime" not in loader or "infraops_v2381_executor_runtime" not in loader:
        errors.append("runtime_loader_missing_dedicated_module_names")
    handler = (ROOT / "resolver" / "bootstrap" / "agent_handler.py").read_text(encoding="utf-8")
    if "except TypeError:\n                    return True" in handler or "except TypeError:\n                return True" in handler:
        errors.append("agent_handler_fail_open_typeerror")
    prod_e2e = (ROOT / "scripts" / "v2381_prod_container_e2e.py").read_text(encoding="utf-8")
    for needle in ("--read-only", "--cap-drop", "no-new-privileges", "INFRAOPS_DEPLOYMENT=production"):
        if needle not in prod_e2e:
            errors.append(f"prod_container_e2e_missing:{needle}")
    for line in prod_e2e.splitlines():
        if "chmod" in line and ("0o777" in line or "0o0777" in line or ", 777)" in line):
            errors.append("prod_container_e2e_sets_0777_perms")
            break
    if "JARVIS_CF_ACCESS" not in prod_e2e or "invalid" not in prod_e2e.lower():
        errors.append("prod_container_e2e_missing_cf_jwt_negative_path")
    # FIX-107…112 contracts — no false-positive soft passes.
    for needle in (
        "health/inventory",
        "infraops_worker_responsive",
        "resolver_settings",
        "emergency_stop_filesystem_marker_missing",
        "peer_unauthorized",
        "/run/infraops-executor:ro",
        "data-miscfg",
        "data-ok",
        "JARVIS",
        "executor_symbols_analyzed",
        "immutable_image_evidence",
    ):
        if needle not in prod_e2e:
            errors.append(f"prod_container_e2e_missing_fix107_112:{needle}")
    if 'body_prefix"]) < 50' in prod_e2e or 'len(probes_valid["/"]' in prod_e2e:
        errors.append("prod_container_e2e_still_uses_response_length_as_ui_proof")
    if "estop is None or" in prod_e2e:
        errors.append("prod_container_e2e_missing_estop_still_counts_as_pass")
    loader = (ROOT / "resolver" / "bootstrap" / "runtime_loader.py").read_text(encoding="utf-8")
    if "executor_symbols_analyzed" not in loader:
        errors.append("runtime_loader_missing_executor_symbol_audit")
    if "_audit_artifact" not in loader:
        errors.append("runtime_loader_missing_full_artifact_audit")
    executor_main = (ROOT / "resolver" / "bootstrap" / "executor_main.py").read_text(encoding="utf-8")
    if "apply_propose_sock_acl" not in executor_main:
        errors.append("executor_main_missing_posix_acl_helper")
    if "system.posix_acl_access" not in executor_main:
        errors.append("executor_main_missing_posix_acl_xattr")
    # FIX-113…117
    if "unknown_divergent_fails_ci" not in loader:
        errors.append("runtime_loader_missing_strict_collision_policy")
    if "_REQUIRED_QUALIFIED_CONNECT" not in loader and "required_qualified_connect" not in loader:
        errors.append("runtime_loader_missing_required_qualified_connect")
    if "import_alias_conflict" not in loader or "cross_category" not in loader:
        errors.append("runtime_loader_missing_import_cross_category_audit")
    if "conditional_top_level" not in loader:
        errors.append("runtime_loader_missing_conditional_top_level_audit")
    if not (ROOT / "docs" / "v2381" / "namespace-collision-classifications.json").is_file():
        errors.append("namespace_collision_classifications_missing")
    try:
        import json as _json

        coll = _json.loads(
            (ROOT / "docs" / "v2381" / "namespace-collision-classifications.json").read_text(
                encoding="utf-8"
            )
        )
        pins = coll.get("semantic_pins") or {}
        if not isinstance(pins, dict) or not pins.get("agent"):
            errors.append("namespace_collision_semantic_pins_missing")
        profiles_pin = ((pins.get("agent") or {}).get("constants:PROFILES") or {}).get(
            "semantic_hashes"
        )
        if not isinstance(profiles_pin, list) or len(profiles_pin) < 2:
            errors.append("namespace_collision_profiles_pin_incomplete")
    except Exception as exc:  # noqa: BLE001 — gate must surface parse failures
        errors.append(f"namespace_collision_registry_unreadable:{exc}")
    if "reviewed_hash_drift" not in loader or "_apply_reviewed_pin" not in loader:
        errors.append("runtime_loader_missing_fix118_hash_pins")
    if "reviewed_hash_pins_required" not in loader:
        errors.append("runtime_loader_missing_reviewed_hash_pins_required_flag")
    if "_rebind_package_access" not in loader or "JARVIS_CF_ACCESS_JWKS_FILE" not in loader:
        errors.append("runtime_loader_missing_package_access_rebind")
    pw = (ROOT / "tests" / "test_v2381_remount_playwright.py").read_text(encoding="utf-8")
    if "body.get(\"authenticated\") or body.get(\"sso\")" in pw:
        errors.append("playwright_permissive_auth_assert_present")
    if 'error") in (None, "")' in pw or 'error") in (None, \'\')' in pw:
        errors.append("playwright_permissive_missing_error_assert_present")
    for needle, err in (
        ("_assert_strict_session", "playwright_missing_strict_auth_acceptance"),
        ("role=\"admin\"", "playwright_missing_admin_role_assert"),
        ("viewer_token", "playwright_missing_viewer_coverage"),
        ("token=None", "playwright_missing_anonymous_coverage"),
        ("scrollWidth", "playwright_missing_mobile_overflow_check"),
        ("Save my preferences", "playwright_missing_settings_interaction"),
    ):
        if needle not in pw:
            errors.append(err)
    for needle in (
        "emergency_stop_or_quarantine",
        "mutation-adapter-invoked",
        "v2381_mock_mutation_dispatch",
        "live_inventory_simulation",
        "v2381_mock_integrations",
    ):
        if needle not in prod_e2e:
            errors.append(f"prod_container_e2e_missing_fix115_117:{needle}")
    if not (ROOT / "tests" / "test_v2381_remount_playwright.py").is_file():
        errors.append("v2381_remount_playwright_missing")
    if not (ROOT / "tests" / "test_v2381_live_inventory_sim.py").is_file():
        errors.append("v2381_live_inventory_sim_missing")
    if "test_v2381_remount_playwright" not in wf:
        errors.append("ci_missing_v2381_remount_playwright_job")
    return errors


def check_operator_config_no_globals_db() -> list[str]:
    text = (ROOT / "resolver" / "operator_config.py").read_text(encoding="utf-8")
    if 'globals().get("DB")' in text or "globals().get('DB')" in text:
        return ["operator_config_still_uses_globals_db"]
    return []


def main() -> int:
    errors: list[str] = []
    errors.extend(check_remount_helpers())
    errors.extend(check_package_native_defaults())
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
