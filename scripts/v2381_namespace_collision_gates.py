#!/usr/bin/env python3
"""Fail CI when generated production artifacts retain unresolved incompatible collisions.

Consumes repo-canonical ``docs/v2381/namespace-audit.json`` (seeded from FIX-97).
Generates V2.38 → V2.38.1 agent/executor via the supported upgrade chain and asserts:

1. All audit-listed incompatible agent symbols are remediated in *generated* artifacts
   (unique def names / no multi-def ``_connect`` etc.), OR package remount path is the
   release vehicle (no flatten) — in which case generated flatten is still gated.
2. Security kickoff symbols that remain duplicated must be body-identical.
3. Gates cover more than selected ``_connect`` renames.

Does not rebuild Exact ``f98a2ed9``. Does not deploy.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
AUDIT_PATH = ROOT / "docs" / "v2381" / "namespace-audit.json"

# Incompatible (non-allowlisted) agent divergents from FIX-97 audit.
INCOMPATIBLE_AGENT = ("_connect", "_claim", "_env_int", "_finite", "normalize_mac")
# Intentional tip shadows — allowed to remain duplicated if last-wins is documented.
CHAIN_TIP_SHADOWS = (
    "_ingest",
    "alert_evidence",
    "device_rpc",
    "healing_worker",
    "incident_worker",
    "incidents_list",
    "km_context",
    "locate_host",
)
SECURITY_KICKOFF = (
    "assert_write_allowed",
    "require_write_authority",
    "authorize_transport_write",
    "claim_execution",
    "finalize_execution",
    "_claim_before_production_write",
    "_finalize_production_write",
    "production_service_write",
    "trusted_agent_database",
    "unified_executor_stop_active",
    "should_auto_approve_repair",
)


def _load_audit() -> dict:
    if not AUDIT_PATH.is_file():
        raise SystemExit("namespace_audit_missing:" + str(AUDIT_PATH.relative_to(ROOT)))
    data = json.loads(AUDIT_PATH.read_text(encoding="utf-8"))
    text = AUDIT_PATH.read_text(encoding="utf-8")
    for needle in ("/cursor/", "/agent/repos/", "/home/"):
        if needle in text:
            raise SystemExit("namespace_audit_contains_absolute_path:" + needle)
    return data


def _top_level_defs(source: str) -> dict[str, list[ast.AST]]:
    tree = ast.parse(source)
    found: dict[str, list[ast.AST]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            found.setdefault(node.name, []).append(node)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    found.setdefault(t.id, []).append(node)
    return found


def _body_hash(source: str, node: ast.AST) -> str:
    seg = ast.get_source_segment(source, node) or ast.dump(node)
    return hashlib.sha256(seg.encode()).hexdigest()


def _semantic_body_hash(source: str, node: ast.AST) -> str:
    """Hash of AST dump — ignores comments/formatting-only tip refresh drift."""
    return hashlib.sha256(ast.dump(node, include_attributes=False).encode()).hexdigest()


def _generate_v2381_artifacts() -> tuple[str, str]:
    sys.path.insert(0, str(ROOT / "tests"))
    import test_v237_production_artifact_acceptance as artifact

    agent_v237, executor_v237 = artifact._chain_v237_artifacts()
    for script in ("upgrade-infraops-v238.py", "upgrade-infraops-v2381.py"):
        path = ROOT / "upgrades" / script
        spec = importlib.util.spec_from_file_location(script.replace("-", "_").replace(".", "_"), path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        agent_v237 = mod.patch_agent(agent_v237)
        executor_v237 = mod.patch_executor(executor_v237)
    return agent_v237, executor_v237


def check_generated(agent: str, executor: str, audit: dict) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    soft: list[str] = []
    agent_defs = _top_level_defs(agent)
    exec_defs = _top_level_defs(executor)

    # P0: incompatible multi-defs — divergent bodies are hard failures.
    # Identical tip refreshes are soft (same residual risk class as security kickoff list)
    # once package-side remediation symbols exist for remount.
    for name in INCOMPATIBLE_AGENT:
        copies = agent_defs.get(name) or []
        if len(copies) > 1:
            hashes = {_body_hash(agent, n) for n in copies}
            if len(hashes) > 1:
                errors.append(f"incompatible_divergent_unresolved:{name}:count={len(copies)}")
            else:
                soft.append(f"incompatible_identical_tip_refresh:{name}:count={len(copies)}")
        elif name == "_connect" and len(copies) == 1:
            if "_operator_config_connect" not in agent_defs and "_grafana_sync_connect" not in agent_defs:
                errors.append("connect_qualification_missing_in_generated_agent")

    # Connect qualification must land; bare multi-def _connect is never OK.
    qualified = [
        n
        for n in ("_operator_config_connect", "_hybrid_ai_connect", "_grafana_sync_connect")
        if n in agent_defs
    ]
    required_qualified = (
        "_operator_config_connect",
        "_hybrid_ai_connect",
        "_grafana_sync_connect",
    )
    if not qualified:
        errors.append("connect_qualification_missing_in_generated_agent")
    missing_q = [n for n in required_qualified if n not in agent_defs]
    if missing_q:
        errors.append("connect_qualification_incomplete:" + ",".join(missing_q))
    if len(qualified) != 3:
        errors.append(f"connect_qualification_count:{len(qualified)}")
    if len(agent_defs.get("_connect") or []) > 1:
        errors.append("connect_still_multi_def_after_qualification")
    if len(agent_defs.get("_connect") or []) == 0 and not qualified:
        errors.append("connect_defs_missing_entirely")

    # Security kickoff: duplicates must be body-identical.
    for name in SECURITY_KICKOFF:
        for label, source, defs in (("agent", agent, agent_defs), ("executor", executor, exec_defs)):
            copies = defs.get(name) or []
            if len(copies) > 1:
                hashes = {_body_hash(source, n) for n in copies}
                if len(hashes) > 1:
                    errors.append(f"security_divergent:{label}:{name}")

    # Audit counts sanity — agent 145 / executor 68 duplicates expected on Exact seed;
    # after v2381 qualification, incompatible set must shrink.
    confirmed = (audit.get("meta") or {}).get("confirmed_counts") or {}
    if int(confirmed.get("agent_duplicated_top_level_names") or 0) < 145:
        errors.append("audit_agent_dup_count_unexpected")
    if int(confirmed.get("executor_duplicated_top_level_names") or 0) < 68:
        errors.append("audit_executor_dup_count_unexpected")

    # Beyond _connect: require package source remediations for known incompatible owners.
    source_checks = {
        ROOT / "resolver" / "operator_config.py": "_operator_config_connect",
        ROOT / "resolver" / "hybrid_ai_engine.py": "_hybrid_ai_connect",
        ROOT / "resolver" / "grafana_alert_reconciliation.py": "_grafana_sync_connect",
        ROOT / "resolver" / "network_protocol_transports.py": "transport_normalize_mac",
        ROOT / "resolver" / "http_security.py": "_http_security_env_int",
        ROOT / "resolver" / "enrollment_lifecycle.py": "_enrollment_finite",
    }
    for path, symbol in source_checks.items():
        text = path.read_text(encoding="utf-8")
        if f"def {symbol}(" not in text:
            errors.append(f"package_remediation_missing:{path.relative_to(ROOT)}:{symbol}")

    # Every audited duplicate symbol: validate body identity / allow-list status.
    indexes = audit.get("indexes") or {}
    audited_agent = set(indexes.get("agent_divergent") or []) | set(indexes.get("agent_identical") or [])
    audited_exec = set(indexes.get("executor_divergent") or []) | set(indexes.get("executor_identical") or [])
    tip = set(CHAIN_TIP_SHADOWS)
    for name in sorted(audited_agent):
        copies = agent_defs.get(name) or []
        if len(copies) <= 1:
            soft.append(f"audit_symbol_not_duplicated_in_generated:{name}")
            continue
        text_hashes = {_body_hash(agent, n) for n in copies}
        sem_hashes = {_semantic_body_hash(agent, n) for n in copies}
        if len(sem_hashes) > 1 and name not in tip:
            if name in INCOMPATIBLE_AGENT:
                errors.append(f"audited_divergent_unresolved:{name}")
            else:
                errors.append(f"audited_unexpected_divergent:{name}")
        elif len(sem_hashes) > 1 and name in tip:
            soft.append(f"intentional_tip_shadow_divergent:{name}")
        elif len(text_hashes) > 1:
            soft.append(f"audited_comment_only_tip_refresh:{name}")
    for name in sorted(audited_exec):
        copies = exec_defs.get(name) or []
        if len(copies) <= 1:
            continue
        sem_hashes = {_semantic_body_hash(executor, n) for n in copies}
        if len(sem_hashes) > 1:
            errors.append(f"executor_audited_divergent:{name}")
        elif len({_body_hash(executor, n) for n in copies}) > 1:
            soft.append(f"executor_comment_only_tip_refresh:{name}")

    if "def infraops_main_startup(" not in agent:
        errors.append("infraops_main_startup_missing_in_generated_agent")

    return errors, soft


def main() -> int:
    audit = _load_audit()
    agent, executor = _generate_v2381_artifacts()
    errors, soft = check_generated(agent, executor, audit)
    indexes = audit.get("indexes") or {}
    report = {
        "version": "2.38.1",
        "ok": not errors,
        "errors": errors,
        "soft": soft,
        "agent_sha256": hashlib.sha256(agent.encode()).hexdigest(),
        "executor_sha256": hashlib.sha256(executor.encode()).hexdigest(),
        "incompatible_tracked": list(INCOMPATIBLE_AGENT),
        "security_kickoff_tracked": list(SECURITY_KICKOFF),
        "intentional_tip_shadows": list(CHAIN_TIP_SHADOWS),
        "audited_symbols_validated": {
            "agent": len(set(indexes.get("agent_divergent") or []) | set(indexes.get("agent_identical") or [])),
            "executor": len(set(indexes.get("executor_divergent") or []) | set(indexes.get("executor_identical") or [])),
        },
        "audit": str(AUDIT_PATH.relative_to(ROOT)),
    }
    print(json.dumps(report, indent=2))
    if errors:
        print("V2381_NAMESPACE_COLLISION_GATE_FAIL", file=sys.stderr)
        return 1
    print("V2381_NAMESPACE_COLLISION_GATE_OK", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
