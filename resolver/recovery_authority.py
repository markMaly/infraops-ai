"""Central recovery write-path inventory and fail-closed admission gates.

Platform-specific fencing remains authoritative. This module does not replace
device-local tokens with a superficial central database lock. It inventories
every infrastructure write path and exposes a reusable pre-write gate that
alternate executors must not bypass.
"""
from __future__ import annotations

import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path

from .executor_guard import (
    distributed_coordination_quarantine,
    forward_recovery_quarantine,
    trusted_agent_database,
    unified_executor_stop_active,
)

SHA256 = re.compile(r"[a-f0-9]{64}")

# Complete operation registry / write-path inventory (software surface).
WRITE_PATH_INVENTORY = (
    {"id": "api.direct_settings_write", "channel": "api", "module": "resolver.runtime", "production_writes": False},
    {"id": "ssh.host_helper", "channel": "ssh", "module": "resolver.production_device_adapters", "production_writes": True},
    {"id": "routeros.access_enable", "channel": "routeros", "module": "resolver.routeros_access_repair", "production_writes": True},
    {"id": "routeros.poe_lab", "channel": "routeros", "module": "resolver.mikrotik_poe_executor_candidate", "production_writes": False},
    {"id": "routeros.port_lab", "channel": "routeros", "module": "resolver.mikrotik_port_executor_candidate", "production_writes": False},
    {"id": "systemd.service_start", "channel": "systemd", "module": "resolver.full_auto_service", "production_writes": True},
    {"id": "systemd.service_restart", "channel": "systemd", "module": "resolver.full_auto_service", "production_writes": True},
    {"id": "docker.container_start", "channel": "docker", "module": "resolver.full_auto_docker", "production_writes": True},
    {"id": "cloudflare.tunnel_start", "channel": "docker", "module": "resolver.cloudflare_auto", "production_writes": True},
    {"id": "qnap.enrolled_maintenance", "channel": "qnap", "module": "resolver.enrolled_maintenance", "production_writes": True},
    {"id": "plex.enrolled_maintenance", "channel": "qnap", "module": "resolver.enrolled_maintenance", "production_writes": True},
    {"id": "smarthome.fibaro_maintenance", "channel": "fibaro", "module": "resolver.enrolled_maintenance", "production_writes": True},
    {"id": "remote.malachov_agent", "channel": "remote_agent", "module": "resolver.remote_site_agent", "production_writes": False},
    {"id": "rollback.engine", "channel": "rollback", "module": "resolver.rollback_engine", "production_writes": False},
    {"id": "forward.recovery", "channel": "forward_recovery", "module": "resolver.forward_recovery", "production_writes": True},
    {"id": "multi_step.repair", "channel": "multi_step", "module": "resolver.multi_step_repair", "production_writes": True},
    {"id": "ui.bound_service_approval", "channel": "ui", "module": "resolver.bound_service_approval", "production_writes": True},
    {"id": "scheduled.maintenance", "channel": "scheduled", "module": "resolver.enrolled_maintenance", "production_writes": True},
    {"id": "ai.triggered_recovery", "channel": "ai", "module": "resolver.runtime", "production_writes": True},
    {"id": "operator.reconciliation", "channel": "operator", "module": "resolver.reconciliation_cli", "production_writes": False},
    {"id": "dns.service_recovery", "channel": "dns", "module": "resolver.dns_service_recovery_candidate", "production_writes": True},
    {"id": "technitium.service_start", "channel": "dns", "module": "resolver.full_auto_service", "production_writes": True},
)

MANDATORY_GATES = (
    "emergency_stop_clear",
    "distributed_quarantine_clear",
    "forward_quarantine_clear",
    "trusted_database",
    "resource_identity",
    "incident_generation",
    "recovery_budget",
    "cooldown",
    "approved_operation_contract",
    "dependency_protection",
    "expected_before_state",
    "independent_management_path",
    "platform_fencing",
)


def write_path_inventory():
    return [dict(row) for row in WRITE_PATH_INVENTORY]


def mandatory_gates():
    return list(MANDATORY_GATES)


def _database_path(database=None):
    raw = database if database is not None else os.environ.get("INFRAOPS_AGENT_STOP_DATABASE", "")
    return Path(raw) if raw else None


def read_quarantine_gates(path, *, exclude_forward_sequence=None):
    """Read distributed/forward quarantine from a trusted agent database snapshot."""
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        db.execute("BEGIN")
        return {
            "distributed_quarantine_clear": distributed_coordination_quarantine(db) is False,
            "forward_quarantine_clear": forward_recovery_quarantine(
                db, exclude_sequence=exclude_forward_sequence
            )
            is False,
        }


def require_write_authority(
    *,
    path_id,
    dispatch=None,
    target=None,
    database=None,
    before_state=None,
    operation=None,
    platform_fence_ok=None,
    dependency_ok=None,
    management_path_ok=None,
    budget_ok=None,
    cooldown_ok=None,
    contract_ok=None,
    incident=None,
    generation=None,
    exclude_forward_sequence=None,
):
    """Fail closed unless every mandatory software gate is satisfied.

    platform_fence_ok must be provided by the caller after evaluating the
    device-local / host-helper fence for the specific write path.
    """
    known = {row["id"] for row in WRITE_PATH_INVENTORY}
    if path_id not in known:
        return {"allowed": False, "reason": "unknown_write_path", "gates": {}}
    gates = {name: False for name in MANDATORY_GATES}
    try:
        gates["emergency_stop_clear"] = unified_executor_stop_active() is False

        path = _database_path(database)
        gates["trusted_database"] = bool(path and trusted_agent_database(path))
        if gates["trusted_database"]:
            gates.update(read_quarantine_gates(path, exclude_forward_sequence=exclude_forward_sequence))
        gates["resource_identity"] = isinstance(target, str) and 0 < len(target) <= 256
        gates["incident_generation"] = (
            isinstance(incident, str)
            and 0 < len(incident) <= 128
            and type(generation) is int
            and 1 <= generation < 2**63
        )
        gates["recovery_budget"] = budget_ok is True
        gates["cooldown"] = cooldown_ok is True
        gates["approved_operation_contract"] = contract_ok is True and isinstance(operation, str) and 0 < len(operation) <= 64
        gates["dependency_protection"] = dependency_ok is True
        gates["expected_before_state"] = isinstance(before_state, dict) and bool(before_state)
        gates["independent_management_path"] = management_path_ok is True
        gates["platform_fencing"] = platform_fence_ok is True
        if dispatch is not None:
            if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
                return {"allowed": False, "reason": "invalid_dispatch", "gates": gates}
        missing = [name for name, ok in gates.items() if ok is not True]
        if missing:
            return {"allowed": False, "reason": "gate_failed:" + missing[0], "gates": gates, "missing": missing}
        return {"allowed": True, "reason": "ok", "gates": gates, "missing": []}
    except Exception:
        return {"allowed": False, "reason": "authority_exception", "gates": gates}


def assert_write_allowed(**kwargs):
    decision = require_write_authority(**kwargs)
    if decision.get("allowed") is not True:
        raise PermissionError(decision.get("reason") or "write_authority_denied")
    return decision


# Isolated lab rollback contracts eligible for future production enrollment.
# These must NOT be inserted into PRODUCTION_ROLLBACK_ADAPTERS until accepted.
LAB_ROLLBACK_CONTRACTS = {
    ("lab-systemd-start", "v1"): {
        "resource_type": "systemd_unit",
        "operation": "start",
        "rollback_operation": "stop_if_started_by_recovery",
        "requires_unchanged_since_recovery": True,
        "verification": "independent_unit_state",
        "interrupted_behavior": "quarantine",
        "authority": "none",
        "production_enrolled": False,
    },
    ("lab-docker-start", "v1"): {
        "resource_type": "docker_container",
        "operation": "start",
        "rollback_operation": "stop_if_started_by_recovery",
        "requires_unchanged_since_recovery": True,
        "verification": "independent_container_state",
        "interrupted_behavior": "quarantine",
        "authority": "none",
        "production_enrolled": False,
    },
}


def lab_rollback_contracts():
    return {
        f"{target}:{version}": dict(contract)
        for (target, version), contract in LAB_ROLLBACK_CONTRACTS.items()
    }


LAB_MULTI_STEP_PLANS = {
    "lab-dns-then-app-v1": {
        "steps": (
            {"step_id": "dns_peer_verify", "operation": "observe_only", "reversible": False},
            {"step_id": "app_start", "operation": "service_start", "reversible": True},
        ),
        "strategy": "forward_recovery_on_nonreversible",
        "authority": "none",
        "production_enrolled": False,
    }
}


def lab_multi_step_plans():
    return {plan_id: dict(plan) for plan_id, plan in LAB_MULTI_STEP_PLANS.items()}
