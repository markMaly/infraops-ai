"""Central recovery write-path inventory and enforceable admission.

Platform-specific fencing remains authoritative. Caller-supplied booleans are
not trusted for production authorization. Gates are evaluated from Emergency
Stop, trusted agent database reservations, incident generations, budgets and
fresh management/dependency evidence.
"""
from __future__ import annotations

import math
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .executor_guard import (
    distributed_coordination_quarantine,
    forward_recovery_quarantine,
    trusted_agent_database,
    unified_executor_stop_active,
)

SHA256 = re.compile(r"[a-f0-9]{64}")
INCIDENT = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
OPERATION_CLASSES = frozenset({
    "read_only",
    "lab",
    "production",
    "operator_reconciliation",
    "automatic",
    "manual_admin",
})
WRITE_CLASSES = frozenset({
    "lab",
    "production",
    "operator_reconciliation",
    "automatic",
    "manual_admin",
})
PRODUCTION_CLASSES = frozenset({"production", "automatic", "manual_admin"})

WRITE_PATH_INVENTORY = (
    {"id": "api.direct_settings_write", "channel": "api", "module": "resolver.runtime", "production_writes": False},
    {"id": "ssh.host_helper", "channel": "ssh", "module": "resolver.production_device_adapters", "production_writes": True},
    {"id": "routeros.access_enable", "channel": "routeros", "module": "resolver.routeros_access_repair", "production_writes": True},
    {"id": "routeros.poe_lab", "channel": "routeros", "module": "resolver.mikrotik_poe_executor_candidate", "production_writes": False},
    {"id": "routeros.port_lab", "channel": "routeros", "module": "resolver.mikrotik_port_executor_candidate", "production_writes": False},
    {"id": "systemd.service_start", "channel": "systemd", "module": "resolver.full_auto_service", "production_writes": True},
    {"id": "systemd.service_restart", "channel": "systemd", "module": "resolver.full_auto_service", "production_writes": True},
    {"id": "docker.container_start", "channel": "docker", "module": "resolver.full_auto_docker", "production_writes": True},
    {"id": "docker.container_restart", "channel": "docker", "module": "resolver.full_auto_docker", "production_writes": True},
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
    "dispatch_identity",
    "resource_identity",
    "reservation_ownership",
    "incident_generation",
    "recovery_budget",
    "cooldown",
    "approved_operation_contract",
    "dependency_protection",
    "expected_before_state",
    "independent_management_path",
    "platform_fencing",
    "operation_class_allowed",
)

DEFAULT_BUDGET_PER_HOUR = 3
DEFAULT_COOLDOWN_SECONDS = 60
EVIDENCE_FRESH_SECONDS = 30


def write_path_inventory():
    return [dict(row) for row in WRITE_PATH_INVENTORY]


def mandatory_gates():
    return list(MANDATORY_GATES)


def write_path_call_graph():
    """Document how infrastructure writes reach the authority boundary."""
    return {
        "boundary": "resolver.recovery_authority.require_write_authority",
        "final_transports": [
            "resolver.production_device_adapters.production_service_write",
            "resolver.production_device_adapters.production_docker_write",
            "resolver.production_device_adapters.production_maintenance_write",
        ],
        "paths": [
            {
                "id": row["id"],
                "module": row["module"],
                "reaches_boundary_via": "production_device_adapters / repair_transaction apply()",
                "production_writes": row["production_writes"],
            }
            for row in WRITE_PATH_INVENTORY
        ],
    }


def _database_path(database=None):
    raw = database if database is not None else os.environ.get("INFRAOPS_AGENT_STOP_DATABASE", "")
    return Path(raw) if raw else None


def _finite_nonneg(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _fresh_evidence(payload, *, now, require_provenance=True):
    """Fresh evidence must come from a trusted reader/probe, not arbitrary caller flags."""
    if not isinstance(payload, dict):
        return False
    observed = payload.get("observed")
    if not _finite_nonneg(observed) or not -5 <= now - float(observed) <= EVIDENCE_FRESH_SECONDS:
        return False
    if require_provenance:
        source = payload.get("source")
        if source not in (
            "local_reader",
            "trusted_probe",
            "staging_probe",
            "recovery_target_observe",
        ):
            return False
        if not isinstance(payload.get("device"), str) or not 0 < len(payload["device"]) <= 128:
            return False
    return True


BEFORE_STATE_KEYS = {
    "systemd.service_start": frozenset({"ActiveState", "InvocationID"}),
    "systemd.service_restart": frozenset({"ActiveState", "InvocationID"}),
    "technitium.service_start": frozenset({"ActiveState", "InvocationID"}),
    "docker.container_start": frozenset({"Id", "State"}),
    "docker.container_restart": frozenset({"Id", "State"}),
    "routeros.access_enable": frozenset({"disabled", "object_id", "interface"}),
}


def _valid_before_state(path_id, before_state):
    if not isinstance(before_state, dict) or not before_state:
        return False
    required = BEFORE_STATE_KEYS.get(path_id)
    if required is None:
        return all(isinstance(k, str) and k for k in before_state)
    return required <= set(before_state)


def _load_platform_fence(db, *, token, dispatch, target, incident=None, generation=None):
    """Bind fence token to exact history ownership — never accept a bare integer.

    Prefer explicit platform_fences rows when present (staging). Otherwise require
    recovery_reservation_history seq ownership for the exact dispatch/target.
    """
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='platform_fences'"
    ).fetchone():
        rows = db.execute(
            """SELECT token,dispatch,target,owner,scope,state,incident,generation
               FROM platform_fences WHERE token=? AND dispatch=? AND target=?""",
            (token, dispatch, target),
        ).fetchall()
        if len(rows) == 1:
            token_v, disp, tgt, owner, scope, state, inc, gen = rows[0]
            if state != "active" or not isinstance(owner, str) or not isinstance(scope, str):
                return None
            if incident is not None and inc != incident:
                return None
            if generation is not None and gen != generation:
                return None
            max_token = db.execute(
                "SELECT MAX(token) FROM platform_fences WHERE target=?",
                (target,),
            ).fetchone()[0]
            if max_token != token_v:
                return None
            return {
                "token": token_v,
                "dispatch": disp,
                "target": tgt,
                "owner": owner,
                "scope": scope,
                "state": state,
                "incident": inc,
                "generation": gen,
            }

    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservation_history'"
    ).fetchone():
        return None
    rows = db.execute(
        """SELECT h.seq,h.dispatch,h.target,h.incident,h.generation,h.state,r.state
           FROM recovery_reservation_history h
           JOIN recovery_reservations r
             ON h.target=r.target AND h.dispatch=r.dispatch
            AND h.incident=r.incident AND h.generation=r.generation
           WHERE h.seq=? AND h.dispatch=? AND h.target=?
           LIMIT 2""",
        (token, dispatch, target),
    ).fetchall()
    if len(rows) != 1:
        return None
    seq, disp, tgt, inc, gen, hist_state, res_state = rows[0]
    if hist_state not in ("claimed", "forward_claimed"):
        return None
    if res_state not in ("claimed", "admitted", "executing"):
        return None
    if incident is not None and inc != incident:
        return None
    if generation is not None and gen != generation:
        return None
    max_token = db.execute(
        """SELECT MAX(seq) FROM recovery_reservation_history
           WHERE target=? AND state IN ('claimed','forward_claimed')""",
        (target,),
    ).fetchone()[0]
    if max_token != seq:
        return None
    return {
        "token": seq,
        "dispatch": disp,
        "target": tgt,
        "owner": "recovery_reservation_history",
        "scope": "single_target",
        "state": hist_state,
        "incident": inc,
        "generation": gen,
    }


def read_quarantine_gates(path, *, exclude_forward_sequence=None):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        db.execute("BEGIN")
        return {
            "distributed_quarantine_clear": distributed_coordination_quarantine(db) is False,
            "forward_quarantine_clear": forward_recovery_quarantine(
                db, exclude_sequence=exclude_forward_sequence
            )
            is False,
        }


def _load_reservation(db, dispatch, target):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservations'").fetchone():
        return None
    rows = db.execute(
        """SELECT target,incident,generation,dispatch,state FROM recovery_reservations
           WHERE dispatch=? LIMIT 2""",
        (dispatch,),
    ).fetchall()
    if len(rows) != 1:
        return None
    row = rows[0]
    if row[0] != target or row[3] != dispatch or row[4] not in ("claimed", "admitted", "executing"):
        return None
    return {
        "target": row[0],
        "incident": row[1],
        "generation": row[2],
        "dispatch": row[3],
        "state": row[4],
    }


def _incident_matches(db, incident, generation):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_cases'").fetchone():
        return False
    rows = db.execute(
        "SELECT id,generation,phase,grafana,attempts FROM resolver_cases WHERE id=? AND generation=? LIMIT 2",
        (incident, generation),
    ).fetchall()
    if len(rows) != 1:
        return False
    _, _, phase, grafana, attempts = rows[0]
    if phase not in ("dispatching", "awaiting_approval", "verifying"):
        return False
    if phase == "awaiting_approval":
        if grafana not in ("firing", "pending"):
            return False
    elif grafana != "firing":
        return False
    if type(attempts) is not int or attempts < 1 or attempts > 32:
        return False
    return True


def _budget_ok(db, target, *, now, limit=DEFAULT_BUDGET_PER_HOUR):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservation_history'").fetchone():
        return False
    count = db.execute(
        """SELECT COUNT(*) FROM recovery_reservation_history
           WHERE target=? AND state IN ('claimed','forward_claimed') AND observed>=?""",
        (target, now - 3600),
    ).fetchone()[0]
    return type(count) is int and 0 <= count < limit


def _cooldown_ok(db, target, dispatch, *, now, cooldown=DEFAULT_COOLDOWN_SECONDS):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservation_history'").fetchone():
        return False
    row = db.execute(
        """SELECT dispatch,observed FROM recovery_reservation_history
           WHERE target=? AND state IN ('claimed','forward_claimed')
           ORDER BY observed DESC LIMIT 1""",
        (target,),
    ).fetchone()
    if row is None:
        return True
    prior_dispatch, observed = row
    if prior_dispatch == dispatch:
        return True
    if not _finite_nonneg(observed):
        return False
    return now - float(observed) >= cooldown


def _settings_stop_clear(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_settings'").fetchone():
        return False
    rows = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
    if len(rows) != 1:
        return False
    import json
    try:
        settings = json.loads(rows[0][0])
    except Exception:
        return False
    return isinstance(settings, dict) and settings.get("emergency_stop") is False


def require_write_authority(
    *,
    path_id,
    operation_class,
    dispatch,
    target,
    database=None,
    before_state=None,
    operation=None,
    incident=None,
    generation=None,
    exclude_forward_sequence=None,
    platform_fence_token=None,
    enrolled_operations=None,
    management_evidence=None,
    dependency_evidence=None,
    now=None,
    allow_missing_reservation=False,
):
    """Fail closed using authoritative stop/ledger evidence.

    Caller booleans are not accepted. Lab operation_class can never authorize a
    production_writes path for production deployment unless INFRAOPS_STAGING=1
    and production_authorized remains False.
    """
    known = {row["id"]: row for row in WRITE_PATH_INVENTORY}
    if path_id not in known:
        return {"allowed": False, "reason": "unknown_write_path", "gates": {}, "production_authorized": False}
    if operation_class not in OPERATION_CLASSES:
        return {"allowed": False, "reason": "invalid_operation_class", "gates": {}, "production_authorized": False}

    gates = {name: False for name in MANDATORY_GATES}
    stamp = time.time() if now is None else now
    if not _finite_nonneg(stamp):
        return {"allowed": False, "reason": "invalid_clock", "gates": gates, "production_authorized": False}

    inventory = known[path_id]
    staging = os.environ.get("INFRAOPS_STAGING") == "1"
    try:
        # Re-check stop immediately at the authority boundary.
        gates["emergency_stop_clear"] = unified_executor_stop_active() is False

        # read_only never authorizes mutation transports.
        if operation_class == "read_only":
            return {
                "allowed": False,
                "reason": "read_only_not_writable",
                "gates": {**gates, "operation_class_allowed": False},
                "production_authorized": False,
                "missing": ["operation_class_allowed"],
                "mutation_authorized": False,
            }

        if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
            return {"allowed": False, "reason": "invalid_dispatch", "gates": gates, "production_authorized": False}
        gates["dispatch_identity"] = True

        if not isinstance(target, str) or not 0 < len(target) <= 256:
            return {"allowed": False, "reason": "invalid_target", "gates": gates, "production_authorized": False}
        gates["resource_identity"] = True

        if not isinstance(operation, str) or not 0 < len(operation) <= 64:
            return {"allowed": False, "reason": "invalid_operation", "gates": gates, "production_authorized": False}
        # Missing enrollment never establishes an approved operation contract.
        if not isinstance(enrolled_operations, (set, frozenset, list, tuple)) or operation not in enrolled_operations:
            gates["approved_operation_contract"] = False
        else:
            gates["approved_operation_contract"] = True

        gates["expected_before_state"] = _valid_before_state(path_id, before_state)

        gates["independent_management_path"] = (
            _fresh_evidence(management_evidence, now=stamp, require_provenance=True)
            and management_evidence.get("independent") is True
        )
        gates["dependency_protection"] = (
            _fresh_evidence(dependency_evidence, now=stamp, require_provenance=True)
            and dependency_evidence.get("ok") is True
        )

        # Platform fencing requires a durable ledger binding, not a bare integer.
        gates["platform_fencing"] = type(platform_fence_token) is int and 1 <= platform_fence_token < 2**63

        path = _database_path(database)
        gates["trusted_database"] = bool(path and trusted_agent_database(path))
        if not gates["trusted_database"]:
            missing = [name for name, ok in gates.items() if ok is not True]
            return {
                "allowed": False,
                "reason": "gate_failed:" + (missing[0] if missing else "trusted_database"),
                "gates": gates,
                "missing": missing,
                "production_authorized": False,
            }

        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            db.execute("BEGIN")
            # Durable UI stop must also be clear.
            if not _settings_stop_clear(db):
                gates["emergency_stop_clear"] = False
            gates["distributed_quarantine_clear"] = distributed_coordination_quarantine(db) is False
            gates["forward_quarantine_clear"] = (
                forward_recovery_quarantine(db, exclude_sequence=exclude_forward_sequence) is False
            )

            reservation = _load_reservation(db, dispatch, target)
            if reservation is None:
                if allow_missing_reservation and operation_class == "operator_reconciliation":
                    gates["reservation_ownership"] = True
                    if incident is None or generation is None:
                        gates["incident_generation"] = False
                    elif not isinstance(incident, str) or not INCIDENT.fullmatch(incident) or type(generation) is not int:
                        gates["incident_generation"] = False
                    else:
                        gates["incident_generation"] = _incident_matches(db, incident, generation)
                else:
                    gates["reservation_ownership"] = False
                    gates["incident_generation"] = False
            else:
                if reservation.get("state") not in ("claimed", "admitted", "executing"):
                    gates["reservation_ownership"] = False
                else:
                    gates["reservation_ownership"] = True
                incident = reservation["incident"]
                generation = reservation["generation"]
                if not isinstance(incident, str) or not INCIDENT.fullmatch(incident) or type(generation) is not int:
                    gates["incident_generation"] = False
                else:
                    gates["incident_generation"] = _incident_matches(db, incident, generation)

            # Fence token must match the exact reservation/dispatch/target ledger row.
            if gates["platform_fencing"] is True:
                fence_incident = reservation["incident"] if reservation else incident
                fence_generation = reservation["generation"] if reservation else generation
                fence = _load_platform_fence(
                    db,
                    token=platform_fence_token,
                    dispatch=dispatch,
                    target=target,
                    incident=fence_incident,
                    generation=fence_generation,
                )
                gates["platform_fencing"] = fence is not None

            gates["recovery_budget"] = _budget_ok(db, target, now=stamp)
            gates["cooldown"] = _cooldown_ok(db, target, dispatch, now=stamp)

        # Lab must never silently become production-authorized.
        # Staging flag alone never grants production_authorized.
        if inventory["production_writes"] and operation_class == "lab":
            gates["operation_class_allowed"] = staging is True
            production_authorized = False
        elif inventory["production_writes"] and operation_class in PRODUCTION_CLASSES:
            gates["operation_class_allowed"] = staging is False
            production_authorized = staging is False and gates["emergency_stop_clear"] is True
        elif not inventory["production_writes"] and operation_class in ("lab", "operator_reconciliation"):
            gates["operation_class_allowed"] = True
            production_authorized = False
        else:
            gates["operation_class_allowed"] = operation_class in WRITE_CLASSES and not inventory["production_writes"]
            production_authorized = False

        missing = [name for name, ok in gates.items() if ok is not True]
        if missing:
            return {
                "allowed": False,
                "reason": "gate_failed:" + missing[0],
                "gates": gates,
                "missing": missing,
                "production_authorized": False,
            }
        return {
            "allowed": True,
            "reason": "ok",
            "gates": gates,
            "missing": [],
            "production_authorized": production_authorized is True,
            "incident": incident,
            "generation": generation,
            "operation_class": operation_class,
        }
    except Exception:
        return {"allowed": False, "reason": "authority_exception", "gates": gates, "production_authorized": False}


def assert_write_allowed(**kwargs):
    decision = require_write_authority(**kwargs)
    if decision.get("allowed") is not True:
        raise PermissionError(decision.get("reason") or "write_authority_denied")
    return decision


def authorize_transport_write(
    *,
    path_id,
    operation_class,
    dispatch,
    target,
    before_state,
    operation,
    platform_fence_token,
    management_evidence,
    dependency_evidence,
    enrolled_operations=None,
    database=None,
    exclude_forward_sequence=None,
    now=None,
):
    """Final pre-transport gate used by production_device_adapters."""
    # Emergency Stop is checked again here, immediately before the write.
    if unified_executor_stop_active() is not False:
        return {"allowed": False, "reason": "emergency_stop", "production_authorized": False}
    return require_write_authority(
        path_id=path_id,
        operation_class=operation_class,
        dispatch=dispatch,
        target=target,
        database=database,
        before_state=before_state,
        operation=operation,
        exclude_forward_sequence=exclude_forward_sequence,
        platform_fence_token=platform_fence_token,
        enrolled_operations=enrolled_operations,
        management_evidence=management_evidence,
        dependency_evidence=dependency_evidence,
        now=now,
    )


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
    ("lab-config-property", "v1"): {
        "resource_type": "application_config",
        "operation": "apply",
        "rollback_operation": "restore_previous_value",
        "requires_unchanged_since_recovery": True,
        "verification": "independent_config_read",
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
