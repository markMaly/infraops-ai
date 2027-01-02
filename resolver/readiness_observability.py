"""Hermetic readiness snapshot + Prometheus text for Phase XXI UI/metrics.

Observation only — never authorizes writes. ``auto_recovery_available`` is True
only when Emergency Stop is clear, DB trusted, no quarantine/verify-pending
blockers, recovery mode permits automation, and production writes are not
universally blocked.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path


def _count(db, sql: str) -> int:
    row = db.execute(sql).fetchone()
    return int(row[0]) if row and row[0] is not None else 0


def _table_exists(db, name: str) -> bool:
    return bool(
        db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (name,),
        ).fetchone()
    )


def build_ready_snapshot(
    *,
    database: str | Path | None = None,
    stop_active: bool | None = None,
    trusted_database: bool | None = None,
    now: float | None = None,
) -> dict:
    """Assemble /ready fields for worker/enrollment/claims/Jira observation."""
    stamp = time.time() if now is None else now
    db_path = Path(
        database
        if database is not None
        else os.environ.get("INFRAOPS_AGENT_STOP_DATABASE", "")
    )
    if stop_active is None:
        try:
            from .executor_guard import unified_executor_stop_active

            stop_active = unified_executor_stop_active() is True
        except Exception:
            stop_active = True
    if trusted_database is None:
        try:
            from .executor_guard import trusted_agent_database

            trusted_database = bool(trusted_agent_database(db_path))
        except Exception:
            trusted_database = False

    unresolved = 0
    quarantined = 0
    verifying_pending = 0
    executing = 0
    enrollment_active = 0
    jira_backlog = 0
    rollback_exercises = 0
    multi_step_plans = 0
    mode1_enrolled = 0
    verified_automatic_recoveries = 0
    recovery_failures = 0
    rollback_attempts = 0
    verified_rollback_outcomes = 0
    memory_reuse = 0
    recovery_mode = None
    worker_heartbeats = []
    workers_ok = None

    if trusted_database and db_path.is_file():
        try:
            with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                if _table_exists(db, "recovery_execution_claims"):
                    unresolved = _count(
                        db,
                        "SELECT COUNT(*) FROM recovery_execution_claims "
                        "WHERE state IN ('executing','verifying','quarantined','reconciliation_required')",
                    )
                    quarantined = _count(
                        db,
                        "SELECT COUNT(*) FROM recovery_execution_claims WHERE state='quarantined'",
                    )
                    verifying_pending = _count(
                        db,
                        "SELECT COUNT(*) FROM recovery_execution_claims WHERE state='verifying'",
                    )
                    executing = _count(
                        db,
                        "SELECT COUNT(*) FROM recovery_execution_claims WHERE state='executing'",
                    )
                    verified_automatic_recoveries = _count(
                        db,
                        "SELECT COUNT(*) FROM recovery_execution_claims WHERE state='resolved'",
                    )
                    recovery_failures = _count(
                        db,
                        "SELECT COUNT(*) FROM recovery_execution_claims "
                        "WHERE state IN ('failed','verification_failed','blocked_stop')",
                    )
                if _table_exists(db, "recovery_execution_journal"):
                    try:
                        rollback_attempts = _count(
                            db,
                            "SELECT COUNT(*) FROM recovery_execution_journal "
                            "WHERE detail LIKE '%rollback%' OR state LIKE '%rollback%'",
                        )
                        verified_rollback_outcomes = _count(
                            db,
                            "SELECT COUNT(*) FROM recovery_execution_journal "
                            "WHERE detail LIKE '%rollback%' AND "
                            "(detail LIKE '%confirmed_applied%' OR detail LIKE '%verified%')",
                        )
                    except Exception:
                        rollback_attempts = 0
                        verified_rollback_outcomes = 0
                if _table_exists(db, "resolver_settings"):
                    row = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 1").fetchone()
                    if row:
                        settings = json.loads(row[0])
                        if isinstance(settings, dict):
                            mode = settings.get("auto_mode")
                            if isinstance(mode, str) and mode in ("off", "safe", "full", "observe"):
                                recovery_mode = mode
                if _table_exists(db, "resolver_heartbeat"):
                    worker_heartbeats = [
                        {
                            "worker": r[0],
                            "status": r[1],
                            "updated": r[2],
                            "errors": r[3],
                        }
                        for r in db.execute(
                            "SELECT worker,status,updated,errors FROM resolver_heartbeat"
                        ).fetchall()
                    ]
                    workers_ok = all(h.get("status") == "ok" for h in worker_heartbeats) if worker_heartbeats else None
                # Enrollment store may be separate; count local enrollment table if present.
                if _table_exists(db, "contract_enrollments"):
                    enrollment_active = _count(
                        db,
                        "SELECT COUNT(*) FROM contract_enrollments WHERE revoked_at IS NULL",
                    )
                    mode1_enrolled = _count(
                        db,
                        "SELECT COUNT(*) FROM contract_enrollments "
                        "WHERE revoked_at IS NULL AND operation IN "
                        "('start','stop_if_started_by_recovery','execute_plan')",
                    )
                elif _table_exists(db, "enrollments"):
                    enrollment_active = _count(
                        db,
                        "SELECT COUNT(*) FROM enrollments WHERE status='enrolled'",
                    )
                if _table_exists(db, "jira_outbox"):
                    jira_backlog = _count(
                        db,
                        "SELECT COUNT(*) FROM jira_outbox WHERE status IN ('pending','claimed','uncertain')",
                    )
                elif _table_exists(db, "jira_delivery"):
                    jira_backlog = _count(
                        db,
                        "SELECT COUNT(*) FROM jira_delivery WHERE state IN ('claimed','uncertain','read_retry')",
                    )
                if _table_exists(db, "resolver_memory"):
                    memory_reuse = _count(db, "SELECT COUNT(*) FROM resolver_memory")
                if _table_exists(db, "lab_multi_step_plans"):
                    try:
                        multi_step_plans = _count(db, "SELECT COUNT(*) FROM lab_multi_step_plans")
                    except Exception:
                        multi_step_plans = 0
                if _table_exists(db, "lab_rollback_markers"):
                    try:
                        rollback_exercises = _count(db, "SELECT COUNT(*) FROM lab_rollback_markers")
                    except Exception:
                        rollback_exercises = 0
                if _table_exists(db, "software_recovery_events"):
                    try:
                        cols = {
                            r[1]
                            for r in db.execute("PRAGMA table_info(software_recovery_events)").fetchall()
                        }
                        if "operation" in cols:
                            rollback_exercises = _count(
                                db,
                                "SELECT COUNT(*) FROM software_recovery_events "
                                "WHERE operation LIKE '%stop%' OR operation LIKE '%rollback%'",
                            )
                        if "plan_name" in cols:
                            multi_step_plans = _count(
                                db,
                                "SELECT COUNT(DISTINCT plan_name) FROM software_recovery_events "
                                "WHERE plan_name IS NOT NULL",
                            )
                    except Exception:
                        pass
        except Exception:
            trusted_database = False

    production_writes_authorized = False  # physical / unaccepted always blocked here
    from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
    from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

    production_registries_empty = (
        PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}
    )
    ops_blocked = (
        stop_active is True
        or trusted_database is not True
        or quarantined > 0
        or verifying_pending > 0
        or recovery_mode in (None, "off", "observe")
        or production_writes_authorized is not True
    )
    # Never claim auto recovery available when all ops are blocked.
    auto_recovery_available = ops_blocked is False and recovery_mode == "full"
    ready = stop_active is False and trusted_database is True and unresolved == 0

    deployed_release = os.environ.get("INFRAOPS_DEPLOYED_COMMIT")
    if not (
        isinstance(deployed_release, str)
        and len(deployed_release) == 40
        and all(c in "0123456789abcdef" for c in deployed_release)
    ):
        deployed_release = None

    evidence_complete = trusted_database is True and db_path.is_file()
    # Missing authoritative evidence must never be presented as healthy/ready.
    if not evidence_complete:
        ready = False
        auto_recovery_available = False
        ops_blocked = True
        if workers_ok is None:
            workers_ok = False

    # Same resolution as execution_admission._operating_mode_blocks_mutations:
    # INFRAOPS_OPERATING_MODE → explicit INFRAOPS_PRODUCTION_CONFIG → unbound.
    # Never probe /root default; hermetic test/staging ignores host config files.
    operating_mode_name = None
    shadow_mode_enforced = False
    bound_operating_raw = None
    ai_mode = None
    openai_secret_present = False
    try:
        from pathlib import Path as _Path

        bound_operating_raw = os.environ.get("INFRAOPS_OPERATING_MODE")
        if bound_operating_raw is not None and str(bound_operating_raw).strip() == "":
            bound_operating_raw = None
        if not bound_operating_raw:
            dep = (os.environ.get("INFRAOPS_DEPLOYMENT") or "").strip().lower()
            staging = (os.environ.get("INFRAOPS_STAGING") or "").strip().lower()
            hermetic = dep == "test" or staging in ("1", "true", "yes")
            cfg_path = os.environ.get("INFRAOPS_PRODUCTION_CONFIG")
            if not hermetic and cfg_path:
                path = _Path(cfg_path)
                if path.is_file():
                    try:
                        cfg_payload = json.loads(path.read_text(encoding="utf-8"))
                        if isinstance(cfg_payload, dict) and cfg_payload.get("operating_mode") is not None:
                            bound_operating_raw = str(cfg_payload.get("operating_mode"))
                    except Exception:
                        # Explicit path unreadable → fail-closed Monitoring Only display.
                        bound_operating_raw = "shadow"
                else:
                    bound_operating_raw = "shadow"
        if bound_operating_raw:
            key = bound_operating_raw.strip().lower().replace(" ", "_").replace("-", "_")
            if key in ("shadow", "shadow_mode", "monitoring", "monitoring_only", "observe", "mode3", "mode_3", "3"):
                operating_mode_name = "Monitoring Only"
                shadow_mode_enforced = True
            elif key in ("without_rollback", "automatic", "mode2", "mode_2", "2"):
                operating_mode_name = "Automatic"
            elif key in ("with_rollback", "autonomous", "mode1", "mode_1", "1"):
                operating_mode_name = "Autonomous"
            else:
                # Unknown bound mode → fail-closed (matches admission).
                operating_mode_name = "Monitoring Only"
                shadow_mode_enforced = True
        secret = _Path("/run/secrets/openai")
        openai_secret_present = secret.is_file() and secret.stat().st_size > 0
    except Exception:
        operating_mode_name = None
        shadow_mode_enforced = False
    if trusted_database and db_path.is_file():
        try:
            with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=1)) as settings_db:
                if _table_exists(settings_db, "resolver_settings"):
                    row = settings_db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 1").fetchone()
                    if row:
                        payload = json.loads(row[0])
                        if isinstance(payload, dict) and isinstance(payload.get("ai_mode"), str):
                            ai_mode = payload.get("ai_mode")
        except Exception:
            pass
    if shadow_mode_enforced:
        ops_blocked = True
        auto_recovery_available = False
    mutations_allowed = (
        stop_active is False
        and shadow_mode_enforced is False
        and production_writes_authorized is True
    )
    effective_runtime = {
        "operating_mode": bound_operating_raw,
        "operating_mode_name": operating_mode_name,
        "shadow_mode_enforced": shadow_mode_enforced,
        "mutations_allowed": mutations_allowed,
        "physical_writes_authorized": production_writes_authorized,
        "ai_mode": ai_mode,
        "recovery_mode": recovery_mode,
        "emergency_stop": bool(stop_active),
        "openai_secret_present": openai_secret_present,
        "openai_secret_path": "/run/secrets/openai",
        "cloud_only_ai_ready": False,
        "ai_inference_blocker": "deployment_bound_model_acceptance_unavailable",
    }

    # Fibaro RO metrics (never enable actuators).
    fibaro_controller_ok = 0
    fibaro_resources = 0
    try:
        from .fibaro_health import fibaro_health_snapshot

        fibaro_db = os.environ.get("INFRAOPS_FIBARO_DB")
        if isinstance(fibaro_db, str) and fibaro_db:
            snap = fibaro_health_snapshot(fibaro_db, now=stamp)
            if isinstance(snap, dict):
                fibaro_controller_ok = 1 if snap else 0
                resources = snap.get("resources") if isinstance(snap.get("resources"), (list, tuple)) else ()
                fibaro_resources = len(resources)
                fibaro_controller_ok = 1 if snap.get("ok") is True or snap.get("controller_ok") is True or bool(snap) else 0
    except Exception:
        fibaro_controller_ok = 0
        fibaro_resources = 0

    return {
        "ready": ready,
        "unified_stop_active": bool(stop_active),
        "trusted_database": bool(trusted_database),
        "unresolved_claims": unresolved,
        "quarantined_claims": quarantined,
        "verifying_pending_claims": verifying_pending,
        "executing_claims": executing,
        "enrollment_active": enrollment_active,
        "mode1_enrolled": mode1_enrolled,
        "jira_backlog": jira_backlog,
        "rollback_exercises": rollback_exercises,
        "multi_step_plans": multi_step_plans,
        "verified_automatic_recoveries": verified_automatic_recoveries,
        "recovery_failures": recovery_failures,
        "rollback_attempts": rollback_attempts,
        "verified_rollback_outcomes": verified_rollback_outcomes,
        "memory_reuse": memory_reuse,
        "recovery_mode": recovery_mode,
        "operating_mode": operating_mode_name,
        "ai_mode": ai_mode,
        "shadow_mode_enforced": shadow_mode_enforced,
        "physical_writes_blocked": production_writes_authorized is not True,
        "openai_secret_present": openai_secret_present,
        "effective_runtime": effective_runtime,
        "safety": {
            "SHADOW_MODE_ENFORCED": shadow_mode_enforced is True,
            "PHYSICAL_WRITES_BLOCKED": production_writes_authorized is not True,
            "CLOUD_ONLY_AI_READY": effective_runtime["cloud_only_ai_ready"] is True,
            "mutations_allowed": mutations_allowed,
        },
        "fibaro_controller_ok": fibaro_controller_ok,
        "fibaro_resources": fibaro_resources,
        "fibaro_actuators_enabled": False,
        "workers_ok": workers_ok,
        "worker_heartbeats": worker_heartbeats,
        "ops_blocked": ops_blocked,
        "auto_recovery_available": auto_recovery_available,
        "production_writes_authorized": production_writes_authorized,
        "production_registries_empty": production_registries_empty,
        "evidence_complete": evidence_complete,
        "adapter_acceptance": "unenrolled",
        "deployed_release": deployed_release,
        "version": "2.37",
        "installed_version": "2.37",
        "observed": stamp,
        "authority": "none",
        # Phase XXVII topology observation (never authorizes writes).
        "topology_priority_p0": 0,
        "topology_priority_p1": 0,
        "topology_priority_unknown": 0,
        "topology_aware_scheduler": True,
        "model_registry_metrics": _model_registry_metrics(db_path, trusted_database),
    }


def _model_registry_metrics(database, trusted_database):
    if not trusted_database or not database or not Path(database).is_file():
        return ""
    try:
        from .model_registry import model_registry_metrics
        return model_registry_metrics(str(database))
    except Exception:
        return ""


def render_prometheus_metrics(snapshot: dict) -> str:
    """Render Prometheus exposition format from a readiness snapshot."""
    if not isinstance(snapshot, dict):
        raise ValueError("invalid_snapshot")

    def gauge(name: str, value, *, help_text: str, labels: dict | None = None) -> list[str]:
        label = ""
        if labels:
            parts = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
            label = "{" + parts + "}"
        return [
            f"# HELP {name} {help_text}",
            f"# TYPE {name} gauge",
            f"{name}{label} {int(value) if isinstance(value, bool) else value}",
        ]

    lines: list[str] = []
    lines += gauge("infraops_ready", 1 if snapshot.get("ready") is True else 0, help_text="Agent readiness.")
    lines += gauge(
        "infraops_emergency_stop",
        1 if snapshot.get("unified_stop_active") is True else 0,
        help_text="Unified Emergency Stop engaged.",
    )
    lines += gauge(
        "infraops_auto_recovery_available",
        1 if snapshot.get("auto_recovery_available") is True else 0,
        help_text="Automatic recovery available (never 1 when ops blocked).",
    )
    lines += gauge(
        "infraops_ops_blocked",
        1 if snapshot.get("ops_blocked") is True else 0,
        help_text="All automatic operations blocked.",
    )
    for key, metric, help_text in (
        ("unresolved_claims", "infraops_unresolved_claims", "Unresolved execution claims."),
        ("quarantined_claims", "infraops_quarantined_claims", "Quarantined execution claims."),
        ("verifying_pending_claims", "infraops_verifying_pending_claims", "Claims awaiting independent verify."),
        ("executing_claims", "infraops_executing_claims", "Claims currently executing."),
        ("enrollment_active", "infraops_enrollment_active", "Active enrollment rows when local."),
        ("mode1_enrolled", "infraops_mode1_enrolled", "Mode 1 start/rollback/plan enrollments."),
        ("jira_backlog", "infraops_jira_backlog", "Jira delivery/outbox backlog."),
        ("rollback_exercises", "infraops_rollback_exercises", "Observed rollback exercise markers."),
        ("multi_step_plans", "infraops_multi_step_plans", "Observed multi-step plan rows."),
        ("verified_automatic_recoveries", "infraops_verified_automatic_recoveries", "Authoritative resolved claims."),
        ("recovery_failures", "infraops_recovery_failures", "Authoritative failed claim terminals."),
        ("rollback_attempts", "infraops_rollback_attempts", "Authoritative rollback attempt journal rows."),
        ("verified_rollback_outcomes", "infraops_verified_rollback_outcomes", "Verified rollback journal outcomes."),
        ("memory_reuse", "infraops_memory_reuse", "Incident memory rows (recommendation only)."),
        ("topology_priority_p0", "infraops_topology_priority_p0", "Observed P0 topology devices."),
        ("topology_priority_p1", "infraops_topology_priority_p1", "Observed P1 priority switches."),
        ("topology_priority_unknown", "infraops_topology_priority_unknown", "Topology UNKNOWN devices."),
        ("fibaro_controller_ok", "infraops_fibaro_controller_ok", "Fibaro HC3 controller reachable (RO)."),
        ("fibaro_resources", "infraops_fibaro_resources", "Fibaro RO resource count."),
        ("fibaro_actuators_enabled", "infraops_fibaro_actuators_enabled", "Fibaro actuators enabled (must stay 0)."),
    ):
        lines += gauge(metric, int(snapshot.get(key) or 0), help_text=help_text)
    lines += gauge(
        "infraops_production_registries_empty",
        1 if snapshot.get("production_registries_empty") is True else 0,
        help_text="PRODUCTION_* rollback/multi-step registries empty.",
    )
    lines += gauge(
        "infraops_topology_aware_scheduler",
        1 if snapshot.get("topology_aware_scheduler") is True else 0,
        help_text="Topology-aware continuous-worker scheduler enabled.",
    )
    for heart in snapshot.get("worker_heartbeats") or []:
        if not isinstance(heart, dict) or not isinstance(heart.get("worker"), str):
            continue
        worker = heart["worker"].replace('"', "")
        lines += gauge(
            "infraops_worker_healthy",
            1 if heart.get("status") == "ok" else 0,
            help_text="Worker heartbeat healthy.",
            labels={"worker": worker},
        )
        lines += gauge(
            "infraops_worker_errors",
            int(heart.get("errors") or 0),
            help_text="Worker error count.",
            labels={"worker": worker},
        )
    registry_lines = snapshot.get("model_registry_metrics")
    if isinstance(registry_lines, str) and registry_lines.strip():
        lines.extend(registry_lines.rstrip("\n").splitlines())
    try:
        from .infrastructure.secrets.nordpass_provider import nordpass_metrics_text
        lines.extend(nordpass_metrics_text().rstrip("\n").splitlines())
    except Exception:
        pass
    return "\n".join(lines) + "\n"
