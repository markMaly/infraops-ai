"""Runtime hooks for recovery coordination, stability sampling, and dependency refresh.

The incident worker calls these from the resolver tick. Default adaptive mode
stays DISABLED, so a disabled deployment does not sample or refresh.
"""
import hashlib
import json
import re
import sqlite3
import time


def adaptive_runtime_maintenance_tick(database, sample_fn=None, mode_fn=None, config_fn=None, refresh_fn=None, now=None, process_fn=None):
    """Run due stability observation and an authorized dependency refresh."""
    results = {"stability": [], "refresh": None, "authority": "none"}
    process = process_fn if callable(process_fn) else globals().get("adaptive_process_stability_due")
    if callable(process):
        try:
            results["stability"] = list(process(database, sample_fn, mode_fn, now) or [])
        except (ValueError, TypeError, KeyError, sqlite3.Error):
            results["stability_error"] = "adaptive_stability_unavailable"
    if callable(refresh_fn) and callable(config_fn):
        try:
            settings = config_fn() or {}
            enabled = settings.get("mode") != "DISABLED" or any(
                value != "DISABLED" for value in (settings.get("sites") or {}).values()
            )
            if enabled:
                results["refresh"] = refresh_fn(database)
            else:
                results["refresh"] = {"skipped": True, "reason": "adaptive_recovery_disabled"}
        except (ValueError, TypeError, KeyError, sqlite3.Error):
            results["refresh_error"] = "dependency_refresh_unavailable"
    drain = globals().get("drain_recovery_event_bus")
    if callable(drain):
        try:
            results["event_bus"] = drain(database)
        except (ValueError, TypeError, KeyError, sqlite3.Error, RuntimeError):
            results["event_bus_error"] = "recovery_event_bus_unavailable"
    return results


def adaptive_runtime_select_strategy(database, case, target, strategy_fn, mode_fn=None, identity_fn=None, negatives_fn=None):
    """Select the recovery strategy for one incident target.

    Enforced sites consult negative memory. A lookup failure fails closed.
    """
    mode = "DISABLED"
    args = (database, case["fingerprint"], target["kind"], target["device"])
    try:
        if callable(mode_fn):
            if not callable(identity_fn):
                raise ValueError("missing recovery identity")
            identity = identity_fn(case, target)
            mode = mode_fn(identity["site"])
        if mode == "ENFORCED":
            # The contextual lookup already computes the plain strategy.
            if not callable(negatives_fn):
                raise ValueError("missing contextual recovery history")
            strategy = negatives_fn(
                *args, identity["action_id"], identity["target_hash"], identity["enrollment_digest"]
            )
        else:
            strategy = strategy_fn(*args)
    except (ValueError, TypeError, KeyError, sqlite3.Error):
        strategy = {
            "strategy": "diagnose_prior_failure",
            "eligible_fast_path": False,
            "failed_attempt_blocked": True,
            "failed_attempt_unknown": True,
            "authority": "none",
        }
    return {"strategy": strategy or {}, "mode": mode, "authority": "none"}


def adaptive_runtime_diagnosis_gate(database, case, target, settings, correlations, strategy, quality, mode, apply_fn=None, hold_fn=None, fast_path_fn=None):
    """Decide whether an enforced diagnosis must hold before dispatch."""
    apply = apply_fn if callable(apply_fn) else globals().get("adaptive_apply_runtime_decision")
    hold_fn = hold_fn if callable(hold_fn) else globals().get("adaptive_enforced_hold")
    fast_path = fast_path_fn if callable(fast_path_fn) else globals().get("recovery_strategy_fast_path")
    unavailable = {
        "handled": True, "allow_fast": False, "adaptive": None, "hold": None,
        "blocked": True, "authority": "none", "reason": "enforced_decision_unavailable",
    }
    if not callable(apply):
        if mode == "ENFORCED":
            return unavailable
        return {"handled": False, "allow_fast": None, "adaptive": None, "hold": None, "authority": "none"}
    adaptive = apply(database, case, target, settings, correlations, bool(strategy and strategy.get("eligible_fast_path")))
    if mode == "ENFORCED" and (
        not isinstance(adaptive, dict) or adaptive.get("mode") != "ENFORCED"
        or not isinstance(adaptive.get("block_dispatch"), bool)
    ):
        return unavailable
    allow_fast = bool(
        not strategy.get("failed_attempt_unknown") and not strategy.get("failed_attempt_blocked")
        and callable(fast_path) and (quality is None or quality.get("allow_fast_path") is True)
        and fast_path(strategy, case, settings, correlations)
    )
    if adaptive and adaptive.get("mode") == "ENFORCED":
        allow_fast = not adaptive.get("block_dispatch") and adaptive.get("allow_fast_path") is True and allow_fast
    hold = None
    blocked = bool(adaptive and adaptive.get("mode") == "ENFORCED" and adaptive.get("block_dispatch") and not allow_fast)
    if blocked and callable(hold_fn):
        hold = hold_fn(database, case, target, adaptive)
    return {
        "handled": True,
        "allow_fast": allow_fast,
        "adaptive": adaptive,
        "hold": hold,
        "blocked": blocked,
        "explanation_sk": None if not hold else hold.get("explanation_sk"),
        "authority": "none",
    }


def adaptive_runtime_worker_tick(database, host):
    """Connect the existing event bus before observation and report degraded processing."""
    attach = host.get("attach_recovery_event_bus")
    unavailable = False
    if callable(attach):
        try:
            unavailable = attach(database) is None
        except (ValueError, TypeError, KeyError, sqlite3.Error, RuntimeError, OSError):
            unavailable = True
    workspace_attach = host.get("attach_workspace_event_bus")
    if callable(workspace_attach):
        try:
            bus = workspace_attach(database)
            binder = host.get("bind_workspace_event_handler")
            consume = host.get("workspace_consume_pending")
            if callable(binder) and callable(consume):
                binder(database, lambda event: consume(database) or {"ok": True, "persisted": True})
            registrar = host.get("register_workspace_event_consumer")
            if callable(registrar):
                registrar(database, bus)
            elif callable(consume):
                consume(database)
        except (ValueError, TypeError, KeyError, sqlite3.Error, RuntimeError, OSError):
            unavailable = True
    result = host["adaptive_runtime_maintenance_tick"](
        database, host.get("resolver_adaptive_stability_sample"), host.get("adaptive_recovery_mode"),
        host.get("adaptive_recovery_config"), host.get("dependency_refresh"), None,
        host.get("adaptive_process_stability_due"),
    )
    starter = host.get("start_workspace_event_consumption")
    if callable(starter):
        try:
            starter(database)
        except (ValueError, TypeError, KeyError, sqlite3.Error, RuntimeError, OSError):
            unavailable = True
    if unavailable:
        result["event_bus_error"] = "recovery_event_bus_unavailable"
    return result


def adaptive_runtime_record_escalation(db, ident, generation, operation, fingerprint, host, now=None):
    """Record a failed repair from the reservation identity after escalation.

    Returns the adaptive failure payload the caller may persist, or None when
    the reservation identity is missing. Lookup identity matches the canonical
    recovery identity used by later decisions.
    """
    stamp = time.time() if now is None else now
    host = host if isinstance(host, dict) else {}
    log = host.get("resolver_log")
    row = None
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservation_history'").fetchone():
        row = db.execute(
            "SELECT target FROM recovery_reservation_history WHERE incident=? AND generation=? AND dispatch=? ORDER BY observed DESC LIMIT 1",
            (ident, generation, operation),
        ).fetchone()
    target_key = row[0] if row and isinstance(row[0], str) else None
    if not target_key:
        if callable(log):
            log(db, ident, "failed_attempt_unbound", {"generation": generation, "reason": "reservation_identity_missing"})
        return None
    kind = target_key.split(":", 1)[0] if ":" in target_key else ""
    device = target_key.split(":", 1)[1] if ":" in target_key else target_key
    operation_name = None
    if kind == "docker" and device == "alloy":
        operation_name = "alloy_start"
    elif kind == "docker":
        operation_name = "docker_container_start"
    elif kind == "service":
        operation_name = "linux_service_start"
    event = db.execute("SELECT event FROM incidents WHERE id=?", (ident,)).fetchone()
    labels = {}
    try:
        labels = json.loads(event[0]).get("labels", {}) if event else {}
    except (ValueError, TypeError, AttributeError):
        labels = {}
    service_target = host.get("resolver_service_target")
    classifier = host.get("repair_runbook_classification")
    resolved = None
    if kind == "service" and callable(service_target):
        try:
            resolved = service_target(labels)
            if resolved and callable(classifier):
                operation_name = classifier(resolved.get("kind"), "restart" if resolved.get("restart") else "start")
        except (ValueError, TypeError, KeyError):
            operation_name = "linux_service_start"
    site = labels.get("site") or labels.get("location") or labels.get("locality") or "legacy"
    record_kind = kind
    service_name = device
    action_name = "start"
    if kind == "service" and isinstance(resolved, dict):
        record_kind = resolved.get("kind") or kind
        device = resolved.get("device") or device
        service_name = resolved.get("unit") or resolved.get("service") or device
        action_name = "restart" if resolved.get("restart") else "start"
    elif kind == "docker" and device == "alloy":
        record_kind = "alloy"
    identity_fn = host.get("adaptive_recovery_identity")
    if callable(identity_fn):
        identity = identity_fn(site, record_kind, device, service_name, action_name)
        enrollment = identity["enrollment_digest"]
        target_hash = identity["target_hash"]
        if operation_name in (None, "unclassified"):
            operation_name = identity["action_id"]
    else:
        enrollment = hashlib.sha256(json.dumps({"kind": record_kind, "device": device, "service": service_name}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        target_hash = hashlib.sha256(("%s:%s:%s" % (site, device, service_name)).encode()).hexdigest()
    if not operation_name or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", operation_name):
        return None
    writer = host.get("failed_attempt_record_on")
    if callable(writer):
        writer(db, fingerprint, operation_name, target_hash, enrollment, "escalated", stamp)
    elif callable(host.get("failed_attempt_record")):
        host["failed_attempt_record"](host.get("DB"), fingerprint, operation_name, target_hash, enrollment, "escalated", stamp)
    else:
        return None
    return {
        "incident": ident, "generation": generation, "site": site, "device": device, "service": service_name,
        "fingerprint": fingerprint, "enrollment_digest": enrollment, "outcome_state": "VERIFIED_FAILURE",
        "action_id": operation_name, "verification_result": "failed", "uncertainty": "observed",
    }


def adaptive_runtime_open_verified_episode(database, case, target, host, now=None):
    """Open unverified recovery memory after independent verification."""
    stamp = time.time() if now is None else now
    host = host if isinstance(host, dict) else {}
    opener = host.get("adaptive_recovery_open_episode")
    identity_fn = host.get("adaptive_identity_from_case")
    if not callable(opener) or not case or not case.get("operation"):
        return {"opened": False, "reason": "recovery_memory_unavailable", "authority": "none"}
    identity = identity_fn(case, target) if callable(identity_fn) else None
    if not identity:
        raise ValueError("recovery_identity_unavailable")
    opener(database, {
        "incident": case.get("id"), "generation": case.get("generation"), "fingerprint": case.get("fingerprint"),
        "dispatch_id": case.get("operation"), "selected_remediation": identity.get("action_id"),
        "execution_result": "executed", "verification_result": "independent",
        "diagnostic_evidence": [{"independent_health": True, "observed": stamp}],
        "recovery_seconds": None,
    }, identity, stamp)
    return {"opened": True, "authority": "none"}
