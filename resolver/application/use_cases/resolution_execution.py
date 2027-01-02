"""Resolution request coordination on the existing incident lifecycle."""
import hashlib
import json
import time

from resolver.application.use_cases.recovery_evidence import recovery_evidence_record, recovery_evidence_stability_requirements
from resolver.application.use_cases.workspace_events import workspace_publish_event
from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite


def resolution_config_digest(config):
    raw = json.dumps(config or {}, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def resolution_binding_digest(database):
    """Bind an in-flight recovery plan to current credential versions and integration destinations."""
    try:
        from resolver.application.ports.integration_management import integration_port_store
        store = integration_port_store(database)
    except Exception:
        return None
    profiles = sorted(
        (str(item.get("id")), int(item.get("version") or 0), str(item.get("state") or ""), str(item.get("secret_ref") or ""))
        for item in store.list_profiles()
    )
    integrations = sorted(
        (
            str(item.get("id")),
            int(item.get("config_version") or 1),
            str(item.get("credential_profile") or ""),
            str(item.get("endpoint") or ""),
        )
        for item in store.list_integrations()
    )
    raw = json.dumps({"profiles": profiles, "integrations": integrations}, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()


def resolution_request_begin(database, incident, request_id, *, config=None, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    try:
        from resolver.application.ports.integration_management import integration_port_store
        store = integration_port_store(database)
    except RuntimeError as exc:
        if "unbound" not in str(exc):
            raise
        store = None
    if store is not None:
        from resolver.application.use_cases.credential_manager import credential_manager_resolve_secret
        try:
            for item in store.list_integrations():
                if item.get("recovery_enabled") is not True or not item.get("credential_profile"):
                    continue
                credential_manager_resolve_secret(database, item["credential_profile"], purpose="recovery")
        except (KeyError, RuntimeError, PermissionError):
            return {"accepted": False, "reason": "credential_evidence_unavailable", "execution_authorized": False, "authority": "none"}
    digest = resolution_config_digest(config)
    binding = resolution_binding_digest(database) or digest
    with workspace_sqlite(database) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT request_id, state, config_digest FROM resolution_requests WHERE incident=?", (incident,)).fetchone()
        if row and row["state"] in ("running", "verifying"):
            if row["request_id"] == request_id:
                return {"accepted": True, "duplicate": True, "state": row["state"], "authority": "none"}
            return {"accepted": False, "reason": "concurrent_resolution", "holder": row["request_id"], "authority": "none"}
        db.execute(
            "INSERT INTO resolution_requests(incident,request_id,state,plan_digest,config_digest,updated) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(incident) DO UPDATE SET request_id=excluded.request_id,state=excluded.state,plan_digest=excluded.plan_digest,config_digest=excluded.config_digest,updated=excluded.updated",
            (incident, request_id, "running", binding, digest, stamp),
        )
    workspace_publish_event(database, "resolution.executed", incident, {"request_id": request_id, "phase": "started"}, now=stamp)
    return {"accepted": True, "duplicate": False, "state": "running", "execution_authorized": False, "authority": "none"}


def resolution_request_verify(database, incident, request_id, *, healthy, elapsed_seconds, now=None, config=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    req = recovery_evidence_stability_requirements()
    outcome = None
    with workspace_sqlite(database) as db, db:
        row = db.execute("SELECT request_id, state, plan_digest, config_digest FROM resolution_requests WHERE incident=?", (incident,)).fetchone()
        binding = resolution_binding_digest(database)
        if not row or row["request_id"] != request_id:
            outcome = {"ok": False, "reason": "unknown_request", "authority": "none"}
        elif binding and row["plan_digest"] and binding != row["plan_digest"] and row["plan_digest"] != row["config_digest"]:
            db.execute("UPDATE resolution_requests SET state=?, updated=? WHERE incident=?", ("invalidated", stamp, incident))
            outcome = {"ok": False, "reason": "credential_changed", "plan_valid": False, "authority": "none"}
        elif config is not None and resolution_config_digest(config) != row["config_digest"]:
            db.execute("UPDATE resolution_requests SET state=?, updated=? WHERE incident=?", ("invalidated", stamp, incident))
            outcome = {"ok": False, "reason": "configuration_changed", "plan_valid": False, "authority": "none"}
        elif not healthy:
            db.execute("UPDATE resolution_requests SET state=?, updated=? WHERE incident=?", ("failed", stamp, incident))
            outcome = {"ok": False, "reason": "infrastructure_unhealthy", "closed": False, "authority": "none"}
        elif elapsed_seconds < req["checkpoint_m5"]:
            db.execute("UPDATE resolution_requests SET state=?, updated=? WHERE incident=?", ("verifying", stamp, incident))
            outcome = {"ok": False, "reason": "stability_pending", "checkpoint": "m5", "required": req["checkpoint_m5"], "authority": "none"}
        elif elapsed_seconds < req["checkpoint_m30"]:
            db.execute("UPDATE resolution_requests SET state=?, updated=? WHERE incident=?", ("verifying", stamp, incident))
            outcome = {"ok": False, "reason": "stability_pending", "checkpoint": "m30", "required": req["checkpoint_m30"], "m5_reached": True, "authority": "none"}
        else:
            db.execute("UPDATE resolution_requests SET state=?, updated=? WHERE incident=?", ("verified", stamp, incident))
            outcome = {"ok": True, "stable": True, "closed": False, "reason": "verified_pending_incident_lifecycle", "authority": "none"}
    if outcome["reason"] in ("configuration_changed", "credential_changed"):
        workspace_publish_event(database, "resolution.failed", incident, {"reason": outcome["reason"]}, now=stamp)
        return outcome
    if outcome["reason"] == "infrastructure_unhealthy":
        workspace_publish_event(database, "resolution.failed", incident, {"reason": "still_unhealthy"}, now=stamp)
        recovery_evidence_record(database, {
            "incident": incident, "fingerprint": incident, "selected_action": "recovery",
            "execution_result": "returned_success", "verification_result": "VERIFIED_FAILURE",
        }, now=stamp)
        return outcome
    if outcome.get("m5_reached"):
        workspace_publish_event(database, "resolution.verified", incident, {"checkpoint": "m5", "stable": False}, now=stamp)
        return outcome
    if not outcome.get("ok"):
        return outcome
    workspace_publish_event(database, "resolution.verified", incident, {"checkpoint": "m30", "stable": True}, now=stamp)
    recovery_evidence_record(database, {
        "incident": incident, "fingerprint": incident, "selected_action": "recovery",
        "execution_result": "executed", "verification_result": "VERIFIED_SUCCESS",
        "stability": {"m5": True, "m30": True},
    }, now=stamp)
    return {"ok": True, "stable": True, "closed": False, "reason": "verified_pending_incident_lifecycle", "authority": "none"}


def resolution_request_reload(database, incident):
    workspace_ensure_schema(database)
    with workspace_sqlite(database) as db:
        row = db.execute("SELECT incident, request_id, state, config_digest, updated FROM resolution_requests WHERE incident=?", (incident,)).fetchone()
    if not row:
        return {"found": False}
    return {"found": True, **dict(row), "survives_restart": True}
