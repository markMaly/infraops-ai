"""F146: classify whether an incident is autonomously recoverable — extends autonomy_control."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

from .autonomy_control import autonomy_gate, autonomy_level_enrollment
from .worker_inputs import live_payload_or_skip, env_json, substantive_payload

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
ELIGIBILITY = frozenset((
    "automatically_recoverable",
    "more_diagnostics_required",
    "operator_approval_required",
    "unsupported_recovery",
    "physical_intervention_required",
))


def recovery_eligibility_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid recovery eligibility enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"resource_id", "capability", "domain"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"physical_acceptance", "redundant", "site_id"}:
            raise ValueError("Invalid eligibility target")
        rid, cap, domain = entry["resource_id"], entry["capability"], entry["domain"]
        if any(not isinstance(v, str) or not _ID.fullmatch(v) for v in (rid, cap, domain)):
            raise ValueError("Invalid eligibility identity")
        site = entry.get("site_id", "legacy")
        if site not in ("legacy", "bernolakovo", "malachov", "shared"):
            raise ValueError("Invalid site_id")
        if (site, rid) in seen:
            raise ValueError("Duplicate resource_id")
        physical = entry.get("physical_acceptance", False)
        redundant = entry.get("redundant", False)
        if physical is not True and physical is not False:
            raise ValueError("Invalid physical_acceptance")
        if redundant is not True and redundant is not False:
            raise ValueError("Invalid redundant")
        seen.add((site, rid))
        result.append({
            "resource_id": rid,
            "site_id": site,
            "capability": cap,
            "domain": domain,
            "physical_acceptance": physical,
            "redundant": redundant,
        })
    return result


def classify_recovery_eligibility(enrollment, incident, policy, autonomy_levels=None):
    specs = {(e["site_id"], e["resource_id"]): e for e in recovery_eligibility_enrollment(enrollment)}
    if not isinstance(incident, dict) or "resource_id" not in incident:
        raise ValueError("Invalid incident")
    if not isinstance(policy, dict):
        raise ValueError("Invalid policy")
    rid = incident["resource_id"]
    if not isinstance(rid, str) or not _ID.fullmatch(rid):
        raise ValueError("Invalid resource_id")
    site = incident.get("site_id", "legacy")
    if site not in ("legacy", "bernolakovo", "malachov", "shared"):
        raise ValueError("Invalid site_id")
    spec = specs.get((site, rid))
    # BUG-210: missing/null/string emergency_stop must fail closed — only explicit False is clear.
    stop_raw = policy.get("emergency_stop") if isinstance(policy, dict) else None
    emergency_stop_clear = stop_raw is False
    emergency_stop_blocks = not emergency_stop_clear
    fencing_ok = policy.get("fencing_ok") is True
    verification = policy.get("independent_verification") is True
    maintenance = policy.get("maintenance_restricted") is not False
    existing_recovery = policy.get("recovery_in_progress") is not False
    levels = autonomy_level_enrollment(autonomy_levels or {})

    if spec is None:
        klass = "unsupported_recovery"
        reason = "unregistered_capability"
    else:
        # BUG-211: physical acceptance comes from immutable enrollment contract, not incident AI fields.
        requires_acceptance = spec["physical_acceptance"] is not True
        if emergency_stop_blocks:
            klass = "operator_approval_required"
            reason = "emergency_stop" if stop_raw is True else "emergency_stop_unknown"
        elif not fencing_ok:
            klass = "operator_approval_required"
            reason = "fencing_unavailable"
        elif not verification:
            klass = "more_diagnostics_required"
            reason = "verification_unavailable"
        elif existing_recovery:
            klass = "more_diagnostics_required"
            reason = "recovery_in_progress"
        elif maintenance:
            klass = "operator_approval_required"
            reason = "maintenance_restricted"
        elif incident.get("physical_damage") is True:
            klass = "physical_intervention_required"
            reason = "physical_damage"
        elif requires_acceptance:
            klass = "operator_approval_required"
            reason = "physical_acceptance_pending"
        else:
            gate = autonomy_gate(
                spec["domain"],
                levels,
                "execute_low_risk",
                emergency_stop=False,
                fencing_ok=True,
                verification_possible=True,
            )
            if gate["allowed"] and incident.get("evidence_sufficient") is True:
                klass = "automatically_recoverable"
                reason = None
            elif incident.get("evidence_sufficient") is not True:
                klass = "more_diagnostics_required"
                reason = "insufficient_evidence"
            else:
                klass = "operator_approval_required"
                reason = "autonomy_level_insufficient"

    return {
        "resource_id": rid,
        "site_id": site,
        "classification": klass,
        "reason": reason,
        "capability": spec["capability"] if spec else None,
        "redundant": spec["redundant"] if spec else False,
        "physical_acceptance": spec["physical_acceptance"] if spec else False,
        "emergency_stop_blocks": emergency_stop_blocks,
        "authority": "none",
    }


def recovery_eligibility_collect(database, enrollment, incident, policy, autonomy_levels=None, now=None):
    if not substantive_payload(incident) or policy is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    result = classify_recovery_eligibility(enrollment, incident, policy, autonomy_levels)
    incident_id = incident.get("incident_id") or incident.get("id") or "legacy"
    generation = incident.get("generation", 1)
    if not isinstance(incident_id, str) or not _ID.fullmatch(incident_id) or type(generation) is not int or generation < 1:
        raise ValueError("Invalid incident context")
    result.update(incident_id=incident_id, generation=generation)
    key = (result["site_id"], result["resource_id"], incident_id, generation)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS recovery_eligibility_scoped (
            site_id TEXT NOT NULL, resource_id TEXT NOT NULL, incident_id TEXT NOT NULL,
            generation INTEGER NOT NULL, observed REAL, result TEXT,
            PRIMARY KEY(site_id, resource_id, incident_id, generation))""")
        prior = db.execute(
            "SELECT observed,result FROM recovery_eligibility_scoped WHERE site_id=? AND resource_id=? AND incident_id=? AND generation=?", key
        ).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"authority": "none", "status": "unavailable"}
        db.execute(
            "INSERT OR REPLACE INTO recovery_eligibility_scoped VALUES (?,?,?,?,?,?)",
            (*key, now, json.dumps(result)),
        )
    return result


def recovery_eligibility_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_eligibility_scoped'").fetchone():
            return {"resources": [], "authority": "none"}
        rows = db.execute(
            "SELECT resource_id,observed,result FROM recovery_eligibility_scoped ORDER BY observed DESC LIMIT 64"
        ).fetchall()
    resources = []
    for rid, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 3600:
            value["status"] = "stale"
            value["classification"] = "more_diagnostics_required"
            value["reason"] = "expired_evidence"
        value["authority"] = "none"
        resources.append({"resource_id": rid, "observed": stamp, **value})
    return {"resources": resources, "authority": "none"}


def recovery_eligibility_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_RECOVERY_ELIGIBILITY_ENABLED") == "1":
                incident = live_payload_or_skip("INFRAOPS_RECOVERY_ELIGIBILITY_TEST_INJECT", "INFRAOPS_RECOVERY_ELIGIBILITY_INCIDENT", "{}")
                policy = live_payload_or_skip("INFRAOPS_RECOVERY_ELIGIBILITY_TEST_INJECT", "INFRAOPS_RECOVERY_ELIGIBILITY_POLICY", "{}")
                if substantive_payload(incident) and policy is not None:
                    recovery_eligibility_collect(
                        DB,
                        json.loads(os.environ.get("INFRAOPS_RECOVERY_ELIGIBILITY_ENROLLMENT", "[]")),
                        incident,
                        policy,
                        json.loads(os.environ.get("INFRAOPS_RECOVERY_ELIGIBILITY_AUTONOMY", "{}")),
                    )
        except Exception as exc:
            log_worker_failure('recovery_eligibility', exc)
        time.sleep(60)
