"""F145: classify incident evidence confidence/freshness — AI score never replaces physical evidence."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
EVIDENCE_CLASSES = frozenset((
    "independently_verified",
    "direct_device_observation",
    "correlated",
    "inferred",
    "contradictory",
    "stale",
    "unknown",
))


def incident_evidence_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid evidence enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"action", "minimum_classes"}
        if not isinstance(entry, dict) or set(entry) != required:
            raise ValueError("Invalid evidence policy")
        action, mins = entry["action"], entry["minimum_classes"]
        if not isinstance(action, str) or not _ID.fullmatch(action) or action in seen:
            raise ValueError("Invalid action")
        if not isinstance(mins, list) or not mins or len(mins) > 8 or any(c not in EVIDENCE_CLASSES for c in mins):
            raise ValueError("Invalid minimum_classes")
        # Recovery actions must require physical/direct classes — AI alone insufficient.
        if action.startswith("recover_") and "independently_verified" not in mins and "direct_device_observation" not in mins:
            raise ValueError("Recovery actions require physical evidence class")
        seen.add(action)
        result.append({"action": action, "minimum_classes": list(mins)})
    return result


def classify_observation(observation, now=None):
    now = time.time() if now is None else now
    # BUG-228: missing/non-finite timestamps cannot become independent evidence.
    if not isinstance(observation, dict):
        return {"class": "unknown", "freshness": None, "ai_confidence_accepted_as_physical": False, "valid": False}
    stamp = observation.get("observed")
    import math
    if type(stamp) not in (int, float) or not math.isfinite(stamp):
        return {"class": "unknown", "freshness": None, "ai_confidence_accepted_as_physical": False, "valid": False, "reason": "missing_timestamp"}
    if stamp > now + 5:
        return {"class": "stale", "freshness": stamp, "ai_confidence_accepted_as_physical": False, "valid": False, "reason": "future_timestamp"}
    fresh = -5 <= now - stamp <= 300
    if observation.get("contradicts") is True:
        klass = "contradictory"
    elif not fresh:
        klass = "stale"
    elif observation.get("independently_verified") is True:
        klass = "independently_verified"
    elif observation.get("direct_device") is True:
        klass = "direct_device_observation"
    elif observation.get("correlated") is True:
        klass = "correlated"
    elif observation.get("inferred") is True:
        klass = "inferred"
    else:
        klass = "unknown"
    return {
        "class": klass,
        "freshness": stamp,
        "ai_score": observation.get("ai_score") if type(observation.get("ai_score")) in (int, float) else None,
        "ai_confidence_accepted_as_physical": False,
        "valid": True,
        "target": observation.get("target") if isinstance(observation.get("target"), str) else None,
    }


def evaluate_evidence_gate(enrollment, action, observations, now=None, *, required_target=None):
    policies = {e["action"]: e for e in incident_evidence_enrollment(enrollment)}
    if action not in policies:
        raise ValueError("Unenrolled action")
    if not isinstance(observations, list) or len(observations) > 64:
        raise ValueError("Invalid observations")
    # Reject non-dict observations instead of crashing on attribute access.
    for o in observations:
        if not isinstance(o, dict):
            raise ValueError("Invalid observation")
    classified = [classify_observation(o, now) for o in observations]
    present = {c["class"] for c in classified}
    required = set(policies[action]["minimum_classes"])
    if any(c.get("valid") is not True for c in classified):
        return {
            "action": action,
            "required": sorted(required),
            "present": sorted(present),
            "observations": classified,
            "allowed": False,
            "ai_confidence_accepted_as_physical": False,
            "reason": "invalid_or_missing_timestamp",
            "authority": "none",
        }
    if "contradictory" in present:
        return {
            "action": action,
            "required": sorted(required),
            "present": sorted(present),
            "observations": classified,
            "allowed": False,
            "ai_confidence_accepted_as_physical": False,
            "reason": "unresolved_contradiction",
            "authority": "none",
        }
    if required_target is not None:
        if not isinstance(required_target, str) or not _ID.fullmatch(required_target):
            raise ValueError("Invalid required_target")
        if any(c.get("target") != required_target for c in classified):
            return {
                "action": action,
                "required": sorted(required),
                "present": sorted(present),
                "observations": classified,
                "allowed": False,
                "ai_confidence_accepted_as_physical": False,
                "reason": "target_mismatch",
                "authority": "none",
            }
    # High AI confidence cannot substitute for physical evidence.
    ai_only = all(
        (o.get("ai_score") is not None) and o.get("independently_verified") is not True and o.get("direct_device") is not True
        for o in observations
    ) if observations else True
    satisfied = required.issubset(present) and not ai_only
    if "independently_verified" in required or "direct_device_observation" in required:
        physical = any(c["class"] in ("independently_verified", "direct_device_observation") for c in classified)
        satisfied = satisfied and physical
    return {
        "action": action,
        "required": sorted(required),
        "present": sorted(present),
        "observations": classified,
        "allowed": satisfied,
        "ai_confidence_accepted_as_physical": False,
        "reason": None if satisfied else ("ai_only" if ai_only else "insufficient_evidence"),
        "authority": "none",
    }


def incident_evidence_collect(database, enrollment, action, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    result = evaluate_evidence_gate(enrollment, action, observations, now)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS incident_evidence_latest (action TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM incident_evidence_latest WHERE action=?", (action,)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"authority": "none", "ai_confidence_accepted_as_physical": False, "status": "unavailable"}
        db.execute(
            "INSERT OR REPLACE INTO incident_evidence_latest VALUES (?,?,?)",
            (action, now, json.dumps(result)),
        )
    return result


def incident_evidence_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='incident_evidence_latest'").fetchone():
            return {"actions": [], "authority": "none", "ai_confidence_accepted_as_physical": False}
        rows = db.execute("SELECT action,observed,result FROM incident_evidence_latest ORDER BY action LIMIT 64").fetchall()
    actions = []
    for action, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 300 or any(
            type(o.get("freshness")) not in (int, float) or not -5 <= now - o["freshness"] <= 300
            for o in value.get("observations", [])
        ):
            value["status"] = "stale"
            value["allowed"] = False
            value["reason"] = "expired_evidence"
        value["authority"] = "none"
        value["ai_confidence_accepted_as_physical"] = False
        actions.append({"action": action, "observed": stamp, **value})
    return {"actions": actions, "authority": "none", "ai_confidence_accepted_as_physical": False}


def incident_evidence_confidence_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_INCIDENT_EVIDENCE_ENABLED") == "1":
                action = os.environ.get("INFRAOPS_INCIDENT_EVIDENCE_ACTION", "")
                if action:
                    incident_evidence_collect(
                        DB,
                        json.loads(os.environ.get("INFRAOPS_INCIDENT_EVIDENCE_ENROLLMENT", "[]")),
                        action,
                        live_payload_or_skip("INFRAOPS_INCIDENT_EVIDENCE_TEST_INJECT", "INFRAOPS_INCIDENT_EVIDENCE_OBSERVATIONS", "[]"),
                    )
        except Exception as exc:
            log_worker_failure('incident_evidence_confidence', exc)
        time.sleep(60)
