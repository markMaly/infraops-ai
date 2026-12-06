"""F141: continuous proactive inspection of enrolled infrastructure — not alert-driven only."""
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
CHECK_KINDS = frozenset((
    "device_availability",
    "service_availability",
    "network_link",
    "dns_resolution",
    "wan_connectivity",
    "wireless_availability",
    "storage",
    "certificate",
    "resource_utilization",
    "management_connectivity",
    "integration_health",
    "configuration_drift",
))
CRITICALITY = frozenset(("critical", "high", "normal", "low"))


def continuous_inspection_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 128:
        raise ValueError("Invalid continuous inspection enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"target", "checks", "criticality", "interval_seconds"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"max_poll_per_hour"}:
            raise ValueError("Invalid inspection target")
        target, checks, crit, interval = entry["target"], entry["checks"], entry["criticality"], entry["interval_seconds"]
        if not isinstance(target, str) or not _ID.fullmatch(target) or target in seen:
            raise ValueError("Invalid target")
        if not isinstance(checks, list) or not checks or len(checks) > 16 or any(c not in CHECK_KINDS for c in checks) or len(set(checks)) != len(checks):
            raise ValueError("Invalid checks")
        if crit not in CRITICALITY:
            raise ValueError("Invalid criticality")
        if type(interval) is not int or not 30 <= interval <= 86400:
            raise ValueError("Invalid interval_seconds")
        # Avoid excessive polling of constrained devices.
        max_poll = entry.get("max_poll_per_hour", max(1, 3600 // interval))
        if type(max_poll) is not int or not 1 <= max_poll <= 120:
            raise ValueError("Invalid max_poll_per_hour")
        if 3600 // interval > max_poll:
            raise ValueError("Interval would exceed max_poll_per_hour")
        seen.add(target)
        result.append({
            "target": target,
            "checks": list(checks),
            "criticality": crit,
            "interval_seconds": interval,
            "max_poll_per_hour": max_poll,
        })
    return result


def evaluate_inspection(spec, observation, now=None, last_polled=None):
    now = time.time() if now is None else now
    obs = observation if isinstance(observation, dict) else {}
    if last_polled is not None and type(last_polled) in (int, float) and now - last_polled < spec["interval_seconds"]:
        return {
            "target": spec["target"],
            "skipped": True,
            "reason": "interval_not_elapsed",
            "incident_created": False,
            "authority": "none",
        }
    findings = []
    for check in spec["checks"]:
        sample = obs.get(check)
        if not isinstance(sample, dict):
            findings.append({"check": check, "status": "unknown", "evidence": False})
            continue
        status = sample.get("status")
        evidence = sample.get("evidence") is True
        findings.append({
            "check": check,
            "status": status if isinstance(status, str) else "unknown",
            "evidence": evidence,
            "freshness": sample.get("observed") if type(sample.get("observed")) in (int, float) else None,
        })
    # Create incidents only when sufficient evidence exists.
    actionable = [f for f in findings if f["evidence"] and f["status"] in ("unhealthy", "down", "degraded", "drift", "unavailable")]
    return {
        "target": spec["target"],
        "criticality": spec["criticality"],
        "skipped": False,
        "findings": findings,
        "incident_created": bool(actionable),
        "incidents": [
            {"target": spec["target"], "check": f["check"], "status": f["status"], "evidence_backed": True}
            for f in actionable
        ],
        "fabricated": False,
        "grafana_required": False,
        "authority": "none",
    }


def continuous_inspection_collect(database, enrollment, observations, last_polled=None, now=None):
    now = time.time() if now is None else now
    specs = continuous_inspection_enrollment(enrollment)
    if not isinstance(observations, dict):
        raise ValueError("Invalid observations")
    last_polled = last_polled if isinstance(last_polled, dict) else {}
    results = []
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS continuous_inspection_latest (target TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        active = set()
        for spec in specs:
            active.add(spec["target"])
            prior = db.execute("SELECT observed FROM continuous_inspection_latest WHERE target=?", (spec["target"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            result = evaluate_inspection(spec, observations.get(spec["target"]), now, last_polled.get(spec["target"]))
            results.append(result)
            db.execute(
                "INSERT OR REPLACE INTO continuous_inspection_latest VALUES (?,?,?)",
                (spec["target"], now, json.dumps(result)),
            )
        for (target,) in db.execute("SELECT target FROM continuous_inspection_latest").fetchall():
            if target not in active:
                db.execute("DELETE FROM continuous_inspection_latest WHERE target=? AND observed<=?", (target, now))
    return results


def continuous_inspection_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='continuous_inspection_latest'").fetchone():
            return {"targets": [], "authority": "none", "fabricated": False, "grafana_required": False}
        rows = db.execute("SELECT target,observed,result FROM continuous_inspection_latest ORDER BY target LIMIT 128").fetchall()
    targets = []
    for target, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 3600:
            value["status"] = "stale"
        value["authority"] = "none"
        value["fabricated"] = False
        targets.append({"target": target, "observed": stamp, **value})
    return {"targets": targets, "authority": "none", "fabricated": False, "grafana_required": False}


def continuous_inspection_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_CONTINUOUS_INSPECTION_ENABLED") == "1":
                continuous_inspection_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_CONTINUOUS_INSPECTION_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_CONTINUOUS_INSPECTION_OBSERVATIONS", "{}")),
                    json.loads(os.environ.get("INFRAOPS_CONTINUOUS_INSPECTION_LAST_POLLED", "{}")),
                )
        except Exception as exc:
            print("Continuous inspection:", type(exc).__name__, flush=True)
        time.sleep(60)
