"""F149: CRS328 PoE recovery for enrolled powered endpoints — never power-cycle unknowns."""
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def mikrotik_poe_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid PoE enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"switch", "port", "endpoint", "max_attempts", "cooldown_seconds"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"redundant_group"}:
            raise ValueError("Invalid PoE target")
        switch, port, endpoint = entry["switch"], entry["port"], entry["endpoint"]
        if any(not isinstance(v, str) or not _ID.fullmatch(v) for v in (switch, port, endpoint)):
            raise ValueError("Invalid PoE identity")
        key = (switch, port)
        if key in seen:
            raise ValueError("Duplicate switch/port")
        if type(entry["max_attempts"]) is not int or not 1 <= entry["max_attempts"] <= 3:
            raise ValueError("Invalid max_attempts")
        if type(entry["cooldown_seconds"]) is not int or not 60 <= entry["cooldown_seconds"] <= 3600:
            raise ValueError("Invalid cooldown_seconds")
        group = entry.get("redundant_group")
        if group is not None and (not isinstance(group, str) or not _ID.fullmatch(group)):
            raise ValueError("Invalid redundant_group")
        seen.add(key)
        result.append({
            "switch": switch,
            "port": port,
            "endpoint": endpoint,
            "max_attempts": entry["max_attempts"],
            "cooldown_seconds": entry["cooldown_seconds"],
            "redundant_group": group,
        })
    return result


def evaluate_poe_recovery(spec, observation, attempt_history=None, active_group_recoveries=None):
    obs = observation if isinstance(observation, dict) else {}
    history = attempt_history if isinstance(attempt_history, list) else []
    active = set(active_group_recoveries or [])
    detections = []
    if obs.get("endpoint_unreachable") is True:
        detections.append("poe_device_unreachable")
    if obs.get("overload") is True:
        detections.append("poe_overload")
    if obs.get("power_delivery_failed") is True:
        detections.append("power_delivery_failure")
    if type(obs.get("power_watts")) in (int, float) and type(obs.get("expected_watts")) in (int, float):
        if abs(obs["power_watts"] - obs["expected_watts"]) > max(1.0, 0.5 * obs["expected_watts"]):
            detections.append("unexpected_power_consumption")
    if obs.get("ap_power_issue") is True:
        detections.append("access_point_power_issue")

    mapped = obs.get("endpoint_mapped") is True and obs.get("endpoint") == spec["endpoint"]
    verified_app = obs.get("independent_app_ok")
    attempts = sum(1 for h in history if isinstance(h, dict) and h.get("switch") == spec["switch"] and h.get("port") == spec["port"])
    last = max((h.get("at") for h in history if isinstance(h, dict) and h.get("switch") == spec["switch"] and h.get("port") == spec["port"] and type(h.get("at")) in (int, float)), default=None)
    cooldown_ok = last is None or (type(obs.get("now")) in (int, float) and obs["now"] - last >= spec["cooldown_seconds"])
    group_conflict = spec["redundant_group"] is not None and spec["redundant_group"] in active

    allowed = bool(
        detections
        and mapped
        and verified_app is False  # app currently down; will re-verify after
        and attempts < spec["max_attempts"]
        and cooldown_ok
        and not group_conflict
        and obs.get("unknown_device") is not True
    )
    return {
        "switch": spec["switch"],
        "port": spec["port"],
        "endpoint": spec["endpoint"],
        "detections": detections,
        "endpoint_mapping_verified": mapped,
        "attempts": attempts,
        "cooldown_ok": cooldown_ok,
        "redundant_group_protected": not group_conflict,
        "automatic_recover": allowed,
        "power_cycle_unknown": False,
        "authority": "none",
        "automatic_write": False,
    }


def mikrotik_poe_collect(database, enrollment, observations, attempt_history=None, active_group_recoveries=None, now=None):
    now = time.time() if now is None else now
    specs = mikrotik_poe_enrollment(enrollment)
    if not isinstance(observations, list) or len(observations) > 64:
        raise ValueError("Invalid PoE observations")
    index = {(o.get("switch"), o.get("port")): o for o in observations if isinstance(o, dict)}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS mikrotik_poe_latest (key TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        for spec in specs:
            key = spec["switch"] + ":" + spec["port"]
            prior = db.execute("SELECT observed FROM mikrotik_poe_latest WHERE key=?", (key,)).fetchone()
            if prior and prior[0] >= now:
                continue
            obs = dict(index.get((spec["switch"], spec["port"]), {}))
            obs.setdefault("now", now)
            result = evaluate_poe_recovery(spec, obs, attempt_history, active_group_recoveries)
            db.execute("INSERT OR REPLACE INTO mikrotik_poe_latest VALUES (?,?,?)", (key, now, json.dumps(result)))


def mikrotik_poe_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mikrotik_poe_latest'").fetchone():
            return {"ports": [], "authority": "none", "power_cycle_unknown": False}
        rows = db.execute("SELECT key,observed,result FROM mikrotik_poe_latest ORDER BY key LIMIT 64").fetchall()
    ports = []
    for key, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1800:
            value["status"] = "stale"
        value["authority"] = "none"
        value["power_cycle_unknown"] = False
        ports.append({"key": key, "observed": stamp, **value})
    return {"ports": ports, "authority": "none", "power_cycle_unknown": False}


def mikrotik_poe_recovery_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_MIKROTIK_POE_ENABLED") == "1":
                mikrotik_poe_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_MIKROTIK_POE_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_MIKROTIK_POE_OBSERVATIONS", "[]")),
                    json.loads(os.environ.get("INFRAOPS_MIKROTIK_POE_ATTEMPTS", "[]")),
                    json.loads(os.environ.get("INFRAOPS_MIKROTIK_POE_ACTIVE_GROUPS", "[]")),
                )
        except Exception as exc:
            print("MikroTik PoE:", type(exc).__name__, flush=True)
        time.sleep(120)
