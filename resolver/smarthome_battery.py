"""F79: battery and maintenance intelligence for enrolled wireless Smart Home devices."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

DEVICE_KINDS = frozenset(("netatmo_valve", "philips_hue_sensor", "nuki", "fibaro_sensor", "other_wireless_sensor"))


def smarthome_battery_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 256:
        raise ValueError("Invalid battery enrollment")
    result, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"device", "kind", "room"}:
            raise ValueError("Invalid battery target")
        device, kind, room = entry["device"], entry["kind"], entry["room"]
        if kind not in DEVICE_KINDS:
            raise ValueError("Unsupported battery device kind")
        if any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", v) for v in (device, room)):
            raise ValueError("Invalid battery identity")
        if device in seen:
            raise ValueError("Duplicate battery device")
        seen.add(device)
        result.append(dict(entry))
    return result


def project_battery(observation, history_points):
    level = observation.get("battery_percent")
    available = observation.get("available")
    base = {
        "authority": "none",
        "automatic_repair": False,
        "available": available if isinstance(available, bool) else None,
        "battery_percent": level if type(level) in (int, float) and 0 <= level <= 100 else None,
        "low_battery": False,
        "estimated_days_remaining": None,
        "prediction_confidence": "none",
        "sparse_data": len(history_points) < 3,
    }
    if base["battery_percent"] is None:
        return {**base, "status": "unknown"}
    base["low_battery"] = base["battery_percent"] <= 20
    if base["sparse_data"]:
        return {**base, "status": "low" if base["low_battery"] else "observed", "note": "insufficient_history_for_prediction"}
    # Require monotonic-ish decline evidence; never invent life estimates from noise.
    samples = [(p["observed"], p["battery_percent"]) for p in history_points if type(p.get("battery_percent")) in (int, float)]
    if len(samples) < 3:
        return {**base, "status": "low" if base["low_battery"] else "observed", "sparse_data": True}
    samples.sort()
    span = samples[-1][0] - samples[0][0]
    drop = samples[0][1] - samples[-1][1]
    if span < 86400 or drop <= 0:
        return {**base, "status": "low" if base["low_battery"] else "observed", "prediction_confidence": "low"}
    rate = drop / (span / 86400)
    if rate <= 0.05:
        return {**base, "status": "low" if base["low_battery"] else "observed", "prediction_confidence": "low"}
    days = round(base["battery_percent"] / rate, 1)
    if days > 730:
        return {**base, "status": "observed", "prediction_confidence": "low"}
    return {
        **base,
        "status": "low" if base["low_battery"] else "observed",
        "estimated_days_remaining": days,
        "prediction_confidence": "medium" if len(samples) >= 5 else "low",
    }


def smarthome_battery_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    specs = smarthome_battery_enrollment(enrollment)
    if not isinstance(observations, list) or len(observations) > 512:
        raise ValueError("Invalid battery observations")
    index = {o.get("device"): o for o in observations if isinstance(o, dict)}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS smarthome_battery_latest ("
            "device TEXT PRIMARY KEY, kind TEXT, room TEXT, observed REAL, result TEXT)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS smarthome_battery_history ("
            "seq INTEGER PRIMARY KEY, device TEXT, observed REAL, battery_percent REAL, available INTEGER)"
        )
    active = set()
    for spec in specs:
        active.add(spec["device"])
        obs = index.get(spec["device"]) or {"device": spec["device"]}
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT observed FROM smarthome_battery_latest WHERE device=?", (spec["device"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            history = [
                {"observed": row[0], "battery_percent": row[1]}
                for row in db.execute(
                    "SELECT observed,battery_percent FROM smarthome_battery_history WHERE device=? ORDER BY observed DESC LIMIT 12",
                    (spec["device"],),
                ).fetchall()
            ]
            result = project_battery(obs, list(reversed(history)))
            result.update({"device": spec["device"], "kind": spec["kind"], "room": spec["room"]})
            level = result["battery_percent"]
            available = 1 if result["available"] is True else 0 if result["available"] is False else None
            if level is not None:
                db.execute(
                    "INSERT INTO smarthome_battery_history(device,observed,battery_percent,available) VALUES (?,?,?,?)",
                    (spec["device"], now, level, available),
                )
            db.execute(
                "INSERT OR REPLACE INTO smarthome_battery_latest VALUES (?,?,?,?,?)",
                (spec["device"], spec["kind"], spec["room"], now, json.dumps(result)),
            )
    with closing(sqlite3.connect(database)) as db, db:
        for (device,) in db.execute("SELECT device FROM smarthome_battery_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM smarthome_battery_latest WHERE device=? AND observed<=?", (device, now))


def smarthome_battery_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='smarthome_battery_latest'").fetchone():
            return {"devices": [], "reminders": [], "authority": "none"}
        rows = db.execute(
            "SELECT device,kind,room,observed,result FROM smarthome_battery_latest ORDER BY room,device LIMIT 256"
        ).fetchall()
    devices, reminders = [], []
    for device, kind, room, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 7 * 86400:
            value["status"] = "stale"
        value["authority"] = "none"
        devices.append({"device": device, "kind": kind, "room": room, "observed": stamp, **value})
        if value.get("low_battery") or value.get("available") is False:
            reminders.append({"device": device, "room": room, "kind": kind, "reason": "low_battery" if value.get("low_battery") else "unavailable"})
    return {"devices": devices, "reminders": reminders, "authority": "none", "automatic_repair": False}


def smarthome_battery_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_SMARTHOME_BATTERY_ENABLED") == "1":
                smarthome_battery_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_SMARTHOME_BATTERY_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_SMARTHOME_BATTERY_TEST_INJECT", "INFRAOPS_SMARTHOME_BATTERY_OBSERVATIONS", "[]"),
                )
        except Exception as exc:
            log_worker_failure('smart_home_battery', exc)
        time.sleep(300)
