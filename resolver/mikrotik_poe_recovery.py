"""F149: CRS328 PoE recovery for enrolled powered endpoints — never power-cycle unknowns."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import math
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
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"redundant_group", "physical_acceptance"}:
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
        physical = entry.get("physical_acceptance", False)
        if physical is not True and physical is not False:
            raise ValueError("Invalid physical_acceptance")
        seen.add(key)
        result.append({
            "switch": switch,
            "port": port,
            "endpoint": endpoint,
            "max_attempts": entry["max_attempts"],
            "cooldown_seconds": entry["cooldown_seconds"],
            "redundant_group": group,
            "physical_acceptance": physical,
        })
    return result


def evaluate_poe_recovery(spec, observation, attempt_history=None, active_group_recoveries=None, acceptance_path=None):
    from .mikrotik_physical_acceptance import poe_write_accepted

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

    stamp = obs.get("observed")
    current = obs.get("now")
    fresh = (type(stamp) in (int, float) and math.isfinite(stamp)
             and type(current) in (int, float) and math.isfinite(current)
             and -5 <= current - stamp <= 300)
    allowed = bool(
        detections
        and fresh
        and mapped
        and verified_app is False  # app currently down; will re-verify after
        and attempts < spec["max_attempts"]
        and cooldown_ok
        and not group_conflict
        and obs.get("unknown_device") is not True
    )
    # Arm only with enrollment physical_acceptance + short-lived write attestation.
    accepted = (
        allowed
        and fresh
        and spec.get("physical_acceptance") is True
        and poe_write_accepted(
            spec["switch"],
            spec["port"],
            spec["endpoint"],
            path=acceptance_path,
            now=obs.get("now") if type(obs.get("now")) in (int, float) else None,
        )
    )
    return {
        "switch": spec["switch"],
        "port": spec["port"],
        "endpoint": spec["endpoint"],
        "detections": detections,
        "evidence_fresh": fresh,
        "source_observed":stamp if fresh else None,
        "endpoint_mapping_verified": mapped,
        "attempts": attempts,
        "cooldown_ok": cooldown_ok,
        "redundant_group_protected": not group_conflict,
        "recovery_candidate": allowed,
        "automatic_recover": accepted,
        "power_cycle_unknown": False,
        "authority": "none",
        "automatic_write": accepted,
        "physical_acceptance": spec.get("physical_acceptance") is True,
    }


def mikrotik_poe_collect(database, enrollment, observations, attempt_history=None, active_group_recoveries=None, now=None):
    """BUG-213: durable attempt/cooldown ledger and atomic redundancy-group claim."""
    now = time.time() if now is None else now
    specs = mikrotik_poe_enrollment(enrollment)
    # NEW-009: expire cooldown claims even when live observations are unavailable.
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS mikrotik_poe_latest (key TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute(
            """CREATE TABLE IF NOT EXISTS mikrotik_poe_attempts (
                switch TEXT NOT NULL, port TEXT NOT NULL, endpoint TEXT NOT NULL,
                at REAL NOT NULL, group_name TEXT, PRIMARY KEY(switch, port, at))"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS mikrotik_poe_group_claims (
                group_name TEXT PRIMARY KEY, switch TEXT NOT NULL, port TEXT NOT NULL, claimed REAL NOT NULL)"""
        )
        db.execute("BEGIN IMMEDIATE")
        cooldown_by_port = {(s["switch"], s["port"]): s["cooldown_seconds"] for s in specs}
        index = {}
        if observations is not None:
            if not isinstance(observations, list) or len(observations) > 64:
                raise ValueError("Invalid PoE observations")
            index = {(o.get("switch"), o.get("port")): o for o in observations if isinstance(o, dict)}
        for group_name, switch, port, claimed in db.execute(
            "SELECT group_name,switch,port,claimed FROM mikrotik_poe_group_claims"
        ).fetchall():
            cooldown = cooldown_by_port.get((switch, port), 3600)
            obs = index.get((switch, port), {})
            recovered = (
                isinstance(obs, dict)
                and obs
                and obs.get("endpoint_unreachable") is not True
                and obs.get("overload") is not True
                and obs.get("power_delivery_failed") is not True
                and obs.get("independent_app_ok") is True
                and obs.get("endpoint_mapped") is True
                and any(s["switch"]==switch and s["port"]==port and s["endpoint"]==obs.get("endpoint") for s in specs)
                and type(obs.get("observed")) in (int,float)
                and claimed<obs["observed"] and -5<=now-obs["observed"]<=300
            )
            # Cooldown expiry cannot establish recovery.
            if recovered:
                db.execute("DELETE FROM mikrotik_poe_group_claims WHERE group_name=?", (group_name,))
        if observations is None:
            return {
                "status": "unavailable",
                "reason": "live_collector_not_configured",
                "authority": "none",
                "fabricated": False,
            }
        durable_history = [
            {"switch": s, "port": p, "endpoint": e, "at": at, "redundant_group": g}
            for s, p, e, at, g in db.execute(
                "SELECT switch,port,endpoint,at,group_name FROM mikrotik_poe_attempts ORDER BY at DESC"
            ).fetchall()
        ]
        if attempt_history:
            durable_history = list(attempt_history) + durable_history
        active_groups = set(active_group_recoveries or [])
        for (group_name,) in db.execute("SELECT group_name FROM mikrotik_poe_group_claims").fetchall():
            active_groups.add(group_name)
        for spec in specs:
            key = spec["switch"] + ":" + spec["port"]
            prior = db.execute("SELECT observed FROM mikrotik_poe_latest WHERE key=?", (key,)).fetchone()
            if prior and prior[0] >= now:
                continue
            obs = dict(index.get((spec["switch"], spec["port"]), {}))
            obs["now"] = now
            result = evaluate_poe_recovery(spec, obs, durable_history, list(active_groups))
            # Group claim for candidates; burn attempts only when write is armed.
            if result.get("recovery_candidate") is True and spec["redundant_group"]:
                claimed = db.execute(
                    "INSERT OR IGNORE INTO mikrotik_poe_group_claims VALUES (?,?,?,?)",
                    (spec["redundant_group"], spec["switch"], spec["port"], now),
                ).rowcount
                if claimed != 1:
                    result = {
                        **result,
                        "recovery_candidate": False,
                        "automatic_recover": False,
                        "automatic_write": False,
                        "reason": "redundant_group_claimed",
                    }
                else:
                    active_groups.add(spec["redundant_group"])
                    result = {
                        **result,
                        "reason": "armed_group_claim_reserved" if result.get("automatic_write") else "advisory_group_claim_reserved",
                    }
            # Never burn attempts on arm alone — durable ledger updates only after
            # a verified executor write (RPC path still lab-gated).
            if result.get("automatic_write") is True:
                result = {
                    **result,
                    "write_pending_executor": True,
                    "reason": result.get("reason") or "armed_awaiting_executor_dispatch",
                }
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
        source=value.get("source_observed")
        if not -5 <= now - stamp <= 300 or type(source) not in (int,float) or not -5<=now-source<=300:
            value["status"] = "stale"
            value["automatic_write"] = False
            value["automatic_recover"] = False
            value["recovery_candidate"] = False
            value["write_pending_executor"] = False
        value["authority"] = "none"
        value["power_cycle_unknown"] = False
        ports.append({"key": key, "observed": stamp, **value})
    return {"ports": ports, "authority": "none", "power_cycle_unknown": False}


def mikrotik_poe_recovery_worker():
    import os
    while True:
        try:
            from .worker_inputs import env_flag
            if env_flag("INFRAOPS_MIKROTIK_POE_ENABLED"):
                # Attempts/group claims come only from durable DB — never env fabrication.
                mikrotik_poe_collect(
                    DB,
                    env_json("INFRAOPS_MIKROTIK_POE_ENROLLMENT", "[]"),
                    live_payload_or_skip("INFRAOPS_MIKROTIK_POE_TEST_INJECT", "INFRAOPS_MIKROTIK_POE_OBSERVATIONS", "[]"),
                )
        except Exception as exc:
            log_worker_failure('mikrotik_poe', exc)
        time.sleep(120)
