"""F147: CCR2004 health diagnostics — no generic reboot as first recovery."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json, substantive_payload
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def mikrotik_router_health_enrollment(entries):
    if not isinstance(entries, list) or len(entries) != 1:
        raise ValueError("CCR2004 enrollment requires exactly one core router")
    entry = entries[0]
    required = {"device", "role", "low_risk_ops"}
    if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"physical_acceptance"}:
        raise ValueError("Invalid router enrollment")
    device, role, ops = entry["device"], entry["role"], entry["low_risk_ops"]
    if not isinstance(device, str) or not _ID.fullmatch(device):
        raise ValueError("Invalid device")
    if role != "core_router":
        raise ValueError("Only core_router role supported for F147")
    if not isinstance(ops, list) or len(ops) > 16 or any(not isinstance(o, str) or not _ID.fullmatch(o) for o in ops):
        raise ValueError("Invalid low_risk_ops")
    if "reboot" in ops:
        raise ValueError("Reboot must not be enrolled as generic low-risk first recovery")
    physical = entry.get("physical_acceptance", False)
    if physical is not True and physical is not False:
        raise ValueError("Invalid physical_acceptance")
    return [{"device": device, "role": role, "low_risk_ops": list(ops), "physical_acceptance": physical}]


def diagnose_router_health(spec, observation):
    obs = observation if isinstance(observation, dict) else {}
    findings = []
    for key, limit in (("cpu_percent", 90), ("memory_percent", 90), ("storage_percent", 90), ("temperature_c", 80)):
        value = obs.get(key)
        if type(value) in (int, float) and value >= limit:
            findings.append({"kind": key + "_high", "value": value})
    for key in ("interface_down", "routing_unavailable", "conntrack_high", "queue_saturated", "dns_misconfigured", "management_unavailable"):
        if obs.get(key) is True:
            findings.append({"kind": key})
    scripts = obs.get("scheduled_scripts") if isinstance(obs.get("scheduled_scripts"), list) else []
    logs = obs.get("logs") if isinstance(obs.get("logs"), list) else []
    reason = findings[0]["kind"] if findings else None
    kinds = {f["kind"] for f in findings}
    # Automatic recovery only for enrolled low-risk ops when physically accepted.
    recoverable = []
    if spec["physical_acceptance"] and "dns_misconfigured" in kinds and "restore_dns_property" in spec["low_risk_ops"]:
        recoverable.append("restore_dns_property")
    return {
        "device": spec["device"],
        "role": "core_router",
        "findings": findings,
        "degradation_reason": reason,
        "scheduled_scripts_observed": len(scripts),
        "logs_observed": len(logs),
        "recoverable_ops": recoverable,
        "generic_reboot_first": False,
        "automatic_reboot": False,
        "authority": "none",
    }


def mikrotik_router_health_collect(database, enrollment, observation, now=None):
    now = time.time() if now is None else now
    specs = mikrotik_router_health_enrollment(enrollment)
    result = diagnose_router_health(specs[0], observation)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS mikrotik_router_health_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM mikrotik_router_health_latest WHERE device=?", (result["device"],)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"authority": "none", "generic_reboot_first": False, "status": "unavailable"}
        db.execute("INSERT OR REPLACE INTO mikrotik_router_health_latest VALUES (?,?,?)", (result["device"], now, json.dumps(result)))
    return result


def mikrotik_router_health_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mikrotik_router_health_latest'").fetchone():
            return {"routers": [], "authority": "none", "generic_reboot_first": False}
        rows = db.execute("SELECT device,observed,result FROM mikrotik_router_health_latest ORDER BY device LIMIT 4").fetchall()
    routers = []
    for device, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1800:
            value["status"] = "stale"
        value["authority"] = "none"
        value["generic_reboot_first"] = False
        routers.append({"device": device, "observed": stamp, **value})
    return {"routers": routers, "authority": "none", "generic_reboot_first": False}


def mikrotik_router_health_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_MIKROTIK_ROUTER_HEALTH_ENABLED") == "1":
                observation = live_payload_or_skip(
                    "INFRAOPS_MIKROTIK_ROUTER_HEALTH_TEST_INJECT",
                    "INFRAOPS_MIKROTIK_ROUTER_HEALTH_OBSERVATION",
                    "{}",
                )
                if substantive_payload(observation):
                    mikrotik_router_health_collect(
                        DB,
                        env_json("INFRAOPS_MIKROTIK_ROUTER_HEALTH_ENROLLMENT", "[]"),
                        observation,
                    )
        except Exception as exc:
            log_worker_failure('mikrotik_router_health', exc)
        time.sleep(120)
