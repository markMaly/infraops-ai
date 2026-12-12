"""F78: correlate Smart Home symptoms with underlying network/integration failures."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

ALLOWED_CONTRACTS = frozenset((
    "zyxel_wifi_observe",
    "mikrotik_link_recovery",
    "smarthome_integration_health",
    "fibaro_health",
    "connectivity_investigation",
))


def smarthome_dependency_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid smart-home dependency enrollment")
    result, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"site", "device", "depends_on", "recovery_contract"}:
            raise ValueError("Invalid dependency target")
        site, device, depends, contract = (entry[k] for k in ("site", "device", "depends_on", "recovery_contract"))
        if any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", v) for v in (site, device, depends)):
            raise ValueError("Invalid dependency identity")
        if contract not in ALLOWED_CONTRACTS:
            raise ValueError("Unsupported recovery contract")
        key = (site, device)
        if key in seen:
            raise ValueError("Duplicate dependency target")
        seen.add(key)
        result.append(dict(entry))
    return result


def correlate_dependencies(enrollment, observations):
    """Group Smart Home failures under shared infrastructure causes when evidence supports it."""
    specs = smarthome_dependency_enrollment(enrollment)
    if not isinstance(observations, dict):
        raise ValueError("Invalid observations")
    wifi = observations.get("wifi") if isinstance(observations.get("wifi"), dict) else {}
    integrations = observations.get("integrations") if isinstance(observations.get("integrations"), list) else []
    twin = observations.get("twin") if isinstance(observations.get("twin"), dict) else {}
    by_device = {(i.get("integration"), i.get("device")): i for i in integrations if isinstance(i, dict)}
    groups, independent = [], []
    for spec in specs:
        ap = wifi.get(spec["depends_on"]) if isinstance(wifi.get(spec["depends_on"]), dict) else {}
        integ = by_device.get(("fibaro", spec["device"])) or by_device.get((spec["device"].split(":", 1)[0], spec["device"]))
        twin_status = twin.get(spec["device"])
        cause = None
        if ap.get("status") and str(ap.get("status")).upper() not in ("ONLINE", "UP", "OK"):
            cause = {"kind": "wireless_ap_unavailable", "dependency": spec["depends_on"], "evidence": ap}
        elif isinstance(integ, dict) and integ.get("status") == "integration_failed":
            cause = {"kind": "integration_failed", "dependency": spec["device"], "evidence": {"failure_kind": integ.get("failure_kind")}}
        elif twin_status == "unavailable" and ap.get("status") and str(ap.get("status")).upper() in ("ONLINE", "UP", "OK"):
            cause = {"kind": "device_unavailable_with_healthy_ap", "dependency": spec["device"]}
        item = {
            "site": spec["site"],
            "device": spec["device"],
            "depends_on": spec["depends_on"],
            "recovery_contract": spec["recovery_contract"],
            "cause": cause,
            "open_independent_incident": cause is None or cause["kind"] == "device_unavailable_with_healthy_ap",
            "automatic_device_restart": False,
            "authority": "none",
        }
        if cause and cause["kind"] in ("wireless_ap_unavailable", "integration_failed"):
            groups.append(item)
        else:
            independent.append(item)
    return {
        "correlated_groups": groups,
        "independent_symptoms": independent,
        "automatic_restart_all_devices": False,
        "authority": "none",
    }


def smarthome_dependency_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    result = correlate_dependencies(enrollment, observations)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS smarthome_dependency_latest (site TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        sites = sorted({e["site"] for e in smarthome_dependency_enrollment(enrollment)}) or ["default"]
        for site in sites:
            prior = db.execute("SELECT observed FROM smarthome_dependency_latest WHERE site=?", (site,)).fetchone()
            if prior and prior[0] >= now:
                continue
            db.execute(
                "INSERT OR REPLACE INTO smarthome_dependency_latest VALUES (?,?,?)",
                (site, now, json.dumps({**result, "site": site})),
            )


def smarthome_dependency_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='smarthome_dependency_latest'").fetchone():
            return {"sites": [], "authority": "none", "automatic_restart_all_devices": False}
        rows = db.execute("SELECT site,observed,result FROM smarthome_dependency_latest ORDER BY site LIMIT 32").fetchall()
    out = []
    for site, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1200:
            value["status"] = "stale"
        value["authority"] = "none"
        out.append({"site": site, "observed": stamp, **value})
    return {"sites": out, "authority": "none", "automatic_restart_all_devices": False}


def smarthome_dependency_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_SMARTHOME_DEPENDENCY_ENABLED") == "1":
                smarthome_dependency_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_SMARTHOME_DEPENDENCY_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_SMARTHOME_DEPENDENCY_TEST_INJECT", "INFRAOPS_SMARTHOME_DEPENDENCY_OBSERVATIONS", "{}"),
                )
        except Exception as exc:
            log_worker_failure('smart_home_dependency', exc)
        time.sleep(120)
