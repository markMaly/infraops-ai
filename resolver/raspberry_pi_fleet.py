"""F81: Raspberry Pi fleet management for enrolled DNS1/DNS2 style hosts."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing


def raspberry_pi_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 16:
        raise ValueError("Invalid Raspberry Pi enrollment")
    result, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"device", "role", "management_independent"}:
            raise ValueError("Invalid Pi target")
        device, role, independent = entry["device"], entry["role"], entry["management_independent"]
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", device) or device in seen:
            raise ValueError("Invalid Pi device")
        if role not in ("dns1", "dns2", "general"):
            raise ValueError("Invalid Pi role")
        if independent is not True:
            raise ValueError("Pi fleet requires management_independent true")
        seen.add(device)
        result.append(dict(entry))
    return result


def project_pi_health(spec, observation):
    obs = observation if isinstance(observation, dict) else {}
    temp = obs.get("temperature_c")
    disk = obs.get("disk_used_percent")
    undervoltage = obs.get("undervoltage")
    sd = obs.get("sd_degraded")
    result = {
        "device": spec["device"],
        "role": spec["role"],
        "hardware_model": obs.get("hardware_model") if isinstance(obs.get("hardware_model"), str) else None,
        "cpu_percent": obs.get("cpu_percent") if type(obs.get("cpu_percent")) in (int, float) else None,
        "memory_percent": obs.get("memory_percent") if type(obs.get("memory_percent")) in (int, float) else None,
        "temperature_c": temp if type(temp) in (int, float) else None,
        "disk_used_percent": disk if type(disk) in (int, float) and 0 <= disk <= 100 else None,
        "uptime_seconds": obs.get("uptime_seconds") if type(obs.get("uptime_seconds")) in (int, float) else None,
        "os_version": obs.get("os_version") if isinstance(obs.get("os_version"), str) else None,
        "network_interfaces": obs.get("network_interfaces") if isinstance(obs.get("network_interfaces"), list) else [],
        "undervoltage": undervoltage if isinstance(undervoltage, bool) else None,
        "systemd_ok": obs.get("systemd_ok") if isinstance(obs.get("systemd_ok"), bool) else None,
        "certificate_ok": obs.get("certificate_ok") if isinstance(obs.get("certificate_ok"), bool) else None,
        "sd_degraded": sd if isinstance(sd, bool) else None,
        "authority": "none",
        "automatic_repair": False,
        "dns_redundancy_safe": True,
    }
    warnings = []
    if result["temperature_c"] is not None and result["temperature_c"] >= 80:
        warnings.append("temperature_high")
    if result["disk_used_percent"] is not None and result["disk_used_percent"] >= 90:
        warnings.append("disk_pressure")
    if undervoltage is True:
        warnings.append("undervoltage")
    if sd is True:
        warnings.append("sd_degradation_indicator")
    if result["systemd_ok"] is False:
        warnings.append("systemd_unhealthy")
    if result["certificate_ok"] is False:
        warnings.append("certificate_problem")
    result["warnings"] = warnings
    result["status"] = "warning" if warnings else ("observed" if obs else "unknown")
    # Maintenance proposals never target both DNS roles in one action.
    proposals = []
    for w in warnings:
        proposals.append({
            "device": spec["device"],
            "role": spec["role"],
            "action": "inspect_" + w,
            "blocks_peer_dns_maintenance": spec["role"] in ("dns1", "dns2"),
            "automatic": False,
        })
    result["maintenance_proposals"] = proposals
    return result


def raspberry_pi_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    specs = raspberry_pi_enrollment(enrollment)
    if not isinstance(observations, list) or len(observations) > 32:
        raise ValueError("Invalid Pi observations")
    index = {o.get("device"): o for o in observations if isinstance(o, dict)}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS raspberry_pi_fleet_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        active = set()
        for spec in specs:
            active.add(spec["device"])
            prior = db.execute("SELECT observed FROM raspberry_pi_fleet_latest WHERE device=?", (spec["device"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            result = project_pi_health(spec, index.get(spec["device"]))
            db.execute(
                "INSERT OR REPLACE INTO raspberry_pi_fleet_latest VALUES (?,?,?)",
                (spec["device"], now, json.dumps(result)),
            )
        for (device,) in db.execute("SELECT device FROM raspberry_pi_fleet_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM raspberry_pi_fleet_latest WHERE device=? AND observed<=?", (device, now))


def raspberry_pi_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='raspberry_pi_fleet_latest'").fetchone():
            return {"devices": [], "authority": "none", "simultaneous_dns_maintenance": False}
        rows = db.execute("SELECT device,observed,result FROM raspberry_pi_fleet_latest ORDER BY device LIMIT 16").fetchall()
    devices = []
    for device, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1200:
            value["status"] = "stale"
        value["authority"] = "none"
        devices.append({"device": device, "observed": stamp, **value})
    dns_roles = {d.get("role") for d in devices if d.get("role") in ("dns1", "dns2") and d.get("warnings")}
    return {
        "devices": devices,
        "authority": "none",
        "simultaneous_dns_maintenance": False,
        "dns_maintenance_blocked": dns_roles == {"dns1", "dns2"},
    }


def raspberry_pi_fleet_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_RASPBERRY_PI_FLEET_ENABLED") == "1":
                raspberry_pi_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_RASPBERRY_PI_FLEET_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_RASPBERRY_PI_FLEET_TEST_INJECT", "INFRAOPS_RASPBERRY_PI_FLEET_OBSERVATIONS", "[]"),
                )
        except Exception as exc:
            log_worker_failure('raspberry_pi_fleet', exc)
        time.sleep(120)
