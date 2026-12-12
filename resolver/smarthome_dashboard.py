"""F80: read-only Smart Home operational dashboard projection for JARVIS."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

BLOCKED_ACTIONS = frozenset(("unlock", "disable_camera", "disarm", "open_lock", "camera_privacy_off"))


def smarthome_dashboard_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 16:
        raise ValueError("Invalid smart-home dashboard enrollment")
    result, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"site", "rooms"}:
            raise ValueError("Invalid dashboard site")
        site, rooms = entry["site"], entry["rooms"]
        if not isinstance(site, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", site) or site in seen:
            raise ValueError("Invalid dashboard site id")
        if not isinstance(rooms, list) or len(rooms) > 64 or any(
            not isinstance(r, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", r) for r in rooms
        ) or len(set(rooms)) != len(rooms):
            raise ValueError("Invalid dashboard rooms")
        seen.add(site)
        result.append({"site": site, "rooms": list(rooms)})
    return result


def build_smarthome_dashboard(enrollment, packs):
    """Assemble room-organized read-only view. Never enable security-sensitive actions."""
    sites = smarthome_dashboard_enrollment(enrollment)
    if not isinstance(packs, dict):
        raise ValueError("Invalid dashboard packs")
    twin = packs.get("twin") if isinstance(packs.get("twin"), dict) else {}
    health = packs.get("health") if isinstance(packs.get("health"), dict) else {}
    heating = packs.get("heating") if isinstance(packs.get("heating"), dict) else {}
    battery = packs.get("battery") if isinstance(packs.get("battery"), dict) else {}
    network = packs.get("network") if isinstance(packs.get("network"), dict) else {}
    incidents = packs.get("incidents") if isinstance(packs.get("incidents"), list) else []
    out = []
    for site in sites:
        rooms = []
        for room in site["rooms"]:
            room_batteries = [
                d for d in battery.get("devices", [])
                if isinstance(d, dict) and d.get("room") == room
            ]
            rooms.append({
                "room": room,
                "device_availability": twin.get("rooms", {}).get(room, "unknown"),
                "heating": heating.get("rooms", {}).get(room),
                "battery_warnings": [d for d in room_batteries if d.get("low_battery")],
                "network_dependency": network.get(room),
                "diagnostics": {"mode": "read_only", "one_click": True},
            })
        out.append({
            "site": site["site"],
            "controller_availability": twin.get("controller"),
            "integration_health": health.get("integrations", []),
            "active_incidents": [i for i in incidents if isinstance(i, dict)][:20],
            "rooms": rooms,
            "security_sensitive_actions_blocked": True,
            "blocked_actions": sorted(BLOCKED_ACTIONS),
            "authority": "none",
        })
    return {
        "sites": out,
        "authority": "none",
        "writes_enabled": False,
        "autonomous_unlock": False,
        "autonomous_camera_disable": False,
        "security_sensitive_actions_blocked": True,
    }


def smarthome_dashboard_collect(database, enrollment, packs, now=None):
    now = time.time() if now is None else now
    result = build_smarthome_dashboard(enrollment, packs)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS smarthome_dashboard_latest (site TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        for site in result["sites"]:
            prior = db.execute("SELECT observed FROM smarthome_dashboard_latest WHERE site=?", (site["site"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            db.execute(
                "INSERT OR REPLACE INTO smarthome_dashboard_latest VALUES (?,?,?)",
                (site["site"], now, json.dumps(site)),
            )


def smarthome_dashboard_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='smarthome_dashboard_latest'").fetchone():
            return {
                "sites": [],
                "authority": "none",
                "security_sensitive_actions_blocked": True,
                "autonomous_unlock": False,
            }
        rows = db.execute("SELECT site,observed,result FROM smarthome_dashboard_latest ORDER BY site LIMIT 16").fetchall()
    sites = []
    for site, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1200:
            value["status"] = "stale"
        value["authority"] = "none"
        value["security_sensitive_actions_blocked"] = True
        sites.append({"site": site, "observed": stamp, **value})
    return {
        "sites": sites,
        "authority": "none",
        "writes_enabled": False,
        "autonomous_unlock": False,
        "autonomous_camera_disable": False,
        "security_sensitive_actions_blocked": True,
    }


def smarthome_dashboard_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_SMARTHOME_DASHBOARD_ENABLED") == "1":
                smarthome_dashboard_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_SMARTHOME_DASHBOARD_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_SMARTHOME_DASHBOARD_PACKS", "{}")),
                )
        except Exception as exc:
            log_worker_failure('smart_home_dashboard', exc)
        time.sleep(120)
