"""F77: Netatmo heating intelligence via official API. Observation only; no heating writes."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import ssl
import time
import urllib.request
from contextlib import closing
from urllib.parse import urlsplit, urlencode

NETATMO_ORIGIN = "https://api.netatmo.com"


class NetatmoNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def netatmo_heating_enrollment(entries, integration_enrollment):
    if not isinstance(entries, list) or len(entries) > 8 or not isinstance(integration_enrollment, list):
        raise ValueError("Invalid Netatmo enrollment")
    result = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"device", "home_id", "room_ids"}:
            raise ValueError("Invalid Netatmo target")
        device, home_id, room_ids = entry["device"], entry["home_id"], entry["room_ids"]
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", device) or device in seen:
            raise ValueError("Invalid Netatmo device id")
        if not isinstance(home_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", home_id):
            raise ValueError("Invalid Netatmo home id")
        if not isinstance(room_ids, list) or len(room_ids) > 64 or any(not isinstance(r, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", r) for r in room_ids):
            raise ValueError("Invalid Netatmo room ids")
        if len(set(room_ids)) != len(room_ids):
            raise ValueError("Duplicate Netatmo room id")
        matches = [e for e in integration_enrollment if e.get("integration") == "netatmo" and e.get("device") == device]
        if len(matches) != 1:
            raise ValueError("Netatmo requires unique trusted integration enrollment")
        origin = matches[0]["endpoint"]
        parsed = urlsplit(origin)
        if parsed.scheme != "https" or parsed.hostname != "api.netatmo.com" or parsed.port not in (None, 443):
            raise ValueError("Netatmo enrollment must use official API origin")
        if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
            raise ValueError("Invalid enrolled Netatmo origin")
        seen.add(device)
        result.append({
            "device": device,
            "home_id": home_id,
            "room_ids": list(room_ids),
            "endpoint": origin.rstrip("/"),
            "ca_file": matches[0].get("ca_file"),
        })
    return result


def netatmo_heating_read(spec, profile, opener=None):
    """Read home status from official Netatmo Energy API. Token never logged."""
    if profile["endpoint"].rstrip("/") != spec["endpoint"]:
        raise ValueError("Credential origin differs from enrollment")
    context = ssl.create_default_context(cafile=spec.get("ca_file"))
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NetatmoNoRedirect(), urllib.request.HTTPSHandler(context=context))
    query = urlencode({"home_id": spec["home_id"]})
    req = urllib.request.Request(
        spec["endpoint"] + "/api/homestatus?" + query,
        headers={"Authorization": "Bearer " + profile["access_token"], "Accept": "application/json"},
        method="GET",
    )
    with opener.open(req, timeout=10) as response:
        if response.status != 200:
            raise ValueError("Netatmo response unavailable")
        raw = response.read(1048577)
    if len(raw) > 1048576:
        raise ValueError("Netatmo response limit")
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("body"), dict):
        raise ValueError("Invalid Netatmo payload")
    return data


def netatmo_heating_project(spec, payload):
    body = payload.get("body") if isinstance(payload, dict) else None
    home = body.get("home") if isinstance(body, dict) else {}
    rooms_raw = home.get("rooms") if isinstance(home, dict) and isinstance(home.get("rooms"), list) else []
    modules_raw = home.get("modules") if isinstance(home, dict) and isinstance(home.get("modules"), list) else []
    wanted = set(spec["room_ids"])
    rooms = []
    for room in rooms_raw:
        if not isinstance(room, dict):
            continue
        rid = room.get("id")
        if not isinstance(rid, str) or rid not in wanted:
            continue
        temp = room.get("therm_measured_temperature")
        setpoint = room.get("therm_setpoint_temperature")
        heating = room.get("heating_power_request")
        rooms.append({
            "room_id": rid,
            "measured_c": temp if type(temp) in (int, float) else None,
            "setpoint_c": setpoint if type(setpoint) in (int, float) else None,
            "heating_demand": heating if type(heating) in (int, float) else None,
            "reachable": room.get("reachable") if type(room.get("reachable")) is bool else None,
        })
    valves = []
    for module in modules_raw:
        if not isinstance(module, dict):
            continue
        mtype = module.get("type")
        if mtype not in ("NRV", "NATherm1", "OTM"):
            continue
        battery = module.get("battery_state") if isinstance(module.get("battery_state"), str) else None
        valves.append({
            "module_id": module.get("id") if isinstance(module.get("id"), str) else None,
            "type": mtype,
            "reachable": module.get("reachable") if type(module.get("reachable")) is bool else None,
            "battery_state": battery,
            "room_id": module.get("room_id") if isinstance(module.get("room_id"), str) else None,
            "valve_percent": module.get("valve_opening") if type(module.get("valve_opening")) in (int, float) else None,
        })
    detections = detect_heating_anomalies(rooms, valves)
    return {
        "device": spec["device"],
        "home_id": spec["home_id"],
        "rooms": rooms,
        "modules": valves,
        "detections": detections,
        "authority": "none",
        "automatic_repair": False,
        "writes_enabled": False,
    }


def detect_heating_anomalies(rooms, modules):
    detections = []
    for room in rooms:
        demand = room.get("heating_demand")
        measured = room.get("measured_c")
        setpoint = room.get("setpoint_c")
        if type(demand) in (int, float) and demand > 0 and type(measured) in (int, float) and type(setpoint) in (int, float):
            if measured + 0.5 < setpoint and room.get("reachable") is not False:
                # Demand without closing the gap is advisory evidence only.
                detections.append({
                    "kind": "heating_demand_without_temperature_response",
                    "room_id": room["room_id"],
                    "measured_c": measured,
                    "setpoint_c": setpoint,
                    "heating_demand": demand,
                })
        if room.get("reachable") is False:
            detections.append({"kind": "room_unreachable", "room_id": room["room_id"]})
    for module in modules:
        if module.get("reachable") is False:
            detections.append({"kind": "unavailable_radiator_or_thermostat", "module_id": module.get("module_id"), "type": module.get("type")})
        if module.get("battery_state") in ("low", "very_low"):
            detections.append({"kind": "low_battery", "module_id": module.get("module_id"), "battery_state": module.get("battery_state")})
    # Conflicting thermostat vs valve: room demands heat but related valves report closed.
    room_demand = {r["room_id"]: r.get("heating_demand") for r in rooms}
    for module in modules:
        rid = module.get("room_id")
        demand = room_demand.get(rid)
        valve = module.get("valve_percent")
        if type(demand) in (int, float) and demand > 0 and type(valve) in (int, float) and valve <= 0 and module.get("type") == "NRV":
            detections.append({
                "kind": "conflicting_thermostat_and_radiator_state",
                "room_id": rid,
                "module_id": module.get("module_id"),
                "heating_demand": demand,
                "valve_percent": valve,
            })
    return detections[:50]


def netatmo_heating_collect(database, entries, integration_enrollment, service, reader=netatmo_heating_read, now=None):
    now = time.time() if now is None else now
    specs = netatmo_heating_enrollment(entries, integration_enrollment)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS netatmo_heating_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS netatmo_heating_history (seq INTEGER PRIMARY KEY, device TEXT, kind TEXT, observed REAL)")
    active = set()
    for spec in specs:
        active.add(spec["device"])
        try:
            profile = service.resolve_for_adapter("netatmo", spec["device"])
            result = netatmo_heating_project(spec, reader(spec, profile))
        except Exception:
            result = {
                "device": spec["device"],
                "home_id": spec["home_id"],
                "rooms": [],
                "modules": [],
                "detections": [{"kind": "api_unavailable"}],
                "authority": "none",
                "automatic_repair": False,
                "writes_enabled": False,
            }
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT observed,result FROM netatmo_heating_latest WHERE device=?", (spec["device"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            old_kinds = {d.get("kind") for d in (json.loads(prior[1]).get("detections") if prior else []) if isinstance(d, dict)}
            for det in result.get("detections") or []:
                kind = det.get("kind")
                if isinstance(kind, str) and kind not in old_kinds:
                    db.execute("INSERT INTO netatmo_heating_history(device,kind,observed) VALUES (?,?,?)", (spec["device"], kind, now))
            db.execute("INSERT OR REPLACE INTO netatmo_heating_latest VALUES (?,?,?)", (spec["device"], now, json.dumps(result)))
            db.execute("DELETE FROM netatmo_heating_history WHERE seq < (SELECT COALESCE(MAX(seq),0)-9999 FROM netatmo_heating_history)")
    with closing(sqlite3.connect(database)) as db, db:
        for (device,) in db.execute("SELECT device FROM netatmo_heating_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM netatmo_heating_latest WHERE device=? AND observed<=?", (device, now))


def netatmo_heating_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='netatmo_heating_latest'").fetchone():
            return {"homes": [], "history": [], "authority": "none", "writes_enabled": False}
        homes = []
        for device, stamp, raw in db.execute("SELECT device,observed,result FROM netatmo_heating_latest ORDER BY device LIMIT 8"):
            value = json.loads(raw)
            if not -5 <= now - stamp <= 900:
                value["status"] = "stale"
            value["writes_enabled"] = False
            value["authority"] = "none"
            homes.append({"device": device, "observed": stamp, **value})
        history = [dict(zip(("device", "kind", "observed"), r)) for r in db.execute(
            "SELECT device,kind,observed FROM netatmo_heating_history ORDER BY seq DESC LIMIT 100"
        )]
    return {"homes": homes, "history": history, "authority": "none", "writes_enabled": False}


def netatmo_heating_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_NETATMO_HEATING_ENABLED") == "1":
                service, _ = integration_context()
                netatmo_heating_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_NETATMO_HEATING_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_INTEGRATION_ENROLLMENT", "[]")),
                    service,
                )
        except Exception as exc:
            log_worker_failure('netatmo_heating', exc)
        time.sleep(180)
