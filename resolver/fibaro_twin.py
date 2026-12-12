"""F75: Fibaro HC3 digital twin projection. Strips household names/values; never sends secrets to cloud AI."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

TWIN_KINDS = frozenset(("device", "room", "scene", "quick_app", "integration", "controller"))


def fibaro_twin_enrollment(entries, integration_enrollment):
    if not isinstance(entries, list) or len(entries) > 8 or not isinstance(integration_enrollment, list):
        raise ValueError("Invalid Fibaro twin enrollment")
    result = []
    seen = set()
    for entry in entries:
        required = {"device", "device_ids", "room_ids", "scene_ids"}
        if not isinstance(entry, dict) or not required.issubset(set(entry)) or set(entry) - required - {"network_dependencies"}:
            raise ValueError("Invalid Fibaro twin target")
        device = entry["device"]
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", device) or device in seen:
            raise ValueError("Invalid twin device id")
        for key in ("device_ids", "room_ids", "scene_ids"):
            ids = entry[key]
            if not isinstance(ids, list) or len(ids) > 500 or any(type(i) is not int or not 1 <= i <= 2147483647 for i in ids) or len(set(ids)) != len(ids):
                raise ValueError("Invalid twin id list")
        deps = entry.get("network_dependencies") or {}
        if not isinstance(deps, dict) or len(deps) > 200:
            raise ValueError("Invalid network dependency map")
        for k, v in deps.items():
            if type(k) is not int or not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", v):
                raise ValueError("Invalid network dependency entry")
        matches = [e for e in integration_enrollment if e.get("integration") == "fibaro" and e.get("device") == device]
        if len(matches) != 1:
            raise ValueError("Fibaro twin requires unique trusted integration enrollment")
        seen.add(device)
        result.append({
            "device": device,
            "device_ids": list(entry["device_ids"]),
            "room_ids": list(entry["room_ids"]),
            "scene_ids": list(entry["scene_ids"]),
            "network_dependencies": {int(k): v for k, v in deps.items()},
            "endpoint": matches[0]["endpoint"].rstrip("/"),
            "ca_file": matches[0].get("ca_file"),
        })
    return result


def _safe_interfaces(item):
    interfaces = item.get("interfaces")
    return [i for i in interfaces if isinstance(i, str)][:32] if isinstance(interfaces, list) else []


def fibaro_twin_project(spec, inventory):
    """Project twin nodes without names, values, variables, or credentials."""
    devices_raw = inventory.get("devices") if isinstance(inventory.get("devices"), list) else []
    rooms_raw = inventory.get("rooms") if isinstance(inventory.get("rooms"), list) else []
    scenes_raw = inventory.get("scenes") if isinstance(inventory.get("scenes"), list) else []
    wanted_devices = set(spec["device_ids"])
    wanted_rooms = set(spec["room_ids"])
    wanted_scenes = set(spec["scene_ids"])
    nodes = [{
        "kind": "controller",
        "id": "controller",
        "status": "api_reachable" if inventory.get("controller_ok") else "unavailable",
        "battery": None,
    }]
    edges = []
    device_index = {}
    for item in devices_raw:
        if not isinstance(item, dict) or type(item.get("id")) is not int or item["id"] not in wanted_devices:
            continue
        ident = item["id"]
        if ident in device_index:
            raise ValueError("Duplicate Fibaro device identity")
        props = item.get("properties") if isinstance(item.get("properties"), dict) else {}
        dead = props.get("dead")
        battery = props.get("batteryLevel")
        if type(battery) not in (int, float) or not 0 <= battery <= 100:
            battery = None
        interfaces = _safe_interfaces(item)
        quick_app = "quickApp" in interfaces
        if item.get("enabled") is False:
            status = "disabled"
        elif dead is True:
            status = "reported_unreachable"
        elif dead is False:
            status = "reported_reachable"
        else:
            status = "unknown"
        node = {
            "kind": "quick_app" if quick_app else "device",
            "id": ident,
            "status": status,
            "battery": battery,
            "room_id": item.get("roomID") if type(item.get("roomID")) is int and item.get("roomID") in wanted_rooms else None,
            "last_communication_ok": dead is False,
            "interfaces": ["quickApp"] if quick_app else [i for i in interfaces if i in ("battery", "zwave", "zigbee", "power")],
        }
        device_index[ident] = node
        nodes.append(node)
        if node["room_id"] is not None:
            edges.append({"source": f"room:{node['room_id']}", "target": f"device:{ident}", "kind": "room_membership", "confidence": "observed"})
        dep = spec["network_dependencies"].get(ident)
        if dep:
            edges.append({"source": dep, "target": f"device:{ident}", "kind": "network_dependency", "confidence": "administrator_enrolled"})
    for item in rooms_raw:
        if not isinstance(item, dict) or type(item.get("id")) is not int or item["id"] not in wanted_rooms:
            continue
        nodes.append({"kind": "room", "id": item["id"], "status": "enrolled", "battery": None})
    for item in scenes_raw:
        if not isinstance(item, dict) or type(item.get("id")) is not int or item["id"] not in wanted_scenes:
            continue
        enabled = item.get("enabled")
        status = "disabled" if enabled is False else ("enabled" if enabled is True else "unknown")
        nodes.append({"kind": "scene", "id": item["id"], "status": status, "battery": None})
    # Mark enrolled IDs not observed.
    for ident in sorted(wanted_devices - set(device_index)):
        nodes.append({"kind": "device", "id": ident, "status": "not_observed", "battery": None, "room_id": None, "last_communication_ok": None, "interfaces": []})
    unavailable = [n for n in nodes if n.get("kind") in ("device", "quick_app") and n.get("status") == "reported_unreachable"]
    return {
        "device": spec["device"],
        "nodes": nodes,
        "edges": edges[:1000],
        "detections": [{"kind": "unavailable_device", "id": n["id"]} for n in unavailable[:50]],
        "privacy": {"names_retained": False, "values_retained": False, "cloud_safe": True},
        "authority": "none",
        "automatic_repair": False,
    }


def fibaro_twin_collect(database, entries, integration_enrollment, inventory_reader, now=None):
    now = time.time() if now is None else now
    specs = fibaro_twin_enrollment(entries, integration_enrollment)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS fibaro_twin_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
    active = set()
    for spec in specs:
        active.add(spec["device"])
        try:
            inventory = inventory_reader(spec)
            if not isinstance(inventory, dict):
                raise ValueError("Invalid twin inventory")
            result = fibaro_twin_project(spec, inventory)
        except Exception:
            result = {
                "device": spec["device"],
                "nodes": [{"kind": "controller", "id": "controller", "status": "unavailable", "battery": None}],
                "edges": [],
                "detections": [{"kind": "controller_unavailable"}],
                "privacy": {"names_retained": False, "values_retained": False, "cloud_safe": True},
                "authority": "none",
                "automatic_repair": False,
            }
        # Fail closed on accidental secret leakage into projection.
        blob = json.dumps(result)
        if any(k in blob.lower() for k in ("password", "pin", "token", "secret")):
            raise ValueError("Twin projection rejected sensitive content")
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT observed FROM fibaro_twin_latest WHERE device=?", (spec["device"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            db.execute("INSERT OR REPLACE INTO fibaro_twin_latest VALUES (?,?,?)", (spec["device"], now, json.dumps(result)))
    with closing(sqlite3.connect(database)) as db, db:
        for (device,) in db.execute("SELECT device FROM fibaro_twin_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM fibaro_twin_latest WHERE device=? AND observed<=?", (device, now))


def fibaro_twin_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='fibaro_twin_latest'").fetchone():
            return {"controllers": [], "authority": "none", "privacy": {"names_retained": False, "values_retained": False, "cloud_safe": True}}
        rows = db.execute("SELECT device,observed,result FROM fibaro_twin_latest ORDER BY device LIMIT 8").fetchall()
    controllers = []
    for device, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 900:
            value["status"] = "stale"
        value["privacy"] = {"names_retained": False, "values_retained": False, "cloud_safe": True}
        value["authority"] = "none"
        controllers.append({"device": device, "observed": stamp, **value})
    return {"controllers": controllers, "authority": "none", "privacy": {"names_retained": False, "values_retained": False, "cloud_safe": True}}


def fibaro_twin_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_FIBARO_TWIN_ENABLED") == "1":
                # Inventory reader must be supplied by enrolled HC3 reads in runtime; default empty keeps privacy.
                def reader(spec):
                    return {"controller_ok": False, "devices": [], "rooms": [], "scenes": []}
                fibaro_twin_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_FIBARO_TWIN_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_INTEGRATION_ENROLLMENT", "[]")),
                    reader,
                )
        except Exception as exc:
            log_worker_failure('fibaro_twin', exc)
        time.sleep(180)
