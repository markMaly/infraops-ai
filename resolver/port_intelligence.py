"""F72: physical switch port map from enrolled RouterOS evidence. FDB alone never proves attachment."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

PORT_ROLES = frozenset(("uplink", "access", "infrastructure", "wan", "management", "unknown"))


def port_intelligence_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 32:
        raise ValueError("Invalid port map enrollment")
    result = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) < {"device", "ports"} or set(entry) - {"device", "ports", "uplinks", "management_ports"}:
            raise ValueError("Invalid port map device")
        device = entry["device"]
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", device) or device in result:
            raise ValueError("Invalid port map device id")
        ports = entry["ports"]
        if not isinstance(ports, list) or not 1 <= len(ports) <= 64:
            raise ValueError("Invalid port list")
        uplinks = entry.get("uplinks") or []
        management = entry.get("management_ports") or []
        if not isinstance(uplinks, list) or not isinstance(management, list):
            raise ValueError("Invalid uplink/management enrollment")
        for name in [*ports, *uplinks, *management]:
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_./-]{1,64}", name):
                raise ValueError("Invalid interface name")
        result[device] = {
            "device": device,
            "ports": list(ports),
            "uplinks": list(uplinks),
            "management_ports": list(management),
        }
    return result


def classify_port_role(device_spec, port):
    if port in device_spec["uplinks"]:
        return "uplink"
    if port in device_spec["management_ports"]:
        return "management"
    if port.startswith(("sfp", "qsfp", "lan-sfp")) and port not in device_spec["ports"]:
        return "unknown"
    if re.fullmatch(r"ether[0-9]+", port) or port in device_spec["ports"]:
        return "access"
    return "unknown"


def project_port_observation(device_spec, observation):
    """Normalize one interface observation. Reject unverified physical claims."""
    if not isinstance(observation, dict):
        raise ValueError("Invalid port observation")
    port = observation.get("port")
    if not isinstance(port, str) or port not in set(device_spec["ports"]) | set(device_spec["uplinks"]) | set(device_spec["management_ports"]):
        raise ValueError("Port not enrolled")
    role = classify_port_role(device_spec, port)
    fdb_macs = observation.get("fdb_macs") if isinstance(observation.get("fdb_macs"), list) else []
    connected = observation.get("connected_device") if isinstance(observation.get("connected_device"), str) else None
    # Never promote sole FDB sighting to direct attachment.
    attachment = "unproven"
    if observation.get("lldp_neighbor") and isinstance(observation.get("lldp_neighbor"), dict):
        attachment = "neighbor_observed"
        connected = connected or observation["lldp_neighbor"].get("identity")
    elif connected and observation.get("attachment_basis") == "administrator_enrolled":
        attachment = "administrator_enrolled"
    elif fdb_macs:
        attachment = "fdb_direction_only"
        connected = None
    return {
        "device": device_spec["device"],
        "port": port,
        "role": role if role in PORT_ROLES else "unknown",
        "connected_device": connected,
        "attachment_confidence": attachment,
        "link_speed": observation.get("link_speed") if isinstance(observation.get("link_speed"), str) else None,
        "duplex": observation.get("duplex") if isinstance(observation.get("duplex"), str) else None,
        "sfp": observation.get("sfp") if isinstance(observation.get("sfp"), dict) else None,
        "errors": observation.get("errors") if isinstance(observation.get("errors"), dict) else {},
        "vlan": observation.get("vlan") if isinstance(observation.get("vlan"), list) else [],
        "poe": observation.get("poe") if isinstance(observation.get("poe"), dict) else None,
        "utilization": observation.get("utilization") if isinstance(observation.get("utilization"), dict) else None,
        "last_link_change": observation.get("last_link_change") if type(observation.get("last_link_change")) in (int, float) else None,
        "running": observation.get("running") if type(observation.get("running")) is bool else None,
        "fdb_mac_count": min(len(fdb_macs), 256),
        "authority": "none",
        "direct_physical_attachment_confirmed": False,
    }


def detect_port_anomalies(current, previous=None):
    detections = []
    if current.get("running") is False and current.get("role") in ("uplink", "infrastructure", "management"):
        detections.append({"kind": "unexpected_cable_disconnection", "port": current["port"], "role": current["role"]})
    speed = current.get("link_speed") or ""
    if current.get("role") == "uplink" and speed and not any(x in speed.lower() for x in ("10g", "25g", "40g", "100g", "2.5g", "5g", "1g", "1000")):
        detections.append({"kind": "link_speed_degradation_suspected", "port": current["port"], "speed": speed})
    errors = current.get("errors") or {}
    if type(errors.get("crc")) is int and errors["crc"] > 0:
        detections.append({"kind": "crc_errors", "port": current["port"], "crc": errors["crc"]})
    if previous and previous.get("running") is True and current.get("running") is False:
        detections.append({"kind": "port_flapping_or_down", "port": current["port"]})
    if current.get("role") in ("uplink", "infrastructure") and current.get("attachment_confidence") == "fdb_direction_only":
        detections.append({
            "kind": "unknown_device_on_infrastructure_port_unproven",
            "port": current["port"],
            "note": "FDB sighting is not direct attachment proof",
        })
    return detections


def port_intelligence_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    specs = port_intelligence_enrollment(enrollment)
    if not isinstance(observations, list) or len(observations) > 2000:
        raise ValueError("Invalid port observations")
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS port_intelligence ("
            "device TEXT, port TEXT, observed REAL, result TEXT, history TEXT, PRIMARY KEY(device, port))"
        )
    for row in observations:
        if not isinstance(row, dict) or row.get("device") not in specs:
            continue
        try:
            projected = project_port_observation(specs[row["device"]], row)
        except ValueError:
            continue
        key = (projected["device"], projected["port"])
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT observed,result,history FROM port_intelligence WHERE device=? AND port=?",
                key,
            ).fetchone()
            if prior and prior[0] >= now:
                continue
            previous = json.loads(prior[1]) if prior else None
            history = json.loads(prior[2]) if prior else []
            detections = detect_port_anomalies(projected, previous)
            projected["detections"] = detections
            if previous and (
                previous.get("running") != projected.get("running")
                or previous.get("connected_device") != projected.get("connected_device")
                or previous.get("link_speed") != projected.get("link_speed")
            ):
                history.append({
                    "observed": prior[0],
                    "running": previous.get("running"),
                    "connected_device": previous.get("connected_device"),
                    "link_speed": previous.get("link_speed"),
                })
            history = history[-30:]
            projected["history"] = history
            db.execute(
                "INSERT OR REPLACE INTO port_intelligence VALUES (?,?,?,?,?)",
                (key[0], key[1], now, json.dumps(projected), json.dumps(history)),
            )


def port_intelligence_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='port_intelligence'").fetchone():
            return {"ports": [], "authority": "none", "direct_physical_attachment_confirmed": False}
        rows = db.execute(
            "SELECT device,port,observed,result FROM port_intelligence ORDER BY device,port LIMIT 512"
        ).fetchall()
    ports = []
    for device, port, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1800:
            value["status"] = "stale"
        value["direct_physical_attachment_confirmed"] = False
        value["authority"] = "none"
        ports.append({"device": device, "port": port, "observed": stamp, **value})
    return {"ports": ports, "authority": "none", "direct_physical_attachment_confirmed": False}


def port_intelligence_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_PORT_INTELLIGENCE_ENABLED") == "1":
                port_intelligence_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_PORT_INTELLIGENCE_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_PORT_INTELLIGENCE_TEST_INJECT", "INFRAOPS_PORT_INTELLIGENCE_OBSERVATIONS", "[]"),
                )
        except Exception as exc:
            log_worker_failure('port_intelligence', exc)
        time.sleep(120)
