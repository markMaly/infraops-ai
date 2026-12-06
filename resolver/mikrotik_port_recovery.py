"""F148: CRS328/CRS310 port recovery — extends network_recovery; never bounce core uplinks/management."""
import json
import re
import sqlite3
import time
from contextlib import closing

from .network_recovery import network_recovery_diagnose, network_recovery_enrollment

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PROTECTED_ROLES = frozenset(("uplink", "management", "wan"))


def mikrotik_port_recovery_enrollment(entries):
    # Reuse network_recovery enrollment shape; add flap/CRC detectors.
    base = network_recovery_enrollment(entries)
    return list(base.values())


def evaluate_port_recovery(target, observation, impact=None, independent_path=False):
    obs = observation if isinstance(observation, dict) else {}
    role = target["role"]
    detections = []
    if obs.get("link_down") is True:
        detections.append("link_down")
    if obs.get("flapping") is True:
        detections.append("port_flapping")
    if type(obs.get("crc_errors")) in (int, float) and obs["crc_errors"] > 0:
        detections.append("crc_errors")
    if type(obs.get("speed_mbps")) in (int, float) and type(obs.get("expected_mbps")) in (int, float) and obs["speed_mbps"] < obs["expected_mbps"]:
        detections.append("speed_degradation")
    if obs.get("duplex_problem") is True:
        detections.append("duplex_problems")
    if obs.get("sfp_abnormal") is True:
        detections.append("sfp_abnormal")
    if obs.get("disabled") is True:
        detections.append("disabled_interface")
    if obs.get("bridge_unexpected") is True:
        detections.append("unexpected_bridge_state")
    if obs.get("vlan_inconsistent") is True:
        detections.append("vlan_inconsistency")

    # Prefer existing network_recovery diagnose when rpc-shaped observation provided.
    diagnosed = None
    if callable(obs.get("rpc")):
        diagnosed = network_recovery_diagnose(target, obs["rpc"], impact)

    auto = False
    blocked_reason = None
    if role in PROTECTED_ROLES:
        blocked_reason = "protected_role"
        if independent_path is not True:
            blocked_reason = "no_independent_recovery_path"
    elif detections and target.get("expected_enabled") is True and role in ("access", "standby"):
        auto = True  # still requires executor fencing at runtime

    return {
        "device": target["device"],
        "interface": target["interface"],
        "role": role,
        "detections": detections,
        "diagnosed": diagnosed,
        "automatic_recover": auto and role not in PROTECTED_ROLES,
        "bounce_core_uplink": False,
        "bounce_management": False,
        "requires_independent_path": role in PROTECTED_ROLES,
        "independent_path_verified": bool(independent_path) if role in PROTECTED_ROLES else None,
        "authority": "none",
        "automatic_write": False,
    }


def mikrotik_port_recovery_collect(database, enrollment, observations, now=None):
    now = time.time() if now is None else now
    specs = mikrotik_port_recovery_enrollment(enrollment)
    if not isinstance(observations, list) or len(observations) > 128:
        raise ValueError("Invalid port observations")
    index = {(o.get("device"), o.get("interface")): o for o in observations if isinstance(o, dict)}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS mikrotik_port_recovery_latest (key TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        for spec in specs:
            key = spec["device"] + ":" + spec["interface"]
            prior = db.execute("SELECT observed FROM mikrotik_port_recovery_latest WHERE key=?", (key,)).fetchone()
            if prior and prior[0] >= now:
                continue
            obs = index.get((spec["device"], spec["interface"]), {})
            result = evaluate_port_recovery(spec, obs, independent_path=bool(obs.get("independent_path")))
            db.execute("INSERT OR REPLACE INTO mikrotik_port_recovery_latest VALUES (?,?,?)", (key, now, json.dumps(result)))


def mikrotik_port_recovery_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mikrotik_port_recovery_latest'").fetchone():
            return {"ports": [], "authority": "none", "bounce_core_uplink": False, "bounce_management": False}
        rows = db.execute("SELECT key,observed,result FROM mikrotik_port_recovery_latest ORDER BY key LIMIT 128").fetchall()
    ports = []
    for key, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1800:
            value["status"] = "stale"
        value["authority"] = "none"
        value["bounce_core_uplink"] = False
        value["bounce_management"] = False
        ports.append({"key": key, "observed": stamp, **value})
    return {"ports": ports, "authority": "none", "bounce_core_uplink": False, "bounce_management": False}


def mikrotik_port_recovery_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_MIKROTIK_PORT_RECOVERY_ENABLED") == "1":
                mikrotik_port_recovery_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_MIKROTIK_PORT_RECOVERY_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_MIKROTIK_PORT_RECOVERY_OBSERVATIONS", "[]")),
                )
        except Exception as exc:
            print("MikroTik port recovery:", type(exc).__name__, flush=True)
        time.sleep(120)
