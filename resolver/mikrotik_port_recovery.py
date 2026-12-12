"""F148: CRS328/CRS310 port recovery — extends network_recovery; never bounce core uplinks/management."""
from .worker_diagnostics import log_worker_failure
import json
import math
import re
import sqlite3
import time
from contextlib import closing

from .network_recovery import network_recovery_diagnose, network_recovery_enrollment
from .worker_inputs import live_payload_or_skip, env_json

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PROTECTED_ROLES = frozenset(("uplink", "management", "wan"))


def mikrotik_port_recovery_enrollment(entries):
    # Reuse network_recovery enrollment shape; optional physical_acceptance arms writes.
    if not isinstance(entries, list) or len(entries) > 30:
        raise ValueError("Invalid port recovery enrollment")
    result = []
    seen=set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Invalid port recovery enrollment")
        physical = entry.get("physical_acceptance", False)
        if physical is not True and physical is not False:
            raise ValueError("Invalid physical_acceptance")
        base_entry = {k: entry[k] for k in ("instance", "device", "interface", "expected_enabled", "role") if k in entry}
        if set(base_entry) != {"instance", "device", "interface", "expected_enabled", "role"}:
            raise ValueError("Invalid network enrollment")
        spec = network_recovery_enrollment([base_entry])[base_entry["instance"]]
        key=(spec["device"],spec["interface"])
        if key in seen:
            raise ValueError("Duplicate physical port enrollment")
        seen.add(key)
        result.append({**spec, "physical_acceptance": physical})
    return result


def evaluate_port_recovery(target, observation, impact=None, independent_path=False, acceptance_path=None, now=None):
    """BUG-229: require sustained/delta evidence; strict boolean independent_path."""
    from .mikrotik_physical_acceptance import port_write_accepted

    obs = observation if isinstance(observation, dict) else {}
    if independent_path is not True and independent_path is not False:
        raise ValueError("independent_path must be boolean")
    role = target["role"]
    detections = []
    if obs.get("link_down") is True:
        detections.append("link_down")
    if obs.get("flapping") is True:
        detections.append("port_flapping")
    # Absolute historical CRC counts are diagnostic only; require sustained delta.
    crc_delta = obs.get("crc_errors_delta")
    if type(crc_delta) in (int, float) and crc_delta > 0 and obs.get("crc_sustained") is True:
        detections.append("crc_errors")
    elif type(obs.get("crc_errors")) in (int, float) and obs["crc_errors"] > 0:
        detections.append("crc_errors_historical")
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
    actionable = [d for d in detections if d not in ("crc_errors_historical",)]
    if role in PROTECTED_ROLES:
        blocked_reason = "protected_role"
        if independent_path is not True:
            blocked_reason = "no_independent_recovery_path"
    elif obs.get("cable_fault_suspected") is True or obs.get("unused_unplugged") is True:
        blocked_reason = "diagnostic_only_not_automatic_bounce"
    elif actionable and target.get("expected_enabled") is True and role in ("access", "standby"):
        # Only sustained link/flap faults authorize candidate recovery — not historical CRC alone.
        if any(d in ("link_down", "port_flapping", "crc_errors") for d in actionable):
            auto = True
        else:
            blocked_reason = "insufficient_sustained_evidence"
    elif detections and not actionable:
        blocked_reason = "historical_counters_only"

    candidate = auto and role not in PROTECTED_ROLES and blocked_reason is None
    current = time.time() if now is None else now
    stamp = obs.get("observed")
    fresh = type(stamp) in (int, float) and math.isfinite(stamp) and -5 <= current - stamp <= 300
    sustained = ("link_down" in detections and obs.get("link_down_sustained") is True) or ("port_flapping" in detections and obs.get("flapping_sustained") is True) or ("crc_errors" in detections)
    accepted = (
        candidate
        and fresh
        and sustained
        and obs.get("device") == target["device"]
        and obs.get("interface") == target["interface"]
        and target.get("physical_acceptance") is True
        and port_write_accepted(target["device"], target["interface"], path=acceptance_path, now=now)
    )
    return {
        "device": target["device"],
        "interface": target["interface"],
        "role": role,
        "detections": detections,
        "diagnosed": diagnosed,
        "recovery_candidate": candidate,
        "evidence_fresh": fresh,
        "source_observed":stamp if fresh else None,
        "sustained_fault": sustained,
        "write_blocked_reason": None if accepted else "write_evidence_or_attestation_missing",
        "automatic_recover": accepted,
        "blocked_reason": blocked_reason,
        "bounce_core_uplink": False,
        "bounce_management": False,
        "requires_independent_path": role in PROTECTED_ROLES,
        "independent_path_verified": independent_path if role in PROTECTED_ROLES else None,
        "authority": "none",
        "automatic_write": accepted,
        "physical_acceptance": target.get("physical_acceptance") is True,
    }


def mikrotik_port_recovery_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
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
            path = obs.get("independent_path")
            if path is not True and path is not False:
                path = False
            result = evaluate_port_recovery(spec, obs, independent_path=path, now=now)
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
        source=value.get("source_observed")
        if not -5 <= now - stamp <= 300 or type(source) not in (int,float) or not -5<=now-source<=300:
            value["status"] = "stale"
            value["automatic_write"] = False
            value["automatic_recover"] = False
            value["recovery_candidate"] = False
        value["authority"] = "none"
        value["bounce_core_uplink"] = False
        value["bounce_management"] = False
        ports.append({"key": key, "observed": stamp, **value})
    return {"ports": ports, "authority": "none", "bounce_core_uplink": False, "bounce_management": False}


def mikrotik_port_recovery_worker():
    import os
    while True:
        try:
            from .worker_inputs import env_flag, env_json
            if env_flag("INFRAOPS_MIKROTIK_PORT_RECOVERY_ENABLED"):
                mikrotik_port_recovery_collect(
                    DB,
                    env_json("INFRAOPS_MIKROTIK_PORT_RECOVERY_ENROLLMENT", "[]"),
                    live_payload_or_skip("INFRAOPS_MIKROTIK_PORT_RECOVERY_TEST_INJECT", "INFRAOPS_MIKROTIK_PORT_RECOVERY_OBSERVATIONS", "[]"),
                )
        except Exception as exc:
            log_worker_failure('mikrotik_port_recovery', exc)
        time.sleep(120)
