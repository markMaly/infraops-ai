"""F76: multi-vendor smart-home integration health. Distinguishes integration vs device failure."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import math
import re
import sqlite3
import time
from contextlib import closing

SUPPORTED_INTEGRATIONS = frozenset((
    "fibaro",
    "netatmo",
    "philips_hue",
    "hue",  # alias of philips_hue (capability matrix / discovery id)
    "nanoleaf",
    "tapo",
    "nuki",
    "roborock",
    "apple_home",
    "fibaro_quick_app",
))

# Map capability-matrix / discovery ids onto enrollment integration ids (R6).
INTEGRATION_ID_ALIASES = {
    "hue": "philips_hue",
    "philips_hue": "philips_hue",
}


def normalize_integration_id(integration: str | None) -> str | None:
    if not isinstance(integration, str):
        return None
    return INTEGRATION_ID_ALIASES.get(integration, integration)


def smarthome_health_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 32:
        raise ValueError("Invalid smart-home health enrollment")
    result = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"integration", "device", "dependency"}:
            raise ValueError("Invalid smart-home health target")
        integration, device, dependency = entry["integration"], entry["device"], entry["dependency"]
        integration = normalize_integration_id(integration) or integration
        if integration not in SUPPORTED_INTEGRATIONS:
            raise ValueError("Unsupported or simulated integration")
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", device):
            raise ValueError("Invalid device id")
        if dependency not in ("local", "cloud", "hybrid"):
            raise ValueError("Invalid dependency class")
        key = (integration, device)
        if key in seen:
            raise ValueError("Duplicate smart-home health target")
        seen.add(key)
        normalized = dict(entry)
        normalized["integration"] = integration
        result.append(normalized)
    return result


def classify_integration_health(observation):
    """Separate integration transport failures from device reachability failures."""
    if not isinstance(observation, dict):
        return {"status": "unknown", "failure_kind": "unknown", "authority": "none"}
    auth = observation.get("authentication")
    api = observation.get("api_connectivity")
    freshness = observation.get("data_freshness_seconds")
    devices = observation.get("devices") if isinstance(observation.get("devices"), list) else []
    expired = observation.get("credentials_expired") is True
    base = {
        "authority": "none",
        "automatic_repair": False,
        "dependency": observation.get("dependency"),
        "integration": observation.get("integration"),
        "device": observation.get("device"),
    }
    if expired or auth is False:
        return {**base, "status": "integration_failed", "failure_kind": "expired_or_invalid_credentials"}
    if api is False:
        return {**base, "status": "integration_failed", "failure_kind": "api_connectivity"}
    if auth is not True or api is not True:
        return {**base, "status": "unknown", "failure_kind": "incomplete_evidence"}
    if type(freshness) not in (int, float) or not math.isfinite(freshness) or freshness < 0:
        return {**base, "status": "unknown", "failure_kind": "invalid_freshness_evidence"}
    if freshness > 900:
        return {**base, "status": "integration_degraded", "failure_kind": "stale_data", "data_freshness_seconds": freshness}
    unreachable = [d for d in devices if isinstance(d, dict) and d.get("reachable") is False]
    reachable = [d for d in devices if isinstance(d, dict) and d.get("reachable") is True]
    if unreachable and reachable:
        return {
            **base,
            "status": "device_failures",
            "failure_kind": "partial_device_unreachable",
            "unreachable_count": len(unreachable),
            "reachable_count": len(reachable),
        }
    if unreachable and not reachable:
        # Integration works; all enrolled devices unreachable → device-side.
        return {
            **base,
            "status": "device_failures",
            "failure_kind": "devices_unreachable",
            "unreachable_count": len(unreachable),
            "reachable_count": 0,
        }
    if observation.get("repeated_failures") is True:
        return {**base, "status": "integration_degraded", "failure_kind": "repeated_integration_failures"}
    if not reachable or len(reachable) != len(devices):
        return {**base, "status": "unknown", "failure_kind": "incomplete_device_evidence"}
    return {
        **base,
        "status": "healthy",
        "failure_kind": None,
        "reachable_count": len(reachable),
        "unreachable_count": 0,
        "data_freshness_seconds": freshness if type(freshness) in (int, float) else None,
    }


def smarthome_health_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    specs = smarthome_health_enrollment(enrollment)
    if not isinstance(observations, list) or len(observations) > 64:
        raise ValueError("Invalid observation list")
    index = {(o.get("integration"), o.get("device")): o for o in observations if isinstance(o, dict)}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS smarthome_integration_health ("
            "integration TEXT, device TEXT, observed REAL, result TEXT, consecutive INTEGER, "
            "PRIMARY KEY(integration, device))"
        )
    active = set()
    for spec in specs:
        key = (spec["integration"], spec["device"])
        active.add(key)
        obs = index.get(key) or {"integration": spec["integration"], "device": spec["device"], "dependency": spec["dependency"]}
        obs = {**obs, "dependency": spec["dependency"], "integration": spec["integration"], "device": spec["device"]}
        result = classify_integration_health(obs)
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT observed,result,consecutive FROM smarthome_integration_health WHERE integration=? AND device=?",
                key,
            ).fetchone()
            if prior and prior[0] >= now:
                continue
            consecutive = 1
            if prior and now - prior[0] <= 600 and json.loads(prior[1]).get("status") == result["status"]:
                consecutive = prior[2] + 1
            result["consecutive_observations"] = consecutive
            result["persistent_warning"] = result["status"] in ("integration_failed", "integration_degraded") and consecutive >= 3
            db.execute(
                "INSERT OR REPLACE INTO smarthome_integration_health VALUES (?,?,?,?,?)",
                (key[0], key[1], now, json.dumps(result), consecutive),
            )
    with closing(sqlite3.connect(database)) as db, db:
        for integration, device in db.execute("SELECT integration,device FROM smarthome_integration_health").fetchall():
            if (integration, device) not in active:
                db.execute(
                    "DELETE FROM smarthome_integration_health WHERE integration=? AND device=? AND observed<=?",
                    (integration, device, now),
                )


def smarthome_health_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='smarthome_integration_health'").fetchone():
            return {"integrations": [], "authority": "none"}
        rows = db.execute(
            "SELECT integration,device,observed,result FROM smarthome_integration_health ORDER BY integration,device LIMIT 64"
        ).fetchall()
    out = []
    for integration, device, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1200:
            value["status"] = "stale"
        value["authority"] = "none"
        out.append({"integration": integration, "device": device, "observed": stamp, **value})
    return {"integrations": out, "authority": "none", "automatic_repair": False}


def smarthome_health_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_SMARTHOME_HEALTH_ENABLED") == "1":
                smarthome_health_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_SMARTHOME_HEALTH_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_SMARTHOME_HEALTH_TEST_INJECT", "INFRAOPS_SMARTHOME_HEALTH_OBSERVATIONS", "[]"),
                )
        except Exception as exc:
            log_worker_failure('smart_home_health', exc)
        time.sleep(120)
