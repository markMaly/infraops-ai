"""F88: Malachov secondary-site discovery with local vs management reachability split."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

from .worker_inputs import live_payload_or_skip, env_json

ALLOWED_KINDS = frozenset(("asus_router", "asus_ap", "mikrotik_switch", "wan_telekom", "smarthome", "other"))
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def malachov_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid Malachov enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"device", "kind", "management_path"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"local_services", "site_id"}:
            raise ValueError("Invalid Malachov device")
        device, kind, path = entry["device"], entry["kind"], entry["management_path"]
        if not isinstance(device, str) or not _ID.fullmatch(device) or device in seen:
            raise ValueError("Invalid Malachov device id")
        if kind not in ALLOWED_KINDS:
            raise ValueError("Unsupported Malachov device kind")
        if path not in ("local", "remote_tunnel", "vpn", "unknown"):
            raise ValueError("Invalid management_path")
        site_id = entry.get("site_id")
        if site_id is not None and site_id != "malachov":
            raise ValueError("Malachov enrollment site_id conflict")
        services = entry.get("local_services") or []
        if not isinstance(services, list) or len(services) > 32 or any(
            not isinstance(s, str) or not _ID.fullmatch(s) for s in services
        ):
            raise ValueError("Invalid local_services")
        seen.add(device)
        result.append({
            "device": device,
            "kind": kind,
            "management_path": path,
            "local_services": list(services),
            "site_id": "malachov",
        })
    return result


def project_malachov(spec, observation, intersite_up=True):
    obs = observation if isinstance(observation, dict) else {}
    management_reachable = obs.get("management_reachable")
    local_available = obs.get("local_available")
    if management_reachable is not None and not isinstance(management_reachable, bool):
        raise ValueError("Invalid management_reachable")
    if local_available is not None and not isinstance(local_available, bool):
        raise ValueError("Invalid local_available")
    # Inter-site loss must not mark every local device failed.
    if intersite_up is False and management_reachable is False and local_available is None:
        status = "management_unreachable"
        classify_as_failed = False
    elif local_available is False:
        status = "local_unavailable"
        classify_as_failed = True
    elif management_reachable is False and local_available is True:
        status = "local_ok_management_down"
        classify_as_failed = False
    elif management_reachable is True and local_available is not False:
        status = "observed"
        classify_as_failed = False
    else:
        status = "unknown"
        classify_as_failed = False
    return {
        "site_id": "malachov",
        "device": spec["device"],
        "kind": spec["kind"],
        "management_path": spec["management_path"],
        "local_services": list(spec["local_services"]),
        "management_reachable": management_reachable,
        "local_available": local_available,
        "status": status,
        "classify_entire_site_failed": False,
        "device_failed": classify_as_failed,
        "topology": obs.get("topology") if isinstance(obs.get("topology"), dict) else {},
        "authority": "none",
        "writes_enabled": False,
    }


def malachov_collect(database, enrollment, observations, intersite_up=True, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    specs = malachov_enrollment(enrollment)
    if not isinstance(observations, list) or len(observations) > 64:
        raise ValueError("Invalid Malachov observations")
    if intersite_up is not True and intersite_up is not False:
        raise ValueError("Invalid intersite_up")
    index = {o.get("device"): o for o in observations if isinstance(o, dict)}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS malachov_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        active = set()
        for spec in specs:
            active.add(spec["device"])
            prior = db.execute("SELECT observed FROM malachov_latest WHERE device=?", (spec["device"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            result = project_malachov(spec, index.get(spec["device"]), intersite_up=intersite_up)
            db.execute("INSERT OR REPLACE INTO malachov_latest VALUES (?,?,?)", (spec["device"], now, json.dumps(result)))
        for (device,) in db.execute("SELECT device FROM malachov_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM malachov_latest WHERE device=? AND observed<=?", (device, now))


def malachov_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='malachov_latest'").fetchone():
            return {"devices": [], "site_id": "malachov", "authority": "none", "classify_entire_site_failed": False}
        rows = db.execute("SELECT device,observed,result FROM malachov_latest ORDER BY device LIMIT 64").fetchall()
    devices = []
    for device, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1800:
            value["status"] = "stale"
        value["authority"] = "none"
        devices.append({"device": device, "observed": stamp, **value})
    return {
        "devices": devices,
        "site_id": "malachov",
        "authority": "none",
        "classify_entire_site_failed": False,
        "writes_enabled": False,
    }


def malachov_integration_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_MALACHOV_ENABLED") == "1":
                malachov_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_MALACHOV_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_MALACHOV_TEST_INJECT", "INFRAOPS_MALACHOV_OBSERVATIONS", "[]"),
                    # Missing intersite evidence fails closed (assume down).
                    intersite_up=os.environ.get("INFRAOPS_INTERSITE_UP") == "1",
                )
        except Exception as exc:
            log_worker_failure('malachov', exc)
        time.sleep(180)
