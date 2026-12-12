"""F84: QNAP storage intelligence layered on nas_health evidence. No pool rebuild/delete writes."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

from .nas_health import nas_enrollment, nas_snapshot
from .worker_inputs import live_payload_or_skip, env_json


def qnap_storage_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 8:
        raise ValueError("Invalid QNAP storage enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"device", "pools", "disks"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"nas_metrics"}:
            raise ValueError("Invalid QNAP storage target")
        device = entry["device"]
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", device) or device in seen:
            raise ValueError("Invalid QNAP device")
        for key in ("pools", "disks"):
            values = entry[key]
            if not isinstance(values, list) or len(values) > 64 or any(
                not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", v) for v in values
            ) or len(set(values)) != len(values):
                raise ValueError("Invalid QNAP inventory list")
        metrics = entry.get("nas_metrics") or []
        nas_enrollment(metrics)
        seen.add(device)
        result.append({
            "device": device,
            "pools": list(entry["pools"]),
            "disks": list(entry["disks"]),
            "nas_metrics": list(metrics),
        })
    return result


def project_qnap_storage(spec, observation, nas_view=None):
    obs = observation if isinstance(observation, dict) else {}
    detections = []
    pools = []
    for name in spec["pools"]:
        pool = obs.get("pools", {}).get(name) if isinstance(obs.get("pools"), dict) else None
        pool = pool if isinstance(pool, dict) else {}
        status = pool.get("status") if isinstance(pool.get("status"), str) else "unknown"
        item = {
            "pool": name,
            "status": status,
            "zfs_state": pool.get("zfs_state"),
            "used_percent": pool.get("used_percent") if type(pool.get("used_percent")) in (int, float) else None,
            "scrub_status": pool.get("scrub_status"),
            "snapshot_status": pool.get("snapshot_status"),
            "backup_status": pool.get("backup_status"),
        }
        pools.append(item)
        if status in ("degraded", "faulted", "unavail"):
            detections.append({"kind": "degraded_storage", "pool": name, "status": status})
        if type(item["used_percent"]) in (int, float) and item["used_percent"] >= 90:
            detections.append({"kind": "capacity_limit", "pool": name, "used_percent": item["used_percent"]})
        if pool.get("backup_status") == "failed":
            detections.append({"kind": "failed_backup", "pool": name})
        if pool.get("snapshot_status") == "missing":
            detections.append({"kind": "missing_snapshots", "pool": name})
    disks = []
    for name in spec["disks"]:
        disk = obs.get("disks", {}).get(name) if isinstance(obs.get("disks"), dict) else None
        disk = disk if isinstance(disk, dict) else {}
        item = {
            "disk": name,
            "serial": disk.get("serial") if isinstance(disk.get("serial"), str) else None,
            "smart_ok": disk.get("smart_ok") if isinstance(disk.get("smart_ok"), bool) else None,
            "temperature_c": disk.get("temperature_c") if type(disk.get("temperature_c")) in (int, float) else None,
            "error_count": disk.get("error_count") if type(disk.get("error_count")) in (int, float) else None,
        }
        disks.append(item)
        if item["smart_ok"] is False:
            detections.append({"kind": "disk_smart_failure", "disk": name})
        if type(item["error_count"]) in (int, float) and item["error_count"] > 0:
            detections.append({"kind": "increasing_disk_errors", "disk": name, "error_count": item["error_count"]})
        if type(item["temperature_c"]) in (int, float) and item["temperature_c"] >= 55:
            detections.append({"kind": "abnormal_temperature", "disk": name, "temperature_c": item["temperature_c"]})
    return {
        "device": spec["device"],
        "pools": pools,
        "disks": disks,
        "throughput_mbps": obs.get("throughput_mbps") if type(obs.get("throughput_mbps")) in (int, float) else None,
        "latency_ms": obs.get("latency_ms") if type(obs.get("latency_ms")) in (int, float) else None,
        "nas_health": nas_view,
        "detections": detections,
        "automatic_rebuild": False,
        "automatic_snapshot_delete": False,
        "automatic_disk_replace": False,
        "authority": "none",
    }


def qnap_storage_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    specs = qnap_storage_enrollment(enrollment)
    if not isinstance(observations, list) or len(observations) > 16:
        raise ValueError("Invalid QNAP observations")
    index = {o.get("device"): o for o in observations if isinstance(o, dict)}
    nas_view = None
    try:
        nas_view = nas_snapshot(database, now)
    except Exception:
        nas_view = None
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS qnap_storage_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        active = set()
        for spec in specs:
            active.add(spec["device"])
            prior = db.execute("SELECT observed FROM qnap_storage_latest WHERE device=?", (spec["device"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            result = project_qnap_storage(spec, index.get(spec["device"]), nas_view)
            db.execute(
                "INSERT OR REPLACE INTO qnap_storage_latest VALUES (?,?,?)",
                (spec["device"], now, json.dumps(result)),
            )
        for (device,) in db.execute("SELECT device FROM qnap_storage_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM qnap_storage_latest WHERE device=? AND observed<=?", (device, now))


def qnap_storage_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='qnap_storage_latest'").fetchone():
            return {"devices": [], "authority": "none", "automatic_rebuild": False}
        rows = db.execute("SELECT device,observed,result FROM qnap_storage_latest ORDER BY device LIMIT 8").fetchall()
    devices = []
    for device, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1200:
            value["status"] = "stale"
        value["authority"] = "none"
        devices.append({"device": device, "observed": stamp, **value})
    return {"devices": devices, "authority": "none", "automatic_rebuild": False, "automatic_snapshot_delete": False}


def qnap_storage_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_QNAP_STORAGE_ENABLED") == "1":
                qnap_storage_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_QNAP_STORAGE_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_QNAP_STORAGE_TEST_INJECT", "INFRAOPS_QNAP_STORAGE_OBSERVATIONS", "[]"),
                )
        except Exception as exc:
            log_worker_failure('qnap_storage', exc)
        time.sleep(180)
