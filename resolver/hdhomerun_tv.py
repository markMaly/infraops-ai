"""F86: HDHomeRun FLEX QUATRO television infrastructure via documented local discover interfaces."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler


def hdhomerun_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 4:
        raise ValueError("Invalid HDHomeRun enrollment")
    result, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"device", "base_url", "tuners"}:
            raise ValueError("Invalid HDHomeRun target")
        device, base, tuners = entry["device"], entry["base_url"], entry["tuners"]
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", device) or device in seen:
            raise ValueError("Invalid HDHomeRun device")
        if not isinstance(base, str) or not re.fullmatch(r"http://(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?", base):
            raise ValueError("HDHomeRun requires local http base URL")
        if type(tuners) is not int or not 1 <= tuners <= 8:
            raise ValueError("Invalid tuner count")
        seen.add(device)
        result.append(dict(entry))
    return result


def _get_json(url, opener, limit=65536):
    req = Request(url, method="GET")
    with opener.open(req, timeout=5) as response:
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("HDHomeRun response too large")
    data = json.loads(raw.decode("utf-8"))
    return data


def hdhomerun_observe(spec, opener=None):
    """Read documented discover.json / tuners endpoints only."""
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = opener or build_opener(ProxyHandler({}), NoRedirect())
    base = spec["base_url"].rstrip("/")
    discover = _get_json(base + "/discover.json", opener)
    if not isinstance(discover, dict):
        raise ValueError("Invalid discover payload")
    status = _get_json(base + "/status.json", opener)
    if not isinstance(status, list):
        raise ValueError("Invalid status payload")
    return {"discover": discover, "status": status}


def project_hdhomerun(spec, observation):
    obs = observation if isinstance(observation, dict) else {}
    discover = obs.get("discover") if isinstance(obs.get("discover"), dict) else {}
    status = obs.get("status") if isinstance(obs.get("status"), list) else []
    tuners = []
    detections = []
    active = 0
    for row in status[: spec["tuners"]]:
        if not isinstance(row, dict):
            continue
        signal = row.get("SignalStrength")
        quality = row.get("SignalQuality")
        symbol = row.get("SymbolQuality")
        in_use = bool(row.get("VctNumber") or row.get("Frequency") or row.get("TargetIP"))
        if in_use:
            active += 1
        item = {
            "resource": row.get("Resource"),
            "in_use": in_use,
            "signal_strength": signal if type(signal) in (int, float) else None,
            "signal_quality": quality if type(quality) in (int, float) else None,
            "symbol_quality": symbol if type(symbol) in (int, float) else None,
            "target_ip": row.get("TargetIP") if isinstance(row.get("TargetIP"), str) else None,
        }
        tuners.append(item)
        if in_use and type(signal) in (int, float) and signal < 50:
            detections.append({"kind": "reception_weak", "resource": item["resource"], "signal_strength": signal})
        if in_use and type(quality) in (int, float) and quality < 50:
            detections.append({"kind": "signal_quality_low", "resource": item["resource"], "signal_quality": quality})
    network_ok = obs.get("network_ok")
    plex_ok = obs.get("plex_ok")
    if network_ok is False:
        detections.append({"kind": "network_path_failed"})
    if plex_ok is False and network_ok is not False:
        detections.append({"kind": "plex_path_failed"})
    return {
        "device": spec["device"],
        "friendly_name": discover.get("FriendlyName") if isinstance(discover.get("FriendlyName"), str) else None,
        "device_id": discover.get("DeviceID") if isinstance(discover.get("DeviceID"), str) else None,
        "tuner_count": spec["tuners"],
        "tuners_in_use": active,
        "tuners": tuners,
        "lineup_url": discover.get("LineupURL") if isinstance(discover.get("LineupURL"), str) else None,
        "detections": detections,
        "interrupt_active_sessions": False,
        "authority": "none",
        "one_click_diagnostics": True,
    }


def hdhomerun_collect(database, enrollment, observations=None, reader=None, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    specs = hdhomerun_enrollment(enrollment)
    index = {}
    if observations is not None:
        if not isinstance(observations, list) or len(observations) > 8:
            raise ValueError("Invalid HDHomeRun observations")
        index = {o.get("device"): o for o in observations if isinstance(o, dict)}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS hdhomerun_tv_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        active = set()
        for spec in specs:
            active.add(spec["device"])
            prior = db.execute("SELECT observed FROM hdhomerun_tv_latest WHERE device=?", (spec["device"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            if spec["device"] in index:
                observation = index[spec["device"]]
            else:
                try:
                    observation = (reader or hdhomerun_observe)(spec)
                except Exception:
                    observation = {}
            result = project_hdhomerun(spec, observation)
            db.execute("INSERT OR REPLACE INTO hdhomerun_tv_latest VALUES (?,?,?)", (spec["device"], now, json.dumps(result)))
        for (device,) in db.execute("SELECT device FROM hdhomerun_tv_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM hdhomerun_tv_latest WHERE device=? AND observed<=?", (device, now))


def hdhomerun_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='hdhomerun_tv_latest'").fetchone():
            return {"devices": [], "authority": "none", "interrupt_active_sessions": False}
        rows = db.execute("SELECT device,observed,result FROM hdhomerun_tv_latest ORDER BY device LIMIT 4").fetchall()
    devices = []
    for device, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1200:
            value["status"] = "stale"
        value["authority"] = "none"
        devices.append({"device": device, "observed": stamp, **value})
    return {"devices": devices, "authority": "none", "interrupt_active_sessions": False}


def hdhomerun_tv_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_HDHOMERUN_ENABLED") == "1":
                hdhomerun_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_HDHOMERUN_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_HDHOMERUN_TEST_INJECT", "INFRAOPS_HDHOMERUN_OBSERVATIONS", "[]")
                    if os.environ.get("INFRAOPS_HDHOMERUN_OBSERVATIONS")
                    else None,
                )
        except Exception as exc:
            log_worker_failure('hdhomerun', exc)
        time.sleep(120)
