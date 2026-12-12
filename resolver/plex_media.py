"""F85: Plex media intelligence. Reuses qnap_plex observation concepts; no playback-interrupting auto restarts."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing


def plex_media_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 4:
        raise ValueError("Invalid Plex enrollment")
    result, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"device", "service", "storage_device", "allow_restart_during_playback"}:
            raise ValueError("Invalid Plex target")
        device, service, storage, allow = (
            entry["device"], entry["service"], entry["storage_device"], entry["allow_restart_during_playback"]
        )
        if service != "plex":
            raise ValueError("Only plex service enrolled")
        if any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", v) for v in (device, storage)):
            raise ValueError("Invalid Plex identity")
        if allow is not False:
            raise ValueError("Playback-safe default requires allow_restart_during_playback false")
        if device in seen:
            raise ValueError("Duplicate Plex device")
        seen.add(device)
        result.append(dict(entry))
    return result


def project_plex(spec, observation):
    obs = observation if isinstance(observation, dict) else {}
    sessions = obs.get("active_sessions") if isinstance(obs.get("active_sessions"), list) else []
    playback_active = any(isinstance(s, dict) and s.get("state") in ("playing", "buffering") for s in sessions)
    correlations = []
    for key, kind in (
        ("storage_ok", "qnap_storage"),
        ("network_ok", "network"),
        ("dns_ok", "dns"),
        ("runtime_ok", "docker_or_systemd"),
        ("gpu_ok", "gpu"),
    ):
        if obs.get(key) is False:
            correlations.append({"dependency": kind, "status": "failed"})
    detections = []
    if obs.get("server_available") is False:
        detections.append({"kind": "plex_unavailable"})
    if obs.get("media_storage_accessible") is False:
        detections.append({"kind": "media_storage_inaccessible"})
    if obs.get("transcoding") is True and obs.get("direct_play") is False and obs.get("transcode_resource_high") is True:
        detections.append({"kind": "transcode_pressure"})
    return {
        "device": spec["device"],
        "service": "plex",
        "server_available": obs.get("server_available") if isinstance(obs.get("server_available"), bool) else None,
        "media_storage_accessible": obs.get("media_storage_accessible") if isinstance(obs.get("media_storage_accessible"), bool) else None,
        "active_sessions": len(sessions),
        "playback_active": playback_active,
        "direct_play": obs.get("direct_play") if isinstance(obs.get("direct_play"), bool) else None,
        "direct_stream": obs.get("direct_stream") if isinstance(obs.get("direct_stream"), bool) else None,
        "transcoding": obs.get("transcoding") if isinstance(obs.get("transcoding"), bool) else None,
        "gpu_acceleration": obs.get("gpu_acceleration") if isinstance(obs.get("gpu_acceleration"), bool) else None,
        "library_available": obs.get("library_available") if isinstance(obs.get("library_available"), bool) else None,
        "correlations": correlations,
        "detections": detections,
        "restart_during_playback_allowed": False,
        "automatic_restart": False,
        "authority": "none",
        "one_click_diagnostics": True,
    }


def plex_media_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    specs = plex_media_enrollment(enrollment)
    if not isinstance(observations, list) or len(observations) > 8:
        raise ValueError("Invalid Plex observations")
    index = {o.get("device"): o for o in observations if isinstance(o, dict)}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS plex_media_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        active = set()
        for spec in specs:
            active.add(spec["device"])
            prior = db.execute("SELECT observed FROM plex_media_latest WHERE device=?", (spec["device"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            result = project_plex(spec, index.get(spec["device"]))
            db.execute("INSERT OR REPLACE INTO plex_media_latest VALUES (?,?,?)", (spec["device"], now, json.dumps(result)))
        for (device,) in db.execute("SELECT device FROM plex_media_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM plex_media_latest WHERE device=? AND observed<=?", (device, now))


def plex_media_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='plex_media_latest'").fetchone():
            return {"servers": [], "authority": "none", "automatic_restart": False}
        rows = db.execute("SELECT device,observed,result FROM plex_media_latest ORDER BY device LIMIT 4").fetchall()
    servers = []
    for device, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1200:
            value["status"] = "stale"
        value["authority"] = "none"
        servers.append({"device": device, "observed": stamp, **value})
    return {"servers": servers, "authority": "none", "automatic_restart": False, "restart_during_playback_allowed": False}


def plex_media_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_PLEX_MEDIA_ENABLED") == "1":
                plex_media_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_PLEX_MEDIA_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_PLEX_MEDIA_TEST_INJECT", "INFRAOPS_PLEX_MEDIA_OBSERVATIONS", "[]"),
                )
        except Exception as exc:
            log_worker_failure('plex_media', exc)
        time.sleep(60)
