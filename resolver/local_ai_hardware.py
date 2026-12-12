"""F99: future dedicated NVIDIA AI server readiness — NUC remains always-on control plane."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def local_ai_hardware_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 4:
        raise ValueError("Invalid local AI hardware enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"device", "role", "dedicated"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"gpu_expected"}:
            raise ValueError("Invalid AI hardware target")
        device, role, dedicated = entry["device"], entry["role"], entry["dedicated"]
        if not isinstance(device, str) or not _ID.fullmatch(device) or device in seen:
            raise ValueError("Invalid device")
        if role not in ("control_plane", "inference_server", "future_gpu"):
            raise ValueError("Invalid role")
        if dedicated is not True and dedicated is not False:
            raise ValueError("Invalid dedicated flag")
        if role == "control_plane" and dedicated is True:
            raise ValueError("NUC control plane must not be marked dedicated GPU server")
        if role == "inference_server" and dedicated is not True:
            raise ValueError("Inference server must be dedicated")
        gpu_expected = entry.get("gpu_expected", False)
        if gpu_expected is not True and gpu_expected is not False:
            raise ValueError("Invalid gpu_expected")
        # Do not assume desktop GPU is already the dedicated inference server.
        if role == "future_gpu" and dedicated is True:
            raise ValueError("Future GPU must not be enrolled as currently dedicated")
        seen.add(device)
        result.append({
            "device": device,
            "role": role,
            "dedicated": dedicated,
            "gpu_expected": bool(gpu_expected),
        })
    if not any(e["role"] == "control_plane" for e in result):
        raise ValueError("Control-plane NUC enrollment required")
    return result


def assess_hardware(spec, observation):
    obs = observation if isinstance(observation, dict) else {}
    result = {
        "device": spec["device"],
        "role": spec["role"],
        "dedicated": spec["dedicated"],
        "cpu": obs.get("cpu"),
        "ram_gb": obs.get("ram_gb") if type(obs.get("ram_gb")) in (int, float) else None,
        "gpu_identity": obs.get("gpu_identity") if isinstance(obs.get("gpu_identity"), str) else None,
        "vram_gb": obs.get("vram_gb") if type(obs.get("vram_gb")) in (int, float) else None,
        "gpu_temperature_c": obs.get("gpu_temperature_c") if type(obs.get("gpu_temperature_c")) in (int, float) else None,
        "power_watts": obs.get("power_watts") if type(obs.get("power_watts")) in (int, float) else None,
        "available_models": obs.get("available_models") if isinstance(obs.get("available_models"), list) else [],
        "model_load_time_s": obs.get("model_load_time_s") if type(obs.get("model_load_time_s")) in (int, float) else None,
        "inference_tokens_per_s": obs.get("inference_tokens_per_s") if type(obs.get("inference_tokens_per_s")) in (int, float) else None,
        "desktop_gpu_assumed_dedicated": False,
        "authority": "none",
    }
    if spec["role"] == "control_plane":
        result["always_on_control_plane"] = True
        result["compatibility"] = {"status": "control_plane", "notes": "NUC remains always-on"}
        return result
    if spec["role"] == "future_gpu":
        result["compatibility"] = {"status": "not_enrolled_as_live", "notes": "awaiting dedicated server enrollment"}
        result["status"] = "planned"
        return result
    compatible = []
    if result["vram_gb"] is not None:
        if result["vram_gb"] >= 24:
            compatible.append("large_local_models")
        elif result["vram_gb"] >= 8:
            compatible.append("small_local_models")
        else:
            compatible.append("cpu_fallback_only")
    else:
        compatible.append("unknown_pending_observation")
    result["compatibility"] = {"status": "observed" if result["gpu_identity"] else "unknown", "supports": compatible}
    result["status"] = "observed" if result["gpu_identity"] else "unknown"
    return result


def local_ai_hardware_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    specs = local_ai_hardware_enrollment(enrollment)
    if not isinstance(observations, list) or len(observations) > 8:
        raise ValueError("Invalid observations")
    index = {o.get("device"): o for o in observations if isinstance(o, dict)}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS local_ai_hardware_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        active = set()
        for spec in specs:
            active.add(spec["device"])
            prior = db.execute("SELECT observed FROM local_ai_hardware_latest WHERE device=?", (spec["device"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            result = assess_hardware(spec, index.get(spec["device"]))
            db.execute(
                "INSERT OR REPLACE INTO local_ai_hardware_latest VALUES (?,?,?)",
                (spec["device"], now, json.dumps(result)),
            )
        for (device,) in db.execute("SELECT device FROM local_ai_hardware_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM local_ai_hardware_latest WHERE device=? AND observed<=?", (device, now))


def local_ai_hardware_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_ai_hardware_latest'").fetchone():
            return {"devices": [], "authority": "none", "desktop_gpu_assumed_dedicated": False}
        rows = db.execute("SELECT device,observed,result FROM local_ai_hardware_latest ORDER BY device LIMIT 8").fetchall()
    devices = []
    for device, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 3600:
            value["status"] = "stale"
        value["authority"] = "none"
        value["desktop_gpu_assumed_dedicated"] = False
        devices.append({"device": device, "observed": stamp, **value})
    return {"devices": devices, "authority": "none", "desktop_gpu_assumed_dedicated": False}


def local_ai_hardware_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_LOCAL_AI_HARDWARE_ENABLED") == "1":
                local_ai_hardware_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_LOCAL_AI_HARDWARE_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_LOCAL_AI_HARDWARE_TEST_INJECT", "INFRAOPS_LOCAL_AI_HARDWARE_OBSERVATIONS", "[]"),
                )
        except Exception as exc:
            log_worker_failure('local_ai_hardware', exc)
        time.sleep(300)
