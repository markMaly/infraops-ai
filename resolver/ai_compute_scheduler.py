"""F100: durable inference scheduling on NUC control plane — extends ai_power, never interrupts protected work."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
ROUTES = frozenset(("deterministic", "small_local", "dedicated_gpu", "cloud_permitted", "deferred"))
PRIORITIES = frozenset(("low", "normal", "high", "protected"))


def ai_compute_scheduler_enrollment(entries):
    if not isinstance(entries, list) or len(entries) != 1:
        raise ValueError("Scheduler enrollment requires exactly one profile")
    entry = entries[0]
    required = {"control_plane", "wol_enabled", "cloud_permitted", "idle_shutdown_protected"}
    if not isinstance(entry, dict) or set(entry) != required:
        raise ValueError("Invalid scheduler profile")
    cp, wol, cloud, idle = entry["control_plane"], entry["wol_enabled"], entry["cloud_permitted"], entry["idle_shutdown_protected"]
    if not isinstance(cp, str) or not _ID.fullmatch(cp):
        raise ValueError("Invalid control_plane")
    if wol is not True and wol is not False:
        raise ValueError("Invalid wol_enabled")
    if cloud is not True and cloud is not False:
        raise ValueError("Invalid cloud_permitted")
    if idle is not True:
        raise ValueError("Idle shutdown protection required")
    return [{
        "control_plane": cp,
        "wol_enabled": wol,
        "cloud_permitted": cloud,
        "idle_shutdown_protected": True,
    }]


def classify_job(job, profile):
    if not isinstance(job, dict) or not {"job_id", "kind", "priority"}.issubset(job):
        raise ValueError("Invalid job")
    job_id, kind, priority = job["job_id"], job["kind"], job["priority"]
    if not isinstance(job_id, str) or not _ID.fullmatch(job_id):
        raise ValueError("Invalid job_id")
    if kind not in ("deterministic_logic", "small_model", "gpu_inference", "cloud_inference", "batch_low"):
        raise ValueError("Invalid job kind")
    if priority not in PRIORITIES:
        raise ValueError("Invalid priority")
    if kind == "deterministic_logic":
        route = "deterministic"
    elif kind == "small_model":
        route = "small_local"
    elif kind == "gpu_inference":
        route = "dedicated_gpu"
    elif kind == "cloud_inference":
        if not profile["cloud_permitted"]:
            raise ValueError("Cloud inference not permitted")
        route = "cloud_permitted"
    else:
        route = "deferred"
    return {
        "job_id": job_id,
        "kind": kind,
        "priority": priority,
        "route": route,
        "wake_on_lan": bool(profile["wol_enabled"] and route == "dedicated_gpu"),
        "cancelable": priority != "protected",
        "bounded_retries": 3 if priority != "protected" else 0,
        "interrupt_protected_work": False,
        "authority": "none",
    }


def _strict_bool(value, name):
    if value is True or value is False:
        return value
    raise ValueError(f"Invalid {name}")


def schedule_jobs(enrollment, jobs, compute_ready=False, model_ready=False, protected_active=False):
    profile = ai_compute_scheduler_enrollment(enrollment)[0]
    if not isinstance(jobs, list) or len(jobs) > 64:
        raise ValueError("Invalid jobs")
    if any(x is not True and x is not False for x in (compute_ready, model_ready, protected_active)):
        raise ValueError("Invalid readiness flags")
    queued, deferred, rejected = [], [], []
    seen_ids = set()
    for job in jobs:
        classified = classify_job(job, profile)
        if classified["job_id"] in seen_ids:
            raise ValueError("Duplicate job_id")
        seen_ids.add(classified["job_id"])
        if protected_active and classified["route"] == "dedicated_gpu" and classified["priority"] != "protected":
            deferred.append({**classified, "reason": "protected_workload_active"})
            continue
        if classified["route"] == "dedicated_gpu" and not compute_ready:
            deferred.append({**classified, "reason": "compute_not_ready", "wol_requested": classified["wake_on_lan"]})
            continue
        if classified["route"] in ("small_local", "dedicated_gpu") and not model_ready and classified["kind"] != "deterministic_logic":
            deferred.append({**classified, "reason": "model_not_ready"})
            continue
        if classified["route"] == "deferred":
            deferred.append({**classified, "reason": "batch_deferred"})
            continue
        if classified["route"] not in ROUTES:
            rejected.append(classified)
            continue
        # Snapshot label only — durable lease/claim lives in ai_compute_scheduler_jobs.
        queued.append({**classified, "state": "queued", "persistent": False})
    return {
        "control_plane": profile["control_plane"],
        "queued": queued,
        "deferred": deferred,
        "rejected": rejected,
        "idle_shutdown_protected": True,
        "interrupt_protected_work": False,
        "authority": "none",
    }


def ai_compute_scheduler_collect(database, enrollment, jobs, readiness=None, now=None):
    if readiness is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    readiness = readiness if isinstance(readiness, dict) else {}
    # BUG-233: string "false" must not coerce to True.
    result = schedule_jobs(
        enrollment,
        jobs,
        compute_ready=_strict_bool(readiness.get("compute_ready", False), "compute_ready"),
        model_ready=_strict_bool(readiness.get("model_ready", False), "model_ready"),
        protected_active=_strict_bool(readiness.get("protected_active", True), "protected_active"),
    )
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS ai_compute_scheduler_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed FROM ai_compute_scheduler_latest WHERE scope=?", ("scheduler",)).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO ai_compute_scheduler_latest VALUES (?,?,?)",
            ("scheduler", now, json.dumps(result)),
        )


def ai_compute_scheduler_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_compute_scheduler_latest'").fetchone():
            return {"queued": [], "deferred": [], "authority": "none", "interrupt_protected_work": False, "idle_shutdown_protected": True}
        row = db.execute("SELECT observed,result FROM ai_compute_scheduler_latest WHERE scope=? LIMIT 1", ("scheduler",)).fetchone()
    if not row:
        return {"queued": [], "deferred": [], "authority": "none", "interrupt_protected_work": False, "idle_shutdown_protected": True}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1800:
        value["status"] = "stale"
    value["authority"] = "none"
    value["interrupt_protected_work"] = False
    value["idle_shutdown_protected"] = True
    value["observed"] = stamp
    return value


def ai_compute_scheduler_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_AI_COMPUTE_SCHEDULER_ENABLED") == "1":
                ai_compute_scheduler_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_AI_COMPUTE_SCHEDULER_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_AI_COMPUTE_SCHEDULER_JOBS", "[]")),
                    live_payload_or_skip("INFRAOPS_AI_COMPUTE_SCHEDULER_TEST_INJECT", "INFRAOPS_AI_COMPUTE_SCHEDULER_READINESS", "{}"),
                )
        except Exception as exc:
            log_worker_failure('ai_compute_scheduler', exc)
        time.sleep(60)
