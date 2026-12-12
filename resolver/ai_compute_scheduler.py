"""F100: durable inference scheduling on NUC control plane — extends ai_power, never interrupts protected work."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import uuid
import math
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
        if protected_active and classified["route"] == "dedicated_gpu":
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
        # Persistence is established by collect, not by classification.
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


def ai_scheduler_job_schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS ai_compute_scheduler_jobs (
        control_plane TEXT NOT NULL, job_id TEXT NOT NULL, kind TEXT NOT NULL,
        priority TEXT NOT NULL, route TEXT NOT NULL, state TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0, max_retries INTEGER NOT NULL,
        token TEXT, lease_until REAL, updated REAL NOT NULL, result TEXT,
        PRIMARY KEY(control_plane,job_id))""")


def ai_scheduler_claim(database, control_plane, job_id, *, readiness, now=None, lease_seconds=300):
    """Claim a persisted inference job; expired ownership is uncertain, never replayed."""
    now = time.time() if now is None else now
    if type(now) not in (int,float) or not math.isfinite(now) or type(lease_seconds) is not int or not 1 <= lease_seconds <= 1800:
        raise ValueError("Invalid lease")
    if not isinstance(readiness, dict):
        return None
    stamp = readiness.get("observed")
    if type(stamp) not in (int,float) or not math.isfinite(stamp) or not -5 <= now-stamp <= 60:
        return None
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        ai_scheduler_job_schema(db)
        db.execute("UPDATE ai_compute_scheduler_jobs SET state='uncertain',updated=? WHERE state='claimed' AND lease_until<=?", (now,now))
        row = db.execute("SELECT route,priority,state,attempts,max_retries FROM ai_compute_scheduler_jobs WHERE control_plane=? AND job_id=?", (control_plane,job_id)).fetchone()
        if not row or row[2] != "queued" or row[3] > row[4]:
            return None
        route = row[0]
        if route == "dedicated_gpu":
            if readiness.get("compute_ready") is not True or readiness.get("model_ready") is not True or readiness.get("protected_active") is not False:
                return None
            if db.execute("SELECT 1 FROM ai_compute_scheduler_jobs WHERE control_plane=? AND route='dedicated_gpu' AND state IN ('claimed','uncertain')", (control_plane,)).fetchone():
                return None
        elif route == "small_local" and readiness.get("model_ready") is not True:
            return None
        elif route == "cloud_permitted" and readiness.get("cloud_permitted") is not True:
            return None
        elif route == "deferred":
            return None
        token = uuid.uuid4().hex
        if db.execute("UPDATE ai_compute_scheduler_jobs SET state='claimed',attempts=attempts+1,token=?,lease_until=?,updated=? WHERE control_plane=? AND job_id=? AND state='queued'", (token,now+lease_seconds,now,control_plane,job_id)).rowcount != 1:
            return None
        return token


def ai_scheduler_renew(database, control_plane, job_id, token, *, now=None, lease_seconds=300):
    now = time.time() if now is None else now
    if type(now) not in (int,float) or not math.isfinite(now) or type(lease_seconds) is not int or not 1 <= lease_seconds <= 1800:
        raise ValueError("Invalid lease")
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        ai_scheduler_job_schema(db)
        return db.execute("UPDATE ai_compute_scheduler_jobs SET lease_until=MAX(lease_until,?),updated=? WHERE control_plane=? AND job_id=? AND token=? AND state='claimed' AND lease_until>? AND updated<=?", (now+lease_seconds,now,control_plane,job_id,token,now,now)).rowcount == 1


def ai_scheduler_finish(database, control_plane, job_id, token, outcome, *, now=None):
    """Only the current owner can finish. Retry requires confirmed no execution."""
    now = time.time() if now is None else now
    if outcome not in ("completed","failed","not_started","uncertain"):
        raise ValueError("Invalid outcome")
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        ai_scheduler_job_schema(db)
        row = db.execute("SELECT attempts,max_retries,lease_until FROM ai_compute_scheduler_jobs WHERE control_plane=? AND job_id=? AND token=? AND state='claimed'", (control_plane,job_id,token)).fetchone()
        if not row:
            return False
        state = "uncertain" if row[2] <= now else ("queued" if outcome=="not_started" and row[0]<=row[1] else "failed" if outcome=="not_started" else outcome)
        return db.execute("UPDATE ai_compute_scheduler_jobs SET state=?,token=CASE WHEN ?='uncertain' THEN token ELSE NULL END,lease_until=NULL,updated=? WHERE control_plane=? AND job_id=? AND token=? AND state='claimed'", (state,state,now,control_plane,job_id,token)).rowcount == 1


def ai_scheduler_reconcile(database, control_plane, job_id, token, *, proof_reader, now=None):
    """Trusted local executor adapter supplies terminal, identity-bound evidence.
    Never requeue an ambiguous inference; only settle after verified quiescence.
    """
    now = time.time() if now is None else now
    if not callable(proof_reader) or not isinstance(token,str) or not re.fullmatch(r"[a-f0-9]{32}",token):
        return False
    proof = proof_reader(control_plane,job_id,token)
    if not isinstance(proof,dict) or proof.get("control_plane") != control_plane or proof.get("job_id") != job_id or proof.get("token") != token or proof.get("quiescent") is not True or proof.get("outcome") not in ("completed","failed"):
        return False
    stamp = proof.get("observed")
    if type(stamp) not in (int,float) or not math.isfinite(stamp) or not -5 <= now-stamp <= 60:
        return False
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        ai_scheduler_job_schema(db)
        return db.execute("UPDATE ai_compute_scheduler_jobs SET state=?,token=NULL,lease_until=NULL,updated=?,result=? WHERE control_plane=? AND job_id=? AND token=? AND state='uncertain' AND updated<=?",(proof["outcome"],now,json.dumps({"reconciled":True,"observed":stamp}),control_plane,job_id,token,stamp)).rowcount == 1


def ai_scheduler_ledger(database):
    with closing(sqlite3.connect(database)) as db, db:
        ai_scheduler_job_schema(db)
        return [{"control_plane":r[0],"job_id":r[1],"route":r[2],"state":r[3],"attempts":r[4],"updated":r[5]} for r in db.execute("SELECT control_plane,job_id,route,state,attempts,updated FROM ai_compute_scheduler_jobs ORDER BY updated DESC LIMIT 256")]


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
        ai_scheduler_job_schema(db)
        active_ids = {job["job_id"] for group in ("queued","deferred") for job in result[group]}
        for (jid,) in db.execute("SELECT job_id FROM ai_compute_scheduler_jobs WHERE control_plane=? AND state IN ('queued','deferred')",(result["control_plane"],)).fetchall():
            if jid not in active_ids:
                db.execute("UPDATE ai_compute_scheduler_jobs SET state='withdrawn',updated=? WHERE control_plane=? AND job_id=? AND state IN ('queued','deferred')",(now,result["control_plane"],jid))
        for group in ("queued","deferred"):
            for job in result[group]:
                key = (result["control_plane"],job["job_id"])
                existing = db.execute("SELECT kind,priority,route,state FROM ai_compute_scheduler_jobs WHERE control_plane=? AND job_id=?",key).fetchone()
                if existing and existing[:3] != (job["kind"],job["priority"],job["route"]):
                    raise ValueError("Job identity reused with different contract")
                if not existing:
                    db.execute("INSERT INTO ai_compute_scheduler_jobs(control_plane,job_id,kind,priority,route,state,max_retries,updated) VALUES (?,?,?,?,?,?,?,?)",(*key,job["kind"],job["priority"],job["route"],group,job["bounded_retries"],now))
                elif existing[3] in ("queued","deferred"):
                    db.execute("UPDATE ai_compute_scheduler_jobs SET state=?,updated=? WHERE control_plane=? AND job_id=?", (group,now,*key))
                job["persistent"] = True
                job["state"] = db.execute("SELECT state FROM ai_compute_scheduler_jobs WHERE control_plane=? AND job_id=?",key).fetchone()[0]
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
    value["ledger"] = ai_scheduler_ledger(database)
    states = {(j["control_plane"],j["job_id"]):j for j in value["ledger"]}
    for group in ("queued","deferred"):
        value[group] = [{**job,"state":group,"attempts":states[(value["control_plane"],job["job_id"])]["attempts"]}
                        for job in value.get(group,[]) if (value["control_plane"],job["job_id"]) in states and states[(value["control_plane"],job["job_id"])]["state"] == group]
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
