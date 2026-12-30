"""JARVIS 3.1 adaptive recovery. Historical evidence is never write authority."""
import hashlib
import json
import math
import os
import re
import sqlite3
import time
from contextlib import closing

ADAPTIVE_SCHEMA_VERSION = 1
OUTCOME_STATES = (
    "VERIFIED_SUCCESS",
    "VERIFIED_FAILURE",
    "RELAPSED",
    "SPONTANEOUS_RECOVERY",
    "UNVERIFIED",
    "INSUFFICIENT_EVIDENCE",
    "MEMORY_UNAVAILABLE",
)
DECISIONS = (
    "REUSE_VERIFIED_RUNBOOK",
    "DIAGNOSE_FIRST",
    "INVESTIGATE_UPSTREAM",
    "WAIT_FOR_EVIDENCE",
    "ALTERNATIVE_REMEDIATION",
    "SUPPRESS_REPEATED_REPAIR",
    "ESCALATE_TO_OPERATOR",
    "OBSERVE_RECOVERY",
)
MODES = ("DISABLED", "SHADOW", "ENFORCED")
FEEDBACK_VERDICTS = (
    "helpful",
    "incorrect_diagnosis",
    "incorrect_recommendation",
    "repair_unsuccessful",
    "repair_successful",
    "additional_review_required",
)
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_HASH = re.compile(r"[a-f0-9]{64}")
_SECRET = re.compile(r"(password|token|secret|authorization|api[_-]?key|bearer\s)", re.I)
DEFAULT_CHECKPOINTS = (("immediate", 0), ("m5", 300), ("m30", 1800))
ACTION_IDS = {
    ("ubuntu", "start"): "linux_service_start",
    ("ubuntu", "restart"): "linux_service_restart",
    ("technitium", "start"): "technitium_service_start",
    ("technitium", "restart"): "technitium_service_restart",
    ("docker", "start"): "docker_container_start",
    ("alloy", "start"): "alloy_start",
}


def _finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def _now(now):
    stamp = time.time() if now is None else now
    if not _finite(stamp) or stamp < 0:
        raise ValueError("Invalid adaptive recovery time")
    return float(stamp)


def _adaptive_sqlite(database, timeout=5.0):
    db = sqlite3.connect(database, timeout=timeout)
    db.execute("PRAGMA busy_timeout=%d" % int(timeout * 1000))
    return db


def adaptive_recovery_config(environ=None):
    env = os.environ if environ is None else environ
    def _int(name, default, lo, hi):
        raw = env.get(name)
        if raw in (None, ""):
            return default
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return default
        return value if lo <= value <= hi else default
    mode = str(env.get("INFRAOPS_ADAPTIVE_RECOVERY_MODE") or "DISABLED").upper()
    if mode not in MODES:
        mode = "DISABLED"
    sites = {}
    raw_sites = env.get("INFRAOPS_ADAPTIVE_RECOVERY_SITES") or "{}"
    try:
        parsed = json.loads(raw_sites)
        if isinstance(parsed, dict):
            for site, value in parsed.items():
                if isinstance(site, str) and _ID.fullmatch(site) and str(value).upper() in MODES:
                    sites[site] = str(value).upper()
    except (TypeError, ValueError):
        sites = {}
    return {
        "mode": mode,
        "sites": sites,
        "failed_window": _int("INFRAOPS_ADAPTIVE_FAILED_WINDOW_SECONDS", 7 * 86400, 60, 30 * 86400),
        "relapse_cooldown": _int("INFRAOPS_ADAPTIVE_RELAPSE_COOLDOWN_SECONDS", 86400, 60, 7 * 86400),
        "checkpoint_m5": _int("INFRAOPS_ADAPTIVE_CHECKPOINT_M5_SECONDS", 300, 30, 3600),
        "checkpoint_m30": _int("INFRAOPS_ADAPTIVE_CHECKPOINT_M30_SECONDS", 1800, 60, 7200),
        "recurrence_window": _int("INFRAOPS_ADAPTIVE_RECURRENCE_SECONDS", 86400, 300, 7 * 86400),
        "freshness": _int("INFRAOPS_ADAPTIVE_FRESHNESS_SECONDS", 120, 15, 900),
        "retention": _int("INFRAOPS_ADAPTIVE_RETENTION_SECONDS", 90 * 86400, 86400, 365 * 86400),
        "diagnostic_budget": 3,
        "authority": "none",
        "production_go": False,
    }


def adaptive_recovery_mode(site=None, environ=None):
    cfg = adaptive_recovery_config(environ)
    if isinstance(site, str) and site in cfg["sites"]:
        return cfg["sites"][site]
    return cfg["mode"]


def adaptive_action_id(kind, action="start"):
    return ACTION_IDS.get((kind, action), "unclassified")


def adaptive_target_hash(site, device, service=""):
    payload = json.dumps({"site": site or "", "device": device or "", "service": service or ""}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def adaptive_enrollment_digest(kind, device, service, enrollment_revision):
    payload = json.dumps(
        {"kind": kind or "", "device": device or "", "service": service or "", "revision": enrollment_revision or ""},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def _canonical(record):
    keys = (
        "incident", "generation", "site", "device", "service", "fingerprint", "enrollment_digest",
        "category", "symptoms", "confirmed_root_cause", "suspected_root_cause", "diagnostic_evidence",
        "selected_remediation", "execution_result", "verification_result", "recovery_seconds",
        "stability_seconds", "recurrence", "operator_feedback", "evidence_ts", "confidence",
        "uncertainty", "outcome_state", "action_id", "dispatch_id",
    )
    payload = {}
    for key in keys:
        value = record.get(key)
        if key in ("recovery_seconds", "stability_seconds", "evidence_ts", "confidence") and _finite(value):
            value = float(value)
        if key == "generation" and value is not None:
            value = int(value)
        payload[key] = value
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _integrity(record):
    return hashlib.sha256(_canonical(record).encode()).hexdigest()


def adaptive_recovery_ensure_schema(db):
    db.execute(
        """CREATE TABLE IF NOT EXISTS adaptive_recovery_meta (
            key TEXT PRIMARY KEY, value TEXT NOT NULL)"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS adaptive_incident_memory (
            id TEXT PRIMARY KEY, incident TEXT NOT NULL, generation INTEGER NOT NULL,
            site TEXT NOT NULL, device TEXT NOT NULL, service TEXT NOT NULL,
            fingerprint TEXT NOT NULL, enrollment_digest TEXT NOT NULL, category TEXT NOT NULL,
            symptoms TEXT NOT NULL, confirmed_root_cause TEXT, suspected_root_cause TEXT,
            diagnostic_evidence TEXT NOT NULL, selected_remediation TEXT, execution_result TEXT,
            verification_result TEXT, recovery_seconds REAL, stability_seconds REAL,
            recurrence TEXT NOT NULL, operator_feedback TEXT, evidence_ts REAL NOT NULL,
            confidence REAL, uncertainty TEXT NOT NULL, outcome_state TEXT NOT NULL,
            action_id TEXT, dispatch_id TEXT, integrity TEXT NOT NULL, created REAL NOT NULL,
            UNIQUE(incident, generation))"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS adaptive_stability (
            incident TEXT NOT NULL, generation INTEGER NOT NULL, site TEXT NOT NULL,
            device TEXT NOT NULL, action_id TEXT, verified_at REAL NOT NULL,
            checkpoint TEXT NOT NULL, due_at REAL NOT NULL, observed_at REAL,
            sample_status TEXT, projection TEXT NOT NULL,
            PRIMARY KEY (incident, generation, checkpoint))"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS adaptive_cooldowns (
            site TEXT NOT NULL, device TEXT NOT NULL, fingerprint TEXT NOT NULL,
            action_id TEXT NOT NULL, enrollment_digest TEXT NOT NULL,
            started REAL NOT NULL, expires REAL NOT NULL, reason TEXT NOT NULL,
            PRIMARY KEY (site, device, fingerprint, action_id, enrollment_digest))"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS adaptive_decisions (
            incident TEXT NOT NULL, generation INTEGER NOT NULL, decided_at REAL NOT NULL,
            mode TEXT NOT NULL, decision TEXT NOT NULL, payload TEXT NOT NULL,
            PRIMARY KEY (incident, generation))"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS adaptive_feedback (
            incident TEXT NOT NULL, generation INTEGER NOT NULL, verdict TEXT NOT NULL,
            reason TEXT NOT NULL, submitted REAL NOT NULL,
            PRIMARY KEY (incident, generation, verdict))"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS adaptive_diagnostics (
            incident TEXT NOT NULL, generation INTEGER NOT NULL, check_id TEXT NOT NULL,
            status TEXT NOT NULL, observed REAL NOT NULL,
            PRIMARY KEY (incident, generation, check_id))"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS adaptive_escalations (
            incident TEXT NOT NULL, generation INTEGER NOT NULL, issued REAL NOT NULL,
            PRIMARY KEY (incident, generation))"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS failed_attempt_memory (
            seq INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, operation TEXT NOT NULL,
            target_hash TEXT NOT NULL, enrollment_digest TEXT NOT NULL, reason TEXT NOT NULL,
            observed REAL NOT NULL)"""
    )
    db.execute("CREATE INDEX IF NOT EXISTS adaptive_memory_context ON adaptive_incident_memory(site,device,fingerprint,enrollment_digest,evidence_ts)")
    db.execute("CREATE INDEX IF NOT EXISTS failed_attempt_lookup ON failed_attempt_memory(fingerprint,operation,target_hash,enrollment_digest,observed)")
    db.execute(
        "INSERT OR REPLACE INTO adaptive_recovery_meta(key,value) VALUES ('schema_version',?)",
        (str(ADAPTIVE_SCHEMA_VERSION),),
    )


def adaptive_recovery_migrate(database, now=None):
    stamp = _now(now)
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        db.execute(
            "INSERT OR REPLACE INTO adaptive_recovery_meta(key,value) VALUES ('migrated_at',?)",
            (str(stamp),),
        )
        db.commit()
    return {"schema_version": ADAPTIVE_SCHEMA_VERSION, "authority": "none"}


def _reject_secrets(value):
    blob = json.dumps(value, default=str) if not isinstance(value, str) else value
    if _SECRET.search(blob or ""):
        raise ValueError("Adaptive memory refused secret-like content")


def adaptive_memory_record(database, record, now=None):
    stamp = _now(now)
    required = ("incident", "generation", "site", "device", "fingerprint", "enrollment_digest", "outcome_state")
    if not isinstance(record, dict) or any(record.get(key) in (None, "") for key in required):
        raise ValueError("Incomplete adaptive incident record")
    if record["outcome_state"] not in OUTCOME_STATES:
        raise ValueError("Invalid outcome state")
    if not _HASH.fullmatch(str(record["enrollment_digest"])):
        raise ValueError("Invalid enrollment digest")
    for key in ("symptoms", "diagnostic_evidence", "recurrence", "confirmed_root_cause", "suspected_root_cause", "operator_feedback"):
        if key in record and record[key] is not None:
            _reject_secrets(record[key])
    payload = {
        "incident": str(record["incident"])[:128],
        "generation": int(record["generation"]),
        "site": str(record["site"])[:64],
        "device": str(record["device"])[:128],
        "service": str(record.get("service") or "")[:128],
        "fingerprint": str(record["fingerprint"])[:256],
        "enrollment_digest": record["enrollment_digest"],
        "category": str(record.get("category") or "service")[:64],
        "symptoms": json.dumps(record.get("symptoms") or [], ensure_ascii=True)[:4000],
        "confirmed_root_cause": None if not record.get("confirmed_root_cause") else str(record.get("confirmed_root_cause"))[:500],
        "suspected_root_cause": None if not record.get("suspected_root_cause") else str(record.get("suspected_root_cause"))[:500],
        "diagnostic_evidence": json.dumps(record.get("diagnostic_evidence") or [], ensure_ascii=True)[:8000],
        "selected_remediation": None if not record.get("selected_remediation") else str(record.get("selected_remediation"))[:128],
        "execution_result": None if not record.get("execution_result") else str(record.get("execution_result"))[:64],
        "verification_result": None if not record.get("verification_result") else str(record.get("verification_result"))[:64],
        "recovery_seconds": record.get("recovery_seconds"),
        "stability_seconds": record.get("stability_seconds"),
        "recurrence": json.dumps(record.get("recurrence") or {}, ensure_ascii=True)[:2000],
        "operator_feedback": None if not record.get("operator_feedback") else str(record.get("operator_feedback"))[:64],
        "evidence_ts": float(record.get("evidence_ts") or stamp),
        "confidence": record.get("confidence"),
        "uncertainty": str(record.get("uncertainty") or "unknown")[:64],
        "outcome_state": record["outcome_state"],
        "action_id": None if not record.get("action_id") else str(record.get("action_id"))[:128],
        "dispatch_id": None if not record.get("dispatch_id") else str(record.get("dispatch_id"))[:128],
    }
    payload["integrity"] = _integrity(payload)
    ident = payload["incident"] + ":" + str(payload["generation"])
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        existing = db.execute("SELECT integrity,outcome_state FROM adaptive_incident_memory WHERE id=?", (ident,)).fetchone()
        if existing:
            db.commit()
            return {"id": ident, "duplicate": True, "outcome_state": existing[1], "authority": "none"}
        db.execute(
            """INSERT INTO adaptive_incident_memory(
                id,incident,generation,site,device,service,fingerprint,enrollment_digest,category,symptoms,
                confirmed_root_cause,suspected_root_cause,diagnostic_evidence,selected_remediation,
                execution_result,verification_result,recovery_seconds,stability_seconds,recurrence,
                operator_feedback,evidence_ts,confidence,uncertainty,outcome_state,action_id,dispatch_id,
                integrity,created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                ident, payload["incident"], payload["generation"], payload["site"], payload["device"],
                payload["service"], payload["fingerprint"], payload["enrollment_digest"], payload["category"],
                payload["symptoms"], payload["confirmed_root_cause"], payload["suspected_root_cause"],
                payload["diagnostic_evidence"], payload["selected_remediation"], payload["execution_result"],
                payload["verification_result"], payload["recovery_seconds"], payload["stability_seconds"],
                payload["recurrence"], payload["operator_feedback"], payload["evidence_ts"], payload["confidence"],
                payload["uncertainty"], payload["outcome_state"], payload["action_id"], payload["dispatch_id"],
                payload["integrity"], stamp,
            ),
        )
        cfg = adaptive_recovery_config()
        db.execute("DELETE FROM adaptive_incident_memory WHERE created < ?", (stamp - cfg["retention"],))
        db.commit()
    return {"id": ident, "duplicate": False, "outcome_state": payload["outcome_state"], "authority": "none"}


def _row_to_record(row):
    keys = (
        "id", "incident", "generation", "site", "device", "service", "fingerprint", "enrollment_digest",
        "category", "symptoms", "confirmed_root_cause", "suspected_root_cause", "diagnostic_evidence",
        "selected_remediation", "execution_result", "verification_result", "recovery_seconds",
        "stability_seconds", "recurrence", "operator_feedback", "evidence_ts", "confidence",
        "uncertainty", "outcome_state", "action_id", "dispatch_id", "integrity", "created",
    )
    record = dict(zip(keys, row))
    check = dict(record)
    if _integrity(check) != record["integrity"]:
        record["outcome_state"] = "INSUFFICIENT_EVIDENCE"
        record["corrupt"] = True
    return record


def adaptive_memory_lookup(database, *, site, device, fingerprint, enrollment_digest, now=None, service=""):
    stamp = _now(now)
    cfg = adaptive_recovery_config()
    try:
        with closing(_adaptive_sqlite(database)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='adaptive_incident_memory'").fetchone():
                return {"status": "MEMORY_UNAVAILABLE", "exact": [], "similar": [], "authority": "none"}
            rows = db.execute(
                """SELECT id,incident,generation,site,device,service,fingerprint,enrollment_digest,category,symptoms,
                          confirmed_root_cause,suspected_root_cause,diagnostic_evidence,selected_remediation,
                          execution_result,verification_result,recovery_seconds,stability_seconds,recurrence,
                          operator_feedback,evidence_ts,confidence,uncertainty,outcome_state,action_id,dispatch_id,
                          integrity,created
                   FROM adaptive_incident_memory
                   WHERE evidence_ts BETWEEN ? AND ?
                   ORDER BY evidence_ts DESC LIMIT 200""",
                (stamp - cfg["retention"], stamp + 5),
            ).fetchall()
    except sqlite3.Error:
        return {"status": "MEMORY_UNAVAILABLE", "exact": [], "similar": [], "authority": "none"}
    exact, similar = [], []
    for row in rows:
        record = _row_to_record(row)
        fresh = stamp - float(record["evidence_ts"]) <= cfg["retention"]
        if not fresh:
            continue
        same_target = record["site"] == site and record["device"] == device and (not service or record["service"] == service)
        same_enroll = record["enrollment_digest"] == enrollment_digest
        if same_target and same_enroll and record["fingerprint"] == fingerprint and not record.get("corrupt"):
            exact.append(record)
        elif (record["fingerprint"] == fingerprint or same_target) and not (same_target and same_enroll and record["fingerprint"] == fingerprint):
            similar.append(record)
    return {
        "status": "OK" if exact or similar else "EMPTY",
        "exact": exact,
        "similar": similar[:20],
        "authority": "none",
    }


def failed_attempt_lookup(database, fingerprint, operation, target_hash, enrollment_digest, now=None, window=None):
    stamp = _now(now)
    cfg = adaptive_recovery_config()
    window = cfg["failed_window"] if window is None else window
    if not isinstance(fingerprint, str) or not isinstance(operation, str) or not _HASH.fullmatch(str(target_hash or "")) or not _HASH.fullmatch(str(enrollment_digest or "")):
        return {"state": "INSUFFICIENT_EVIDENCE", "blocked": True, "reason": "invalid_identity", "authority": "none"}
    try:
        with closing(_adaptive_sqlite(database)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='failed_attempt_memory'").fetchone():
                return {"state": "MEMORY_UNAVAILABLE", "blocked": True, "reason": "failed_attempt_table_absent", "authority": "none"}
            row = db.execute(
                """SELECT reason,observed FROM failed_attempt_memory
                   WHERE fingerprint=? AND operation=? AND target_hash=? AND enrollment_digest=?
                     AND observed BETWEEN ? AND ? ORDER BY observed DESC LIMIT 1""",
                (fingerprint, operation, target_hash, enrollment_digest, stamp - window, stamp + 5),
            ).fetchone()
    except sqlite3.Error:
        return {"state": "MEMORY_UNAVAILABLE", "blocked": True, "reason": "memory_unavailable", "authority": "none"}
    if not row:
        return {"state": "EMPTY", "blocked": False, "reason": None, "authority": "none"}
    return {"state": "VERIFIED_FAILURE", "blocked": True, "reason": row[0], "observed": row[1], "authority": "none"}


def failed_attempt_record_on(db, fingerprint, operation, target_hash, enrollment_digest, reason, now=None):
    stamp = _now(now)
    if reason not in ("escalated", "verification_failed", "degraded", "ineffective", "incorrect_hypothesis"):
        raise ValueError("Invalid failed attempt reason")
    adaptive_recovery_ensure_schema(db)
    db.execute(
        "INSERT INTO failed_attempt_memory(fingerprint,operation,target_hash,enrollment_digest,reason,observed) VALUES (?,?,?,?,?,?)",
        (fingerprint, operation, target_hash, enrollment_digest, reason, stamp),
    )
    db.execute("DELETE FROM failed_attempt_memory WHERE seq <= (SELECT COALESCE(MAX(seq),0)-5000 FROM failed_attempt_memory)")
    return True


def adaptive_cooldown_get(database, site, device, fingerprint, action_id, enrollment_digest, now=None):
    stamp = _now(now)
    try:
        with closing(_adaptive_sqlite(database)) as db:
            adaptive_recovery_ensure_schema(db)
            row = db.execute(
                """SELECT started,expires,reason FROM adaptive_cooldowns
                   WHERE site=? AND device=? AND fingerprint=? AND action_id=? AND enrollment_digest=?""",
                (site, device, fingerprint, action_id, enrollment_digest),
            ).fetchone()
            db.commit()
    except sqlite3.Error:
        return {"active": True, "state": "MEMORY_UNAVAILABLE", "authority": "none"}
    if not row:
        return {"active": False, "state": "EMPTY", "authority": "none"}
    if stamp >= row[1]:
        return {"active": False, "state": "EXPIRED", "started": row[0], "expires": row[1], "reason": row[2], "authority": "none"}
    return {"active": True, "state": "RELAPSED", "started": row[0], "expires": row[1], "reason": row[2], "authority": "none"}


def adaptive_cooldown_start(database, site, device, fingerprint, action_id, enrollment_digest, reason, now=None):
    stamp = _now(now)
    cfg = adaptive_recovery_config()
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        row = db.execute(
            """SELECT started,expires FROM adaptive_cooldowns
               WHERE site=? AND device=? AND fingerprint=? AND action_id=? AND enrollment_digest=?""",
            (site, device, fingerprint, action_id, enrollment_digest),
        ).fetchone()
        if row and stamp < row[1]:
            db.commit()
            return {"started": row[0], "expires": row[1], "extended": False, "authority": "none"}
        expires = stamp + cfg["relapse_cooldown"]
        db.execute(
            """INSERT OR REPLACE INTO adaptive_cooldowns(
                site,device,fingerprint,action_id,enrollment_digest,started,expires,reason)
               VALUES (?,?,?,?,?,?,?,?)""",
            (site, device, fingerprint, action_id, enrollment_digest, stamp, expires, reason),
        )
        db.commit()
    return {"started": stamp, "expires": expires, "extended": False, "authority": "none"}


def adaptive_stability_schedule(database, incident, generation, site, device, action_id, verified_at, now=None):
    stamp = _now(now)
    cfg = adaptive_recovery_config()
    checkpoints = (("immediate", 0), ("m5", cfg["checkpoint_m5"]), ("m30", cfg["checkpoint_m30"]))
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        for name, delay in checkpoints:
            db.execute(
                """INSERT OR IGNORE INTO adaptive_stability(
                    incident,generation,site,device,action_id,verified_at,checkpoint,due_at,observed_at,sample_status,projection)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (incident, generation, site, device, action_id, verified_at, name, verified_at + delay, stamp if delay == 0 else None, "healthy" if delay == 0 else None, "verified" if delay == 0 else "pending"),
            )
        db.commit()
    return {"scheduled": [name for name, _ in checkpoints], "reservation_held": False, "authority": "none"}


def adaptive_stability_observe(database, incident, generation, checkpoint, sample, now=None):
    stamp = _now(now)
    cfg = adaptive_recovery_config()
    status = "missing"
    sample_time = None
    if isinstance(sample, dict):
        status = sample.get("status") if sample.get("status") in ("healthy", "unhealthy", "unknown", "stale") else "unknown"
        sample_time = sample.get("sample_time")
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        row = db.execute(
            "SELECT verified_at,due_at,projection FROM adaptive_stability WHERE incident=? AND generation=? AND checkpoint=?",
            (incident, generation, checkpoint),
        ).fetchone()
        if not row:
            db.commit()
            return {"projection": "INSUFFICIENT_EVIDENCE", "authority": "none"}
        if sample_time is None or not _finite(sample_time) or abs(stamp - float(sample_time)) > cfg["freshness"] or status in ("unknown", "stale", "missing"):
            projection = "unknown"
            status = "stale" if status == "stale" else "missing" if sample_time is None else status
        elif status == "unhealthy":
            projection = "relapsed"
        else:
            projection = "stable" if checkpoint == "m30" else "verified"
        db.execute(
            """UPDATE adaptive_stability SET observed_at=?,sample_status=?,projection=?
               WHERE incident=? AND generation=? AND checkpoint=?""",
            (stamp, status, projection, incident, generation, checkpoint),
        )
        db.commit()
    return {"projection": projection, "sample_status": status, "authority": "none"}


def adaptive_stability_project(database, incident, generation, now=None, recurrent=False):
    stamp = _now(now)
    try:
        with closing(_adaptive_sqlite(database)) as db:
            adaptive_recovery_ensure_schema(db)
            rows = db.execute(
                "SELECT checkpoint,due_at,observed_at,sample_status,projection,verified_at FROM adaptive_stability WHERE incident=? AND generation=?",
                (incident, generation),
            ).fetchall()
            db.commit()
    except sqlite3.Error:
        return {"state": "MEMORY_UNAVAILABLE", "authority": "none"}
    if not rows:
        return {"state": "UNVERIFIED", "authority": "none"}
    by_name = {row[0]: row for row in rows}
    if recurrent:
        return {"state": "RELAPSED", "checkpoints": by_name, "authority": "none"}
    pending = [row for row in rows if row[4] == "pending" and stamp < row[1]]
    unknown = [row for row in rows if row[4] in ("unknown", "pending") and stamp >= row[1] - 0]
    relapsed = [row for row in rows if row[4] == "relapsed"]
    if relapsed:
        return {"state": "RELAPSED", "authority": "none"}
    if any(row[4] == "unknown" or (row[4] == "pending" and stamp >= row[1]) for row in rows):
        return {"state": "INSUFFICIENT_EVIDENCE", "stability": "UNKNOWN", "authority": "none"}
    if pending:
        return {"state": "OBSERVE_RECOVERY", "authority": "none"}
    if by_name.get("m30") and by_name["m30"][4] == "stable" and by_name.get("m5") and by_name["m5"][4] in ("verified", "stable"):
        duration = (by_name["m30"][2] or stamp) - by_name["m30"][5]
        return {"state": "VERIFIED_SUCCESS", "stability_seconds": duration, "authority": "none"}
    return {"state": "UNVERIFIED", "authority": "none"}


def adaptive_stability_due(database, now=None):
    stamp = _now(now)
    try:
        with closing(_adaptive_sqlite(database)) as db:
            adaptive_recovery_ensure_schema(db)
            rows = db.execute(
                """SELECT incident,generation,site,device,action_id,checkpoint,due_at
                   FROM adaptive_stability WHERE projection='pending' AND due_at<=? LIMIT 50""",
                (stamp,),
            ).fetchall()
            db.commit()
    except sqlite3.Error:
        return []
    return [
        {"incident": r[0], "generation": r[1], "site": r[2], "device": r[3], "action_id": r[4], "checkpoint": r[5], "due_at": r[6]}
        for r in rows
    ]


def _stable_first_attempts(exact):
    seen = set()
    count = 0
    for record in exact:
        key = (record["incident"], record["generation"])
        if key in seen:
            continue
        seen.add(key)
        if record.get("corrupt"):
            continue
        if record["outcome_state"] == "VERIFIED_SUCCESS" and record.get("verification_result") == "independent" and record.get("stability_seconds") not in (None, 0):
            count += 1
    return count


def adaptive_recovery_decide(context, now=None):
    stamp = _now(now)
    context = context if isinstance(context, dict) else {}
    mode = context.get("mode") or "DISABLED"
    decision = {
        "decision": "DIAGNOSE_FIRST",
        "reason": "default_diagnosis",
        "supporting_evidence": [],
        "confidence": "unknown",
        "uncertainty": "high",
        "previous_incidents": context.get("previous_incidents") or [],
        "rejected_alternatives": [],
        "required_prerequisites": ["emergency_stop_clear", "enrollment", "independent_verification"],
        "next_verification": "collect_live_evidence",
        "policy_verdict": "deny_write",
        "authority": "none",
        "mode": mode,
        "applies_to_dispatch": mode == "ENFORCED",
        "decided_at": stamp,
    }
    if context.get("emergency_stop") is not False or context.get("policy_denied") or context.get("stale_generation") or context.get("pending_dispatch") or context.get("quarantine"):
        decision.update(decision="ESCALATE_TO_OPERATOR", reason="existing_restriction", policy_verdict="preserve_restriction", next_verification="operator_review")
        return decision
    memory_status = context.get("memory_status")
    if memory_status == "MEMORY_UNAVAILABLE" or context.get("missing_identity") or context.get("contradictory_evidence"):
        decision.update(decision="WAIT_FOR_EVIDENCE", reason="memory_or_identity_unavailable", uncertainty="high", next_verification="read_only_diagnostics")
        return decision
    if context.get("failed_attempt_blocked") or (context.get("cooldown") or {}).get("active"):
        decision.update(
            decision="SUPPRESS_REPEATED_REPAIR",
            reason="same_action_failed_or_relapsed",
            next_verification="investigate_upstream",
            rejected_alternatives=[{"action": context.get("action_id"), "reason": context.get("failed_reason") or "relapse_or_failed_attempt"}],
        )
        if context.get("upstream_unhealthy"):
            decision.update(decision="INVESTIGATE_UPSTREAM", reason="upstream_dependency_unhealthy")
        elif context.get("alternative_action"):
            decision.update(decision="ALTERNATIVE_REMEDIATION", reason="enrolled_alternative_available")
        elif context.get("diagnostics_exhausted"):
            decision.update(decision="ESCALATE_TO_OPERATOR", reason="no_safe_alternative")
        return decision
    if context.get("upstream_unhealthy"):
        decision.update(decision="INVESTIGATE_UPSTREAM", reason="affected_service_may_be_downstream", next_verification="host_or_dependency_check")
        return decision
    if context.get("observation_pending"):
        decision.update(decision="OBSERVE_RECOVERY", reason="post_repair_stability_incomplete", next_verification="stability_checkpoint", policy_verdict="no_new_write")
        return decision
    stable = int(context.get("stable_verified_count") or 0)
    if stable >= 2 and context.get("existing_fast_path_ok") is True and context.get("evidence_fresh") is True:
        decision.update(
            decision="REUSE_VERIFIED_RUNBOOK",
            reason="two_stable_independent_first_attempts",
            confidence="moderate",
            uncertainty="low",
            policy_verdict="live_prerequisites_still_required",
            next_verification="revalidate_before_dispatch",
        )
        return decision
    if context.get("missing_evidence"):
        decision.update(decision="WAIT_FOR_EVIDENCE", reason="incomplete_or_stale_evidence")
        return decision
    decision["policy_verdict"] = "existing_approval_policy"
    return decision


def adaptive_slovak_explanation(decision, evidence=None):
    evidence = evidence if isinstance(evidence, dict) else {}
    kind = (decision or {}).get("decision")
    if kind == "SUPPRESS_REPEATED_REPAIR":
        minutes = evidence.get("stability_minutes")
        if type(minutes) in (int, float):
            return "Posledný reštart služby pomohol iba na %s minút. Rovnakú opravu som dočasne pozastavila a preverujem dostupnosť nadradeného servera." % int(minutes)
        return "Rovnakú opravu som dočasne pozastavila, pretože predchádzajúci pokus nebol stabilný. Ďalší krok je overiť nadradenú závislosť."
    if kind == "INVESTIGATE_UPSTREAM":
        return "Postihnutá služba môže byť dôsledkom výpadku nadradeného systému. Najprv preverím dostupnosť hostiteľa a závislostí."
    if kind == "REUSE_VERIFIED_RUNBOOK":
        return "Dve nezávisle overené a stabilné obnovy pre rovnaký cieľ dovoľujú existujúcu skratku. Živé predpoklady sa aj tak znova overia pred zápisom."
    if kind == "WAIT_FOR_EVIDENCE":
        return "Historická pamäť alebo dôkazy nie sú dostupné. Bez nich nepovažujem opravu za povolenú."
    if kind == "ESCALATE_TO_OPERATOR":
        return "Bezpečný automatický plán nie je k dispozícii. Incident odovzdávam operátorovi spolu s dôkazmi."
    if kind == "OBSERVE_RECOVERY":
        return "Príkaz sa vykonal, ale trvalá obnova ešte nie je potvrdená. Pokračujem v nezávislom pozorovaní."
    if kind == "ALTERNATIVE_REMEDIATION":
        return "Pôvodná oprava je pozastavená. Vyhodnocujem inú zapísanú nápravu a jej simuláciu, bez automatického oprávnenia."
    return "Najprv diagnostikujem aktuálny stav. Historický úspech sám osebe nepovoľuje zásah."


def adaptive_diagnostic_plan(database, incident, generation, allowed_checks, observations=None, now=None):
    stamp = _now(now)
    allowed = [check for check in (allowed_checks or []) if isinstance(check, str)][:8]
    observations = observations if isinstance(observations, list) else []
    try:
        with closing(_adaptive_sqlite(database)) as db:
            db.execute("BEGIN IMMEDIATE")
            adaptive_recovery_ensure_schema(db)
            done = [row[0] for row in db.execute("SELECT check_id FROM adaptive_diagnostics WHERE incident=? AND generation=?", (incident, generation))]
            remaining = [check for check in allowed if check not in done]
            budget = max(0, 3 - len(done))
            selected = remaining[:budget]
            for item in observations:
                if isinstance(item, dict) and item.get("check") in allowed:
                    db.execute(
                        "INSERT OR IGNORE INTO adaptive_diagnostics(incident,generation,check_id,status,observed) VALUES (?,?,?,?,?)",
                        (incident, generation, item["check"], str(item.get("status") or "unknown")[:32], stamp),
                    )
            db.commit()
    except sqlite3.Error:
        return {"checks": [], "state": "MEMORY_UNAVAILABLE", "authority": "none"}
    return {"checks": selected, "completed": done, "budget_remaining": budget, "authority": "none", "writes": False}


def adaptive_feedback_record(database, incident, generation, verdict, reason="", now=None):
    stamp = _now(now)
    if verdict not in FEEDBACK_VERDICTS:
        raise ValueError("Invalid adaptive feedback verdict")
    text = str(reason or "")[:240]
    _reject_secrets(text)
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        db.execute(
            "INSERT OR IGNORE INTO adaptive_feedback(incident,generation,verdict,reason,submitted) VALUES (?,?,?,?,?)",
            (incident, int(generation), verdict, text, stamp),
        )
        db.commit()
        row = db.execute(
            "SELECT verdict,reason,submitted FROM adaptive_feedback WHERE incident=? AND generation=? AND verdict=?",
            (incident, int(generation), verdict),
        ).fetchone()
    return {"recorded": True, "verdict": row[0], "grants_authority": False, "rewrites_history": False, "authority": "none"}


def adaptive_learning_stats(database, now=None):
    stamp = _now(now)
    cfg = adaptive_recovery_config()
    empty = {
        "eligible_incidents": 0,
        "first_attempt_success_rate": None,
        "verified_recoveries": 0,
        "stable_recoveries": 0,
        "relapse_rate": None,
        "failed_rate": None,
        "unknown_outcomes": 0,
        "mean_recovery_seconds": None,
        "median_recovery_seconds": None,
        "escalation_rate": None,
        "suppressed_repeats": 0,
        "sample_size": 0,
        "observation_window_seconds": cfg["retention"],
        "unknown_excluded_from_success": False,
        "authority": "none",
    }
    try:
        with closing(_adaptive_sqlite(database)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='adaptive_incident_memory'").fetchone():
                empty["memory_status"] = "MEMORY_UNAVAILABLE"
                return empty
            rows = db.execute(
                "SELECT outcome_state,recovery_seconds FROM adaptive_incident_memory WHERE evidence_ts BETWEEN ? AND ?",
                (stamp - cfg["retention"], stamp + 5),
            ).fetchall()
            suppressed = db.execute("SELECT COUNT(*) FROM adaptive_decisions WHERE decision='SUPPRESS_REPEATED_REPAIR'").fetchone()[0]
            feedback = db.execute("SELECT verdict,COUNT(*) FROM adaptive_feedback GROUP BY verdict").fetchall()
    except sqlite3.Error:
        empty["memory_status"] = "MEMORY_UNAVAILABLE"
        return empty
    total = len(rows)
    counts = {}
    durations = []
    for state, duration in rows:
        counts[state] = counts.get(state, 0) + 1
        if _finite(duration):
            durations.append(float(duration))
    unknown = counts.get("INSUFFICIENT_EVIDENCE", 0) + counts.get("UNVERIFIED", 0) + counts.get("MEMORY_UNAVAILABLE", 0)
    verified = counts.get("VERIFIED_SUCCESS", 0)
    failed = counts.get("VERIFIED_FAILURE", 0)
    relapsed = counts.get("RELAPSED", 0)
    durations.sort()
    median = None
    if durations:
        mid = len(durations) // 2
        median = durations[mid] if len(durations) % 2 else (durations[mid - 1] + durations[mid]) / 2
    denom = total or 1
    return {
        "eligible_incidents": total,
        "first_attempt_success_rate": round(verified / denom, 3) if total else None,
        "verified_recoveries": verified,
        "stable_recoveries": verified,
        "relapse_rate": round(relapsed / denom, 3) if total else None,
        "failed_rate": round(failed / denom, 3) if total else None,
        "unknown_outcomes": unknown,
        "mean_recovery_seconds": round(sum(durations) / len(durations), 3) if durations else None,
        "median_recovery_seconds": median,
        "escalation_rate": round(failed / denom, 3) if total else None,
        "suppressed_repeats": suppressed,
        "operator_feedback": {k: v for k, v in feedback},
        "sample_size": total,
        "observation_window_seconds": cfg["retention"],
        "unknown_excluded_from_success": False,
        "memory_status": "OK",
        "authority": "none",
        "automatic_retraining": False,
    }


def adaptive_metrics_snapshot(database, now=None):
    stats = adaptive_learning_stats(database, now)
    pending = 0
    lookup_failures = 1 if stats.get("memory_status") == "MEMORY_UNAVAILABLE" else 0
    try:
        with closing(_adaptive_sqlite(database)) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='adaptive_stability'").fetchone():
                pending = db.execute("SELECT COUNT(*) FROM adaptive_stability WHERE projection='pending'").fetchone()[0]
            decisions = db.execute("SELECT decision,COUNT(*) FROM adaptive_decisions GROUP BY decision").fetchall() if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='adaptive_decisions'").fetchone() else []
    except sqlite3.Error:
        lookup_failures = 1
        decisions = []
    return {
        "decisions": {name: count for name, count in decisions},
        "verified_recoveries": stats["verified_recoveries"],
        "stable_recoveries": stats["stable_recoveries"],
        "relapses": int((stats["relapse_rate"] or 0) * (stats["sample_size"] or 0)),
        "memory_lookup_failures": lookup_failures,
        "suppressed_repeats": stats["suppressed_repeats"],
        "escalations": 0,
        "pending_stability": pending,
        "recovery_duration_median": stats["median_recovery_seconds"],
        "authority": "none",
    }


def render_adaptive_prometheus(snapshot):
    snapshot = snapshot if isinstance(snapshot, dict) else {}
    lines = []
    gauges = (
        ("infraops_adaptive_verified_recoveries", snapshot.get("verified_recoveries") or 0, "Independently verified adaptive recoveries."),
        ("infraops_adaptive_stable_recoveries", snapshot.get("stable_recoveries") or 0, "Recoveries that remained stable through the observation window."),
        ("infraops_adaptive_relapses", snapshot.get("relapses") or 0, "Verified repairs that relapsed inside the observation window."),
        ("infraops_adaptive_memory_lookup_failures", snapshot.get("memory_lookup_failures") or 0, "Adaptive memory lookups that failed closed."),
        ("infraops_adaptive_suppressed_repeats", snapshot.get("suppressed_repeats") or 0, "Repeated unsuccessful repairs suppressed."),
        ("infraops_adaptive_pending_stability", snapshot.get("pending_stability") or 0, "Pending post-repair stability observations."),
        ("infraops_adaptive_recovery_duration_median_seconds", snapshot.get("recovery_duration_median") or 0, "Median verified recovery duration in seconds."),
    )
    for name, value, help_text in gauges:
        lines.append("# HELP %s %s" % (name, help_text))
        lines.append("# TYPE %s gauge" % name)
        lines.append("%s %s" % (name, value if _finite(value) else 0))
    for decision, count in sorted((snapshot.get("decisions") or {}).items()):
        if decision in DECISIONS:
            lines.append('infraops_adaptive_decisions{decision="%s"} %s' % (decision, int(count)))
    return "\n".join(lines) + "\n"


def adaptive_persist_decision(database, incident, generation, decision, now=None):
    stamp = _now(now)
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        db.execute(
            "INSERT OR REPLACE INTO adaptive_decisions(incident,generation,decided_at,mode,decision,payload) VALUES (?,?,?,?,?,?)",
            (incident, int(generation), stamp, decision.get("mode"), decision.get("decision"), json.dumps(decision, ensure_ascii=True, default=str)[:8000]),
        )
        db.commit()
    return True


def adaptive_issue_escalation(database, incident, generation, now=None):
    stamp = _now(now)
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        inserted = db.execute(
            "INSERT OR IGNORE INTO adaptive_escalations(incident,generation,issued) VALUES (?,?,?)",
            (incident, int(generation), stamp),
        ).rowcount
        db.commit()
    return {"issued": bool(inserted), "duplicate": not bool(inserted), "authority": "none"}


def adaptive_incident_view(database, incident, generation, site, device, fingerprint, enrollment_digest, now=None):
    lookup = adaptive_memory_lookup(database, site=site, device=device, fingerprint=fingerprint, enrollment_digest=enrollment_digest, now=now)
    try:
        with closing(_adaptive_sqlite(database)) as db:
            adaptive_recovery_ensure_schema(db)
            row = db.execute("SELECT payload FROM adaptive_decisions WHERE incident=? AND generation=?", (incident, generation)).fetchone()
            db.commit()
    except sqlite3.Error:
        row = None
        lookup = {"status": "MEMORY_UNAVAILABLE", "exact": [], "similar": []}
    decision = json.loads(row[0]) if row else adaptive_recovery_decide({"mode": adaptive_recovery_mode(site), "memory_status": lookup["status"], "missing_identity": lookup["status"] == "MEMORY_UNAVAILABLE"}, now)
    last_success = next((item for item in lookup.get("exact") or [] if item.get("outcome_state") == "VERIFIED_SUCCESS"), None)
    return {
        "section": "Ako sa JARVIS rozhodol",
        "decision": decision,
        "explanation_sk": adaptive_slovak_explanation(decision, {"stability_minutes": None if not last_success else round((last_success.get("stability_seconds") or 0) / 60)}),
        "previous_exact": lookup.get("exact") or [],
        "previous_similar": lookup.get("similar") or [],
        "last_successful_repair": last_success,
        "memory_status": lookup.get("status"),
        "states": ["Proposed", "Simulated", "Executing", "Executed", "Verified", "Stable", "Failed", "Unknown", "Blocked"],
        "authority": "none",
    }


def adaptive_runtime_context_from_case(case, target, settings, correlations, database, now=None):
    stamp = _now(now)
    labels = {}
    try:
        labels = json.loads(case.get("event") or "{}").get("labels") or {}
    except (TypeError, ValueError):
        labels = {}
    site = labels.get("site") or labels.get("location") or labels.get("locality") or "legacy"
    kind = (target or {}).get("kind") or "ubuntu"
    device = (target or {}).get("device") or (target or {}).get("service") or "unknown"
    service = (target or {}).get("unit") or (target or {}).get("service") or device
    action = "restart" if (target or {}).get("restart") else "start"
    action_id = adaptive_action_id("alloy" if kind == "alloy" else kind, action if kind != "docker" else "start")
    revision = hashlib.sha256(json.dumps({"kind": kind, "device": device, "service": service}, sort_keys=True).encode()).hexdigest()
    target_hash = adaptive_target_hash(site, device, service)
    mode = adaptive_recovery_mode(site)
    lookup = adaptive_memory_lookup(database, site=site, device=device, fingerprint=case.get("fingerprint"), enrollment_digest=revision, now=stamp, service=service)
    failed = failed_attempt_lookup(database, case.get("fingerprint"), action_id, target_hash, revision, stamp)
    cooldown = adaptive_cooldown_get(database, site, device, case.get("fingerprint"), action_id, revision, stamp)
    stable = _stable_first_attempts(lookup.get("exact") or [])
    return {
        "mode": mode,
        "site": site,
        "device": device,
        "service": service,
        "kind": kind,
        "action_id": action_id,
        "enrollment_digest": revision,
        "target_hash": target_hash,
        "emergency_stop": None if not isinstance(settings, dict) else settings.get("emergency_stop"),
        "policy_denied": isinstance(settings, dict) and settings.get("auto_mode") not in ("safe", "full"),
        "stale_generation": False,
        "pending_dispatch": bool(case.get("operation")),
        "quarantine": False,
        "memory_status": lookup.get("status") if lookup.get("status") != "EMPTY" else "OK",
        "missing_identity": not device or device == "unknown",
        "failed_attempt_blocked": failed.get("blocked") is True and failed.get("state") != "EMPTY",
        "failed_reason": failed.get("reason") or failed.get("state"),
        "cooldown": cooldown,
        "stable_verified_count": stable,
        "existing_fast_path_ok": True,
        "evidence_fresh": True,
        "upstream_unhealthy": bool(correlations),
        "previous_incidents": [{"incident": item["incident"], "generation": item["generation"], "outcome_state": item["outcome_state"]} for item in (lookup.get("exact") or [])[:5]],
        "lookup": lookup,
        "failed": failed,
    }


def adaptive_apply_runtime_decision(database, case, target, settings, correlations, existing_fast_path, now=None):
    context = adaptive_runtime_context_from_case(case, target, settings, correlations, database, now)
    context["existing_fast_path_ok"] = bool(existing_fast_path)
    decision = adaptive_recovery_decide(context, now)
    adaptive_persist_decision(database, case["id"], case["generation"], decision, now)
    mode = context["mode"]
    block = False
    if mode == "ENFORCED":
        if decision["decision"] in ("SUPPRESS_REPEATED_REPAIR", "INVESTIGATE_UPSTREAM", "WAIT_FOR_EVIDENCE", "ESCALATE_TO_OPERATOR", "OBSERVE_RECOVERY"):
            block = True
        if decision["decision"] == "REUSE_VERIFIED_RUNBOOK" and not existing_fast_path:
            block = True
        if context["failed"].get("state") == "MEMORY_UNAVAILABLE":
            block = True
    return {
        "mode": mode,
        "decision": decision,
        "block_dispatch": block,
        "allow_fast_path": mode != "ENFORCED" or (decision["decision"] == "REUSE_VERIFIED_RUNBOOK" and existing_fast_path and not block),
        "shadow": mode == "SHADOW",
        "explanation_sk": adaptive_slovak_explanation(decision),
        "context": {key: context[key] for key in ("site", "device", "service", "action_id", "enrollment_digest", "target_hash", "stable_verified_count")},
        "authority": "none",
    }


def adaptive_pre_dispatch_guard(database, case, target, settings, now=None):
    applied = adaptive_apply_runtime_decision(database, case, target, settings, [], False, now)
    if applied["mode"] != "ENFORCED":
        return {"allow": True, "reason": "mode_does_not_change_dispatch", "authority": "none"}
    if settings.get("emergency_stop") is not False:
        return {"allow": False, "reason": "emergency_stop", "authority": "none"}
    if applied["block_dispatch"] or applied["decision"]["decision"] != "REUSE_VERIFIED_RUNBOOK" and applied["decision"]["decision"] != "DIAGNOSE_FIRST":
        if applied["decision"]["decision"] in ("SUPPRESS_REPEATED_REPAIR", "INVESTIGATE_UPSTREAM", "WAIT_FOR_EVIDENCE", "ESCALATE_TO_OPERATOR"):
            return {"allow": False, "reason": applied["decision"]["reason"], "decision": applied["decision"], "authority": "none"}
    if applied["context"] and applied["decision"]["decision"] == "WAIT_FOR_EVIDENCE":
        return {"allow": False, "reason": "evidence_invalid", "authority": "none"}
    return {"allow": True, "reason": "existing_policy", "decision": applied["decision"], "authority": "none"}
