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


def _adaptive_now(now):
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
        "checkpoint_tolerance": _int("INFRAOPS_ADAPTIVE_CHECKPOINT_TOLERANCE_SECONDS", 30, 0, 120),
        "clock_skew": 5,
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


def adaptive_recovery_identity(site, kind, device, service, action="start", enrollment=None):
    """Canonical recovery identity. Dispatch ids are never stable target identity."""
    site = str(site or "legacy")[:64]
    kind = str(kind or "ubuntu")[:32]
    device = str(device or "")[:128]
    service = str(service or device or "")[:128]
    record_kind = "alloy" if kind in ("alloy",) or (kind == "docker" and device == "alloy") else kind
    enrolled_action = "start" if record_kind in ("docker", "alloy") else (action if action in ("start", "restart") else "start")
    action_id = adaptive_action_id(record_kind if record_kind != "service" else "ubuntu", enrolled_action)
    revision_payload = {
        "kind": record_kind,
        "device": device,
        "service": service,
        "action": action_id,
        "site": site,
    }
    if isinstance(enrollment, dict):
        revision_payload["enrollment"] = {
            key: enrollment.get(key)
            for key in sorted(enrollment)
            if key not in ("dispatch", "dispatch_id", "operation", "password", "token", "secret")
        }
    enrollment_revision = hashlib.sha256(json.dumps(revision_payload, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()
    target_identity = "%s:%s:%s" % (site, device, service)
    return {
        "site": site,
        "kind": record_kind,
        "device": device,
        "service": service,
        "action": enrolled_action,
        "action_id": action_id,
        "target_identity": target_identity,
        "enrollment_revision": enrollment_revision,
        "target_hash": adaptive_target_hash(site, device, service),
        "enrollment_digest": adaptive_enrollment_digest(record_kind, device, service, enrollment_revision),
        "legacy_unmapped": False,
    }


def adaptive_legacy_recovery_identity(site, kind, device):
    """Historical recording format used service=device and a kind/device revision."""
    record_kind = str(kind or "ubuntu")
    device = str(device or "")
    revision = hashlib.sha256(json.dumps({"kind": record_kind, "device": device}, sort_keys=True).encode()).hexdigest()
    return {
        "site": str(site or "legacy"),
        "kind": record_kind,
        "device": device,
        "service": device,
        "action_id": adaptive_action_id("alloy" if record_kind == "alloy" else "ubuntu" if record_kind in ("ubuntu", "service") else record_kind, "start"),
        "enrollment_revision": revision,
        "target_hash": adaptive_target_hash(site or "legacy", device, device),
        "enrollment_digest": adaptive_enrollment_digest(record_kind, device, device, revision),
        "legacy": True,
    }


def adaptive_identity_from_case(case, target):
    labels = {}
    try:
        event = case.get("event") if isinstance(case, dict) else None
        labels = (json.loads(event) if isinstance(event, str) else event or {}).get("labels") or {}
    except (TypeError, ValueError, AttributeError):
        labels = {}
    target = target if isinstance(target, dict) else {}
    site = labels.get("site") or labels.get("location") or labels.get("locality") or "legacy"
    kind = target.get("kind") or "ubuntu"
    device = target.get("device") or target.get("service") or "unknown"
    service = target.get("unit") or target.get("service") or device
    action = "restart" if target.get("restart") else "start"
    enrollment = target.get("enrollment") if isinstance(target.get("enrollment"), dict) else None
    return adaptive_recovery_identity(site, kind, device, service, action, enrollment)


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
    cols = {row[1] for row in db.execute("PRAGMA table_info(adaptive_stability)")}
    for name, decl in (("sample_time", "REAL"), ("sample_source", "TEXT"), ("target_identity", "TEXT"), ("enrollment_digest", "TEXT"), ("retry_count", "INTEGER")):
        if name not in cols:
            db.execute("ALTER TABLE adaptive_stability ADD COLUMN %s %s" % (name, decl))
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
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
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


def _learning_quality_callable(name):
    fn = globals().get(name)
    if callable(fn) and getattr(fn, "__module__", "") != __name__:
        return fn
    import importlib
    try:
        return getattr(importlib.import_module("resolver.learning_quality"), name)
    except Exception:
        return None


def adaptive_failed_attempt_lookup(database, fingerprint, operation, target_hash, enrollment_digest, now=None, window=None):
    """Delegate to the single failed-attempt memory implementation."""
    fn = _learning_quality_callable("failed_attempt_lookup")
    if not callable(fn):
        return {"state": "MEMORY_UNAVAILABLE", "blocked": True, "reason": "failed_attempt_lookup_unavailable", "authority": "none"}
    cfg = adaptive_recovery_config()
    verdict = fn(database, fingerprint, operation, target_hash, enrollment_digest, now, cfg["failed_window"] if window is None else window)
    if isinstance(verdict, dict):
        verdict = dict(verdict)
        verdict.setdefault("authority", "none")
        return verdict
    return {"state": "MEMORY_UNAVAILABLE", "blocked": True, "reason": "failed_attempt_lookup_invalid", "authority": "none"}


def adaptive_failed_attempt_record_on(db, fingerprint, operation, target_hash, enrollment_digest, reason, now=None):
    fn = _learning_quality_callable("failed_attempt_record_on")
    if not callable(fn):
        raise RuntimeError("failed_attempt_record_on_unavailable")
    return fn(db, fingerprint, operation, target_hash, enrollment_digest, reason, now)


def adaptive_cooldown_get(database, site, device, fingerprint, action_id, enrollment_digest, now=None):
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
    cfg = adaptive_recovery_config()
    status = "missing"
    sample_time = None
    source = None
    reason = None
    if isinstance(sample, dict):
        status = sample.get("status") if sample.get("status") in ("healthy", "unhealthy", "unknown", "stale") else "unknown"
        sample_time = sample.get("sample_time")
        source = sample.get("source")
        reason = sample.get("reason") or sample.get("verification_reason")
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        row = db.execute(
            """SELECT verified_at,due_at,projection,sample_time FROM adaptive_stability
               WHERE incident=? AND generation=? AND checkpoint=?""",
            (incident, generation, checkpoint),
        ).fetchone()
        if not row:
            db.commit()
            return {"projection": "INSUFFICIENT_EVIDENCE", "authority": "none"}
        verified_at, due_at, previous, previous_sample = row
        prior_relapse = db.execute(
            "SELECT 1 FROM adaptive_stability WHERE incident=? AND generation=? AND projection='relapsed' LIMIT 1",
            (incident, generation),
        ).fetchone()
        reused = None
        if _finite(sample_time):
            reused = db.execute(
                """SELECT 1 FROM adaptive_stability
                   WHERE incident=? AND generation=? AND checkpoint!=? AND sample_time=? LIMIT 1""",
                (incident, generation, checkpoint, float(sample_time)),
            ).fetchone()
        deferred = False
        if stamp + 0 < due_at:
            deferred = True
            projection = "pending"
            status = previous and "pending" or "pending"
            reason = "premature_checkpoint"
        elif sample_time is None or not _finite(sample_time):
            projection = "unknown"
            status = "missing"
            reason = reason or "sample_time_missing"
        elif float(sample_time) > stamp + cfg["clock_skew"]:
            projection = "unknown"
            status = "unknown"
            reason = "future_sample"
        elif float(sample_time) + cfg["clock_skew"] < due_at - cfg["checkpoint_tolerance"]:
            projection = "unknown"
            status = "stale"
            reason = "sample_before_checkpoint"
        elif stamp - float(sample_time) > cfg["freshness"] or status in ("unknown", "stale", "missing"):
            projection = "unknown"
            status = "stale" if status == "stale" else "missing" if sample_time is None else status
            reason = reason or "stale_or_unknown_sample"
        elif reused:
            projection = "unknown"
            status = "unknown"
            reason = "sample_reused"
        elif prior_relapse:
            projection = "relapsed"
            status = "unhealthy" if status != "unhealthy" else status
            reason = "earlier_relapse_preserved"
        elif status == "unhealthy":
            projection = "relapsed"
        elif checkpoint == "m30" and stamp < verified_at + cfg["checkpoint_m30"]:
            deferred = True
            projection = "pending"
            reason = "stability_interval_not_elapsed"
        else:
            projection = "stable" if checkpoint == "m30" else "verified"
        if deferred:
            db.execute(
                "UPDATE adaptive_stability SET retry_count=COALESCE(retry_count,0)+1 WHERE incident=? AND generation=? AND checkpoint=?",
                (incident, generation, checkpoint),
            )
            db.commit()
            return {"projection": "pending", "deferred": True, "reason": reason, "authority": "none"}
        db.execute(
            """UPDATE adaptive_stability SET observed_at=?,sample_status=?,projection=?,sample_time=?,sample_source=?
               WHERE incident=? AND generation=? AND checkpoint=?""",
            (stamp, status, projection, None if not _finite(sample_time) else float(sample_time), None if source is None else str(source)[:64], incident, generation, checkpoint),
        )
        db.commit()
    return {"projection": projection, "sample_status": status, "reason": reason, "authority": "none"}


def adaptive_stability_project(database, incident, generation, now=None, recurrent=False):
    stamp = _adaptive_now(now)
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
    m5 = by_name.get("m5")
    m30 = by_name.get("m30")
    if not m5 or not m30 or m5[2] is None or m30[2] is None:
        return {"state": "INSUFFICIENT_EVIDENCE", "stability": "UNKNOWN", "reason": "required_checkpoint_missing", "authority": "none"}
    if stamp < m30[5] + adaptive_recovery_config()["checkpoint_m30"]:
        return {"state": "OBSERVE_RECOVERY", "reason": "stability_interval_not_elapsed", "authority": "none"}
    if m30[4] == "stable" and m5[4] in ("verified", "stable") and m5[3] == "healthy" and m30[3] == "healthy":
        duration = m30[2] - m30[5]
        if duration < adaptive_recovery_config()["checkpoint_m30"]:
            return {"state": "OBSERVE_RECOVERY", "reason": "stability_duration_short", "authority": "none"}
        return {"state": "VERIFIED_SUCCESS", "stability_seconds": duration, "authority": "none"}
    return {"state": "UNVERIFIED", "authority": "none"}


def adaptive_stability_due(database, now=None):
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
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
    stamp = _adaptive_now(now)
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


def adaptive_evidence_freshness(case, sample, now=None, graph_revision=None, expected_graph_revision=None, enrollment_revision=None, expected_enrollment_revision=None):
    stamp = _adaptive_now(now)
    cfg = adaptive_recovery_config()
    if sample is None:
        return {"state": "UNKNOWN", "fresh": False, "reason": "evidence_missing"}
    if not isinstance(sample, dict):
        return {"state": "UNKNOWN", "fresh": False, "reason": "evidence_unreadable"}
    sample_time = sample.get("sample_time", sample.get("observed"))
    if sample_time is None or not _finite(sample_time):
        return {"state": "UNKNOWN", "fresh": False, "reason": "timestamp_missing"}
    if float(sample_time) > stamp + cfg["clock_skew"]:
        return {"state": "CONFLICTING", "fresh": False, "reason": "future_timestamp"}
    if expected_enrollment_revision and enrollment_revision and expected_enrollment_revision != enrollment_revision:
        return {"state": "CONFLICTING", "fresh": False, "reason": "enrollment_revision_changed"}
    if expected_graph_revision and graph_revision and expected_graph_revision != graph_revision:
        return {"state": "CONFLICTING", "fresh": False, "reason": "graph_revision_changed"}
    if isinstance(case, dict) and case.get("generation") is not None and sample.get("generation") is not None and int(sample["generation"]) != int(case["generation"]):
        return {"state": "CONFLICTING", "fresh": False, "reason": "incident_generation_mismatch"}
    age = stamp - float(sample_time)
    if age > cfg["freshness"]:
        return {"state": "STALE", "fresh": False, "reason": "sample_stale", "age": age}
    return {"state": "FRESH", "fresh": True, "reason": None, "age": age}


def adaptive_runtime_restrictions(database, case, now=None):
    stamp = _adaptive_now(now)
    result = {"quarantine": False, "stale_generation": False, "pending_dispatch": bool((case or {}).get("operation")), "reasons": []}
    try:
        with closing(_adaptive_sqlite(database)) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_cases'").fetchone() and case and case.get("id"):
                row = db.execute("SELECT generation,phase,grafana FROM resolver_cases WHERE id=?", (case["id"],)).fetchone()
                if not row:
                    result["stale_generation"] = True
                    result["reasons"].append("case_missing")
                else:
                    if case.get("generation") is not None and int(row[0]) != int(case["generation"]):
                        result["stale_generation"] = True
                        result["reasons"].append("generation_changed")
                    if row[1] in ("resolved", "escalated") or row[2] != "firing":
                        result["reasons"].append("incident_not_active")
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservations'").fetchone():
                if db.execute("SELECT 1 FROM recovery_reservations WHERE state='quarantined' LIMIT 1").fetchone():
                    result["quarantine"] = True
                    result["reasons"].append("reservation_quarantined")
                if case and case.get("id") and db.execute(
                    "SELECT 1 FROM recovery_reservations WHERE incident=? AND state IN ('claimed','awaiting_executor_ack','quarantined') LIMIT 1",
                    (case["id"],),
                ).fetchone() and not (case or {}).get("operation"):
                    result["pending_dispatch"] = True
                    result["reasons"].append("pending_reservation")
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_execution_claims'").fetchone():
                if db.execute("SELECT 1 FROM recovery_execution_claims WHERE state='quarantined' LIMIT 1").fetchone():
                    result["quarantine"] = True
                    result["reasons"].append("claim_quarantined")
            db.commit()
    except sqlite3.Error:
        result["quarantine"] = True
        result["reasons"].append("restriction_state_unavailable")
    quarantine_fn = globals().get("forward_recovery_quarantine")
    if callable(quarantine_fn):
        try:
            with closing(_adaptive_sqlite(database)) as db:
                if quarantine_fn(db):
                    result["quarantine"] = True
                    result["reasons"].append("forward_recovery_quarantine")
        except Exception:
            result["quarantine"] = True
            result["reasons"].append("forward_quarantine_unreadable")
    result["observed_at"] = stamp
    return result


def adaptive_runtime_context_from_case(case, target, settings, correlations, database, now=None):
    stamp = _adaptive_now(now)
    identity = adaptive_identity_from_case(case, target)
    site = identity["site"]
    device = identity["device"]
    service = identity["service"]
    action_id = identity["action_id"]
    revision = identity["enrollment_digest"]
    target_hash = identity["target_hash"]
    mode = adaptive_recovery_mode(site)
    lookup = adaptive_memory_lookup(database, site=site, device=device, fingerprint=case.get("fingerprint"), enrollment_digest=revision, now=stamp, service=service)
    failed = adaptive_failed_attempt_lookup(database, case.get("fingerprint"), action_id, target_hash, revision, stamp)
    legacy = adaptive_legacy_recovery_identity(site, identity["kind"] if identity["kind"] != "ubuntu" else ("service" if (target or {}).get("kind") == "ubuntu" else identity["kind"]), device)
    # Historical ubuntu records used kind service in the digest.
    legacy_candidates = [legacy, adaptive_legacy_recovery_identity(site, "service", device), adaptive_legacy_recovery_identity(site, identity["kind"], device)]
    legacy_match = None
    if failed.get("state") == "EMPTY":
        for candidate in legacy_candidates:
            prior = adaptive_failed_attempt_lookup(database, case.get("fingerprint"), action_id, candidate["target_hash"], candidate["enrollment_digest"], stamp)
            if prior.get("blocked") and prior.get("state") == "VERIFIED_FAILURE":
                failed = {**prior, "legacy_identity": True, "reason": prior.get("reason") or "legacy_identity"}
                legacy_match = candidate
                break
    if lookup.get("status") == "EMPTY":
        for candidate in legacy_candidates:
            prior_memory = adaptive_memory_lookup(database, site=site, device=device, fingerprint=case.get("fingerprint"), enrollment_digest=candidate["enrollment_digest"], now=stamp, service=device)
            if prior_memory.get("exact"):
                lookup = {**prior_memory, "legacy_identity": True}
                break
    cooldown = adaptive_cooldown_get(database, site, device, case.get("fingerprint"), action_id, revision, stamp)
    if not cooldown.get("active"):
        for candidate in legacy_candidates:
            prior_cool = adaptive_cooldown_get(database, site, device, case.get("fingerprint"), action_id, candidate["enrollment_digest"], stamp)
            if prior_cool.get("active"):
                cooldown = {**prior_cool, "legacy_identity": True}
                break
    stable = _stable_first_attempts(lookup.get("exact") or [])
    restrictions = adaptive_runtime_restrictions(database, case, stamp)
    sample = None
    if isinstance(case, dict):
        sample = case.get("evidence") if isinstance(case.get("evidence"), dict) else None
        if sample is None and case.get("sample_time") is not None:
            sample = {"sample_time": case.get("sample_time"), "generation": case.get("generation")}
    freshness = adaptive_evidence_freshness(case, sample, stamp, enrollment_revision=identity["enrollment_revision"])
    correlations = correlations if isinstance(correlations, list) else []
    return {
        "mode": mode,
        "site": site,
        "device": device,
        "service": service,
        "kind": identity["kind"],
        "action_id": action_id,
        "enrollment_digest": revision,
        "enrollment_revision": identity["enrollment_revision"],
        "target_hash": target_hash,
        "target_identity": identity["target_identity"],
        "emergency_stop": None if not isinstance(settings, dict) else settings.get("emergency_stop"),
        "policy_denied": isinstance(settings, dict) and settings.get("auto_mode") not in ("safe", "full"),
        "stale_generation": restrictions["stale_generation"] or "incident_not_active" in restrictions["reasons"],
        "pending_dispatch": restrictions["pending_dispatch"],
        "quarantine": restrictions["quarantine"],
        "restriction_reasons": restrictions["reasons"],
        "memory_status": "MEMORY_UNAVAILABLE" if lookup.get("status") == "MEMORY_UNAVAILABLE" or failed.get("state") == "MEMORY_UNAVAILABLE" else "OK",
        "missing_identity": not device or device == "unknown",
        "failed_attempt_blocked": failed.get("blocked") is True and failed.get("state") != "EMPTY",
        "failed_reason": failed.get("reason") or failed.get("state"),
        "legacy_identity": legacy_match,
        "cooldown": cooldown,
        "stable_verified_count": stable,
        "existing_fast_path_ok": True,
        "evidence_fresh": freshness.get("fresh") is True,
        "evidence_state": freshness.get("state"),
        "evidence_reason": freshness.get("reason"),
        "missing_evidence": freshness.get("state") == "CONFLICTING",
        "upstream_unhealthy": bool(correlations),
        "previous_incidents": [{"incident": item["incident"], "generation": item["generation"], "outcome_state": item["outcome_state"]} for item in (lookup.get("exact") or [])[:5]],
        "lookup": lookup,
        "failed": failed,
        "correlations": correlations,
    }


def adaptive_apply_runtime_decision(database, case, target, settings, correlations, existing_fast_path, now=None):
    live_correlations = correlations if correlations else adaptive_current_correlations(database, case)
    context = adaptive_runtime_context_from_case(case, target, settings, live_correlations, database, now)
    reevaluation = adaptive_dependency_reevaluation(database, case, target, now)
    if reevaluation.get("upstream_unhealthy"):
        context["upstream_unhealthy"] = True
    context["existing_fast_path_ok"] = bool(existing_fast_path)
    context["dependency_reevaluation"] = reevaluation
    unified = None
    unified_fn = globals().get("dependency_unified_decision")
    if callable(unified_fn):
        try:
            graph = globals().get("dependency_graph_load")
            loaded = graph(database, now) if callable(graph) else {"nodes": [], "edges": []}
            unified = unified_fn(
                {"incident_id": case.get("id"), "generation": case.get("generation"), "site_id": context.get("site"), "asset_id": context.get("device"), "health": {}},
                loaded,
                context.get("lookup"),
                {"emergency_stop": context.get("emergency_stop"), "authorized": settings.get("auto_mode") in ("safe", "full") if isinstance(settings, dict) else False},
                now,
            )
        except Exception:
            unified = {"recommended_action": "DIAGNOSE_FIRST", "uncertainty": "high", "reason": "unified_decision_unavailable"}
    decision = adaptive_recovery_decide(context, now)
    if unified and unified.get("recommended_action") == "RECOVER_UPSTREAM_FIRST" and decision.get("decision") not in ("ESCALATE_TO_OPERATOR", "SUPPRESS_REPEATED_REPAIR"):
        if reevaluation.get("upstream_unhealthy") or context.get("upstream_unhealthy"):
            decision = dict(decision)
            decision.update(decision="INVESTIGATE_UPSTREAM", reason="unified_dependency_decision")
    decision["participants"] = {
        "repair_memory": context.get("memory_status"),
        "failed_attempts": (context.get("failed") or {}).get("state"),
        "cooldown": (context.get("cooldown") or {}).get("state"),
        "dependency": reevaluation.get("state"),
        "unified": None if not unified else unified.get("recommended_action"),
        "evidence": context.get("evidence_state"),
        "restrictions": context.get("restriction_reasons"),
    }
    decision["unified"] = unified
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


def adaptive_current_correlations(database, case):
    loader = globals().get("resolver_correlations")
    if callable(loader):
        try:
            mapped = loader() or {}
            if isinstance(mapped, dict) and case and case.get("id") in mapped:
                return list(mapped.get(case.get("id")) or [])
        except Exception:
            return [{"reason": "correlations_unreadable"}]
    try:
        with closing(_adaptive_sqlite(database)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_correlations'").fetchone():
                return []
            rows = db.execute("SELECT payload FROM resolver_correlations WHERE incident=?", ((case or {}).get("id"),)).fetchall()
            return [json.loads(row[0]) if isinstance(row[0], str) else row[0] for row in rows]
    except (sqlite3.Error, TypeError, ValueError):
        return [{"reason": "correlations_unreadable"}]


def adaptive_dependency_reevaluation(database, case, target, now=None):
    stamp = _adaptive_now(now)
    load = globals().get("dependency_graph_load")
    impact_fn = globals().get("dependency_impact")
    identity = adaptive_identity_from_case(case, target)
    if not callable(load) or not callable(impact_fn):
        return {"state": "UNKNOWN", "upstream_unhealthy": False, "reason": "dependency_graph_unavailable", "graph_revision": None}
    try:
        graph = load(database, stamp)
    except Exception:
        return {"state": "UNKNOWN", "upstream_unhealthy": False, "reason": "dependency_graph_unreadable", "graph_revision": None}
    if not graph or graph.get("status") == "MEMORY_UNAVAILABLE" or not graph.get("nodes"):
        return {"state": "UNKNOWN", "upstream_unhealthy": False, "reason": "graph_missing", "graph_revision": graph.get("digest") if isinstance(graph, dict) else None}
    asset = identity["device"]
    nodes = {node.get("id"): node for node in graph.get("nodes") or []}
    if asset not in nodes:
        qualified = "%s:%s" % (identity["site"], identity["device"])
        asset = qualified if qualified in nodes else asset
    health = {}
    try:
        with closing(_adaptive_sqlite(database)) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='di_health'").fetchone():
                for row in db.execute("SELECT asset,status,sample_time FROM di_health"):
                    health[row[0]] = {"status": row[1], "sample_time": row[2]}
    except sqlite3.Error:
        health = {}
    failed = [node_id for node_id, sample in health.items() if isinstance(sample, dict) and sample.get("status") == "unhealthy"]
    impact = impact_fn(graph, failed or [], health, stamp)
    upstream = asset in (impact.get("directly_affected") or []) or asset in (impact.get("indirectly_affected") or [])
    return {
        "state": "UNSATISFIED" if upstream else "SATISFIED" if health else "UNKNOWN",
        "upstream_unhealthy": upstream,
        "impact": impact,
        "graph_revision": graph.get("digest"),
        "asset": asset,
        "reason": None if health else "upstream_health_unknown",
    }


def adaptive_pre_dispatch_guard(database, case, target, settings, now=None):
    correlations = adaptive_current_correlations(database, case)
    reevaluation = adaptive_dependency_reevaluation(database, case, target, now)
    applied = adaptive_apply_runtime_decision(database, case, target, settings, correlations, False, now)
    if reevaluation.get("upstream_unhealthy") and applied.get("mode") == "ENFORCED":
        return {"allow": False, "reason": "upstream_dependency_unhealthy", "reevaluation": reevaluation, "decision": applied.get("decision"), "authority": "none"}
    if applied["mode"] != "ENFORCED":
        return {"allow": True, "reason": "mode_does_not_change_dispatch", "reevaluation": reevaluation, "authority": "none"}
    if settings.get("emergency_stop") is not False:
        return {"allow": False, "reason": "emergency_stop", "authority": "none"}
    context = adaptive_runtime_context_from_case(case, target, settings, correlations, database, now)
    if context.get("quarantine") or context.get("stale_generation") or context.get("pending_dispatch"):
        return {"allow": False, "reason": "existing_restriction", "restrictions": context.get("restriction_reasons"), "authority": "none"}
    if applied["block_dispatch"] or applied["decision"]["decision"] != "REUSE_VERIFIED_RUNBOOK" and applied["decision"]["decision"] != "DIAGNOSE_FIRST":
        if applied["decision"]["decision"] in ("SUPPRESS_REPEATED_REPAIR", "INVESTIGATE_UPSTREAM", "WAIT_FOR_EVIDENCE", "ESCALATE_TO_OPERATOR"):
            return {"allow": False, "reason": applied["decision"]["reason"], "decision": applied["decision"], "authority": "none"}
    if applied["decision"]["decision"] == "WAIT_FOR_EVIDENCE":
        return {"allow": False, "reason": "evidence_invalid", "authority": "none"}
    return {"allow": True, "reason": "existing_policy", "decision": applied["decision"], "reevaluation": reevaluation, "authority": "none"}


def adaptive_memory_finalize(database, incident, generation, outcome, stability_seconds=None, now=None):
    stamp = _adaptive_now(now)
    if outcome not in OUTCOME_STATES:
        raise ValueError("Invalid outcome state")
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        row = db.execute("SELECT outcome_state FROM adaptive_incident_memory WHERE incident=? AND generation=?", (incident, int(generation))).fetchone()
        if not row:
            db.commit()
            return {"updated": False, "reason": "record_absent", "authority": "none"}
        if row[0] == "RELAPSED" and outcome == "VERIFIED_SUCCESS":
            db.commit()
            return {"updated": False, "reason": "relapse_preserved", "authority": "none"}
        db.execute(
            "UPDATE adaptive_incident_memory SET outcome_state=?, stability_seconds=COALESCE(?, stability_seconds) WHERE incident=? AND generation=?",
            (outcome, stability_seconds, incident, int(generation)),
        )
        # integrity must be recomputed after outcome change
        full = db.execute(
            """SELECT id,incident,generation,site,device,service,fingerprint,enrollment_digest,category,symptoms,
                      confirmed_root_cause,suspected_root_cause,diagnostic_evidence,selected_remediation,
                      execution_result,verification_result,recovery_seconds,stability_seconds,recurrence,
                      operator_feedback,evidence_ts,confidence,uncertainty,outcome_state,action_id,dispatch_id,
                      integrity,created FROM adaptive_incident_memory WHERE incident=? AND generation=?""",
            (incident, int(generation)),
        ).fetchone()
        record = _row_to_record(full)
        record["outcome_state"] = outcome
        if stability_seconds is not None:
            record["stability_seconds"] = float(stability_seconds)
        db.execute("UPDATE adaptive_incident_memory SET integrity=? WHERE id=?", (_integrity(record), record["id"]))
        db.commit()
    return {"updated": True, "outcome_state": outcome, "authority": "none"}
