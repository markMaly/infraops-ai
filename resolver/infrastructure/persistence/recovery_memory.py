"""SQLite persistence for recovery memory, cooldowns, and stability observations."""
import hashlib
import json
import re
import sqlite3
from contextlib import closing

from resolver.application.services.recovery_settings import adaptive_recovery_config, adaptive_recovery_mode
from resolver.domain.contracts.observation_clock import finite_measurement, observation_time
from resolver.domain.recovery.decisions import adaptive_recovery_decide, adaptive_slovak_explanation
from resolver.domain.recovery.identity import _HASH, adaptive_enrollment_digest, adaptive_identity_from_case, adaptive_legacy_recovery_identity, adaptive_recovery_identity, adaptive_target_hash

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

FEEDBACK_VERDICTS = (
    "helpful",
    "incorrect_diagnosis",
    "incorrect_recommendation",
    "repair_unsuccessful",
    "repair_successful",
    "additional_review_required",
)

_SECRET = re.compile(r"(password|token|secret|authorization|api[_-]?key|bearer\s)", re.I)

DEFAULT_CHECKPOINTS = (("immediate", 0), ("m5", 300), ("m30", 1800))

def open_recovery_database(database, timeout=5.0):
    return _adaptive_sqlite(database, timeout)


def _adaptive_sqlite(database, timeout=5.0):
    db = sqlite3.connect(database, timeout=timeout)
    db.execute("PRAGMA busy_timeout=%d" % int(timeout * 1000))
    return db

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
    for name, decl in (
        ("sample_time", "REAL"), ("sample_source", "TEXT"), ("target_identity", "TEXT"),
        ("enrollment_digest", "TEXT"), ("retry_count", "INTEGER"), ("target_kind", "TEXT"),
        ("service", "TEXT"), ("fingerprint", "TEXT"), ("enrollment_revision", "TEXT"),
        ("target_hash", "TEXT"), ("dispatch_id", "TEXT"), ("action", "TEXT"),
        ("environment", "TEXT"), ("claim_owner", "TEXT"), ("claim_expires", "REAL"),
        ("next_attempt_at", "REAL"), ("last_error", "TEXT"),
    ):
        if name not in cols:
            db.execute("ALTER TABLE adaptive_stability ADD COLUMN %s %s" % (name, decl))
    db.execute(
        """CREATE TABLE IF NOT EXISTS adaptive_learning_gaps (
            incident TEXT NOT NULL, generation INTEGER NOT NULL, reason TEXT NOT NULL,
            evidence TEXT NOT NULL, observed REAL NOT NULL,
            PRIMARY KEY (incident, generation, reason))"""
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
    feedback_cols = {row[1] for row in db.execute("PRAGMA table_info(adaptive_feedback)")}
    for name, decl in (("operator", "TEXT"), ("decision", "TEXT"), ("target", "TEXT"), ("site", "TEXT"), ("fingerprint", "TEXT")):
        if name not in feedback_cols:
            db.execute("ALTER TABLE adaptive_feedback ADD COLUMN %s %s" % (name, decl))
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
    stamp = observation_time(now)
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        db.execute(
            "INSERT OR REPLACE INTO adaptive_recovery_meta(key,value) VALUES ('migrated_at',?)",
            (str(stamp),),
        )
        db.commit()
    return {"schema_version": ADAPTIVE_SCHEMA_VERSION, "authority": "none"}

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
        if key in ("recovery_seconds", "stability_seconds", "evidence_ts", "confidence") and finite_measurement(value):
            value = float(value)
        if key == "generation" and value is not None:
            value = int(value)
        payload[key] = value
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)

def _integrity(record):
    return hashlib.sha256(_canonical(record).encode()).hexdigest()

def _reject_secrets(value):
    blob = json.dumps(value, default=str) if not isinstance(value, str) else value
    if _SECRET.search(blob or ""):
        raise ValueError("Adaptive memory refused secret-like content")

def adaptive_memory_record(database, record, now=None):
    stamp = observation_time(now)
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
    stamp = observation_time(now)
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
    stamp = observation_time(now)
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
    stamp = observation_time(now)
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

def adaptive_stability_schedule(database, incident, generation, site, device, action_id, verified_at, now=None, identity=None):
    stamp = observation_time(now)
    cfg = adaptive_recovery_config()
    identity = identity if isinstance(identity, dict) else {}
    checkpoints = (("immediate", 0), ("m5", cfg["checkpoint_m5"]), ("m30", cfg["checkpoint_m30"]))
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        for name, delay in checkpoints:
            db.execute(
                """INSERT OR IGNORE INTO adaptive_stability(
                    incident,generation,site,device,action_id,verified_at,checkpoint,due_at,observed_at,sample_status,projection,
                    target_identity,enrollment_digest,target_kind,service,fingerprint,enrollment_revision,target_hash,dispatch_id,action,environment)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    incident, generation, site, device, action_id, verified_at, name, verified_at + delay,
                    stamp if delay == 0 else None, "healthy" if delay == 0 else None, "verified" if delay == 0 else "pending",
                    identity.get("target_identity") or device, identity.get("enrollment_digest") or hashlib.sha256(("%s:%s:%s" % (site, device, action_id)).encode()).hexdigest(), identity.get("kind"),
                    identity.get("service") or device, identity.get("fingerprint"), identity.get("enrollment_revision"),
                    identity.get("target_hash"), identity.get("dispatch_id") or action_id, identity.get("action") or action_id,
                    identity.get("environment") or "default",
                ),
            )
        db.commit()
    return {"scheduled": [name for name, _ in checkpoints], "reservation_held": False, "authority": "none"}


def adaptive_recovery_open_episode(database, record, identity, verified_at, now=None):
    """Create the durable recovery record before stability observation begins."""
    stamp = observation_time(now)
    payload = dict(record)
    payload.update({
        "site": identity["site"],
        "device": identity["device"],
        "service": identity["service"],
        "enrollment_digest": identity["enrollment_digest"],
        "action_id": identity["action_id"],
        "outcome_state": "UNVERIFIED",
        "verification_result": payload.get("verification_result") or "independent",
        "uncertainty": "stability_pending",
        "evidence_ts": verified_at,
    })
    stored = adaptive_memory_record(database, payload, stamp)
    scheduled = adaptive_stability_schedule(
        database, payload["incident"], payload["generation"], identity["site"], identity["device"],
        identity["action_id"], verified_at, stamp, identity={**identity, "fingerprint": payload.get("fingerprint"), "dispatch_id": payload.get("dispatch_id")},
    )
    return {"memory": stored, "stability": scheduled, "lifecycle": "STABILITY_PENDING", "authority": "none"}

def _observation_identity_error(sample, row):
    required = (
        "incident", "generation", "recovery_episode", "site", "environment", "target_identity",
        "enrollment_digest", "action_id", "dispatch_id", "source", "sample_time",
    )
    if not isinstance(sample, dict):
        return "observation_identity_missing"
    for field in required:
        if sample.get(field) in (None, ""):
            return "observation_identity_missing"
    stored = {
        "incident": row["incident"] if not isinstance(row, tuple) else None,
    }
    mapping = {
        "incident": row[4] if isinstance(row, tuple) else row["incident"],
        "generation": row[5] if isinstance(row, tuple) else row["generation"],
        "site": row[6] if isinstance(row, tuple) else row["site"],
        "environment": row[7] if isinstance(row, tuple) else row["environment"],
        "target_identity": row[8] if isinstance(row, tuple) else row["target_identity"],
        "enrollment_digest": row[9] if isinstance(row, tuple) else row["enrollment_digest"],
        "action_id": row[10] if isinstance(row, tuple) else row["action_id"],
        "dispatch_id": row[11] if isinstance(row, tuple) else row["dispatch_id"],
    }
    if str(sample.get("incident")) != str(mapping["incident"]):
        return "observation_wrong_incident"
    if int(sample.get("generation")) != int(mapping["generation"]):
        return "observation_wrong_generation"
    expected_episode = str(mapping["incident"]) + ":" + str(mapping["generation"])
    if str(sample.get("recovery_episode")) != expected_episode:
        return "observation_wrong_episode"
    for field in ("site", "environment", "target_identity", "enrollment_digest", "action_id", "dispatch_id"):
        expected = mapping.get(field)
        if expected not in (None, "") and str(sample.get(field)) != str(expected):
            return "observation_identity_mismatch"
    return None


def adaptive_stability_observe(database, incident, generation, checkpoint, sample, now=None):
    stamp = observation_time(now)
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
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        row = db.execute(
            """SELECT verified_at,due_at,projection,sample_time,incident,generation,site,environment,target_identity,
                      enrollment_digest,action_id,dispatch_id FROM adaptive_stability
               WHERE incident=? AND generation=? AND checkpoint=?""",
            (incident, generation, checkpoint),
        ).fetchone()
        if not row:
            db.commit()
            return {"projection": "INSUFFICIENT_EVIDENCE", "authority": "none"}
        verified_at, due_at, previous, previous_sample = row["verified_at"], row["due_at"], row["projection"], row["sample_time"]
        prior_relapse = db.execute(
            "SELECT 1 FROM adaptive_stability WHERE incident=? AND generation=? AND projection='relapsed' LIMIT 1",
            (incident, generation),
        ).fetchone()
        if prior_relapse:
            db.commit()
            return {"projection": "relapsed", "reason": "earlier_relapse_preserved", "authority": "none"}
        identity_error = _observation_identity_error(sample, row)
        if identity_error:
            db.commit()
            return {"projection": "unknown", "reason": identity_error, "authority": "none"}
        if finite_measurement(sample_time) and float(sample_time) + cfg["clock_skew"] < float(verified_at):
            db.commit()
            return {"projection": "unknown", "reason": "observation_before_recovery_action", "authority": "none"}
        reused = None
        if finite_measurement(sample_time):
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
        elif sample_time is None or not finite_measurement(sample_time):
            projection = "unknown"
            status = "missing"
            reason = reason or "sample_time_missing"
        elif float(sample_time) > stamp + cfg["clock_skew"]:
            projection = "unknown"
            status = "unknown"
            reason = "future_sample"
        elif reused:
            projection = "unknown"
            status = "unknown"
            reason = "sample_reused"
        elif float(sample_time) + cfg["clock_skew"] < due_at - cfg["checkpoint_tolerance"]:
            projection = "unknown"
            status = "stale"
            reason = "sample_before_checkpoint"
        elif stamp - float(sample_time) > cfg["freshness"] or status in ("unknown", "stale", "missing"):
            projection = "unknown"
            status = "stale" if status == "stale" else "missing" if sample_time is None else status
            reason = reason or "stale_or_unknown_sample"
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
            (stamp, status, projection, None if not finite_measurement(sample_time) else float(sample_time), None if source is None else str(source)[:64], incident, generation, checkpoint),
        )
        db.commit()
    return {"projection": projection, "sample_status": status, "reason": reason, "authority": "none"}

def adaptive_stability_project(database, incident, generation, now=None, recurrent=False):
    stamp = observation_time(now)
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

def adaptive_process_stability_due(database, sample_fn, mode_fn=None, now=None):
    """Observe due stability checkpoints and finalize learning from stored identity."""
    results = []
    if not callable(mode_fn):
        return results
    for item in adaptive_stability_due(database, now, mode_fn):
        site_mode = mode_fn(item.get("site"))
        if site_mode == "DISABLED":
            continue
        claimed = adaptive_stability_claim(database, item, now)
        if not claimed.get("claimed"):
            results.append({"item": item, "observed": {"projection": "pending", "reason": claimed.get("reason")}, "finalized": None})
            continue
        try:
            sample = sample_fn(item) if callable(sample_fn) else {"status": "unknown", "reason": "sample_collector_missing"}
            if isinstance(sample, dict):
                sample = {
                    **sample,
                    "incident": sample.get("incident") or item.get("incident"),
                    "generation": sample.get("generation") if sample.get("generation") is not None else item.get("generation"),
                    "site": sample.get("site") or item.get("site"),
                    "environment": sample.get("environment") or item.get("environment") or "default",
                    "target_identity": sample.get("target_identity") or item.get("target_identity") or item.get("device"),
                    "enrollment_digest": sample.get("enrollment_digest") or item.get("enrollment_digest"),
                    "action_id": sample.get("action_id") or item.get("action_id"),
                    "dispatch_id": sample.get("dispatch_id") or item.get("dispatch_id") or item.get("action_id"),
                    "recovery_episode": sample.get("recovery_episode") or (str(item.get("incident")) + ":" + str(item.get("generation"))),
                    "source": sample.get("source") or "unavailable",
                    "sample_time": sample.get("sample_time") if sample.get("sample_time") is not None else now,
                }
            observed = adaptive_stability_observe(database, item["incident"], item["generation"], item["checkpoint"], sample, now)
        except Exception as exc:
            adaptive_stability_release_claim(database, item, error=type(exc).__name__, now=now)
            results.append({"item": item, "observed": {"projection": "unknown", "reason": type(exc).__name__}, "finalized": None})
            continue
        finalized = None
        if observed.get("projection") == "relapsed":
            finalized = adaptive_recovery_finalize_relapse_transaction(database, item, now)
        else:
            projected = adaptive_stability_project(database, item["incident"], item["generation"], now)
            if projected.get("state") == "VERIFIED_SUCCESS":
                finalized = adaptive_memory_finalize(database, item["incident"], item["generation"], "VERIFIED_SUCCESS", projected.get("stability_seconds"), now)
        adaptive_stability_release_claim(database, item, now=now, success=True)
        results.append({"item": item, "observed": observed, "finalized": finalized})
    return results


def adaptive_stability_claim(database, item, now=None, owner=None, lease_seconds=30):
    stamp = observation_time(now)
    owner = owner or "stability-worker"
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        row = db.execute(
            """SELECT claim_owner,claim_expires,next_attempt_at,projection FROM adaptive_stability
               WHERE incident=? AND generation=? AND checkpoint=?""",
            (item["incident"], item["generation"], item["checkpoint"]),
        ).fetchone()
        if not row or row[3] != "pending":
            db.commit()
            return {"claimed": False, "reason": "not_pending"}
        if row[2] is not None and stamp < float(row[2]):
            db.commit()
            return {"claimed": False, "reason": "backoff"}
        if row[0] and row[1] is not None and float(row[1]) > stamp and row[0] != owner:
            db.commit()
            return {"claimed": False, "reason": "already_claimed"}
        db.execute(
            "UPDATE adaptive_stability SET claim_owner=?, claim_expires=? WHERE incident=? AND generation=? AND checkpoint=?",
            (owner, stamp + lease_seconds, item["incident"], item["generation"], item["checkpoint"]),
        )
        db.commit()
    return {"claimed": True, "owner": owner}


def adaptive_stability_release_claim(database, item, *, error=None, now=None, success=False):
    stamp = observation_time(now)
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        retry = db.execute(
            "SELECT COALESCE(retry_count,0) FROM adaptive_stability WHERE incident=? AND generation=? AND checkpoint=?",
            (item["incident"], item["generation"], item["checkpoint"]),
        ).fetchone()
        delay = 0 if success or not error else min(60, 2 ** min(int(retry[0] if retry else 0) + 1, 5))
        db.execute(
            """UPDATE adaptive_stability SET claim_owner=NULL, claim_expires=NULL, last_error=?,
                      next_attempt_at=?, retry_count=COALESCE(retry_count,0)+?
               WHERE incident=? AND generation=? AND checkpoint=?""",
            (None if not error else str(error)[:200], None if not delay else stamp + delay, 0 if success else 1,
             item["incident"], item["generation"], item["checkpoint"]),
        )
        db.commit()
    return {"released": True, "backoff_seconds": delay}


def _write_memory_outcome(db, incident, generation, outcome, stability_seconds=None):
    """Existing finalization writer: outcome change and integrity stay together."""
    adaptive_recovery_ensure_schema(db)
    current = db.execute(
        "SELECT outcome_state FROM adaptive_incident_memory WHERE incident=? AND generation=?",
        (incident, int(generation)),
    ).fetchone()
    relapsed = current and (
        current[0] == "RELAPSED"
        or db.execute(
            "SELECT 1 FROM adaptive_stability WHERE incident=? AND generation=? AND projection='relapsed' LIMIT 1",
            (incident, int(generation)),
        ).fetchone()
    )
    if not current or (relapsed and outcome != "RELAPSED"):
        raise RuntimeError("learning_finalize_conflict")
    db.execute(
        "UPDATE adaptive_incident_memory SET outcome_state=?, stability_seconds=COALESCE(?, stability_seconds) WHERE incident=? AND generation=?",
        (outcome, stability_seconds, incident, int(generation)),
    )
    full = db.execute(
        """SELECT id,incident,generation,site,device,service,fingerprint,enrollment_digest,category,symptoms,
                  confirmed_root_cause,suspected_root_cause,diagnostic_evidence,selected_remediation,
                  execution_result,verification_result,recovery_seconds,stability_seconds,recurrence,
                  operator_feedback,evidence_ts,confidence,uncertainty,outcome_state,action_id,dispatch_id,
                  integrity,created FROM adaptive_incident_memory WHERE incident=? AND generation=?""",
        (incident, int(generation)),
    ).fetchone()
    updated = _row_to_record(full)
    updated["outcome_state"] = outcome
    if stability_seconds is not None:
        updated["stability_seconds"] = float(stability_seconds)
    db.execute("UPDATE adaptive_incident_memory SET integrity=? WHERE id=?", (_integrity(updated), updated["id"]))


def adaptive_recovery_finalize_relapse_transaction(database, item, now=None):
    """Record relapse cooldown, outcome, integrity, and lifecycle in one write."""
    stamp = observation_time(now)
    digest = item.get("enrollment_digest")
    fingerprint = item.get("fingerprint")

    def writer(db):
        adaptive_recovery_ensure_schema(db)
        if digest and fingerprint and item.get("action_id"):
            cfg = adaptive_recovery_config()
            db.execute(
                """INSERT OR REPLACE INTO adaptive_cooldowns(
                    site,device,fingerprint,action_id,enrollment_digest,started,expires,reason)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (item.get("site"), item.get("device"), fingerprint, item.get("action_id"), digest, stamp, stamp + cfg["relapse_cooldown"], "relapse"),
            )
        row = db.execute(
            "SELECT outcome_state FROM adaptive_incident_memory WHERE incident=? AND generation=?",
            (item["incident"], int(item["generation"])),
        ).fetchone()
        if row:
            _write_memory_outcome(db, item["incident"], item["generation"], "RELAPSED")

    build = globals().get("recovery_learning_event")
    write_with_event = globals().get("publish_recovery_write")
    if not callable(build) or not callable(write_with_event):
        try:
            from resolver.application.ports.recovery_events import publish_recovery_write as write_with_event
            from resolver.domain.contracts.recovery_lifecycle_events import recovery_learning_event as build
        except Exception:
            build = None
            write_with_event = None
    if callable(write_with_event) and callable(build):
        follow = build(
            event_type="recovery.learning_updated",
            incident=str(item["incident"]),
            generation=int(item["generation"]),
            outcome="RELAPSED",
            observed_at=stamp,
        )
        write_with_event(
            database,
            build(
                event_type="recovery.relapsed",
                incident=str(item["incident"]),
                generation=int(item["generation"]),
                outcome="RELAPSED",
                observed_at=stamp,
            ),
            writer,
            _adaptive_sqlite,
            followups=[follow],
        )
    else:
        with closing(_adaptive_sqlite(database)) as db:
            db.execute("BEGIN IMMEDIATE")
            writer(db)
            db.commit()
    return {"updated": True, "outcome_state": "RELAPSED", "transactional": True, "authority": "none"}


def adaptive_recovery_finalize_relapse(database, item, now=None):
    stamp = observation_time(now)
    digest = item.get("enrollment_digest")
    fingerprint = item.get("fingerprint")
    if digest and fingerprint and item.get("action_id"):
        adaptive_cooldown_start(database, item.get("site"), item.get("device"), fingerprint, item.get("action_id"), digest, "relapse", stamp)
    return adaptive_memory_finalize(database, item["incident"], item["generation"], "RELAPSED", None, stamp)


def adaptive_stability_due(database, now=None, mode_fn=None):
    stamp = observation_time(now)
    rows = []
    cursor = None
    modes = {}
    try:
        with closing(_adaptive_sqlite(database)) as db:
            adaptive_recovery_ensure_schema(db)
            while len(rows) < 50:
                sql = """SELECT incident,generation,site,device,action_id,checkpoint,due_at,target_kind,service,fingerprint,
                                enrollment_digest,enrollment_revision,target_hash,dispatch_id,action,target_identity,environment
                         FROM adaptive_stability WHERE projection='pending' AND due_at<=?
                         AND (claim_expires IS NULL OR claim_expires<=?)
                         AND (next_attempt_at IS NULL OR next_attempt_at<=?)"""
                params = [stamp, stamp, stamp]
                if cursor is not None:
                    sql += " AND (due_at,incident,generation,checkpoint) > (?,?,?,?)"
                    params.extend(cursor)
                sql += " ORDER BY due_at,incident,generation,checkpoint LIMIT 50"
                page = db.execute(sql, params).fetchall()
                if not page:
                    break
                for row in page:
                    cursor = (row[6], row[0], row[1], row[5])
                    if callable(mode_fn):
                        if row[2] not in modes:
                            modes[row[2]] = mode_fn(row[2])
                        if modes[row[2]] == "DISABLED":
                            continue
                    rows.append(row)
                    if len(rows) == 50:
                        break
                if len(page) < 50:
                    break
            db.commit()
    except sqlite3.Error:
        return []
    return [
        {
            "incident": r[0], "generation": r[1], "site": r[2], "device": r[3], "action_id": r[4],
            "checkpoint": r[5], "due_at": r[6], "kind": r[7], "service": r[8], "fingerprint": r[9],
            "enrollment_digest": r[10], "enrollment_revision": r[11], "target_hash": r[12],
            "dispatch_id": r[13], "action": r[14], "target_identity": r[15],
            "environment": r[16] if len(r) > 16 else "default",
        }
        for r in rows
    ]

def adaptive_diagnostic_plan(database, incident, generation, allowed_checks, observations=None, now=None):
    stamp = observation_time(now)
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

def adaptive_feedback_record(database, incident, generation, verdict, reason="", now=None, operator=None, decision=None, target=None, site=None, fingerprint=None):
    stamp = observation_time(now)
    if verdict not in FEEDBACK_VERDICTS:
        raise ValueError("Invalid adaptive feedback verdict")
    if not operator or not site:
        raise ValueError("Feedback requires operator and site")
    text = str(reason or "")[:240]
    _reject_secrets(text)
    _reject_secrets(str(operator))
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        db.execute(
            """INSERT OR IGNORE INTO adaptive_feedback(incident,generation,verdict,reason,submitted,operator,decision,target,site,fingerprint)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (incident, int(generation), verdict, text, stamp, str(operator)[:128], None if not decision else str(decision)[:64], None if not target else str(target)[:128], str(site)[:64], None if not fingerprint else str(fingerprint)[:256]),
        )
        db.commit()
        row = db.execute(
            "SELECT verdict,reason,submitted,operator,site FROM adaptive_feedback WHERE incident=? AND generation=? AND verdict=?",
            (incident, int(generation), verdict),
        ).fetchone()
    return {"recorded": True, "verdict": row[0], "operator": row[3], "site": row[4], "grants_authority": False, "rewrites_history": False, "clears_restrictions": False, "authority": "none"}


def adaptive_latest_feedback(database, fingerprint, site, device):
    try:
        with closing(_adaptive_sqlite(database)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='adaptive_feedback'").fetchone():
                return None
            cols = {row[1] for row in db.execute("PRAGMA table_info(adaptive_feedback)")}
            if "site" not in cols:
                return None
            row = db.execute(
                """SELECT verdict FROM adaptive_feedback
                   WHERE site=? AND (fingerprint=? OR target=?)
                   ORDER BY submitted DESC, rowid DESC LIMIT 1""",
                (site, fingerprint or "", device or ""),
            ).fetchone()
            return None if not row else row[0]
    except sqlite3.Error:
        return None

def adaptive_learning_stats(database, now=None):
    stamp = observation_time(now)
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
        if finite_measurement(duration):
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

def adaptive_persist_decision(database, incident, generation, decision, now=None):
    stamp = observation_time(now)

    def writer(db):
        adaptive_recovery_ensure_schema(db)
        db.execute(
            "INSERT OR REPLACE INTO adaptive_decisions(incident,generation,decided_at,mode,decision,payload) VALUES (?,?,?,?,?,?)",
            (incident, int(generation), stamp, decision.get("mode"), decision.get("decision"), json.dumps(decision, ensure_ascii=True, default=str)[:8000]),
        )

    publish = globals().get("publish_recovery_lifecycle")
    build = globals().get("recovery_decision_event")
    write_with_event = globals().get("publish_recovery_write")
    if not callable(publish) or not callable(build) or not callable(write_with_event):
        try:
            from resolver.application.ports.recovery_events import publish_recovery_lifecycle as publish
            from resolver.application.ports.recovery_events import publish_recovery_write as write_with_event
            from resolver.domain.contracts.recovery_lifecycle_events import recovery_decision_event as build
        except Exception:
            publish = None
            build = None
            write_with_event = None
    if callable(write_with_event) and callable(build):
        write_with_event(
            database,
            build(
                incident=str(incident),
                generation=int(generation),
                decision=str(decision.get("decision") or "DIAGNOSE_FIRST"),
                reason=decision.get("reason"),
                site=decision.get("site"),
                target=decision.get("target"),
                observed_at=stamp,
            ),
            writer,
            _adaptive_sqlite,
        )
    else:
        with closing(_adaptive_sqlite(database)) as db:
            db.execute("BEGIN IMMEDIATE")
            writer(db)
            db.commit()
    return True

def adaptive_issue_escalation(database, incident, generation, now=None):
    stamp = observation_time(now)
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

def adaptive_runtime_restrictions(database, case, now=None):
    stamp = observation_time(now)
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

def adaptive_memory_finalize(database, incident, generation, outcome, stability_seconds=None, now=None):
    stamp = observation_time(now)
    if outcome not in OUTCOME_STATES:
        raise ValueError("Invalid outcome state")
    with closing(_adaptive_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        adaptive_recovery_ensure_schema(db)
        row = db.execute("SELECT outcome_state FROM adaptive_incident_memory WHERE incident=? AND generation=?", (incident, int(generation))).fetchone()
        if not row:
            db.execute(
                "INSERT OR REPLACE INTO adaptive_learning_gaps(incident,generation,reason,evidence,observed) VALUES (?,?,?,?,?)",
                (incident, int(generation), "record_absent", json.dumps({"outcome": outcome, "stability_seconds": stability_seconds}), stamp),
            )
            db.commit()
            return {"updated": False, "reason": "record_absent", "inconsistency": True, "learning_applied": False, "authority": "none"}
        relapsed = row[0] == "RELAPSED" or db.execute(
            "SELECT 1 FROM adaptive_stability WHERE incident=? AND generation=? AND projection='relapsed' LIMIT 1",
            (incident, int(generation)),
        ).fetchone()
        if relapsed and outcome != "RELAPSED":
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
        db.rollback()

    def writer(db):
        _write_memory_outcome(db, incident, generation, outcome, stability_seconds)

    publish = globals().get("publish_recovery_lifecycle")
    build = globals().get("recovery_learning_event")
    write_with_event = globals().get("publish_recovery_write")
    if not callable(publish) or not callable(build) or not callable(write_with_event):
        try:
            from resolver.application.ports.recovery_events import publish_recovery_lifecycle as publish
            from resolver.application.ports.recovery_events import publish_recovery_write as write_with_event
            from resolver.domain.contracts.recovery_lifecycle_events import recovery_learning_event as build
        except Exception:
            publish = None
            build = None
            write_with_event = None
    if callable(write_with_event) and callable(build):
        event_type = "recovery.relapsed" if outcome == "RELAPSED" else "recovery.stability_verified" if outcome == "VERIFIED_SUCCESS" else "recovery.learning_updated"
        followups = []
        if event_type != "recovery.learning_updated":
            followups.append(build(
                event_type="recovery.learning_updated", incident=str(incident), generation=int(generation), outcome=outcome, observed_at=stamp,
            ))
        write_with_event(
            database,
            build(event_type=event_type, incident=str(incident), generation=int(generation), outcome=outcome, observed_at=stamp),
            writer,
            _adaptive_sqlite,
            followups=followups,
        )
    else:
        with closing(_adaptive_sqlite(database)) as db:
            db.execute("BEGIN IMMEDIATE")
            writer(db)
            db.commit()
    return {"updated": True, "outcome_state": outcome, "authority": "none"}


from resolver.application.ports.recovery_memory import bind_recovery_memory

bind_recovery_memory(
    adaptive_memory_lookup=adaptive_memory_lookup,
    adaptive_failed_attempt_lookup=adaptive_failed_attempt_lookup,
    adaptive_cooldown_get=adaptive_cooldown_get,
    adaptive_persist_decision=adaptive_persist_decision,
    adaptive_runtime_restrictions=adaptive_runtime_restrictions,
    adaptive_latest_feedback=adaptive_latest_feedback,
    adaptive_diagnostic_plan=adaptive_diagnostic_plan,
    open_recovery_database=_adaptive_sqlite,
)
