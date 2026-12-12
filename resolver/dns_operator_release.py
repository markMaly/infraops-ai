"""Authorized DNS quarantine release. Never deletes history or replays starts.

Only a relationally consistent release ledger may clear the global DNS write
quarantine. Orphaned and ambiguous ledgers remain blocked. Original reservation,
fence, attempt and verification rows are preserved.
"""
import hashlib
import json
import math
import os
import re
import sqlite3
import time
from contextlib import closing

from .dns_recovery_acceptance import assess


LAB_RELEASE_REASONS = frozenset((
    "verified_consistent_unauthenticated",
    "operator_verified_healthy",
))
PRODUCTION_RELEASE_REASONS = frozenset((
    "authenticated_operator_verified",
))
RELEASE_REASONS = LAB_RELEASE_REASONS | PRODUCTION_RELEASE_REASONS
SHA256 = re.compile(r"[a-f0-9]{64}")
OPERATOR = re.compile(r"[A-Za-z0-9_.@-]{1,128}")
EVIDENCE_REF = re.compile(r"[A-Za-z0-9_.:/-]{1,128}")
VERIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
PRODUCTION_VERIFY_KEYS = frozenset({
    "schema_version",
    "deployment_environment",
    "verifier_identity",
    "authenticated_operator",
    "role",
    "dispatch",
    "fencing_token",
    "recovery_generation",
    "dns1",
    "dns2",
    "internal_dns_ok",
    "external_dns_ok",
    "udp_ok",
    "tcp_ok",
    "doh_ok",
    "dot_ok",
    "independent_source",
    "observed_at",
    "verification_evidence",
    "authentication_proof",
})
PRODUCTION_ENVIRONMENTS = frozenset({"production"})
CLOCK_SKEW = 5
PRODUCTION_FRESHNESS = 30


def stamp_now():
    """Clock seam for deterministic release tests."""
    return time.time()


def ensure_release_schema(db):
    db.execute(
        """CREATE TABLE IF NOT EXISTS dns_operator_release (
            dispatch TEXT PRIMARY KEY NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('dns1','dns2')),
            fencing_token INTEGER NOT NULL CHECK(fencing_token > 0),
            recovery_generation REAL NOT NULL,
            verification_evidence TEXT NOT NULL,
            release_reason TEXT NOT NULL,
            release_authority TEXT NOT NULL,
            evidence_ref TEXT NOT NULL,
            released REAL NOT NULL,
            release_mode TEXT NOT NULL DEFAULT 'lab',
            production_attestation TEXT
        )"""
    )
    columns = {row[1].lower() for row in db.execute("PRAGMA table_info(dns_operator_release)")}
    if "release_mode" not in columns:
        db.execute("ALTER TABLE dns_operator_release ADD COLUMN release_mode TEXT NOT NULL DEFAULT 'lab'")
    if "production_attestation" not in columns:
        db.execute("ALTER TABLE dns_operator_release ADD COLUMN production_attestation TEXT")
    db.execute(
        """CREATE TABLE IF NOT EXISTS dns_release_audit (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            dispatch TEXT NOT NULL,
            role TEXT NOT NULL,
            event TEXT NOT NULL,
            mode TEXT NOT NULL,
            authority TEXT NOT NULL,
            evidence_ref TEXT NOT NULL,
            detail TEXT NOT NULL,
            recorded REAL NOT NULL
        )"""
    )


def _record_audit(db, *, dispatch, role, event, mode, authority, evidence_ref, detail):
    raw = json.dumps(detail, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(raw) > 65536:
        raise ValueError("Release audit detail too large")
    db.execute(
        """INSERT INTO dns_release_audit(dispatch,role,event,mode,authority,evidence_ref,detail,recorded)
           VALUES (?,?,?,?,?,?,?,?)""",
        (dispatch, role, event, mode, authority, evidence_ref, raw, time.time()),
    )


def _tables(db):
    return {name.lower(): kind for name, kind in db.execute("SELECT name,type FROM sqlite_master")}


def _peer_observation(value):
    if not isinstance(value, dict) or set(value) != {"identity", "healthy", "observed_at"}:
        return None
    if not isinstance(value["identity"], str) or not VERIFIER.fullmatch(value["identity"]):
        return None
    if value["healthy"] is not True:
        return None
    if type(value["observed_at"]) not in (int, float) or not math.isfinite(value["observed_at"]) or value["observed_at"] < 0:
        return None
    return value


def validate_production_live_evidence(payload, *, role, dispatch, token, generation, evidence_sha, now=None):
    """Reject bare True and incomplete production verification payloads."""
    now = stamp_now() if now is None else now
    if payload is True or payload is False or payload is None:
        return None
    if not isinstance(payload, dict) or set(payload) != PRODUCTION_VERIFY_KEYS:
        return None
    if payload.get("schema_version") != 1:
        return None
    if payload.get("deployment_environment") not in PRODUCTION_ENVIRONMENTS:
        return None
    for field in ("verifier_identity", "authenticated_operator", "independent_source"):
        if not isinstance(payload.get(field), str) or not VERIFIER.fullmatch(payload[field]):
            return None
    if payload.get("role") != role or role not in ("dns1", "dns2"):
        return None
    if payload.get("dispatch") != dispatch or not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        return None
    if payload.get("fencing_token") != token or type(token) is not int or token <= 0:
        return None
    if float(payload.get("recovery_generation")) != float(generation):
        return None
    if payload.get("verification_evidence") != evidence_sha or not isinstance(evidence_sha, str) or not SHA256.fullmatch(evidence_sha):
        return None
    proof = payload.get("authentication_proof")
    if not isinstance(proof, str) or not SHA256.fullmatch(proof):
        return None
    observed = payload.get("observed_at")
    if type(observed) not in (int, float) or not math.isfinite(observed) or observed < 0:
        return None
    if not -CLOCK_SKEW <= now - float(observed) <= PRODUCTION_FRESHNESS:
        return None
    for flag in ("internal_dns_ok", "external_dns_ok", "udp_ok", "tcp_ok"):
        if payload.get(flag) is not True:
            return None
    # DoH/DoT may be False when enrollment does not require them; True or False only.
    for flag in ("doh_ok", "dot_ok"):
        if payload.get(flag) not in (True, False):
            return None
    dns1 = _peer_observation(payload.get("dns1"))
    dns2 = _peer_observation(payload.get("dns2"))
    if dns1 is None or dns2 is None:
        return None
    for peer in (dns1, dns2):
        if not -CLOCK_SKEW <= now - float(peer["observed_at"]) <= PRODUCTION_FRESHNESS:
            return None
    enrolled = os.environ.get("INFRAOPS_DNS_PRODUCTION_VERIFIER", "")
    if not enrolled or enrolled != payload["verifier_identity"]:
        return None
    return dict(payload)


def _release_row_fields(row):
    if not isinstance(row, (tuple, list)) or len(row) not in (9, 10, 11):
        return None
    dispatch, role, token, generation, digest, reason, authority, evidence_ref, released = row[:9]
    release_mode = row[9] if len(row) >= 10 else "lab"
    attestation = row[10] if len(row) >= 11 else None
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        return None
    if role not in ("dns1", "dns2"):
        return None
    if type(token) is not int or token <= 0:
        return None
    if type(generation) not in (int, float) or not math.isfinite(generation):
        return None
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        return None
    if reason not in RELEASE_REASONS:
        return None
    if not isinstance(authority, str) or not OPERATOR.fullmatch(authority):
        return None
    if not isinstance(evidence_ref, str) or not EVIDENCE_REF.fullmatch(evidence_ref):
        return None
    if type(released) not in (int, float) or not math.isfinite(released) or released < 0:
        return None
    if release_mode not in ("lab", "production"):
        return None
    if release_mode == "production":
        if reason not in PRODUCTION_RELEASE_REASONS:
            return None
        if not isinstance(attestation, str) or not attestation or len(attestation) > 262144:
            return None
    elif attestation not in (None, ""):
        return None
    return {
        "dispatch": dispatch,
        "role": role,
        "fencing_token": token,
        "recovery_generation": float(generation),
        "verification_evidence": digest,
        "release_reason": reason,
        "release_authority": authority,
        "evidence_ref": evidence_ref,
        "released": float(released),
        "release_mode": release_mode,
        "production_attestation": attestation,
    }


def validate_release_record(db, row, *, require_max_token=False):
    """Return normalized release dict when relational ledger evidence is consistent."""
    fields = _release_row_fields(row)
    if fields is None:
        return None
    try:
        tables = _tables(db)
        for name in ("dns_recovery_attempts", "dns_recovery_fences", "dns_recovery_verification"):
            if tables.get(name) != "table":
                return None
        attempts = db.execute(
            "SELECT started,state FROM dns_recovery_attempts WHERE dispatch=? AND role=?",
            (fields["dispatch"], fields["role"]),
        ).fetchall()
        if len(attempts) != 1:
            return None
        started, attempt_state = attempts[0]
        if attempt_state != "verified_reserved":
            return None
        if type(started) not in (int, float) or not math.isfinite(started):
            return None
        if float(started) != fields["recovery_generation"]:
            return None
        fence = db.execute(
            "SELECT role,dispatch,issued FROM dns_recovery_fences WHERE token=?",
            (fields["fencing_token"],),
        ).fetchall()
        if fence != [(fields["role"], fields["dispatch"], started)]:
            return None
        if require_max_token and db.execute("SELECT MAX(token) FROM dns_recovery_fences").fetchone() != (fields["fencing_token"],):
            return None
        verifications = db.execute(
            "SELECT role,token,started,verified_at,evidence FROM dns_recovery_verification WHERE dispatch=?",
            (fields["dispatch"],),
        ).fetchall()
        if len(verifications) != 1:
            return None
        owner, token, recorded_start, verified_at, raw = verifications[0]
        if owner != fields["role"] or token != fields["fencing_token"] or recorded_start != started:
            return None
        if type(verified_at) not in (int, float) or not math.isfinite(verified_at):
            return None
        if not (started < verified_at <= fields["released"]):
            return None
        if not isinstance(raw, str) or not raw or len(raw) > 262144:
            return None
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if digest != fields["verification_evidence"]:
            return None
        payload = json.loads(raw)
        if not isinstance(payload, dict) or set(payload) != {"enrollment", "baseline", "samples"}:
            return None
        return fields
    except Exception:
        return None


def release_ledger_status(db):
    """Classify the release ledger.

    Returns (valid_dispatches, corrupt). Corrupt means malformed schema/rows that
    cannot be interpreted safely; quarantine must fail closed.
    """
    try:
        tables = _tables(db)
        if "dns_operator_release" not in tables:
            return set(), False
        if tables["dns_operator_release"] != "table":
            return set(), True
        columns = {row[1].lower() for row in db.execute("PRAGMA table_info(dns_operator_release)")}
        required = {
            "dispatch", "role", "fencing_token", "recovery_generation", "verification_evidence",
            "release_reason", "release_authority", "evidence_ref", "released",
        }
        if not required <= columns:
            return set(), True
        if {"release_mode", "production_attestation"} <= columns:
            rows = db.execute(
                """SELECT dispatch,role,fencing_token,recovery_generation,verification_evidence,
                          release_reason,release_authority,evidence_ref,released,
                          COALESCE(release_mode,'lab'),production_attestation
                   FROM dns_operator_release"""
            ).fetchall()
        else:
            rows = db.execute(
                """SELECT dispatch,role,fencing_token,recovery_generation,verification_evidence,
                          release_reason,release_authority,evidence_ref,released
                   FROM dns_operator_release"""
            ).fetchall()
        valid = set()
        for row in rows:
            fields = validate_release_record(db, row, require_max_token=False)
            if fields is None:
                return set(), True
            if fields["dispatch"] in valid:
                return set(), True
            # Production releases require an enrolled verifier identity at read time.
            if fields.get("release_mode") == "production" and os.environ.get("INFRAOPS_DNS_PRODUCTION_VERIFIER", "") == "":
                return set(), True
            valid.add(fields["dispatch"])
        return valid, False
    except Exception:
        return set(), True


def released_dispatches(db):
    """Return dispatch IDs with relationally validated release records.

    Returns an empty set when the ledger is missing. Callers that need corrupt
    detection must use release_ledger_status().
    """
    valid, corrupt = release_ledger_status(db)
    if corrupt:
        return set()
    return valid


def operator_release_dns_quarantine(
    database,
    role,
    dispatch,
    operator,
    evidence,
    reason,
    quiescent,
    stopped,
    *,
    mode="lab",
    live_verify=None,
):
    """Record an authorized DNS release and clear only the active reservation slot.

    mode=lab accepts offline CONSISTENT_UNAUTHENTICATED candidacy.
    mode=production additionally requires an authenticated live_verify callback
    returning True and a production release reason. History tables stay intact.
    """
    if role not in ("dns1", "dns2") or not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        raise ValueError("Invalid DNS release identity")
    if not isinstance(operator, str) or not OPERATOR.fullmatch(operator):
        raise ValueError("Invalid operator identity")
    if not isinstance(evidence, str) or not EVIDENCE_REF.fullmatch(evidence):
        raise ValueError("Invalid release evidence")
    if mode not in ("lab", "production"):
        raise ValueError("Invalid release mode")
    if mode == "lab" and reason not in LAB_RELEASE_REASONS:
        raise ValueError("Invalid lab release reason")
    if mode == "production" and reason not in PRODUCTION_RELEASE_REASONS:
        raise ValueError("Invalid production release reason")

    def safe():
        return stopped() is True and quiescent() is True

    if not safe():
        return "blocked"

    with closing(sqlite3.connect(database, timeout=2)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        ensure_release_schema(db)
        _, corrupt = release_ledger_status(db)
        if corrupt:
            return "release_ledger_corrupt"

        prior = db.execute(
            """SELECT dispatch,role,fencing_token,recovery_generation,verification_evidence,
                      release_reason,release_authority,evidence_ref,released,
                      COALESCE(release_mode,'lab'),production_attestation
               FROM dns_operator_release WHERE dispatch=?""",
            (dispatch,),
        ).fetchone()
        if prior is not None:
            fields = validate_release_record(db, prior, require_max_token=False)
            if fields is None:
                return "release_ledger_corrupt"
            if (
                fields["role"] == role
                and fields["release_authority"] == operator
                and fields["evidence_ref"] == evidence
                and fields["release_reason"] == reason
                and fields.get("release_mode", "lab") == mode
            ):
                # Idempotent only when reservation slot is already clear.
                open_rows = db.execute("SELECT 1 FROM dns_recovery_reservation").fetchall()
                if open_rows:
                    return "reservation_release_conflict"
                return "operator_released"
            return "release_conflict"

        report = assess(db, role, dispatch)
        if report.get("evidence") != "CONSISTENT_UNAUTHENTICATED" or report.get("release_candidate") is not True:
            return "not_releasable"
        if report.get("reservation") != "RETAINED":
            return "not_releasable"
        evidence_sha = report.get("evidence_sha256")
        if not isinstance(evidence_sha, str) or not SHA256.fullmatch(evidence_sha):
            return "not_releasable"

        reservations = db.execute(
            "SELECT role,dispatch,state FROM dns_recovery_reservation WHERE slot=1"
        ).fetchall()
        if reservations != [(role, dispatch, "claimed")]:
            return "reservation_mismatch"

        rows = db.execute(
            "SELECT role,token,started,verified_at,evidence FROM dns_recovery_verification WHERE dispatch=?",
            (dispatch,),
        ).fetchall()
        if len(rows) != 1:
            return "not_releasable"
        owner, token, started, verified_at, raw = rows[0]
        if owner != role or type(token) is not int or token <= 0:
            return "not_releasable"
        if any(type(value) not in (int, float) or not math.isfinite(value) for value in (started, verified_at)):
            return "not_releasable"
        if db.execute(
            "SELECT role,dispatch,issued FROM dns_recovery_fences WHERE token=?",
            (token,),
        ).fetchall() != [(role, dispatch, started)]:
            return "not_releasable"
        if db.execute("SELECT MAX(token) FROM dns_recovery_fences").fetchone() != (token,):
            return "not_releasable"
        if not isinstance(raw, str) or hashlib.sha256(raw.encode("utf-8")).hexdigest() != evidence_sha:
            return "not_releasable"

        live_payload = None
        attestation_raw = None
        if mode == "production":
            if not os.environ.get("INFRAOPS_DNS_PRODUCTION_VERIFIER"):
                return "production_verifier_unenrolled"
            if not callable(live_verify):
                return "production_verify_required"
            try:
                live_payload = live_verify(role, dispatch, evidence_sha)
            except Exception:
                return "live_verify_failed"
            # Bare True is explicitly insufficient for production release.
            if live_payload is True:
                return "live_verify_failed"
            live_payload = validate_production_live_evidence(
                live_payload,
                role=role,
                dispatch=dispatch,
                token=token,
                generation=started,
                evidence_sha=evidence_sha,
                now=stamp_now(),
            )
            if live_payload is None:
                return "live_verify_failed"
            attestation_raw = json.dumps(live_payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
            report["production_authorized"] = False

        if not safe():
            return "blocked"

        stamp = stamp_now()
        if not verified_at < stamp:
            return "not_releasable"
        db.execute(
            """INSERT INTO dns_operator_release(
                dispatch,role,fencing_token,recovery_generation,verification_evidence,
                release_reason,release_authority,evidence_ref,released,release_mode,production_attestation
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (dispatch, role, token, float(started), evidence_sha, reason, operator, evidence, stamp, mode, attestation_raw),
        )
        deleted = db.execute(
            "DELETE FROM dns_recovery_reservation WHERE slot=1 AND role=? AND dispatch=? AND state='claimed'",
            (role, dispatch),
        ).rowcount
        if deleted != 1:
            db.rollback()
            return "reservation_changed"
        inserted = db.execute(
            """SELECT dispatch,role,fencing_token,recovery_generation,verification_evidence,
                      release_reason,release_authority,evidence_ref,released,
                      COALESCE(release_mode,'lab'),production_attestation
               FROM dns_operator_release WHERE dispatch=?""",
            (dispatch,),
        ).fetchone()
        if validate_release_record(db, inserted, require_max_token=False) is None:
            db.rollback()
            return "release_ledger_corrupt"
        _record_audit(
            db,
            dispatch=dispatch,
            role=role,
            event="operator_released",
            mode=mode,
            authority=operator,
            evidence_ref=evidence,
            detail={
                "fencing_token": token,
                "recovery_generation": float(started),
                "verification_evidence": evidence_sha,
                "release_reason": reason,
                "release_mode": mode,
                "live_verify": live_payload is not None,
            },
        )
    return "operator_released"
