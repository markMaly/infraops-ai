"""Authorized DNS quarantine release. Never deletes history or replays starts.

Only a consistent, independently reviewed verification may clear the global DNS
write quarantine. Orphaned and ambiguous ledgers remain blocked. Original
reservation, fence, attempt and verification rows are preserved.
"""
import math
import re
import sqlite3
import time
from contextlib import closing

from .dns_recovery_acceptance import assess


RELEASE_REASONS = frozenset((
    "verified_consistent_unauthenticated",
    "operator_verified_healthy",
))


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
            released REAL NOT NULL
        )"""
    )


def released_dispatches(db):
    """Return dispatch IDs with a durable authorized release record."""
    try:
        tables = {name.lower() for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "dns_operator_release" not in tables:
            return set()
        rows = db.execute(
            """SELECT dispatch FROM dns_operator_release
               WHERE role IN ('dns1','dns2')
                 AND fencing_token > 0
                 AND typeof(recovery_generation) IN ('real','integer')
                 AND length(verification_evidence) = 64
                 AND length(release_authority) BETWEEN 1 AND 128
                 AND length(evidence_ref) BETWEEN 1 AND 128
                 AND typeof(released) IN ('real','integer')"""
        ).fetchall()
        return {row[0] for row in rows if isinstance(row[0], str) and re.fullmatch(r"[a-f0-9]{64}", row[0])}
    except Exception:
        return set()


def operator_release_dns_quarantine(database, role, dispatch, operator, evidence, reason, quiescent, stopped):
    """Record an authorized DNS release and clear only the active reservation slot.

    History tables stay intact. Replay of the same dispatch remains impossible.
    """
    if role not in ("dns1", "dns2") or not isinstance(dispatch, str) or not re.fullmatch(r"[a-f0-9]{64}", dispatch):
        raise ValueError("Invalid DNS release identity")
    if not isinstance(operator, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", operator):
        raise ValueError("Invalid operator identity")
    if not isinstance(evidence, str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", evidence):
        raise ValueError("Invalid release evidence")
    if reason not in RELEASE_REASONS:
        raise ValueError("Invalid release reason")

    def safe():
        return stopped() is True and quiescent() is True

    if not safe():
        return "blocked"

    with closing(sqlite3.connect(database, timeout=2)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        ensure_release_schema(db)
        prior = db.execute(
            "SELECT role,release_authority,evidence_ref FROM dns_operator_release WHERE dispatch=?",
            (dispatch,),
        ).fetchone()
        if prior is not None:
            if prior == (role, operator, evidence):
                return "operator_released"
            return "release_conflict"

        report = assess(db, role, dispatch)
        if report.get("evidence") != "CONSISTENT_UNAUTHENTICATED":
            # Orphaned / interrupted / ambiguous ledgers intentionally stay blocked.
            return "not_releasable"
        evidence_sha = report.get("evidence_sha256")
        if not isinstance(evidence_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", evidence_sha):
            return "not_releasable"

        rows = db.execute(
            "SELECT role,token,started,verified_at FROM dns_recovery_verification WHERE dispatch=?",
            (dispatch,),
        ).fetchall()
        if len(rows) != 1:
            return "not_releasable"
        owner, token, started, verified_at = rows[0]
        if owner != role or type(token) is not int or token <= 0:
            return "not_releasable"
        if any(type(value) not in (int, float) or not math.isfinite(value) for value in (started, verified_at)):
            return "not_releasable"
        if db.execute(
            "SELECT role,dispatch,issued FROM dns_recovery_fences WHERE token=?",
            (token,),
        ).fetchall() != [(role, dispatch, started)]:
            return "not_releasable"
        if not safe():
            return "blocked"

        stamp = time.time()
        db.execute(
            """INSERT INTO dns_operator_release(
                dispatch,role,fencing_token,recovery_generation,verification_evidence,
                release_reason,release_authority,evidence_ref,released
            ) VALUES (?,?,?,?,?,?,?,?,?)""",
            (dispatch, role, token, float(started), evidence_sha, reason, operator, evidence, stamp),
        )
        # Clear only the live reservation slot for this exact claim. History stays.
        db.execute(
            "DELETE FROM dns_recovery_reservation WHERE slot=1 AND role=? AND dispatch=?",
            (role, dispatch),
        )
    return "operator_released"
