"""Atomic durable execution admission for recovery reservations.

Exactly one executor may transition a reservation from admitted → executing.
Caller-supplied booleans are not accepted; ownership is established only by a
successful database compare-and-set under BEGIN IMMEDIATE.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .executor_guard import trusted_agent_database, unified_executor_stop_active

SHA256 = re.compile(r"^[a-f0-9]{64}$")
INCIDENT = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
POLICY_VERSION = "recovery-execution-v1"


def ensure_execution_schema(database):
    path = Path(database)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS recovery_execution_claims(
                dispatch TEXT PRIMARY KEY,
                incident TEXT NOT NULL,
                generation INTEGER NOT NULL,
                target TEXT NOT NULL,
                fence_token INTEGER NOT NULL,
                executor_id TEXT NOT NULL,
                operation TEXT NOT NULL,
                before_state TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                state TEXT NOT NULL,
                observed REAL NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS recovery_execution_journal(
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                dispatch TEXT NOT NULL,
                state TEXT NOT NULL,
                observed REAL NOT NULL,
                detail TEXT
            )"""
        )
    return path


def _stop_blocks():
    try:
        return unified_executor_stop_active() is not False
    except Exception:
        return True


def claim_execution(
    database,
    *,
    dispatch,
    incident,
    generation,
    target,
    fence_token,
    operation,
    before_state,
    executor_id=None,
    policy_version=POLICY_VERSION,
    now=None,
):
    """Atomically claim an admitted reservation for execution.

    Returns {"status":"claimed", ...} on success, otherwise a rejection dict
    with writes=0. Never authorizes an external mutation by itself.
    """
    ensure_execution_schema(database)
    path = Path(database)
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        return {"status": "rejected", "reason": "invalid_dispatch", "writes": 0}
    if not isinstance(incident, str) or not INCIDENT.fullmatch(incident):
        return {"status": "rejected", "reason": "invalid_incident", "writes": 0}
    if type(generation) is not int or generation < 1:
        return {"status": "rejected", "reason": "invalid_generation", "writes": 0}
    if not isinstance(target, str) or not 0 < len(target) <= 256:
        return {"status": "rejected", "reason": "invalid_target", "writes": 0}
    if type(fence_token) is not int or not 1 <= fence_token < 2**63:
        return {"status": "rejected", "reason": "invalid_fence", "writes": 0}
    if not isinstance(operation, str) or not 0 < len(operation) <= 64:
        return {"status": "rejected", "reason": "invalid_operation", "writes": 0}
    if not isinstance(before_state, dict) or not before_state:
        return {"status": "rejected", "reason": "invalid_before_state", "writes": 0}
    if policy_version != POLICY_VERSION:
        return {"status": "rejected", "reason": "policy_version", "writes": 0}
    if _stop_blocks():
        return {"status": "blocked", "reason": "emergency_stop", "writes": 0}
    if not trusted_agent_database(path):
        return {"status": "rejected", "reason": "untrusted_database", "writes": 0}

    executor = executor_id or os.environ.get("INFRAOPS_EXECUTOR_ID") or f"pid:{os.getpid()}"
    if not isinstance(executor, str) or not 0 < len(executor) <= 128:
        return {"status": "rejected", "reason": "invalid_executor", "writes": 0}
    stamp = time.time() if now is None else now
    before_blob = json.dumps(before_state, sort_keys=True, separators=(",", ":"))

    with closing(sqlite3.connect(path, timeout=5)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            prior = db.execute(
                "SELECT state,executor_id FROM recovery_execution_claims WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
            if prior is not None:
                db.execute("ROLLBACK")
                return {
                    "status": "rejected",
                    "reason": "duplicate_dispatch",
                    "prior_state": prior[0],
                    "executor_id": prior[1],
                    "writes": 0,
                }

            row = db.execute(
                """SELECT target,incident,generation,state FROM recovery_reservations
                   WHERE dispatch=?""",
                (dispatch,),
            ).fetchone()
            if row is None:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "missing_reservation", "writes": 0}
            res_target, res_incident, res_generation, res_state = row
            if res_state != "admitted":
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": f"not_admitted:{res_state}", "writes": 0}
            if res_target != target or res_incident != incident or res_generation != generation:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "reservation_mismatch", "writes": 0}

            # Active fence must match exact token/dispatch/target/incident/generation.
            fence = db.execute(
                """SELECT token FROM platform_fences
                   WHERE dispatch=? AND target=? AND incident=? AND generation=?
                     AND token=? AND state='active'""",
                (dispatch, target, incident, generation, fence_token),
            ).fetchone()
            if fence is None:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "stale_or_missing_fence", "writes": 0}

            case = db.execute(
                "SELECT phase,grafana,attempts FROM resolver_cases WHERE id=? AND generation=?",
                (incident, generation),
            ).fetchone()
            if case is None:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "unknown_incident", "writes": 0}
            phase, grafana, attempts = case
            if phase not in ("dispatching", "awaiting_approval", "verifying"):
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": f"incident_phase:{phase}", "writes": 0}
            if grafana not in ("firing", "pending"):
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "incident_not_firing", "writes": 0}
            if type(attempts) is not int or attempts < 1:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "invalid_attempts", "writes": 0}

            # Competing admitted reservation on same target blocks exclusive claim.
            conflict = db.execute(
                """SELECT dispatch FROM recovery_reservations
                   WHERE target=? AND state IN ('admitted','executing') AND dispatch<>?
                   LIMIT 1""",
                (target, dispatch),
            ).fetchone()
            if conflict is not None:
                db.execute("ROLLBACK")
                return {
                    "status": "rejected",
                    "reason": "conflicting_reservation",
                    "other_dispatch": conflict[0],
                    "writes": 0,
                }

            changed = db.execute(
                """UPDATE recovery_reservations
                   SET state='executing'
                   WHERE dispatch=? AND state='admitted'
                     AND incident=? AND generation=? AND target=?""",
                (dispatch, incident, generation, target),
            ).rowcount
            if changed != 1:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "cas_lost", "writes": 0}

            db.execute(
                """INSERT INTO recovery_execution_claims
                   (dispatch,incident,generation,target,fence_token,executor_id,operation,
                    before_state,policy_version,state,observed)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    dispatch,
                    incident,
                    generation,
                    target,
                    fence_token,
                    executor,
                    operation,
                    before_blob,
                    policy_version,
                    "executing",
                    stamp,
                ),
            )
            db.execute(
                """INSERT INTO recovery_execution_journal(dispatch,state,observed,detail)
                   VALUES (?,?,?,?)""",
                (
                    dispatch,
                    "executing",
                    stamp,
                    json.dumps({"executor_id": executor, "fence_token": fence_token}, sort_keys=True),
                ),
            )
            # Durable reservation history for the executing transition (audit/replay).
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservation_history'"
            ).fetchone():
                db.execute(
                    """INSERT INTO recovery_reservation_history
                       (target,incident,generation,dispatch,state,observed)
                       VALUES (?,?,?,?,?,?)""",
                    (target, incident, generation, dispatch, "executing", stamp),
                )
            db.execute(
                "UPDATE resolver_cases SET phase=? WHERE id=? AND generation=?",
                ("executing", incident, generation),
            )
            db.commit()
        except Exception:
            try:
                db.execute("ROLLBACK")
            except Exception:
                pass
            return {"status": "rejected", "reason": "claim_exception", "writes": 0}

    return {
        "status": "claimed",
        "dispatch": dispatch,
        "incident": incident,
        "generation": generation,
        "target": target,
        "fence_token": fence_token,
        "executor_id": executor,
        "operation": operation,
        "policy_version": policy_version,
        "observed": stamp,
        "writes": 0,
    }


def finalize_execution(
    database,
    *,
    dispatch,
    terminal_state,
    reservation_state=None,
    case_phase=None,
    release_fence=False,
    detail=None,
    now=None,
):
    """Persist terminal claim outcome after mutation/verification (separate transaction)."""
    ensure_execution_schema(database)
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        return {"status": "rejected", "reason": "invalid_dispatch"}
    if not isinstance(terminal_state, str) or not 0 < len(terminal_state) <= 64:
        return {"status": "rejected", "reason": "invalid_terminal"}
    stamp = time.time() if now is None else now
    path = Path(database)
    with closing(sqlite3.connect(path, timeout=5)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            claim = db.execute(
                "SELECT state,incident,generation,target FROM recovery_execution_claims WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
            if claim is None:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "missing_claim"}
            prior, incident, generation, target = claim
            if prior not in ("executing", "verifying"):
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": f"claim_state:{prior}"}
            changed = db.execute(
                """UPDATE recovery_execution_claims SET state=?, observed=?
                   WHERE dispatch=? AND state=?""",
                (terminal_state, stamp, dispatch, prior),
            ).rowcount
            if changed != 1:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "finalize_cas_lost"}
            db.execute(
                """INSERT INTO recovery_execution_journal(dispatch,state,observed,detail)
                   VALUES (?,?,?,?)""",
                (
                    dispatch,
                    terminal_state,
                    stamp,
                    json.dumps(detail, sort_keys=True) if isinstance(detail, dict) else None,
                ),
            )
            if reservation_state is not None:
                res_changed = db.execute(
                    """UPDATE recovery_reservations SET state=?
                       WHERE dispatch=? AND state='executing'
                         AND incident=? AND generation=? AND target=?""",
                    (reservation_state, dispatch, incident, generation, target),
                ).rowcount
                if res_changed != 1:
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "reservation_cas_lost"}
                if db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservation_history'"
                ).fetchone():
                    db.execute(
                        """INSERT INTO recovery_reservation_history
                           (target,incident,generation,dispatch,state,observed)
                           VALUES (?,?,?,?,?,?)""",
                        (target, incident, generation, dispatch, reservation_state, stamp),
                    )
            if case_phase is not None:
                db.execute(
                    "UPDATE resolver_cases SET phase=? WHERE id=? AND generation=?",
                    (case_phase, incident, generation),
                )
            if release_fence:
                fence_changed = db.execute(
                    "UPDATE platform_fences SET state=? WHERE dispatch=? AND state='active'",
                    ("released", dispatch),
                ).rowcount
                if fence_changed != 1:
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "fence_release_cas_lost"}
            db.commit()
        except Exception:
            try:
                db.execute("ROLLBACK")
            except Exception:
                pass
            return {"status": "rejected", "reason": "finalize_exception"}
    return {"status": "ok", "dispatch": dispatch, "terminal_state": terminal_state}


def load_execution_claim(database, dispatch):
    ensure_execution_schema(database)
    with closing(sqlite3.connect(Path(database))) as db:
        row = db.execute(
            """SELECT dispatch,incident,generation,target,fence_token,executor_id,operation,
                      before_state,policy_version,state,observed
               FROM recovery_execution_claims WHERE dispatch=?""",
            (dispatch,),
        ).fetchone()
    if row is None:
        return None
    return {
        "dispatch": row[0],
        "incident": row[1],
        "generation": row[2],
        "target": row[3],
        "fence_token": row[4],
        "executor_id": row[5],
        "operation": row[6],
        "before_state": json.loads(row[7]),
        "policy_version": row[8],
        "state": row[9],
        "observed": row[10],
    }
