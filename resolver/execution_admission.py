"""Atomic durable execution admission for recovery reservations.

Exactly one executor may transition a reservation from admitted → executing.
Caller-supplied booleans are not accepted; ownership is established only by a
successful database compare-and-set under BEGIN IMMEDIATE.

Schema creation never runs on an untrusted path and never creates a missing DB
as a side effect of rejecting invalid input.
"""
from __future__ import annotations

import json
import math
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
TERMINAL_STATES = frozenset(
    {
        "resolved",
        "failed",
        "verification_failed",
        "blocked_stop",
        "interrupted",
        "quarantined",
        "uncertain",
        "reconciliation_required",
        "replay_blocked",
    }
)
UNRESOLVED_RESERVATION_STATES = frozenset(
    {
        "admitted",
        "executing",
        "claimed",
        "uncertain",
        "quarantined",
        "reconciliation_required",
        "interrupted",
    }
)


def _finite_nonneg(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _canonical_before_state(before_state):
    if not isinstance(before_state, dict) or not before_state:
        raise ValueError("invalid_before_state")
    if len(before_state) > 32:
        raise ValueError("before_state_too_large")
    for key, value in before_state.items():
        if not isinstance(key, str) or not 0 < len(key) <= 64:
            raise ValueError("invalid_before_state_key")
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, str):
            if len(value) > 256:
                raise ValueError("invalid_before_state_value")
            continue
        if type(value) in (int, float) and math.isfinite(value):
            continue
        raise ValueError("invalid_before_state_value")
    return json.dumps(before_state, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _trusted_existing_database(path):
    """Fail closed before any writable open. Never create the file here."""
    if not isinstance(path, Path):
        path = Path(path)
    if not path.is_absolute():
        return False
    try:
        if path.resolve() != path:
            return False
    except OSError:
        return False
    if not path.exists():
        return False
    if path.is_symlink():
        return False
    if not path.is_file():
        return False
    return trusted_agent_database(path) is True


def ensure_execution_schema(database):
    """Create claim tables only on an already-trusted existing database."""
    path = Path(database)
    if not _trusted_existing_database(path):
        raise PermissionError("untrusted_or_missing_database")
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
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


def _current_generation(db, incident):
    row = db.execute(
        "SELECT MAX(generation) FROM resolver_cases WHERE id=?",
        (incident,),
    ).fetchone()
    if row is None or row[0] is None:
        return None
    if type(row[0]) is not int:
        return None
    return row[0]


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
    try:
        before_blob = _canonical_before_state(before_state)
    except (ValueError, TypeError, OverflowError):
        return {"status": "rejected", "reason": "invalid_before_state", "writes": 0}
    if policy_version != POLICY_VERSION:
        return {"status": "rejected", "reason": "policy_version", "writes": 0}
    stamp = time.time() if now is None else now
    if not _finite_nonneg(stamp):
        return {"status": "rejected", "reason": "invalid_clock", "writes": 0}
    if _stop_blocks():
        return {"status": "blocked", "reason": "emergency_stop", "writes": 0}
    if not _trusted_existing_database(path):
        return {"status": "rejected", "reason": "untrusted_database", "writes": 0}

    executor = executor_id or os.environ.get("INFRAOPS_EXECUTOR_ID") or f"pid:{os.getpid()}"
    if not isinstance(executor, str) or not 0 < len(executor) <= 128:
        return {"status": "rejected", "reason": "invalid_executor", "writes": 0}

    try:
        ensure_execution_schema(path)
    except PermissionError:
        return {"status": "rejected", "reason": "untrusted_database", "writes": 0}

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

            current_gen = _current_generation(db, incident)
            if current_gen is None:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "unknown_incident", "writes": 0}
            if current_gen != generation:
                db.execute("ROLLBACK")
                return {
                    "status": "rejected",
                    "reason": "superseded_generation",
                    "current_generation": current_gen,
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

            # Fence must be active, exact, and the current max token for the target.
            fence = db.execute(
                """SELECT token,owner,scope,state FROM platform_fences
                   WHERE dispatch=? AND target=? AND incident=? AND generation=?
                     AND token=? AND state='active'""",
                (dispatch, target, incident, generation, fence_token),
            ).fetchone()
            if fence is None:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "stale_or_missing_fence", "writes": 0}
            token_v, owner, scope, fence_state = fence
            if not isinstance(owner, str) or not isinstance(scope, str) or fence_state != "active":
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "invalid_fence_binding", "writes": 0}
            max_token = db.execute(
                "SELECT MAX(token) FROM platform_fences WHERE target=?",
                (target,),
            ).fetchone()[0]
            if max_token != token_v:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "fence_not_current", "writes": 0}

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

            conflict = db.execute(
                f"""SELECT dispatch,state FROM recovery_reservations
                    WHERE target=? AND dispatch<>?
                      AND state IN ({",".join("?" for _ in UNRESOLVED_RESERVATION_STATES)})
                    LIMIT 1""",
                (target, dispatch, *sorted(UNRESOLVED_RESERVATION_STATES)),
            ).fetchone()
            if conflict is not None:
                db.execute("ROLLBACK")
                return {
                    "status": "rejected",
                    "reason": "conflicting_reservation",
                    "other_dispatch": conflict[0],
                    "other_state": conflict[1],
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
    executor_id=None,
    now=None,
):
    """Persist terminal claim outcome after mutation/verification (separate transaction)."""
    path = Path(database)
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        return {"status": "rejected", "reason": "invalid_dispatch"}
    if terminal_state not in TERMINAL_STATES:
        return {"status": "rejected", "reason": "invalid_terminal"}
    stamp = time.time() if now is None else now
    if not _finite_nonneg(stamp):
        return {"status": "rejected", "reason": "invalid_clock"}
    if not _trusted_existing_database(path):
        return {"status": "rejected", "reason": "untrusted_database"}
    try:
        ensure_execution_schema(path)
    except PermissionError:
        return {"status": "rejected", "reason": "untrusted_database"}

    with closing(sqlite3.connect(path, timeout=5)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            claim = db.execute(
                """SELECT state,incident,generation,target,executor_id
                   FROM recovery_execution_claims WHERE dispatch=?""",
                (dispatch,),
            ).fetchone()
            if claim is None:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "missing_claim"}
            prior, incident, generation, target, claim_executor = claim
            if prior not in ("executing", "verifying"):
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": f"claim_state:{prior}"}
            if executor_id is not None and claim_executor != executor_id:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "executor_mismatch"}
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
                    json.dumps(detail, sort_keys=True, allow_nan=False) if isinstance(detail, dict) else None,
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
    path = Path(database)
    if not _trusted_existing_database(path):
        return None
    try:
        ensure_execution_schema(path)
    except PermissionError:
        return None
    with closing(sqlite3.connect(path)) as db:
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


def reconcile_orphaned_claims(database):
    """Startup reconciliation for executing claims without terminal outcome."""
    path = Path(database)
    if not _trusted_existing_database(path):
        return {"status": "rejected", "reason": "untrusted_database"}
    ensure_execution_schema(path)
    quarantined = []
    with closing(sqlite3.connect(path, timeout=5)) as db:
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute(
            """SELECT dispatch FROM recovery_execution_claims
               WHERE state IN ('executing','verifying')"""
        ).fetchall()
        stamp = time.time()
        for (dispatch,) in rows:
            db.execute(
                """UPDATE recovery_execution_claims SET state=?, observed=?
                   WHERE dispatch=? AND state IN ('executing','verifying')""",
                ("quarantined", stamp, dispatch),
            )
            db.execute(
                """UPDATE recovery_reservations SET state=?
                   WHERE dispatch=? AND state='executing'""",
                ("quarantined", dispatch),
            )
            db.execute(
                """INSERT INTO recovery_execution_journal(dispatch,state,observed,detail)
                   VALUES (?,?,?,?)""",
                (dispatch, "quarantined", stamp, json.dumps({"reason": "startup_orphan"})),
            )
            quarantined.append(dispatch)
        db.commit()
    return {"status": "ok", "quarantined": quarantined, "replay": False}
