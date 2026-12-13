"""Functional isolated multi-step recovery harness for lab/staging.

Uses durable step markers committed before external mutation. Production
multi-step plans remain empty until acceptance.
"""
from __future__ import annotations

import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .executor_guard import unified_executor_stop_active
from .recovery_authority import LAB_MULTI_STEP_PLANS

SHA256 = re.compile(r"^[a-f0-9]{64}$")

# Explicit mutation outcome classifications (PR6-AUD-003).
NOT_DISPATCHED = "NOT_DISPATCHED"
REJECTED_WITHOUT_WRITE = "REJECTED_WITHOUT_WRITE"
CONFIRMED_APPLIED = "CONFIRMED_APPLIED"
CONFIRMED_NOT_APPLIED = "CONFIRMED_NOT_APPLIED"
UNCERTAIN = "UNCERTAIN"
VERIFIED = "VERIFIED"
QUARANTINED = "QUARANTINED"


def _staging_required():
    if os.environ.get("INFRAOPS_STAGING") != "1":
        raise PermissionError("lab_multi_step_requires_staging")


def ensure_plan_schema(database):
    path = Path(database)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS lab_multi_step_plans(
                dispatch TEXT PRIMARY KEY,
                plan_id TEXT NOT NULL,
                status TEXT NOT NULL,
                created REAL NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS lab_multi_step_markers(
                dispatch TEXT NOT NULL,
                step_id TEXT NOT NULL,
                status TEXT NOT NULL,
                observed REAL NOT NULL,
                PRIMARY KEY(dispatch, step_id)
            )"""
        )
    return path


def _lab_multi_step_connect(database):
    return sqlite3.connect(Path(database), timeout=5)


def execute_lab_dns_then_app(
    *,
    database,
    dispatch,
    dns_peer_healthy,
    app_transport,
    interrupt_after=None,
    stop=None,
):
    """Minimum accepted lab scenario: DNS availability then isolated app start.

    Lifecycle:
    1) admit/plan row under IMMEDIATE lock and commit
    2) observe DNS (no mutation)
    3) persist executing marker and commit
    4) fresh DNS recheck + stop recheck
    5) external mutation outside any open DB transaction
    6) persist terminal outcome with conservative uncertainty
    """
    _staging_required()
    if not SHA256.fullmatch(dispatch):
        raise ValueError("Invalid dispatch")
    plan = LAB_MULTI_STEP_PLANS["lab-dns-then-app-v1"]
    ensure_plan_schema(database)
    if stop is None:
        stop = unified_executor_stop_active

    def halted():
        return stop() is not False

    with closing(_lab_multi_step_connect(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute(
            "SELECT status FROM lab_multi_step_plans WHERE dispatch=?",
            (dispatch,),
        ).fetchone()
        if existing:
            db.execute("ROLLBACK")
            return {"status": "replay_blocked", "prior": existing[0], "mutation_outcome": NOT_DISPATCHED}
        db.execute(
            "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
            (dispatch, "lab-dns-then-app-v1", "running", time.time()),
        )
        db.commit()

    if halted():
        with closing(_lab_multi_step_connect(database)) as db, db:
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("blocked_stop", dispatch),
            )
        return {
            "status": "blocked",
            "reason": "emergency_stop",
            "step": "dns_peer_verify",
            "mutation_outcome": NOT_DISPATCHED,
            "writes": 0,
        }

    if dns_peer_healthy() is not True:
        with closing(_lab_multi_step_connect(database)) as db, db:
            db.execute(
                "INSERT INTO lab_multi_step_markers VALUES (?,?,?,?)",
                (dispatch, "dns_peer_verify", "failed", time.time()),
            )
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("failed", dispatch),
            )
        return {
            "status": "failed",
            "reason": "dns_peer_unhealthy",
            "writes": 0,
            "mutation_outcome": NOT_DISPATCHED,
        }

    with closing(_lab_multi_step_connect(database)) as db, db:
        db.execute(
            "INSERT INTO lab_multi_step_markers VALUES (?,?,?,?)",
            (dispatch, "dns_peer_verify", "verified", time.time()),
        )
        if interrupt_after == "dns_peer_verify":
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("interrupted", dispatch),
            )
    if interrupt_after == "dns_peer_verify":
        return {
            "status": "interrupted",
            "step": "dns_peer_verify",
            "writes": 0,
            "mutation_outcome": NOT_DISPATCHED,
        }

    if halted():
        with closing(_lab_multi_step_connect(database)) as db, db:
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("blocked_stop", dispatch),
            )
        return {
            "status": "blocked",
            "reason": "emergency_stop",
            "step": "app_start",
            "writes": 0,
            "mutation_outcome": NOT_DISPATCHED,
        }

    # Durable executing marker committed BEFORE mutation.
    with closing(_lab_multi_step_connect(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        prior_marker = db.execute(
            "SELECT status FROM lab_multi_step_markers WHERE dispatch=? AND step_id=?",
            (dispatch, "app_start"),
        ).fetchone()
        if prior_marker is not None:
            db.execute("ROLLBACK")
            return {
                "status": "replay_blocked",
                "step": "app_start",
                "prior": prior_marker[0],
                "mutation_outcome": NOT_DISPATCHED,
            }
        db.execute(
            "INSERT INTO lab_multi_step_markers VALUES (?,?,?,?)",
            (dispatch, "app_start", "executing", time.time()),
        )
        if interrupt_after == "app_start_marker":
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("interrupted", dispatch),
            )
            db.commit()
            return {
                "status": "interrupted",
                "step": "app_start_marker",
                "writes": 0,
                "mutation_outcome": NOT_DISPATCHED,
            }
        db.commit()

    # Staging crash harness: durable marker committed; exit before mutation.
    if os.environ.get("INFRAOPS_STAGING") == "1":
        try:
            from staging.crash_checkpoints import hit as _crash_hit

            if _crash_hit("after_step_marker"):
                raise SystemExit("staging_crash_checkpoint:after_step_marker")
            if _crash_hit("during_external_mutation"):
                raise SystemExit("staging_crash_checkpoint:during_external_mutation")
        except ImportError:
            pass

    # PR6-AUD-008: fresh DNS dependency observation after marker, before mutation.
    if dns_peer_healthy() is not True:
        with closing(_lab_multi_step_connect(database)) as db, db:
            db.execute(
                "UPDATE lab_multi_step_markers SET status=?, observed=? WHERE dispatch=? AND step_id=?",
                ("failed", time.time(), dispatch, "app_start"),
            )
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("failed", dispatch),
            )
        return {
            "status": "failed",
            "reason": "dns_peer_unhealthy_final",
            "writes": 0,
            "mutation_outcome": NOT_DISPATCHED,
        }

    if halted():
        with closing(_lab_multi_step_connect(database)) as db, db:
            db.execute(
                "UPDATE lab_multi_step_markers SET status=?, observed=? WHERE dispatch=? AND step_id=?",
                ("failed", time.time(), dispatch, "app_start"),
            )
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("blocked_stop", dispatch),
            )
        return {
            "status": "blocked",
            "reason": "emergency_stop",
            "step": "app_start",
            "writes": 0,
            "mutation_outcome": NOT_DISPATCHED,
        }

    # Final unified Emergency Stop immediately before external mutation (PR7-AUD-010).
    if unified_executor_stop_active() is not False:
        with closing(_lab_multi_step_connect(database)) as db, db:
            db.execute(
                "UPDATE lab_multi_step_markers SET status=?, observed=? WHERE dispatch=? AND step_id=?",
                ("failed", time.time(), dispatch, "app_start"),
            )
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("blocked_stop", dispatch),
            )
        return {
            "status": "blocked",
            "reason": "unified_emergency_stop",
            "step": "app_start",
            "writes": 0,
            "mutation_outcome": NOT_DISPATCHED,
        }

    # Mutation outside open DB transactions. Prefer typed mutate(); never treat
    # unrecognized False as confirmed zero writes (PR7-AUD-011).
    mutation_outcome = None
    writes = None
    after = None
    try:
        if hasattr(app_transport, "mutate"):
            typed = app_transport.mutate("start", dispatch)
            mutation_outcome = typed.get("mutation_result")
            if mutation_outcome == "CONFIRMED_APPLIED":
                writes = 1
            elif mutation_outcome in ("AMBIGUOUS", "UNKNOWN"):
                writes = None
            else:
                writes = 0
        else:
            started = app_transport.start(dispatch) is True
            mutation_outcome = CONFIRMED_APPLIED if started else REJECTED_WITHOUT_WRITE
            writes = 1 if started else 0
    except Exception:
        mutation_outcome = UNCERTAIN
        writes = None

    with closing(_lab_multi_step_connect(database)) as db, db:
        if mutation_outcome in (UNCERTAIN, "AMBIGUOUS", "UNKNOWN") or writes is None:
            db.execute(
                "UPDATE lab_multi_step_markers SET status=?, observed=? WHERE dispatch=? AND step_id=?",
                ("uncertain", time.time(), dispatch, "app_start"),
            )
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("quarantined", dispatch),
            )
            return {
                "status": "quarantined",
                "reason": "ambiguous_mutation",
                "writes": None,
                "mutation_outcome": UNCERTAIN,
                "dispatched": True,
            }
        if writes == 0:
            db.execute(
                "UPDATE lab_multi_step_markers SET status=?, observed=? WHERE dispatch=? AND step_id=?",
                ("failed", time.time(), dispatch, "app_start"),
            )
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("failed", dispatch),
            )
            mapped = {
                "REJECTED_BEFORE_MUTATION": REJECTED_WITHOUT_WRITE,
                "NO_OP": CONFIRMED_NOT_APPLIED,
                "REPLAY_DETECTED": CONFIRMED_NOT_APPLIED,
                REJECTED_WITHOUT_WRITE: REJECTED_WITHOUT_WRITE,
                CONFIRMED_NOT_APPLIED: CONFIRMED_NOT_APPLIED,
            }.get(mutation_outcome, REJECTED_WITHOUT_WRITE)
            return {
                "status": "failed",
                "reason": "app_start",
                "writes": 0,
                "mutation_outcome": mapped,
            }
        after = app_transport.read()
        ok = after.get("ActiveState") == "active" or after.get("State") == "running"
        if after.get("storage_ok") is False or after.get("identity_mismatch"):
            ok = False
        db.execute(
            "UPDATE lab_multi_step_markers SET status=?, observed=? WHERE dispatch=? AND step_id=?",
            ("verified" if ok else "failed", time.time(), dispatch, "app_start"),
        )
        db.execute(
            "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
            ("completed" if ok else "failed", dispatch),
        )
        return {
            "status": "completed" if ok else "failed",
            "plan": dict(plan),
            "writes": 1,
            "after": after,
            "mutation_outcome": VERIFIED if ok else CONFIRMED_APPLIED,
        }


def reconcile_lab_multi_step(database, dispatch, *, app_transport=None):
    """Startup reconciliation for interrupted or crashed lab multi-step plans."""
    ensure_plan_schema(database)
    with closing(_lab_multi_step_connect(database)) as db, db:
        row = db.execute(
            "SELECT status FROM lab_multi_step_plans WHERE dispatch=?",
            (dispatch,),
        ).fetchone()
        if row is None:
            return {"status": "unknown", "replay": False}
        status = row[0]
        markers = {
            step: st
            for step, st in db.execute(
                "SELECT step_id,status FROM lab_multi_step_markers WHERE dispatch=?",
                (dispatch,),
            )
        }
        # Simulated interrupt OR real crash leaving running + executing marker.
        ambiguous = markers.get("app_start") in ("executing", "uncertain") and status in (
            "interrupted",
            "running",
            "quarantined",
        )
        if ambiguous:
            db.execute(
                "UPDATE lab_multi_step_plans SET status=? WHERE dispatch=?",
                ("quarantined", dispatch),
            )
            if markers.get("app_start") == "executing":
                db.execute(
                    "UPDATE lab_multi_step_markers SET status=? WHERE dispatch=? AND step_id=?",
                    ("uncertain", dispatch, "app_start"),
                )
            return {
                "status": "quarantined",
                "reason": "ambiguous_write",
                "replay": False,
                "mutation_outcome": QUARANTINED,
            }
        if status == "running" and markers.get("dns_peer_verify") == "verified" and "app_start" not in markers:
            return {"status": "resume_candidate", "next_step": "app_start", "replay": False}
        if status == "running" and not markers:
            return {"status": "resume_candidate", "next_step": "dns_peer_verify", "replay": False}
        if status == "interrupted" and markers.get("dns_peer_verify") == "verified" and "app_start" not in markers:
            return {"status": "resume_candidate", "next_step": "app_start", "replay": False}
        return {"status": status, "markers": markers, "replay": False}


def reconcile_all_lab_multi_step(database):
    """Reconcile every non-terminal plan at startup without simulated interrupt flags."""
    ensure_plan_schema(database)
    results = []
    with closing(_lab_multi_step_connect(database)) as db:
        rows = db.execute(
            "SELECT dispatch FROM lab_multi_step_plans WHERE status IN ('running','interrupted')"
        ).fetchall()
    for (dispatch,) in rows:
        results.append({"dispatch": dispatch, **reconcile_lab_multi_step(database, dispatch)})
    return {"status": "ok", "plans": results}
