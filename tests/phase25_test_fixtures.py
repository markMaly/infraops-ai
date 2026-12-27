"""Phase XXV isolated test fixtures — never import from production recovery paths.

Synthetic reservation/fence/case seeding belongs here only. Production code must
deny missing authority rather than manufacturing it.
"""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from unittest.mock import patch


def clear_stop_environ(*, stop_database: str | Path, workdir: str | Path) -> dict[str, str]:
    """Real Emergency Stop clear for mandatory acceptance (no mocked stop gates)."""
    db = Path(stop_database).resolve()
    absent = (Path(workdir).resolve() / "absent-executor-stop").resolve()
    return {
        "INFRAOPS_AGENT_STOP_DATABASE": str(db),
        "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
        "INFRAOPS_EXECUTOR_STOP_FILE": str(absent),
        "INFRAOPS_DEPLOYMENT": "test",
    }


@contextmanager
def real_clear_emergency_stop(*, stop_database: str | Path, workdir: str | Path):
    """Bind process env to a trusted agent DB with emergency_stop=False."""
    env = clear_stop_environ(stop_database=stop_database, workdir=workdir)
    with patch.dict(os.environ, env, clear=False):
        yield env


def lab_enrollment_revalidate(resource: str, operation: str) -> dict:
    """Hermetic enrollment gate for multi-step unit/integration tests only."""
    return {
        "allowed": True,
        "reason": "lab_enrollment_fixture",
        "resource": resource,
        "operation": operation,
        "lab": True,
    }


def seed_isolated_claim_prerequisites(
    *,
    database: str | Path,
    dispatch: str,
    incident: str,
    generation: int,
    target: str,
    fence_token: int,
    owner: str,
    operation: str = "start",
    contract_version: str = "v1",
) -> None:
    """Insert hermetic authority rows for unit/integration tests (INSERT, never REPLACE)."""
    if not isinstance(owner, str) or not owner:
        raise ValueError("fixture_owner_required")
    path = Path(database)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS recovery_reservations(
                target TEXT, incident TEXT, generation INTEGER, dispatch TEXT PRIMARY KEY, state TEXT);
            CREATE TABLE IF NOT EXISTS recovery_reservation_history(
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT, observed REAL);
            CREATE TABLE IF NOT EXISTS platform_fences(
                token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT, scope TEXT,
                state TEXT, incident TEXT, generation INTEGER, operation TEXT, contract_version TEXT);
            CREATE TABLE IF NOT EXISTS resolver_cases(
                id TEXT NOT NULL, generation INTEGER NOT NULL, phase TEXT,
                grafana TEXT, attempts INTEGER, operation TEXT, detail TEXT,
                fingerprint TEXT, PRIMARY KEY(id, generation));
            """
        )
        # Fail closed if rows already exist — never overwrite authority to obtain permission.
        existing = db.execute(
            "SELECT 1 FROM recovery_reservations WHERE dispatch=?", (dispatch,)
        ).fetchone()
        if existing is not None:
            raise RuntimeError("fixture_reservation_already_present")
        fence_exists = db.execute(
            "SELECT 1 FROM platform_fences WHERE token=?", (fence_token,)
        ).fetchone()
        if fence_exists is not None:
            raise RuntimeError("fixture_fence_already_present")
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, incident, generation, dispatch, "claimed"),
        )
        db.execute(
            """INSERT INTO recovery_reservation_history
               (target,incident,generation,dispatch,state,observed)
               VALUES (?,?,?,?,?,?)""",
            (target, incident, generation, dispatch, "claimed", time.time()),
        )
        db.execute(
            "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                fence_token,
                dispatch,
                target,
                owner,
                "single_target",
                "active",
                incident,
                generation,
                operation,
                contract_version,
            ),
        )
        case = db.execute(
            "SELECT 1 FROM resolver_cases WHERE id=? AND generation=?",
            (incident, generation),
        ).fetchone()
        if case is None:
            db.execute(
                """INSERT INTO resolver_cases
                   (id,generation,phase,grafana,attempts,operation,detail,fingerprint)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (incident, generation, "dispatching", "firing", 1, None, None, "fp-phase25"),
            )
        db.commit()
