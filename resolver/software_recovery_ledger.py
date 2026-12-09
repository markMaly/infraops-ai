"""Authoritative durable markers for software recovery / rollback contracts.

Mandatory committed ledger records — not optional callbacks. Used by
software_rollback_contracts before any external mutation.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path

DISPATCH = re.compile(r"^[a-f0-9]{64}$")
PHASES = frozenset({
    "reserved",
    "executing",
    "applied",
    "verified",
    "rollback_executing",
    "rolled_back",
    "rollback_verified",
    "uncertain",
    "quarantined",
    "reconciliation_required",
    "failed",
    "blocked",
})


def _private_db(path: Path) -> Path:
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("ledger_path_not_absolute")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.touch()
        os.chmod(path, 0o600)
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("ledger_unsafe_path")
    if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o077:
        raise ValueError("ledger_untrusted_perms")
    return path


def ensure_schema(database: str | Path) -> Path:
    path = _private_db(Path(database))
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS software_recovery_markers (
                seq INTEGER PRIMARY KEY,
                dispatch TEXT NOT NULL,
                target TEXT NOT NULL,
                operation TEXT NOT NULL,
                contract_sha256 TEXT NOT NULL,
                fence_token INTEGER NOT NULL,
                incident TEXT,
                generation INTEGER,
                phase TEXT NOT NULL,
                before_state TEXT NOT NULL,
                after_state TEXT,
                evidence TEXT,
                detail TEXT,
                observed REAL NOT NULL,
                UNIQUE(dispatch, phase)
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS software_recovery_quarantine (
                dispatch TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                observed REAL NOT NULL,
                detail TEXT
            )"""
        )
    return path


def persist_marker(
    database: str | Path,
    *,
    dispatch: str,
    target: str,
    operation: str,
    contract_sha256: str,
    fence_token: int,
    phase: str,
    before_state: dict,
    after_state: dict | None = None,
    evidence: dict | None = None,
    incident: str | None = None,
    generation: int | None = None,
    detail: str | None = None,
    now: float | None = None,
) -> dict:
    """Commit an authoritative executing/terminal marker. Fail closed on error."""
    if not DISPATCH.fullmatch(dispatch):
        raise ValueError("invalid_dispatch")
    if phase not in PHASES:
        raise ValueError("invalid_phase")
    if type(fence_token) is not int or fence_token < 1:
        raise ValueError("invalid_fence_token")
    if not isinstance(target, str) or not target or len(target) > 256:
        raise ValueError("invalid_target")
    if not isinstance(before_state, dict):
        raise ValueError("before_state_required")
    path = ensure_schema(database)
    stamp = time.time() if now is None else float(now)
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """INSERT INTO software_recovery_markers
               (dispatch,target,operation,contract_sha256,fence_token,incident,generation,
                phase,before_state,after_state,evidence,detail,observed)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                dispatch,
                target,
                operation,
                contract_sha256,
                fence_token,
                incident,
                generation,
                phase,
                json.dumps(before_state, sort_keys=True, separators=(",", ":")),
                None if after_state is None else json.dumps(after_state, sort_keys=True, separators=(",", ":")),
                None if evidence is None else json.dumps(evidence, sort_keys=True, separators=(",", ":")),
                detail,
                stamp,
            ),
        )
        row = db.execute(
            "SELECT seq,phase,observed FROM software_recovery_markers WHERE dispatch=? AND phase=?",
            (dispatch, phase),
        ).fetchone()
        if row is None:
            raise RuntimeError("marker_persist_failed")
    return {"seq": row[0], "phase": row[1], "observed": row[2], "dispatch": dispatch}


def load_markers(database: str | Path, dispatch: str) -> list[dict]:
    path = ensure_schema(database)
    with closing(sqlite3.connect(path, timeout=5)) as db:
        rows = db.execute(
            """SELECT seq,phase,before_state,after_state,evidence,detail,observed,fence_token
               FROM software_recovery_markers WHERE dispatch=? ORDER BY seq""",
            (dispatch,),
        ).fetchall()
    out = []
    for seq, phase, before, after, evidence, detail, observed, fence in rows:
        out.append(
            {
                "seq": seq,
                "phase": phase,
                "before_state": json.loads(before),
                "after_state": None if after is None else json.loads(after),
                "evidence": None if evidence is None else json.loads(evidence),
                "detail": detail,
                "observed": observed,
                "fence_token": fence,
            }
        )
    return out


def quarantine(database: str | Path, *, dispatch: str, reason: str, detail: str | None = None) -> None:
    if not DISPATCH.fullmatch(dispatch):
        raise ValueError("invalid_dispatch")
    path = ensure_schema(database)
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute(
            """INSERT INTO software_recovery_quarantine(dispatch,reason,observed,detail)
               VALUES (?,?,?,?)
               ON CONFLICT(dispatch) DO UPDATE SET reason=excluded.reason, observed=excluded.observed, detail=excluded.detail""",
            (dispatch, reason, time.time(), detail),
        )


def is_quarantined(database: str | Path, dispatch: str) -> bool:
    path = ensure_schema(database)
    with closing(sqlite3.connect(path, timeout=5)) as db:
        return db.execute(
            "SELECT 1 FROM software_recovery_quarantine WHERE dispatch=?",
            (dispatch,),
        ).fetchone() is not None
