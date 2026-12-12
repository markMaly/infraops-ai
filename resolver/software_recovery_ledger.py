"""Authoritative durable markers for software recovery / rollback contracts.

Phase XV: explicit initialization, trusted storage, and an authoritative
lifecycle state machine. Read paths never create or alter the database.
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import stat
import time
import uuid
from contextlib import closing
from pathlib import Path

DISPATCH = re.compile(r"^[a-f0-9]{64}$")
LEDGER_ID = re.compile(r"^[a-f0-9]{32}$")

PHASES = frozenset({
    "reserved",
    "executing",
    "applied",
    "verified",
    "confirmed_no_op",
    "already_healthy",
    "spontaneously_recovered",
    "rollback_executing",
    "rolled_back",
    "rollback_verified",
    "uncertain",
    "quarantined",
    "reconciliation_required",
    "failed",
    "blocked",
    "replay_blocked",
})

# Authoritative lifecycle (PR15-AUD-004). Key = latest phase for dispatch (or None).
TRANSITIONS: dict[str | None, frozenset[str]] = {
    None: frozenset({"reserved"}),
    "reserved": frozenset({"executing", "blocked", "failed", "replay_blocked"}),
    "executing": frozenset({
        "applied",
        "uncertain",
        "failed",
        "blocked",
        "confirmed_no_op",
        "already_healthy",
        "spontaneously_recovered",
        "quarantined",
        "replay_blocked",
    }),
    "applied": frozenset({"verified", "uncertain", "failed", "quarantined", "rollback_executing"}),
    "verified": frozenset({"rollback_executing"}),
    "failed": frozenset({"rollback_executing", "quarantined", "reconciliation_required"}),
    "confirmed_no_op": frozenset(),
    "already_healthy": frozenset(),
    "spontaneously_recovered": frozenset(),
    "rollback_executing": frozenset({
        "rolled_back",
        "uncertain",
        "failed",
        "quarantined",
        "reconciliation_required",
    }),
    "rolled_back": frozenset({"rollback_verified", "uncertain", "failed"}),
    "rollback_verified": frozenset(),
    "uncertain": frozenset({"quarantined", "reconciliation_required"}),
    "quarantined": frozenset({"reconciliation_required"}),
    "reconciliation_required": frozenset(),
    "blocked": frozenset(),
    "replay_blocked": frozenset(),
}

TERMINAL_PHASES = frozenset({
    "verified",
    "confirmed_no_op",
    "already_healthy",
    "spontaneously_recovered",
    "rollback_verified",
    "blocked",
    "failed",
    "replay_blocked",
    "reconciliation_required",
})


def _euid() -> int:
    return os.geteuid() if hasattr(os, "geteuid") else 0


def _unix_perm_enforcement() -> bool:
    # POSIX permission bits are authoritative on Linux/CI; Windows ACL modes are not.
    return os.name != "nt" and hasattr(os, "geteuid")


def _finite_positive(value) -> bool:
    return type(value) in (int, float) and math.isfinite(float(value)) and float(value) > 0


def _trusted_regular_file(path: Path, *, must_exist: bool) -> Path:
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("ledger_path_not_absolute")
    parent = path.parent
    if not parent.is_dir():
        raise ValueError("ledger_parent_missing")
    pinfo = parent.lstat()
    if stat.S_ISLNK(pinfo.st_mode):
        raise ValueError("ledger_parent_symlink")
    if _unix_perm_enforcement():
        if pinfo.st_uid not in (0, _euid()):
            raise ValueError("ledger_parent_untrusted_owner")
        if pinfo.st_mode & 0o022 and not (pinfo.st_mode & stat.S_ISVTX):
            raise ValueError("ledger_parent_writable")
    if must_exist:
        if not path.exists():
            raise ValueError("ledger_missing")
    else:
        if path.exists():
            raise ValueError("ledger_already_exists")
        return path
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("ledger_unsafe_path")
    if _unix_perm_enforcement():
        if info.st_uid not in (0, _euid()) or info.st_mode & 0o077:
            raise ValueError("ledger_untrusted_perms")
    return path


def _software_recovery_connect(path: Path, *, readonly: bool = False) -> sqlite3.Connection:
    """Ledger-only SQLite opener — distinct name avoids flatten collisions with lab ``_connect``."""
    if readonly:
        return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
    db = sqlite3.connect(path, timeout=5)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA foreign_keys=ON")
    return db


def _schema_ok(db: sqlite3.Connection) -> bool:
    required = {
        "software_recovery_markers",
        "software_recovery_quarantine",
        "software_recovery_meta",
    }
    present = {
        row[0]
        for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name IN (?,?,?)",
            tuple(required),
        )
    }
    return present == required


def _bind_ledger_identity(fence_database: str | Path, ledger_path: Path, ledger_id: str) -> None:
    fence = Path(fence_database)
    if not fence.is_absolute() or not fence.is_file():
        raise ValueError("fence_database_required_for_ledger_bind")
    with closing(sqlite3.connect(fence, timeout=5)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """CREATE TABLE IF NOT EXISTS software_ledger_bindings (
                ledger_path TEXT PRIMARY KEY,
                ledger_id TEXT NOT NULL UNIQUE,
                created REAL NOT NULL
            )"""
        )
        existing = db.execute(
            "SELECT ledger_id FROM software_ledger_bindings WHERE ledger_path=?",
            (str(ledger_path),),
        ).fetchone()
        if existing is None:
            db.execute(
                "INSERT INTO software_ledger_bindings(ledger_path,ledger_id,created) VALUES (?,?,?)",
                (str(ledger_path), ledger_id, time.time()),
            )
        elif existing[0] != ledger_id:
            raise ValueError("ledger_identity_conflict")


def _require_binding(fence_database: str | Path | None, ledger_path: Path, ledger_id: str) -> None:
    if fence_database is None:
        return
    fence = Path(fence_database)
    if not fence.is_absolute() or not fence.is_file():
        raise ValueError("fence_database_missing")
    with closing(sqlite3.connect(fence.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='software_ledger_bindings'"
        ).fetchone():
            raise ValueError("ledger_binding_missing")
        row = db.execute(
            "SELECT ledger_id FROM software_ledger_bindings WHERE ledger_path=?",
            (str(ledger_path),),
        ).fetchone()
        if row is None:
            raise ValueError("ledger_binding_missing")
        if row[0] != ledger_id:
            raise ValueError("ledger_replaced")


def initialize_ledger(
    database: str | Path,
    *,
    fence_database: str | Path,
    deployment_id: str,
) -> dict:
    """Explicit first-time initialization. Never a side effect of a read."""
    if not isinstance(deployment_id, str) or not deployment_id or len(deployment_id) > 128:
        raise ValueError("deployment_id_required")
    path = _trusted_regular_file(Path(database), must_exist=False)
    path.touch()
    os.chmod(path, 0o600)
    path = _trusted_regular_file(path, must_exist=True)
    ledger_id = uuid.uuid4().hex
    with closing(_software_recovery_connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """CREATE TABLE software_recovery_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE software_recovery_markers (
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
            """CREATE TABLE software_recovery_quarantine (
                dispatch TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                observed REAL NOT NULL,
                detail TEXT
            )"""
        )
        db.execute(
            "INSERT INTO software_recovery_meta(key,value) VALUES ('ledger_id',?),('deployment_id',?),('initialized_at',?)",
            (ledger_id, deployment_id, str(time.time())),
        )
    _bind_ledger_identity(fence_database, path, ledger_id)
    return {"status": "initialized", "ledger_id": ledger_id, "path": str(path)}


def open_existing_ledger(
    database: str | Path,
    *,
    fence_database: str | Path | None = None,
    readonly: bool = False,
) -> Path:
    """Open a previously initialized ledger. Missing/corrupt/replaced → fail closed."""
    path = Path(database)
    if not path.is_absolute():
        raise ValueError("ledger_path_not_absolute")
    if fence_database is not None:
        fence = Path(fence_database)
        if fence.is_absolute() and fence.is_file():
            with closing(sqlite3.connect(fence.as_uri() + "?mode=ro", uri=True, timeout=5)) as fdb:
                if fdb.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='software_ledger_bindings'"
                ).fetchone():
                    bound = fdb.execute(
                        "SELECT ledger_id FROM software_ledger_bindings WHERE ledger_path=?",
                        (str(path),),
                    ).fetchone()
                    if bound is not None and not path.exists():
                        raise ValueError("ledger_missing_after_init")
    path = _trusted_regular_file(path, must_exist=True)
    with closing(_software_recovery_connect(path, readonly=True)) as db:
        if not _schema_ok(db):
            raise ValueError("ledger_partial_schema")
        row = db.execute(
            "SELECT value FROM software_recovery_meta WHERE key='ledger_id'"
        ).fetchone()
        if row is None or not LEDGER_ID.fullmatch(row[0] or ""):
            raise ValueError("ledger_corrupt_meta")
        ledger_id = row[0]
    if fence_database is not None:
        _require_binding(fence_database, path, ledger_id)
    if readonly:
        return path
    # Writable open re-validates trust bits.
    return _trusted_regular_file(path, must_exist=True)


def ensure_initialized(
    database: str | Path,
    *,
    fence_database: str | Path,
    deployment_id: str = "isolated",
) -> Path:
    """Initialize once if absent and unbound; otherwise open existing trusted ledger."""
    path = Path(database)
    if path.exists():
        opened = open_existing_ledger(path, fence_database=None)
        # Re-bind ledger identity into the active fence DB when missing there.
        with closing(_software_recovery_connect(opened, readonly=True)) as db:
            ledger_id = db.execute(
                "SELECT value FROM software_recovery_meta WHERE key='ledger_id'"
            ).fetchone()[0]
        try:
            _bind_ledger_identity(fence_database, opened, ledger_id)
        except ValueError as exc:
            if str(exc) == "ledger_identity_conflict":
                raise
        return open_existing_ledger(path, fence_database=fence_database)
    # If a binding exists for this path, refusal is mandatory.
    fence = Path(fence_database)
    if fence.is_absolute() and fence.is_file():
        with closing(sqlite3.connect(fence.as_uri() + "?mode=ro", uri=True, timeout=5)) as fdb:
            if fdb.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='software_ledger_bindings'"
            ).fetchone():
                if fdb.execute(
                    "SELECT 1 FROM software_ledger_bindings WHERE ledger_path=?",
                    (str(path),),
                ).fetchone():
                    raise ValueError("ledger_missing_after_init")
    initialize_ledger(path, fence_database=fence_database, deployment_id=deployment_id)
    return open_existing_ledger(path, fence_database=fence_database)


def _latest_phase(db: sqlite3.Connection, dispatch: str) -> tuple[str | None, dict | None]:
    row = db.execute(
        """SELECT phase,target,operation,contract_sha256,fence_token,incident,generation
           FROM software_recovery_markers WHERE dispatch=? ORDER BY seq DESC LIMIT 1""",
        (dispatch,),
    ).fetchone()
    if row is None:
        return None, None
    return row[0], {
        "target": row[1],
        "operation": row[2],
        "contract_sha256": row[3],
        "fence_token": row[4],
        "incident": row[5],
        "generation": row[6],
    }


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
    fence_database: str | Path | None = None,
) -> dict:
    """Commit an authoritative lifecycle transition inside one IMMEDIATE transaction."""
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
    if not isinstance(contract_sha256, str) or not re.fullmatch(r"^[a-f0-9]{64}$", contract_sha256):
        raise ValueError("invalid_contract_sha256")
    stamp = time.time() if now is None else float(now)
    if not _finite_positive(stamp):
        raise ValueError("invalid_observed")
    path = open_existing_ledger(database, fence_database=fence_database)
    with closing(_software_recovery_connect(path)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            latest, identity = _latest_phase(db, dispatch)
            allowed = TRANSITIONS.get(latest, frozenset())
            if phase not in allowed:
                raise ValueError(f"illegal_transition:{latest}->{phase}")
            if identity is not None:
                if identity["target"] != target:
                    raise ValueError("changed_resource_identity")
                if phase not in ("rollback_executing", "rolled_back", "rollback_verified") and identity["operation"] != operation:
                    # Rollback markers may record operation='rollback'.
                    if operation != "rollback":
                        raise ValueError("changed_operation")
                if identity["contract_sha256"] != contract_sha256:
                    raise ValueError("changed_contract_digest")
                if identity["fence_token"] != fence_token:
                    raise ValueError("changed_fencing_identity")
                if identity["incident"] != incident:
                    raise ValueError("changed_incident")
                if identity["generation"] != generation:
                    raise ValueError("changed_generation")
                if latest in TERMINAL_PHASES and phase not in TRANSITIONS.get(latest, frozenset()):
                    raise ValueError("illegal_terminal_transition")
            # Duplicate execution of the same phase is already UNIQUE-constrained.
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
                    json.dumps(before_state, sort_keys=True, separators=(",", ":"), allow_nan=False),
                    None
                    if after_state is None
                    else json.dumps(after_state, sort_keys=True, separators=(",", ":"), allow_nan=False),
                    None
                    if evidence is None
                    else json.dumps(evidence, sort_keys=True, separators=(",", ":"), allow_nan=False),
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
            db.commit()
        except Exception:
            try:
                db.execute("ROLLBACK")
            except Exception:
                pass
            raise
    return {"seq": row[0], "phase": row[1], "observed": row[2], "dispatch": dispatch}


def load_markers(database: str | Path, dispatch: str, *, fence_database: str | Path | None = None) -> list[dict]:
    """Read-only marker load — never creates or alters the database."""
    if not DISPATCH.fullmatch(dispatch):
        raise ValueError("invalid_dispatch")
    path = open_existing_ledger(database, fence_database=fence_database, readonly=True)
    with closing(_software_recovery_connect(path, readonly=True)) as db:
        rows = db.execute(
            """SELECT seq,phase,before_state,after_state,evidence,detail,observed,fence_token,target,operation,contract_sha256,incident,generation
               FROM software_recovery_markers WHERE dispatch=? ORDER BY seq""",
            (dispatch,),
        ).fetchall()
    out = []
    for row in rows:
        out.append(
            {
                "seq": row[0],
                "phase": row[1],
                "before_state": json.loads(row[2]),
                "after_state": None if row[3] is None else json.loads(row[3]),
                "evidence": None if row[4] is None else json.loads(row[4]),
                "detail": row[5],
                "observed": row[6],
                "fence_token": row[7],
                "target": row[8],
                "operation": row[9],
                "contract_sha256": row[10],
                "incident": row[11],
                "generation": row[12],
            }
        )
    return out


def latest_marker(database: str | Path, dispatch: str, *, fence_database: str | Path | None = None) -> dict | None:
    markers = load_markers(database, dispatch, fence_database=fence_database)
    return markers[-1] if markers else None


def quarantine(
    database: str | Path,
    *,
    dispatch: str,
    reason: str,
    detail: str | None = None,
    fence_database: str | Path | None = None,
) -> None:
    if not DISPATCH.fullmatch(dispatch):
        raise ValueError("invalid_dispatch")
    path = open_existing_ledger(database, fence_database=fence_database)
    with closing(_software_recovery_connect(path)) as db, db:
        db.execute(
            """INSERT INTO software_recovery_quarantine(dispatch,reason,observed,detail)
               VALUES (?,?,?,?)
               ON CONFLICT(dispatch) DO UPDATE SET reason=excluded.reason, observed=excluded.observed, detail=excluded.detail""",
            (dispatch, reason, time.time(), detail),
        )


def is_quarantined(database: str | Path, dispatch: str, *, fence_database: str | Path | None = None) -> bool:
    """Read-only quarantine check — never creates the database."""
    if not DISPATCH.fullmatch(dispatch):
        raise ValueError("invalid_dispatch")
    path = open_existing_ledger(database, fence_database=fence_database, readonly=True)
    with closing(_software_recovery_connect(path, readonly=True)) as db:
        return (
            db.execute(
                "SELECT 1 FROM software_recovery_quarantine WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
            is not None
        )


def reconcile_incomplete(
    database: str | Path,
    dispatch: str,
    *,
    fence_database: str | Path | None = None,
) -> dict:
    """Classify unfinished software recovery after process restart."""
    markers = load_markers(database, dispatch, fence_database=fence_database)
    if not markers:
        return {"status": "unknown", "action": "none", "reason": "no_markers"}
    latest = markers[-1]["phase"]
    if is_quarantined(database, dispatch, fence_database=fence_database):
        return {"status": "quarantined", "action": "preserve_quarantine", "phase": latest, "replay_safe": False}
    if latest == "executing":
        return {
            "status": "incomplete",
            "action": "quarantine_uncertain_mutation",
            "phase": latest,
            "replay_safe": False,
            "reason": "crash_after_executing_before_terminal",
        }
    if latest == "applied":
        return {
            "status": "incomplete",
            "action": "require_independent_verification",
            "phase": latest,
            "replay_safe": False,
        }
    if latest == "rollback_executing":
        return {
            "status": "incomplete",
            "action": "quarantine_uncertain_rollback",
            "phase": latest,
            "replay_safe": False,
        }
    if latest == "rolled_back":
        return {"status": "incomplete", "action": "require_independent_rollback_verification",
                "phase": latest, "replay_safe": False}
    if latest in TERMINAL_PHASES:
        # A terminal failure may follow a dispatched mutation. It is not proof
        # of non-application, and no existing dispatch may be replayed.
        return {"status": "terminal", "action": "none", "phase": latest, "replay_safe": False}
    if latest in ("uncertain", "quarantined"):
        return {"status": latest, "action": "reconciliation_required", "phase": latest, "replay_safe": False}
    return {"status": "incomplete", "action": "reconciliation_required", "phase": latest, "replay_safe": False}
