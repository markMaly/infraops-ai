"""Isolated staging backup/restore helpers for Scenario J.

Does not roll back authoritative external replay protection. After restore,
callers must reconcile retained external target state and reject replay of
already-executed dispatches against the live target ledger.
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import time
from pathlib import Path


REQUIRED_TABLES = (
    "recovery_reservations",
    "platform_fences",
    "resolver_cases",
    "recovery_execution_claims",
    "recovery_execution_journal",
    "lab_multi_step_plans",
    "lab_multi_step_markers",
    "jira_outbox",
)


def create_verified_backup(database: Path, backup_dir: Path) -> Path:
    database = Path(database)
    backup_dir = Path(backup_dir)
    if not database.is_file():
        raise FileNotFoundError("missing_database")
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    dest = backup_dir / f"agent-{stamp}.sqlite"
    # Online backup API for a consistent snapshot; close before validation.
    src = sqlite3.connect(database)
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
            dst.commit()
        finally:
            dst.close()
    finally:
        src.close()
    integrity = validate_backup(dest)
    if integrity.get("ok") is not True:
        try:
            dest.unlink(missing_ok=True)
        except OSError:
            pass
        raise RuntimeError(f"backup_invalid:{integrity.get('reason')}")
    return dest


def validate_backup(backup: Path) -> dict:
    backup = Path(backup)
    if not backup.is_file():
        return {"ok": False, "reason": "missing"}
    db = None
    try:
        db = sqlite3.connect(backup, timeout=5)
        row = db.execute("PRAGMA integrity_check").fetchone()
        if row is None or row[0] != "ok":
            return {"ok": False, "reason": "integrity_check", "detail": row[0] if row else None}
        names = {
            r[0]
            for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        missing = [t for t in REQUIRED_TABLES if t not in names]
        if missing:
            return {"ok": False, "reason": "missing_tables", "missing": missing}
    except sqlite3.Error as exc:
        return {"ok": False, "reason": type(exc).__name__}
    finally:
        if db is not None:
            db.close()
    return {"ok": True, "path": str(backup)}


def restore_backup(*, backup: Path, destination: Path, allow_overwrite: bool = False) -> dict:
    """Restore into an isolated destination path. Never mutate a live executor DB in place."""
    backup = Path(backup)
    destination = Path(destination)
    check = validate_backup(backup)
    if check.get("ok") is not True:
        return {"status": "rejected", **check}
    if destination.exists() and not allow_overwrite:
        return {"status": "rejected", "reason": "destination_exists"}
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_suffix(destination.suffix + ".tmp")
    shutil.copy2(backup, tmp)
    os.replace(tmp, destination)
    post = validate_backup(destination)
    if post.get("ok") is not True:
        return {"status": "rejected", "reason": "post_restore_invalid", "detail": post}
    return {"status": "ok", "destination": str(destination), "backup": str(backup)}
