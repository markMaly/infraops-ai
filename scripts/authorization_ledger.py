"""Persistent single-use release authorization ledger.

Provision the database in an operator-controlled directory outside the
checkout. This component records consumption only; it never grants authority.
The caller must independently verify operator approval and workflow evidence.
"""
from __future__ import annotations

import hashlib
import os
import stat
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

_HEX64 = re.compile(r"[0-9a-f]{64}")


class AuthorizationLedger:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        if not self.path.is_absolute() or not self.path.is_file() or self.path.is_symlink():
            raise ValueError("existing_absolute_ledger_required")
        self._identity = self._file_identity()

    def _file_identity(self):
        info = self.path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError("ledger_file_untrusted")
        parent = self.path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or parent.st_mode & 0o077):
            raise ValueError("ledger_directory_untrusted")
        return info.st_dev, info.st_ino

    @classmethod
    def initialize(cls, path: Path) -> None:
        """Explicit operator provisioning; never recreate a missing ledger."""
        path = Path(path)
        if not path.is_absolute():
            raise ValueError("absolute_ledger_path_required")
        parent = path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or parent.st_mode & 0o077):
            raise ValueError("ledger_directory_untrusted")
        # Exclusive creation with private permissions from the first instant.
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(path, timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE authorization_consumption (
                    approval_id TEXT PRIMARY KEY NOT NULL,
                    evidence_id TEXT UNIQUE NOT NULL,
                    consumed_at INTEGER NOT NULL
                )
            """)
            db.commit()

    def check_available(self) -> bool:
        """Check the existing schema without consuming or creating approval."""
        try:
            if self._file_identity() != self._identity:
                return False
            with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro",
                                         uri=True, timeout=5)) as db:
                if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    return False
                columns = db.execute(
                    "PRAGMA table_info(authorization_consumption)"
                ).fetchall()
                if [(row[1], row[2], row[3], row[5]) for row in columns] != [
                    ("approval_id", "TEXT", 1, 1),
                    ("evidence_id", "TEXT", 1, 0),
                    ("consumed_at", "INTEGER", 1, 0),
                ]:
                    return False
                indexes = db.execute(
                    "PRAGMA index_list(authorization_consumption)"
                ).fetchall()
                return any(
                    row[2] == 1 and row[3] == "u" and row[4] == 0
                    and [entry[2] for entry in db.execute(
                        "SELECT * FROM pragma_index_info(?)", (row[1],)
                    )] == ["evidence_id"]
                    for row in indexes
                )
        except (sqlite3.Error, OSError, ValueError):
            return False

    def evidence_id(self, provenance_sha256: str, acceptance_sha256: str) -> str:
        return hashlib.sha256(
            (provenance_sha256 + ":" + acceptance_sha256).encode("ascii")
        ).hexdigest()

    def is_consumed(self, *, approval_id: str, provenance_sha256: str,
                    acceptance_sha256: str) -> tuple[bool, str]:
        """Read-only replay check. Does not consume."""
        values = (approval_id, provenance_sha256, acceptance_sha256)
        if not all(isinstance(value, str) and _HEX64.fullmatch(value)
                   for value in values):
            return True, "invalid_authorization_identity"
        if not self.check_available():
            return True, "authorization_ledger_unavailable"
        evidence_id = self.evidence_id(provenance_sha256, acceptance_sha256)
        try:
            with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro",
                                         uri=True, timeout=5)) as db:
                row = db.execute(
                    "SELECT approval_id, evidence_id FROM authorization_consumption "
                    "WHERE approval_id = ? OR evidence_id = ?",
                    (approval_id, evidence_id),
                ).fetchone()
        except (sqlite3.Error, OSError, ValueError):
            return True, "authorization_ledger_unavailable"
        if row:
            return True, "authorization_already_consumed"
        return False, "ok"

    def consume(self, *, approval_id: str, provenance_sha256: str,
                acceptance_sha256: str) -> tuple[bool, str]:
        """Atomically consume both approval and evidence pair, once only."""
        values = (approval_id, provenance_sha256, acceptance_sha256)
        if not all(isinstance(value, str) and _HEX64.fullmatch(value)
                   for value in values):
            return False, "invalid_authorization_identity"
        evidence_id = hashlib.sha256(
            (provenance_sha256 + ":" + acceptance_sha256).encode("ascii")
        ).hexdigest()
        if not self.check_available():
            return False, "authorization_ledger_unavailable"
        try:
            # mode=rw is essential: deletion must not silently reset history.
            uri = self.path.as_uri() + "?mode=rw"
            with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                if self._file_identity() != self._identity:
                    db.rollback()
                    return False, "authorization_ledger_unavailable"
                try:
                    db.execute(
                        "INSERT INTO authorization_consumption VALUES (?, ?, ?)",
                        (approval_id, evidence_id, int(time.time())),
                    )
                    db.commit()
                except sqlite3.IntegrityError:
                    db.rollback()
                    return False, "authorization_already_consumed"
        except (sqlite3.Error, OSError, ValueError):
            return False, "authorization_ledger_unavailable"
        return True, "authorization_consumed"
