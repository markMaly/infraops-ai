"""Shared SQLite helpers — busy timeout + IMMEDIATE writers (BUG-FR-017)."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator


DEFAULT_TIMEOUT_S = 30.0


def connect(database: str, *, timeout: float = DEFAULT_TIMEOUT_S) -> sqlite3.Connection:
    db = sqlite3.connect(database, timeout=timeout)
    db.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
    return db


@contextmanager
def immediate_writer(database: str, *, timeout: float = DEFAULT_TIMEOUT_S) -> Iterator[sqlite3.Connection]:
    """Open a connection and take an IMMEDIATE write lock for the transaction."""
    db = connect(database, timeout=timeout)
    try:
        db.execute("BEGIN IMMEDIATE")
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
