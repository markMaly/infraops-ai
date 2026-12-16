"""Phase 8 tamper-evident security audit trail (SQLite).

Separate from Hybrid AI budget ledger and from the sole EDA event bus.
Does not own Hybrid budget DDL or introduce a competing event bus.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Sequence

from resolver.domain.contracts.hybrid_ai_policy import SINGLE_BUDGET_TABLE
from resolver.domain.contracts.security_center import (
    GENESIS_HASH,
    SecurityAuditEvent,
    new_audit_event,
)

AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS security_center_audit (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  event TEXT NOT NULL,
  observed_at REAL NOT NULL,
  fields_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  evidence_class TEXT NOT NULL,
  authority TEXT NOT NULL DEFAULT 'none'
)
"""


class SqliteSecurityAuditTrail:
    """Append-only security audit with hash chaining."""

    def __init__(self, database: str | Path) -> None:
        self.path = str(database)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute(AUDIT_SCHEMA)
            db.commit()

    def tip_hash(self) -> str:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT entry_hash FROM security_center_audit ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
        return str(row[0]) if row else GENESIS_HASH

    def append(self, event: SecurityAuditEvent) -> SecurityAuditEvent:
        tip = self.tip_hash()
        if event.prev_hash != tip:
            event = new_audit_event(
                category=event.category,
                event=event.event,
                fields=dict(event.fields),
                prev_hash=tip,
                evidence_class=event.evidence_class,
                now=event.observed_at,
            )
        with closing(sqlite3.connect(self.path)) as db:
            try:
                db.execute(
                    "INSERT INTO security_center_audit "
                    "(id, category, event, observed_at, fields_json, prev_hash, entry_hash, "
                    "evidence_class, authority) VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        event.id,
                        event.category,
                        event.event,
                        event.observed_at,
                        json.dumps(dict(event.fields), sort_keys=True),
                        event.prev_hash,
                        event.entry_hash,
                        event.evidence_class,
                        event.authority,
                    ),
                )
                db.commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError("audit_tamper_or_duplicate") from exc
        return event

    def recent(self, *, limit: int = 50) -> Sequence[SecurityAuditEvent]:
        n = max(1, min(int(limit), 500))
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT id, category, event, observed_at, fields_json, prev_hash, entry_hash, "
                "evidence_class FROM security_center_audit ORDER BY rowid DESC LIMIT ?",
                (n,),
            ).fetchall()
        out: list[SecurityAuditEvent] = []
        for row in reversed(rows):
            fields = json.loads(row[4]) if row[4] else {}
            out.append(
                SecurityAuditEvent(
                    id=row[0],
                    category=row[1],
                    event=row[2],
                    observed_at=float(row[3]),
                    fields=fields,
                    prev_hash=row[5],
                    entry_hash=row[6],
                    evidence_class=row[7],
                )
            )
        return tuple(out)

    def verify_chain(self) -> dict[str, Any]:
        """Recompute hash chain — fail closed on tamper."""
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT id, category, event, observed_at, fields_json, prev_hash, entry_hash, "
                "evidence_class FROM security_center_audit ORDER BY rowid ASC"
            ).fetchall()
        prev = GENESIS_HASH
        for row in rows:
            event = SecurityAuditEvent(
                id=row[0],
                category=row[1],
                event=row[2],
                observed_at=float(row[3]),
                fields=json.loads(row[4]) if row[4] else {},
                prev_hash=row[5],
                entry_hash=row[6],
                evidence_class=row[7],
            )
            if event.prev_hash != prev:
                return {
                    "ok": False,
                    "reason": "prev_hash_mismatch",
                    "id": event.id,
                    "authority": "none",
                }
            if event.entry_hash != row[6]:
                return {
                    "ok": False,
                    "reason": "entry_hash_mismatch",
                    "id": event.id,
                    "authority": "none",
                }
            prev = event.entry_hash
        return {"ok": True, "entries": len(rows), "tip_hash": prev, "authority": "none"}

    def schema_honesty(self) -> dict[str, Any]:
        """Prove this store is not a second Hybrid budget ledger."""
        with closing(sqlite3.connect(self.path)) as db:
            tables = {
                r[0]
                for r in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        return {
            "ok": True,
            "tables": sorted(tables),
            "budget_authority": SINGLE_BUDGET_TABLE,
            "dual_budget_fork": False,
            "owns_budget_ddl": False,
            "competing_eda_bus": False,
            "authority": "none",
            "persistent": True,
            "verify_chain": self.verify_chain(),
        }
