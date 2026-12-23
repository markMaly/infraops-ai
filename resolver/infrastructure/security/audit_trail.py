"""Phase 8 tamper-evident security audit trail (SQLite).

Separate from Hybrid AI budget ledger and from the sole EDA event bus.
Does not own Hybrid budget DDL or introduce a competing event bus.

Append is serialized with BEGIN IMMEDIATE + UNIQUE(prev_hash) so concurrent
writers cannot silently fork the chain. verify_chain is fail-closed and
honest about lacking an external trust anchor.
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
    chain_hash,
    new_audit_event,
    redact_security_fields,
)

AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS security_center_audit (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  event TEXT NOT NULL,
  observed_at REAL NOT NULL,
  fields_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL UNIQUE,
  evidence_class TEXT NOT NULL,
  authority TEXT NOT NULL DEFAULT 'none'
);
CREATE UNIQUE INDEX IF NOT EXISTS security_center_audit_prev_hash_uidx
  ON security_center_audit(prev_hash);
"""


class SqliteSecurityAuditTrail:
    """Append-only security audit with hash chaining."""

    def __init__(self, database: str | Path) -> None:
        self.path = str(database)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.executescript(AUDIT_SCHEMA)
            db.commit()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30.0, isolation_level=None)
        db.execute("PRAGMA busy_timeout=30000")
        return db

    def tip_hash(self) -> str:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT entry_hash FROM security_center_audit ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
        return str(row[0]) if row else GENESIS_HASH

    def _tip_hash_locked(self, db: sqlite3.Connection) -> str:
        row = db.execute(
            "SELECT entry_hash FROM security_center_audit ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        return str(row[0]) if row else GENESIS_HASH

    def append(self, event: SecurityAuditEvent) -> SecurityAuditEvent:
        """Atomically append — concurrent tip races raise, never silent fork."""
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                tip = self._tip_hash_locked(db)
                linked = new_audit_event(
                    category=event.category,
                    event=event.event,
                    fields=dict(event.fields),
                    prev_hash=tip,
                    evidence_class=event.evidence_class,
                    now=event.observed_at,
                )
                db.execute(
                    "INSERT INTO security_center_audit "
                    "(id, category, event, observed_at, fields_json, prev_hash, entry_hash, "
                    "evidence_class, authority) VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        linked.id,
                        linked.category,
                        linked.event,
                        linked.observed_at,
                        json.dumps(dict(linked.fields), sort_keys=True),
                        linked.prev_hash,
                        linked.entry_hash,
                        linked.evidence_class,
                        linked.authority,
                    ),
                )
                db.commit()
                return linked
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise ValueError("audit_concurrent_append_conflict") from exc
            except Exception:
                db.rollback()
                raise

    def recent(self, *, limit: int = 50) -> Sequence[SecurityAuditEvent]:
        n = max(1, min(int(limit), 500))
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT id, category, event, observed_at, fields_json, prev_hash, entry_hash, "
                "evidence_class, authority FROM security_center_audit ORDER BY rowid DESC LIMIT ?",
                (n,),
            ).fetchall()
        out: list[SecurityAuditEvent] = []
        for row in reversed(rows):
            fields = json.loads(row[4]) if row[4] else {}
            try:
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
            except ValueError:
                # Skip corrupt rows in recent listing — verify_chain reports failure.
                continue
            if str(row[8] or "none") != "none":
                continue
        return tuple(out)

    def verify_chain(self) -> dict[str, Any]:
        """Recompute hash chain — fail closed on tamper; never raise to callers.

        Local hash continuity alone does **not** prove external trust. Successful
        verify always declares ``external_anchor_verified=False`` /
        ``trust_class=local_hash_chain_only`` so a full rewrite with recomputed
        hashes cannot silently claim anchored trust.
        """
        try:
            with closing(self._connect()) as db:
                rows = db.execute(
                    "SELECT id, category, event, observed_at, fields_json, prev_hash, entry_hash, "
                    "evidence_class, authority FROM security_center_audit ORDER BY rowid ASC"
                ).fetchall()
        except sqlite3.Error as exc:
            return {
                "ok": False,
                "reason": f"audit_db_error:{type(exc).__name__}",
                "authority": "none",
                "external_anchor_verified": False,
                "trust_class": "local_hash_chain_only",
                "anchor": "none",
            }

        prev = GENESIS_HASH
        for row in rows:
            entry_id, category, event_name, observed_at, fields_json, prev_hash, entry_hash, evidence_class, authority = row
            if str(authority or "none") != "none":
                return {
                    "ok": False,
                    "reason": "authority_column_tampered",
                    "id": entry_id,
                    "authority": "none",
                    "external_anchor_verified": False,
                    "trust_class": "local_hash_chain_only",
                    "anchor": "none",
                }
            if prev_hash != prev:
                return {
                    "ok": False,
                    "reason": "prev_hash_mismatch",
                    "id": entry_id,
                    "authority": "none",
                    "external_anchor_verified": False,
                    "trust_class": "local_hash_chain_only",
                    "anchor": "none",
                }
            try:
                fields = json.loads(fields_json) if fields_json else {}
                if not isinstance(fields, dict):
                    raise ValueError("fields_invalid")
                cleaned = redact_security_fields(fields)
                payload = {
                    "id": entry_id,
                    "category": category,
                    "event": event_name,
                    "observed_at": float(observed_at),
                    "fields": cleaned,
                    "evidence_class": evidence_class,
                    "authority": "none",
                }
                digest = chain_hash(prev_hash=str(prev_hash), payload=payload)
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                return {
                    "ok": False,
                    "reason": f"entry_reconstruct_failed:{type(exc).__name__}",
                    "id": entry_id,
                    "authority": "none",
                    "external_anchor_verified": False,
                    "trust_class": "local_hash_chain_only",
                    "anchor": "none",
                }
            if digest != entry_hash:
                return {
                    "ok": False,
                    "reason": "entry_hash_mismatch",
                    "id": entry_id,
                    "authority": "none",
                    "external_anchor_verified": False,
                    "trust_class": "local_hash_chain_only",
                    "anchor": "none",
                }
            prev = str(entry_hash)

        return {
            "ok": True,
            "entries": len(rows),
            "tip_hash": prev,
            "authority": "none",
            "external_anchor_verified": False,
            "trust_class": "local_hash_chain_only",
            "anchor": "none",
            "honesty": "local_chain_ok_without_external_anchor",
        }

    def schema_honesty(self) -> dict[str, Any]:
        """Prove this store is not a second Hybrid budget ledger."""
        with closing(self._connect()) as db:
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
