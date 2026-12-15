"""SQLite durable InfrastructureEvent store — P2-C.

Transactional append with idempotency. Projections rebuilt from the log.
No external bus. Authority never upgraded by persistence.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Mapping, Sequence

from resolver.domain.contracts.events import (
    EVENT_SCHEMA_VERSION,
    InfrastructureEvent,
    clamp_event_authority,
    infrastructure_event,
)

_PROJECTIONS = ("infrastructure", "incident", "policy", "execution")


class SqliteEventStore:
    def __init__(self, database: str | Path):
        self.path = Path(database)
        self.ensure_schema()

    def ensure_schema(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS infra_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    idempotency_key TEXT UNIQUE,
                    type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    observed_at REAL NOT NULL,
                    causation_id TEXT,
                    correlation_id TEXT,
                    schema_version TEXT NOT NULL,
                    body TEXT NOT NULL
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS infra_projections (
                    name TEXT PRIMARY KEY,
                    rebuilt_at REAL NOT NULL,
                    last_sequence INTEGER NOT NULL,
                    snapshot TEXT NOT NULL
                )
                """
            )
            db.commit()

    def append(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Append event transactionally. Idempotent on idempotency_key."""
        row = dict(event)
        clamp_event_authority(row)
        if not row.get("event_id"):
            built = infrastructure_event(
                type=str(row.get("type") or "unknown"),
                source=str(row.get("source") or "unknown"),
                subject=str(row.get("subject") or "unknown"),
                observed_at=row.get("observed_at"),
                evidence_class=row.get("evidence_class") or "unknown",  # type: ignore[arg-type]
                authority=row.get("authority") or "none",  # type: ignore[arg-type]
                correlation_id=row.get("correlation_id"),
                causation_id=row.get("causation_id"),
                idempotency_key=row.get("idempotency_key"),
                provenance=row.get("provenance") if isinstance(row.get("provenance"), Mapping) else None,
                payload=row.get("payload") if isinstance(row.get("payload"), Mapping) else None,
            )
            row = dict(built)
        idem = row.get("idempotency_key")
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if idem:
                    existing = db.execute(
                        "SELECT sequence, event_id FROM infra_events WHERE idempotency_key=?",
                        (str(idem),),
                    ).fetchone()
                    if existing is not None:
                        db.execute("ROLLBACK")
                        return {
                            "status": "duplicate",
                            "sequence": existing[0],
                            "event_id": existing[1],
                            "appended": False,
                        }
                cur = db.execute(
                    """
                    INSERT INTO infra_events(
                        event_id, idempotency_key, type, source, subject,
                        observed_at, causation_id, correlation_id, schema_version, body
                    ) VALUES (?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        str(row["event_id"]),
                        str(idem) if idem else None,
                        str(row.get("type") or "unknown"),
                        str(row.get("source") or "unknown"),
                        str(row.get("subject") or "unknown"),
                        float(row.get("observed_at") or time.time()),
                        row.get("causation_id"),
                        row.get("correlation_id"),
                        str(row.get("schema_version") or EVENT_SCHEMA_VERSION),
                        json.dumps(row, sort_keys=True, default=str),
                    ),
                )
                seq = int(cur.lastrowid)
                row["sequence"] = seq
                db.execute(
                    "UPDATE infra_events SET body=? WHERE sequence=?",
                    (json.dumps(row, sort_keys=True, default=str), seq),
                )
                db.execute("COMMIT")
                return {
                    "status": "appended",
                    "sequence": seq,
                    "event_id": row["event_id"],
                    "appended": True,
                }
            except Exception:
                db.execute("ROLLBACK")
                raise

    def get(self, event_id: str) -> InfrastructureEvent | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT body FROM infra_events WHERE event_id=?", (str(event_id),)
            ).fetchone()
        if not row:
            return None
        body = json.loads(row[0])
        clamp_event_authority(body)
        return body  # type: ignore[return-value]

    def list_since(self, *, sequence: int = 0, limit: int = 100) -> Sequence[InfrastructureEvent]:
        limit = max(1, min(int(limit), 1000))
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                """
                SELECT body FROM infra_events
                WHERE sequence > ?
                ORDER BY sequence ASC
                LIMIT ?
                """,
                (int(sequence), limit),
            ).fetchall()
        out: list[InfrastructureEvent] = []
        for (blob,) in rows:
            body = json.loads(blob)
            clamp_event_authority(body)
            out.append(body)  # type: ignore[arg-type]
        return out

    def detect_duplicate(self, idempotency_key: str) -> bool:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT 1 FROM infra_events WHERE idempotency_key=?",
                (str(idempotency_key),),
            ).fetchone()
        return row is not None

    def rebuild_projection(self, name: str) -> dict[str, Any]:
        if name not in _PROJECTIONS:
            raise ValueError(f"unknown_projection:{name}")
        events = list(self.list_since(sequence=0, limit=10000))
        # Out-of-order tolerant: sort by observed_at then sequence.
        events.sort(key=lambda e: (float(e.get("observed_at") or 0), int(e.get("sequence") or 0)))
        snapshot = _project(name, events)
        last_seq = max((int(e.get("sequence") or 0) for e in events), default=0)
        now = time.time()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """
                INSERT INTO infra_projections(name, rebuilt_at, last_sequence, snapshot)
                VALUES(?,?,?,?)
                ON CONFLICT(name) DO UPDATE SET
                    rebuilt_at=excluded.rebuilt_at,
                    last_sequence=excluded.last_sequence,
                    snapshot=excluded.snapshot
                """,
                (name, now, last_seq, json.dumps(snapshot, sort_keys=True, default=str)),
            )
            db.execute("COMMIT")
        return {
            "name": name,
            "rebuilt_at": now,
            "last_sequence": last_seq,
            "count": len(snapshot.get("items") or []),
            "snapshot": snapshot,
        }

    def projection_snapshot(self, name: str) -> dict[str, Any]:
        if name not in _PROJECTIONS:
            raise ValueError(f"unknown_projection:{name}")
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT rebuilt_at, last_sequence, snapshot FROM infra_projections WHERE name=?",
                (name,),
            ).fetchone()
        if not row:
            return self.rebuild_projection(name)
        return {
            "name": name,
            "rebuilt_at": row[0],
            "last_sequence": row[1],
            "snapshot": json.loads(row[2]),
        }


def _project(name: str, events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    for event in events:
        etype = str(event.get("type") or "")
        if name == "infrastructure" and etype.startswith("discovery."):
            items.append(dict(event))
        elif name == "incident" and etype.startswith("incident."):
            items.append(dict(event))
        elif name == "policy" and (
            etype.startswith("policy.") or event.get("source") == "policy_enforcement"
        ):
            items.append(dict(event))
        elif name == "execution" and (
            etype.startswith("recovery.") or etype.startswith("execution.")
        ):
            items.append(dict(event))
    return {
        "projection": name,
        "items": items,
        "authority": "none",
        "schema_version": EVENT_SCHEMA_VERSION,
    }
