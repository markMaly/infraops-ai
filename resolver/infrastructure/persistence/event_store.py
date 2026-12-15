"""SQLite durable InfrastructureEvent store — P2-C / P2-G.

Transactional append with idempotency. Projections rebuilt from the full log
via paged ``iter_since`` (no silent clamp loss). Concurrent-safe rebuild uses
BEGIN IMMEDIATE high-water mark + last_sequence CAS.
Authority never upgraded by persistence.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

from resolver.domain.contracts.events import (
    EVENT_SCHEMA_VERSION,
    InfrastructureEvent,
    clamp_event_authority,
    infrastructure_event,
)

_PROJECTIONS = ("infrastructure", "incident", "policy", "execution")
_LIST_SINCE_MAX = 1000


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
                    projection_version INTEGER NOT NULL DEFAULT 0,
                    snapshot TEXT NOT NULL
                )
                """
            )
            cols = {
                row[1]
                for row in db.execute("PRAGMA table_info(infra_projections)").fetchall()
            }
            if "projection_version" not in cols:
                db.execute(
                    "ALTER TABLE infra_projections "
                    "ADD COLUMN projection_version INTEGER NOT NULL DEFAULT 0"
                )
            db.commit()

    @staticmethod
    def normalize_event(event: Mapping[str, Any]) -> dict[str, Any]:
        """Normalize + clamp authority; assign event_id when missing."""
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
        return row

    def append_on_connection(self, db: sqlite3.Connection, event: Mapping[str, Any]) -> dict[str, Any]:
        """Append on an open connection already inside BEGIN IMMEDIATE.

        Used by the event bus for atomic append+outbox. Does not COMMIT/ROLLBACK.
        """
        row = self.normalize_event(event)
        idem = row.get("idempotency_key")
        if idem:
            existing = db.execute(
                "SELECT sequence, event_id, body FROM infra_events WHERE idempotency_key=?",
                (str(idem),),
            ).fetchone()
            if existing is not None:
                body = json.loads(existing[2]) if existing[2] else {}
                clamp_event_authority(body)
                return {
                    "status": "duplicate",
                    "sequence": existing[0],
                    "event_id": existing[1],
                    "appended": False,
                    "row": body if isinstance(body, dict) else {"event_id": existing[1], "sequence": existing[0]},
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
        return {
            "status": "appended",
            "sequence": seq,
            "event_id": row["event_id"],
            "appended": True,
            "row": row,
        }

    def append(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Append event transactionally. Idempotent on idempotency_key."""
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                result = self.append_on_connection(db, event)
                db.execute("COMMIT")
                return {
                    "status": result["status"],
                    "sequence": result["sequence"],
                    "event_id": result["event_id"],
                    "appended": result["appended"],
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
        limit = max(1, min(int(limit), _LIST_SINCE_MAX))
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

    def iter_since(
        self,
        *,
        sequence: int = 0,
        batch_size: int = 500,
        up_to: int | None = None,
    ) -> Iterator[InfrastructureEvent]:
        """Page through the log until exhausted — no silent drop past list_since clamp."""
        cursor = int(sequence)
        page = max(1, min(int(batch_size), _LIST_SINCE_MAX))
        while True:
            batch = list(self.list_since(sequence=cursor, limit=page))
            if not batch:
                break
            emitted = 0
            for event in batch:
                seq = int(event.get("sequence") or 0)
                if up_to is not None and seq > int(up_to):
                    return
                yield event
                cursor = seq
                emitted += 1
            if emitted == 0:
                break
            if len(batch) < page:
                break

    def high_water_mark(self) -> int:
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT COALESCE(MAX(sequence), 0) FROM infra_events"
                ).fetchone()
                hwm = int(row[0] if row else 0)
                db.execute("COMMIT")
                return hwm
            except Exception:
                db.execute("ROLLBACK")
                raise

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
        # Capture a consistent high-water mark under IMMEDIATE so concurrent
        # appends after this point are excluded from this rebuild snapshot.
        high_water = self.high_water_mark()
        events = list(self.iter_since(sequence=0, batch_size=500, up_to=high_water))
        # Out-of-order tolerant: sort by observed_at then sequence.
        events.sort(key=lambda e: (float(e.get("observed_at") or 0), int(e.get("sequence") or 0)))
        snapshot = _project(name, events)
        last_seq = max((int(e.get("sequence") or 0) for e in events), default=0)
        # Defensive: never claim past the locked high-water mark.
        last_seq = min(last_seq, high_water)
        now = time.time()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                existing = db.execute(
                    "SELECT last_sequence, projection_version FROM infra_projections WHERE name=?",
                    (name,),
                ).fetchone()
                if existing is not None and int(existing[0]) > last_seq:
                    # Newer rebuild already committed — do not tear with a stale snapshot.
                    db.execute("ROLLBACK")
                    snap_row = db.execute(
                        "SELECT rebuilt_at, last_sequence, snapshot, projection_version "
                        "FROM infra_projections WHERE name=?",
                        (name,),
                    ).fetchone()
                    return {
                        "name": name,
                        "rebuilt_at": snap_row[0],
                        "last_sequence": snap_row[1],
                        "count": len(json.loads(snap_row[2]).get("items") or []),
                        "snapshot": json.loads(snap_row[2]),
                        "projection_version": snap_row[3],
                        "cas_skipped": True,
                    }
                next_version = int(existing[1]) + 1 if existing is not None else 1
                db.execute(
                    """
                    INSERT INTO infra_projections(
                        name, rebuilt_at, last_sequence, projection_version, snapshot
                    )
                    VALUES(?,?,?,?,?)
                    ON CONFLICT(name) DO UPDATE SET
                        rebuilt_at=excluded.rebuilt_at,
                        last_sequence=excluded.last_sequence,
                        projection_version=excluded.projection_version,
                        snapshot=excluded.snapshot
                    WHERE infra_projections.last_sequence <= excluded.last_sequence
                    """,
                    (
                        name,
                        now,
                        last_seq,
                        next_version,
                        json.dumps(snapshot, sort_keys=True, default=str),
                    ),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {
            "name": name,
            "rebuilt_at": now,
            "last_sequence": last_seq,
            "count": len(snapshot.get("items") or []),
            "snapshot": snapshot,
            "projection_version": next_version,
            "cas_skipped": False,
            "high_water_mark": high_water,
        }

    def projection_snapshot(self, name: str) -> dict[str, Any]:
        if name not in _PROJECTIONS:
            raise ValueError(f"unknown_projection:{name}")
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT rebuilt_at, last_sequence, snapshot, projection_version "
                "FROM infra_projections WHERE name=?",
                (name,),
            ).fetchone()
        if not row:
            return self.rebuild_projection(name)
        return {
            "name": name,
            "rebuilt_at": row[0],
            "last_sequence": row[1],
            "snapshot": json.loads(row[2]),
            "projection_version": row[3],
        }

    def apply_projection_event(
        self,
        name: str,
        event: Mapping[str, Any],
        *,
        effect_overlay: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Incrementally persist one event into a named projection (EDA-007).

        Durable write required — never a no-op ack. Idempotent on event_id within
        the projection snapshot items list.
        """
        if name not in _PROJECTIONS:
            raise ValueError(f"unknown_projection:{name}")
        row = self.normalize_event(event)
        event_id = str(row.get("event_id") or "")
        seq = int(row.get("sequence") or 0)
        now = time.time()
        item = dict(row)
        if effect_overlay:
            item["effect"] = dict(effect_overlay)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                existing = db.execute(
                    "SELECT last_sequence, projection_version, snapshot FROM infra_projections WHERE name=?",
                    (name,),
                ).fetchone()
                if existing is None:
                    snapshot = _project(name, [item] if self._event_matches_projection(name, item) else [])
                    # Always record the effect item for policy overlays even when type filter misses.
                    if effect_overlay is not None:
                        items = list(snapshot.get("items") or [])
                        if not any(str(i.get("event_id")) == event_id for i in items):
                            items.append(item)
                        snapshot = {
                            "projection": name,
                            "items": items,
                            "authority": "none",
                            "schema_version": EVENT_SCHEMA_VERSION,
                        }
                    version = 1
                    last_seq = seq
                    db.execute(
                        """
                        INSERT INTO infra_projections(
                            name, rebuilt_at, last_sequence, projection_version, snapshot
                        ) VALUES(?,?,?,?,?)
                        """,
                        (
                            name,
                            now,
                            last_seq,
                            version,
                            json.dumps(snapshot, sort_keys=True, default=str),
                        ),
                    )
                else:
                    last_seq = int(existing[0])
                    version = int(existing[1]) + 1
                    snapshot = json.loads(existing[2] or "{}")
                    items = list(snapshot.get("items") or [])
                    if any(str(i.get("event_id")) == event_id for i in items):
                        db.execute("COMMIT")
                        return {
                            "ok": True,
                            "persisted": True,
                            "duplicate": True,
                            "name": name,
                            "last_sequence": last_seq,
                            "projection_version": int(existing[1]),
                            "event_id": event_id,
                        }
                    if self._event_matches_projection(name, item) or effect_overlay is not None:
                        items.append(item)
                    snapshot = {
                        "projection": name,
                        "items": items,
                        "authority": "none",
                        "schema_version": EVENT_SCHEMA_VERSION,
                    }
                    last_seq = max(last_seq, seq)
                    db.execute(
                        """
                        UPDATE infra_projections
                        SET rebuilt_at=?, last_sequence=?, projection_version=?, snapshot=?
                        WHERE name=?
                        """,
                        (
                            now,
                            last_seq,
                            version,
                            json.dumps(snapshot, sort_keys=True, default=str),
                            name,
                        ),
                    )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {
            "ok": True,
            "persisted": True,
            "duplicate": False,
            "name": name,
            "last_sequence": last_seq,
            "projection_version": version,
            "event_id": event_id,
            "count": len(snapshot.get("items") or []),
        }

    @staticmethod
    def _event_matches_projection(name: str, event: Mapping[str, Any]) -> bool:
        etype = str(event.get("type") or "")
        if name == "infrastructure":
            return etype.startswith("discovery.")
        if name == "incident":
            return etype.startswith("incident.")
        if name == "policy":
            return etype.startswith("policy.") or event.get("source") == "policy_enforcement"
        if name == "execution":
            return etype.startswith("recovery.") or etype.startswith("execution.")
        return False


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
