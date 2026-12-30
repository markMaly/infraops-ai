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
from resolver.domain.contracts.disaster_recovery import DR_EVENT_TYPES
from resolver.domain.contracts.projection_effects import (
    authorized_effect_for_projection,
    execution_project_effect,
    policy_observe_effect,
    validate_effect_overlay,
)

_PROJECTIONS = ("infrastructure", "incident", "policy", "execution")
_LIST_SINCE_MAX = 1000


def _event_identity_matches(
    existing: Mapping[str, Any],
    candidate: Mapping[str, Any],
    *,
    idempotency_retry: bool = False,
) -> bool:
    ignored = {"sequence"}
    if idempotency_retry:
        ignored.update({"event_id", "observed_at"})
    return (
        {key: value for key, value in existing.items() if key not in ignored}
        == {key: value for key, value in candidate.items() if key not in ignored}
    )


class SqliteEventStore:
    def __init__(self, database: str | Path):
        self.path = Path(database)
        self.ensure_schema()

    def ensure_schema(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS infra_events (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id TEXT NOT NULL UNIQUE,
                        idempotency_key TEXT UNIQUE,
                        type TEXT NOT NULL,
                        source TEXT NOT NULL,
                        subject TEXT NOT NULL,
                        observed_at REAL,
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
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS infra_projection_items (
                        name TEXT NOT NULL,
                        event_id TEXT NOT NULL,
                        sequence INTEGER NOT NULL DEFAULT 0,
                        body TEXT NOT NULL,
                        PRIMARY KEY (name, event_id)
                    )
                    """
                )
                db.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_infra_projection_items_seq
                        ON infra_projection_items(name, sequence)
                    """
                )
                cols = {
                    row[1]
                    for row in db.execute(
                        "PRAGMA table_info(infra_projections)"
                    ).fetchall()
                }
                if "projection_version" not in cols:
                    db.execute(
                        "ALTER TABLE infra_projections "
                        "ADD COLUMN projection_version INTEGER NOT NULL DEFAULT 0"
                    )
                event_cols = {
                    row[1]: row[3]
                    for row in db.execute("PRAGMA table_info(infra_events)").fetchall()
                }
                # Allow missing observation time to persist as NULL (never fabricate now).
                if event_cols.get("observed_at") == 1:
                    db.execute("DROP TABLE IF EXISTS infra_events_observed_nullable")
                    db.execute(
                        """
                        CREATE TABLE infra_events_observed_nullable (
                            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                            event_id TEXT NOT NULL UNIQUE,
                            idempotency_key TEXT UNIQUE,
                            type TEXT NOT NULL,
                            source TEXT NOT NULL,
                            subject TEXT NOT NULL,
                            observed_at REAL,
                            causation_id TEXT,
                            correlation_id TEXT,
                            schema_version TEXT NOT NULL,
                            body TEXT NOT NULL
                        )
                        """
                    )
                    db.execute(
                        """
                        INSERT INTO infra_events_observed_nullable(
                            sequence, event_id, idempotency_key, type, source, subject,
                            observed_at, causation_id, correlation_id, schema_version, body
                        )
                        SELECT sequence, event_id, idempotency_key, type, source, subject,
                               observed_at, causation_id, correlation_id, schema_version, body
                        FROM infra_events
                        """
                    )
                    db.execute("DROP TABLE infra_events")
                    db.execute(
                        "ALTER TABLE infra_events_observed_nullable RENAME TO infra_events"
                    )
                db.execute("COMMIT")
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    @staticmethod
    def normalize_event(event: Mapping[str, Any]) -> dict[str, Any]:
        """Normalize the canonical event fields and clamp authority."""
        row = dict(event)
        clamp_event_authority(row)
        event_id = str(row.get("event_id") or "").strip()
        if not event_id:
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
                schema_version=str(row.get("schema_version") or EVENT_SCHEMA_VERSION),
            )
            row = dict(built)
        else:
            row["event_id"] = event_id
            row["type"] = str(row.get("type") or "unknown").strip() or "unknown"
            row["source"] = str(row.get("source") or "unknown").strip() or "unknown"
            row["subject"] = str(row.get("subject") or "unknown").strip() or "unknown"
            row["observed_at"] = (
                None if row.get("observed_at") is None else float(row["observed_at"])
            )
            row["evidence_class"] = row.get("evidence_class") or "unknown"
            row["authority"] = row.get("authority") or "none"
            row["schema_version"] = str(row.get("schema_version") or EVENT_SCHEMA_VERSION)
        return row

    def append_on_connection(self, db: sqlite3.Connection, event: Mapping[str, Any]) -> dict[str, Any]:
        """Append within BEGIN IMMEDIATE without committing the caller's transaction.

        event_id identifies one immutable event. Reusing an idempotency_key means
        retrying that logical event: event_id and observed_at from the first write
        win, while changed semantic content is rejected. A distinct observation
        requires a distinct key (and normally a distinct event_id).
        """
        row = self.normalize_event(event)
        existing_id = db.execute(
            "SELECT sequence, event_id, body FROM infra_events WHERE event_id=?",
            (str(row["event_id"]),),
        ).fetchone()
        idem = row.get("idempotency_key")
        existing_key = (
            db.execute(
                "SELECT sequence, event_id, body FROM infra_events WHERE idempotency_key=?",
                (str(idem),),
            ).fetchone()
            if idem
            else None
        )
        if existing_key is not None:
            body = json.loads(existing_key[2]) if existing_key[2] else {}
            if not isinstance(body, dict):
                raise RuntimeError("event_store_idempotency_record_invalid")
            clamp_event_authority(body)
            if not _event_identity_matches(body, row, idempotency_retry=True):
                raise ValueError("event_idempotency_key_conflict")
            if existing_id is not None:
                id_body = json.loads(existing_id[2]) if existing_id[2] else {}
                if (
                    existing_id[0] != existing_key[0]
                    or not isinstance(id_body, dict)
                    or not _event_identity_matches(id_body, row)
                ):
                    raise ValueError("event_id_identity_conflict")
            return {
                "status": "duplicate",
                "sequence": existing_key[0],
                "event_id": existing_key[1],
                "appended": False,
                "row": body,
            }
        if existing_id is not None:
            body = json.loads(existing_id[2]) if existing_id[2] else {}
            if not isinstance(body, dict):
                raise RuntimeError("event_store_identity_record_invalid")
            clamp_event_authority(body)
            if not _event_identity_matches(body, row):
                raise ValueError("event_id_identity_conflict")
            return {
                "status": "duplicate",
                "sequence": existing_id[0],
                "event_id": existing_id[1],
                "appended": False,
                "row": body,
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
                (
                    None
                    if row.get("observed_at") is None
                    else float(row.get("observed_at"))
                ),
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
        """Append transactionally; preserve canonical identity on retries."""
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
        """EDA-015: atomic rebuild into ``infra_projection_items`` (≡ incremental path).

        Clears and rewrites durable items under one IMMEDIATE transaction so
        rebuild and ``apply_projection_event`` share the same storage model.
        Legacy JSON-only snapshots are migrated by this path.
        """
        if name not in _PROJECTIONS:
            raise ValueError(f"unknown_projection:{name}")
        # Capture a consistent high-water mark under IMMEDIATE so concurrent
        # appends after this point are excluded from this rebuild snapshot.
        high_water = self.high_water_mark()
        events = list(self.iter_since(sequence=0, batch_size=500, up_to=high_water))
        # Out-of-order tolerant: sort by observed_at then sequence.
        events.sort(key=lambda e: (float(e.get("observed_at") or 0), int(e.get("sequence") or 0)))
        items = _project(name, events).get("items") or []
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
                    snap = self.projection_snapshot(name)
                    snap["cas_skipped"] = True
                    snap["count"] = int(
                        (snap.get("snapshot") or {}).get("item_count")
                        or len((snap.get("snapshot") or {}).get("items") or [])
                    )
                    return snap
                next_version = int(existing[1]) + 1 if existing is not None else 1
                # Atomic replace of durable items (rebuild ≡ incremental storage).
                db.execute("DELETE FROM infra_projection_items WHERE name=?", (name,))
                for item in items:
                    event_id = str(item.get("event_id") or "")
                    seq = int(item.get("sequence") or 0)
                    if not event_id:
                        continue
                    db.execute(
                        """
                        INSERT INTO infra_projection_items(name, event_id, sequence, body)
                        VALUES(?,?,?,?)
                        """,
                        (
                            name,
                            event_id,
                            seq,
                            json.dumps(item, sort_keys=True, default=str),
                        ),
                    )
                count = len(items)
                summary = {
                    "projection": name,
                    "authority": "none",
                    "schema_version": EVENT_SCHEMA_VERSION,
                    "item_count": count,
                    "storage": "infra_projection_items",
                    "rebuilt": True,
                }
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
                        json.dumps(summary, sort_keys=True, default=str),
                    ),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        snapshot = {
            "projection": name,
            "items": items,
            "authority": "none",
            "schema_version": EVENT_SCHEMA_VERSION,
            "item_count": len(items),
            "storage": "infra_projection_items",
            "rebuilt": True,
        }
        return {
            "name": name,
            "rebuilt_at": now,
            "last_sequence": last_seq,
            "count": len(items),
            "snapshot": snapshot,
            "projection_version": next_version,
            "cas_skipped": False,
            "high_water_mark": high_water,
            "storage": "infra_projection_items",
        }

    def projection_snapshot(self, name: str, *, item_limit: int = 1000) -> dict[str, Any]:
        if name not in _PROJECTIONS:
            raise ValueError(f"unknown_projection:{name}")
        lim = max(0, min(int(item_limit), 10000))
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT rebuilt_at, last_sequence, snapshot, projection_version "
                "FROM infra_projections WHERE name=?",
                (name,),
            ).fetchone()
            item_rows = db.execute(
                """
                SELECT body FROM infra_projection_items
                WHERE name=? ORDER BY sequence ASC, event_id ASC LIMIT ?
                """,
                (name, lim),
            ).fetchall()
            total = db.execute(
                "SELECT COUNT(*) FROM infra_projection_items WHERE name=?",
                (name,),
            ).fetchone()
        if not row and not item_rows:
            return self.rebuild_projection(name)
        items = [json.loads(r[0]) for r in item_rows]
        meta = json.loads(row[2]) if row else {"projection": name}
        # Prefer durable item table when present (PERF-001 scalable path).
        if items or (isinstance(meta, dict) and meta.get("storage") == "infra_projection_items"):
            snapshot = {
                "projection": name,
                "items": items,
                "authority": "none",
                "schema_version": EVENT_SCHEMA_VERSION,
                "item_count": int(total[0] if total else len(items)),
                "items_truncated": lim < int(total[0] if total else 0),
            }
        else:
            snapshot = meta if isinstance(meta, dict) else {"projection": name, "items": []}
        return {
            "name": name,
            "rebuilt_at": row[0] if row else time.time(),
            "last_sequence": row[1] if row else 0,
            "snapshot": snapshot,
            "projection_version": row[3] if row else 0,
        }

    def apply_projection_event_on_connection(
        self,
        db: sqlite3.Connection,
        name: str,
        event: Mapping[str, Any],
        *,
        effect_overlay: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Apply projection writes on an open transaction (EDA-010 fenced UoW).

        Does **not** BEGIN/COMMIT — caller owns the transaction so ownership
        checks + business writes + receipt share one SQLite txn.
        """
        if name not in _PROJECTIONS:
            raise ValueError(f"unknown_projection:{name}")
        row = self.normalize_event(event)
        event_id = str(row.get("event_id") or "")
        seq = int(row.get("sequence") or 0)
        now = time.time()
        item = dict(row)
        # EDA-032: only authorized, deterministically derived overlays may persist.
        try:
            authorized_overlay = validate_effect_overlay(name, row, effect_overlay)
        except ValueError as exc:
            raise ValueError(f"effect_outcome_rejected:{exc}") from exc
        if authorized_overlay is not None:
            item["effect"] = dict(authorized_overlay)
        matches = self._event_matches_projection(name, item)
        # Overlay may force-store only for projections that authorize overlays
        # (policy/execution rebuild ≡ incremental); never for infrastructure/incident.
        if matches:
            should_store = True
        elif authorized_overlay is not None and name in {"policy", "execution"}:
            should_store = True
        else:
            should_store = False
        existing = db.execute(
            "SELECT last_sequence, projection_version FROM infra_projections WHERE name=?",
            (name,),
        ).fetchone()
        dup = db.execute(
            "SELECT 1 FROM infra_projection_items WHERE name=? AND event_id=?",
            (name, event_id),
        ).fetchone()
        if dup is not None:
            # Raw kind only — UoW port binds ledger evidence (EDA-028).
            return {
                "ok": True,
                "persisted": True,
                "duplicate": True,
                "outcome_kind": "idempotent_duplicate",
                "name": name,
                "last_sequence": int(existing[0]) if existing else seq,
                "projection_version": int(existing[1]) if existing else 0,
                "event_id": event_id,
            }
        if should_store:
            db.execute(
                """
                INSERT INTO infra_projection_items(name, event_id, sequence, body)
                VALUES(?,?,?,?)
                """,
                (
                    name,
                    event_id,
                    seq,
                    json.dumps(item, sort_keys=True, default=str),
                ),
            )
        # PERF-002: transactional incremental counter — no full-table recount per event.
        prev_count = 0
        if existing is not None:
            snap_row = db.execute(
                "SELECT snapshot FROM infra_projections WHERE name=?",
                (name,),
            ).fetchone()
            if snap_row and snap_row[0]:
                try:
                    prev_count = int(
                        (json.loads(snap_row[0]) or {}).get("item_count") or 0
                    )
                except (TypeError, ValueError, json.JSONDecodeError):
                    prev_count = 0
        count = prev_count + (1 if should_store else 0)
        last_seq = max(int(existing[0]) if existing else 0, seq)
        version = int(existing[1]) + 1 if existing is not None else 1
        summary = {
            "projection": name,
            "authority": "none",
            "schema_version": EVENT_SCHEMA_VERSION,
            "item_count": count,
            "storage": "infra_projection_items",
        }
        if existing is None:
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
                    json.dumps(summary, sort_keys=True, default=str),
                ),
            )
        else:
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
                    json.dumps(summary, sort_keys=True, default=str),
                    name,
                ),
            )
        if should_store:
            return {
                "ok": True,
                "persisted": True,
                "duplicate": False,
                "outcome_kind": "verified_write",
                "name": name,
                "last_sequence": last_seq,
                "projection_version": version,
                "event_id": event_id,
                "count": count,
            }
        # Filter miss — not an authorized UoW no-op; port must not finalize on this alone.
        return {
            "ok": True,
            "persisted": False,
            "duplicate": False,
            "outcome_kind": "filter_miss",
            "name": name,
            "last_sequence": last_seq,
            "projection_version": version,
            "event_id": event_id,
            "count": count,
            "reason": "projection_filter_miss",
        }

    def apply_projection_event(
        self,
        name: str,
        event: Mapping[str, Any],
        *,
        effect_overlay: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Incrementally persist one event into a named projection (EDA-007 / PERF-001).

        Authorized maintenance/rebuild/incremental contract outside a live delivery
        fence (EDA-025). Live consumer protected effects must use fenced UoW.
        """
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                result = self.apply_projection_event_on_connection(
                    db, name, event, effect_overlay=effect_overlay
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return result

    @staticmethod
    def _event_matches_projection(name: str, event: Mapping[str, Any]) -> bool:
        etype = str(event.get("type") or "")
        if name == "infrastructure":
            return etype.startswith("discovery.") or etype in DR_EVENT_TYPES
        if name == "incident":
            return etype.startswith("incident.")
        if name == "policy":
            return etype.startswith("policy.") or event.get("source") == "policy_enforcement"
        if name == "execution":
            return etype.startswith("recovery.") or etype.startswith("execution.")
        return False


def _project(name: str, events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Build projection items. Policy/execution include effect overlays (EDA-018)."""
    items: list[dict[str, Any]] = []
    for event in events:
        etype = str(event.get("type") or "")
        if name == "infrastructure" and (
            etype.startswith("discovery.") or etype in DR_EVENT_TYPES
        ):
            items.append(dict(event))
        elif name == "incident" and etype.startswith("incident."):
            items.append(dict(event))
        elif name == "policy":
            # ≡ incremental policy.observe consumer (stores every event + overlay).
            item = dict(event)
            item["effect"] = policy_observe_effect(event)
            items.append(item)
        elif name == "execution":
            # ≡ incremental execution.project consumer (all events + overlay).
            item = dict(event)
            item["effect"] = execution_project_effect(event)
            items.append(item)
    return {
        "projection": name,
        "items": items,
        "authority": "none",
        "schema_version": EVENT_SCHEMA_VERSION,
    }
