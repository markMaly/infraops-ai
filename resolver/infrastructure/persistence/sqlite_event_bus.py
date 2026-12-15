"""P2-G in-process SQLite event bus — NUC-compatible, no Kafka/Rabbit/Redis.

Transactional outbox, at-least-once drain, idempotent consumer receipts,
checkpoints, retry/backoff, DLQ, bounded concurrency, per-aggregate ordering,
crash recovery, graceful shutdown, retention.

Replay never invokes physical write adapters. Mutating consumers must pass
``evaluate_and_enforce`` with ``physical_writes_requested=False``.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from resolver.domain.contracts.events import (
    EVENT_SCHEMA_VERSION,
    InfrastructureEvent,
    clamp_event_authority,
    infrastructure_event,
)
from resolver.domain.policies.enforcement import evaluate_and_enforce
from resolver.infrastructure.persistence.event_store import SqliteEventStore

ConsumerHandler = Callable[[InfrastructureEvent], Mapping[str, Any] | None]


@dataclass
class _Consumer:
    consumer_id: str
    group: str
    handler: ConsumerHandler
    event_types: frozenset[str] | None
    idempotency_key: str
    mutates: bool = False
    available: bool = True


@dataclass
class _Metrics:
    published: int = 0
    delivered: int = 0
    duplicates_skipped: int = 0
    retries: int = 0
    dlq: int = 0
    policy_denied: int = 0
    replayed: int = 0
    retained: int = 0
    drain_batches: int = 0
    shutdown_stops: int = 0
    trace: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "published": self.published,
            "delivered": self.delivered,
            "duplicates_skipped": self.duplicates_skipped,
            "retries": self.retries,
            "dlq": self.dlq,
            "policy_denied": self.policy_denied,
            "replayed": self.replayed,
            "retained": self.retained,
            "drain_batches": self.drain_batches,
            "shutdown_stops": self.shutdown_stops,
            "trace": list(self.trace[-100:]),
            "physical_writes": False,
            "execution_authorization": False,
        }


class SqliteEventBus:
    """Durable in-process bus backed by SQLite outbox + receipts + DLQ."""

    def __init__(
        self,
        database: str | Path,
        *,
        event_store: SqliteEventStore | None = None,
        max_in_flight: int = 8,
        max_attempts: int = 5,
        base_backoff_seconds: float = 0.01,
        persist_on_publish: bool = True,
    ):
        self.path = Path(database)
        self.store = event_store or SqliteEventStore(self.path)
        self.bus_path = self.path if self.store.path == self.path else Path(str(self.path) + ".bus.db")
        self.max_in_flight = max(1, int(max_in_flight))
        self.max_attempts = max(1, int(max_attempts))
        self.base_backoff_seconds = float(base_backoff_seconds)
        self.persist_on_publish = bool(persist_on_publish)
        self._consumers: dict[str, _Consumer] = {}
        self._reg_keys: set[str] = set()
        self._lock = threading.RLock()
        self._semaphore = threading.Semaphore(self.max_in_flight)
        self._shutdown = threading.Event()
        self._metrics = _Metrics()
        self.ensure_schema()

    def ensure_schema(self) -> None:
        self.bus_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.bus_path)) as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS bus_outbox (
                    outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    sequence INTEGER,
                    aggregate_id TEXT NOT NULL,
                    body TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    available_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'pending',
                    last_error TEXT,
                    schema_version TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_bus_outbox_drain
                    ON bus_outbox(status, available_at, aggregate_id, sequence, outbox_id);
                CREATE TABLE IF NOT EXISTS bus_receipts (
                    consumer_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    delivered_at REAL NOT NULL,
                    PRIMARY KEY (consumer_id, event_id)
                );
                CREATE TABLE IF NOT EXISTS bus_checkpoints (
                    consumer_id TEXT NOT NULL,
                    group_name TEXT NOT NULL,
                    last_sequence INTEGER NOT NULL DEFAULT 0,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (consumer_id, group_name)
                );
                CREATE TABLE IF NOT EXISTS bus_dlq (
                    dlq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    outbox_id INTEGER,
                    consumer_id TEXT,
                    event_id TEXT,
                    body TEXT NOT NULL,
                    error TEXT,
                    attempts INTEGER NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS bus_consumers (
                    consumer_id TEXT PRIMARY KEY,
                    group_name TEXT NOT NULL,
                    idempotency_key TEXT UNIQUE,
                    event_types TEXT,
                    mutates INTEGER NOT NULL DEFAULT 0,
                    registered_at REAL NOT NULL
                );
                """
            )
            db.commit()

    def _trace(self, kind: str, **fields: Any) -> None:
        self._metrics.trace.append({"kind": kind, "ts": time.time(), **fields})

    def publish(self, event: Mapping[str, Any]) -> dict[str, Any]:
        if self._shutdown.is_set():
            return {"ok": False, "status": "shutting_down", "published": False}
        row = dict(event)
        clamp_event_authority(row)
        if not row.get("event_id"):
            built = infrastructure_event(
                type=str(row.get("type") or "unknown"),
                source=str(row.get("source") or "event_bus"),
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

        appended: dict[str, Any] | None = None
        if self.persist_on_publish:
            appended = self.store.append(row)
            if appended.get("appended"):
                loaded = self.store.get(str(appended["event_id"]))
                if loaded:
                    row = dict(loaded)
            else:
                existing = self.store.get(str(appended.get("event_id") or row.get("event_id")))
                if existing:
                    row = dict(existing)

        sequence = int(row.get("sequence") or (appended or {}).get("sequence") or 0)
        aggregate_id = str(row.get("subject") or row.get("aggregate_id") or "unknown")
        now = time.time()
        with closing(sqlite3.connect(self.bus_path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                dup = db.execute(
                    "SELECT outbox_id FROM bus_outbox WHERE event_id=? AND status IN ('pending','processing','retry')",
                    (str(row["event_id"]),),
                ).fetchone()
                if dup:
                    db.execute("COMMIT")
                    return {
                        "ok": True,
                        "status": "duplicate_outbox",
                        "published": False,
                        "outbox_id": dup[0],
                        "event_id": row["event_id"],
                        "sequence": sequence,
                        "appended": bool((appended or {}).get("appended")),
                    }
                cur = db.execute(
                    """
                    INSERT INTO bus_outbox(
                        event_id, sequence, aggregate_id, body, created_at,
                        available_at, attempts, status, schema_version
                    ) VALUES (?,?,?,?,?,?,0,'pending',?)
                    """,
                    (
                        str(row["event_id"]),
                        sequence,
                        aggregate_id,
                        json.dumps(row, sort_keys=True, default=str),
                        now,
                        now,
                        str(row.get("schema_version") or EVENT_SCHEMA_VERSION),
                    ),
                )
                outbox_id = int(cur.lastrowid)
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        with self._lock:
            self._metrics.published += 1
            self._trace("publish", event_id=row["event_id"], outbox_id=outbox_id, sequence=sequence)
        return {
            "ok": True,
            "status": "published",
            "published": True,
            "outbox_id": outbox_id,
            "event_id": row["event_id"],
            "sequence": sequence,
            "appended": bool((appended or {}).get("appended", True)),
            "authority": row.get("authority") or "none",
            "physical_writes": False,
        }

    def subscribe(
        self,
        *,
        consumer_id: str,
        handler: ConsumerHandler,
        event_types: Sequence[str] | None = None,
        group: str | None = None,
        idempotency_key: str | None = None,
        mutates: bool = False,
    ) -> dict[str, Any]:
        return self.register_consumer(
            consumer_id=consumer_id,
            handler=handler,
            event_types=event_types,
            group=group,
            idempotency_key=idempotency_key,
            mutates=mutates,
        )

    def register_consumer(
        self,
        *,
        consumer_id: str,
        handler: ConsumerHandler,
        event_types: Sequence[str] | None = None,
        group: str | None = None,
        idempotency_key: str | None = None,
        mutates: bool = False,
    ) -> dict[str, Any]:
        cid = str(consumer_id)
        grp = str(group or "default")
        key = str(idempotency_key or f"consumer:{cid}:{grp}")
        types = frozenset(str(t) for t in event_types) if event_types else None
        with self._lock:
            if key in self._reg_keys and cid in self._consumers:
                return {
                    "ok": True,
                    "status": "duplicate_registration",
                    "consumer_id": cid,
                    "group": grp,
                }
            self._consumers[cid] = _Consumer(
                consumer_id=cid,
                group=grp,
                handler=handler,
                event_types=types,
                idempotency_key=key,
                mutates=bool(mutates),
                available=True,
            )
            self._reg_keys.add(key)
        now = time.time()
        with closing(sqlite3.connect(self.bus_path)) as db:
            db.execute(
                """
                INSERT INTO bus_consumers(consumer_id, group_name, idempotency_key, event_types, mutates, registered_at)
                VALUES(?,?,?,?,?,?)
                ON CONFLICT(consumer_id) DO UPDATE SET
                    group_name=excluded.group_name,
                    event_types=excluded.event_types,
                    mutates=excluded.mutates
                """,
                (
                    cid,
                    grp,
                    key,
                    json.dumps(sorted(types) if types else []),
                    1 if mutates else 0,
                    now,
                ),
            )
            db.execute(
                """
                INSERT OR IGNORE INTO bus_checkpoints(consumer_id, group_name, last_sequence, updated_at)
                VALUES(?,?,0,?)
                """,
                (cid, grp, now),
            )
            db.commit()
        self._trace("register_consumer", consumer_id=cid, group=grp, mutates=bool(mutates))
        return {"ok": True, "status": "registered", "consumer_id": cid, "group": grp, "mutates": bool(mutates)}

    def set_consumer_available(self, consumer_id: str, available: bool) -> None:
        with self._lock:
            consumer = self._consumers.get(str(consumer_id))
            if consumer:
                consumer.available = bool(available)

    def request_shutdown(self) -> None:
        self._shutdown.set()
        with self._lock:
            self._metrics.shutdown_stops += 1
            self._trace("shutdown")

    def checkpoint(self, *, consumer_id: str, group: str | None = None) -> dict[str, Any]:
        grp = str(group or "default")
        with closing(sqlite3.connect(self.bus_path)) as db:
            row = db.execute(
                "SELECT last_sequence, updated_at FROM bus_checkpoints WHERE consumer_id=? AND group_name=?",
                (str(consumer_id), grp),
            ).fetchone()
        if not row:
            return {"consumer_id": consumer_id, "group": grp, "last_sequence": 0, "updated_at": None}
        return {
            "consumer_id": consumer_id,
            "group": grp,
            "last_sequence": int(row[0]),
            "updated_at": row[1],
        }

    def set_checkpoint(
        self,
        *,
        consumer_id: str,
        sequence: int,
        group: str | None = None,
    ) -> dict[str, Any]:
        grp = str(group or "default")
        now = time.time()
        with closing(sqlite3.connect(self.bus_path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                existing = db.execute(
                    "SELECT last_sequence FROM bus_checkpoints WHERE consumer_id=? AND group_name=?",
                    (str(consumer_id), grp),
                ).fetchone()
                current = int(existing[0]) if existing else 0
                nxt = max(current, int(sequence))
                db.execute(
                    """
                    INSERT INTO bus_checkpoints(consumer_id, group_name, last_sequence, updated_at)
                    VALUES(?,?,?,?)
                    ON CONFLICT(consumer_id, group_name) DO UPDATE SET
                        last_sequence=CASE
                            WHEN excluded.last_sequence > bus_checkpoints.last_sequence
                            THEN excluded.last_sequence
                            ELSE bus_checkpoints.last_sequence
                        END,
                        updated_at=excluded.updated_at
                    """,
                    (str(consumer_id), grp, nxt, now),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return self.checkpoint(consumer_id=consumer_id, group=grp)

    def dead_letters(self, *, limit: int = 100) -> Sequence[Mapping[str, Any]]:
        lim = max(1, min(int(limit), 1000))
        with closing(sqlite3.connect(self.bus_path)) as db:
            rows = db.execute(
                """
                SELECT dlq_id, outbox_id, consumer_id, event_id, body, error, attempts, created_at
                FROM bus_dlq ORDER BY dlq_id ASC LIMIT ?
                """,
                (lim,),
            ).fetchall()
        out = []
        for row in rows:
            out.append(
                {
                    "dlq_id": row[0],
                    "outbox_id": row[1],
                    "consumer_id": row[2],
                    "event_id": row[3],
                    "body": json.loads(row[4]),
                    "error": row[5],
                    "attempts": row[6],
                    "created_at": row[7],
                }
            )
        return out

    def metrics(self) -> dict[str, Any]:
        with self._lock:
            base = self._metrics.as_dict()
        base["shutdown"] = self._shutdown.is_set()
        base["consumers"] = sorted(self._consumers)
        base["max_in_flight"] = self.max_in_flight
        return base

    def _policy_gate(self, consumer: _Consumer, event: Mapping[str, Any], *, replay: bool) -> dict[str, Any]:
        if not consumer.mutates:
            return {"allow": True, "halt_reason": "ok", "skipped": True}
        payload = event.get("payload") if isinstance(event.get("payload"), Mapping) else {}
        physical_requested = bool(payload.get("physical_writes_requested"))
        # Normalize mode aliases used by tests/sandbox ("full") to Autonomous.
        raw_mode = str(payload.get("operating_mode") or "autonomous").strip()
        mode = "autonomous" if raw_mode.lower() in {"full", "full_auto", ""} else raw_mode
        decision = evaluate_and_enforce(
            {
                "intent": "recover",
                "operating_mode": mode,
                "emergency_stop": False,
                "unified_stop_active": False,
                "freeze_intact": True,
                "physical_writes_requested": False,
                "path_kind": "primary",
                "evidence_age_seconds": float(payload.get("evidence_age_seconds") or 0),
                "budget_remaining": 1,
                "in_maintenance_window": True,
                "device_authorized": True,
                "action_authorized": True,
                "blast_radius_ok": True,
                "enrollment_ok": True,
                "fencing_ok": True,
                "detail": {
                    "consumer_id": consumer.consumer_id,
                    "event_id": event.get("event_id"),
                    "replay": replay,
                    "simulated_only": True,
                },
            }
        )
        if physical_requested:
            return {
                "allow": False,
                "halt_reason": "physical_writes_forbidden",
                "allow_physical": False,
                "requires_admission": True,
                "execution_authorization": False,
                "skipped": False,
                "as_dict": decision.as_dict(),
            }
        return {
            "allow": bool(decision.allow) and not decision.allow_physical,
            "halt_reason": decision.halt_reason,
            "allow_physical": False,
            "requires_admission": bool(decision.requires_admission),
            "execution_authorization": False,
            "skipped": False,
            "as_dict": decision.as_dict(),
        }

    def _already_delivered(self, db: sqlite3.Connection, consumer_id: str, event_id: str) -> bool:
        row = db.execute(
            "SELECT 1 FROM bus_receipts WHERE consumer_id=? AND event_id=?",
            (consumer_id, event_id),
        ).fetchone()
        return row is not None

    def _record_receipt(self, db: sqlite3.Connection, consumer_id: str, event_id: str) -> None:
        db.execute(
            "INSERT OR IGNORE INTO bus_receipts(consumer_id, event_id, delivered_at) VALUES(?,?,?)",
            (consumer_id, event_id, time.time()),
        )

    def _deliver_one(
        self,
        *,
        consumer: _Consumer,
        event: dict[str, Any],
        outbox_id: int | None,
        replay: bool,
    ) -> dict[str, Any]:
        event_id = str(event.get("event_id") or "")
        if consumer.event_types is not None and str(event.get("type") or "") not in consumer.event_types:
            return {"status": "filtered", "consumer_id": consumer.consumer_id}

        if not consumer.available:
            return {"status": "unavailable", "consumer_id": consumer.consumer_id}

        with closing(sqlite3.connect(self.bus_path)) as db:
            if self._already_delivered(db, consumer.consumer_id, event_id):
                with self._lock:
                    self._metrics.duplicates_skipped += 1
                return {"status": "duplicate_receipt", "consumer_id": consumer.consumer_id, "event_id": event_id}

        gate = self._policy_gate(consumer, event, replay=replay)
        if consumer.mutates and not gate.get("allow"):
            with self._lock:
                self._metrics.policy_denied += 1
                self._trace(
                    "policy_denied",
                    consumer_id=consumer.consumer_id,
                    event_id=event_id,
                    halt_reason=gate.get("halt_reason"),
                    replay=replay,
                )
            with closing(sqlite3.connect(self.bus_path)) as db:
                self._record_receipt(db, consumer.consumer_id, event_id)
                db.commit()
            return {
                "status": "policy_denied",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "physical_writes": False,
                "gate": gate,
            }

        if replay or consumer.mutates:
            event = dict(event)
            payload = dict(event.get("payload") or {})
            payload["physical_writes_requested"] = False
            payload["simulated_recovery"] = True
            payload["replay"] = bool(replay)
            event["payload"] = payload

        acquired = self._semaphore.acquire(blocking=False)
        if not acquired:
            return {"status": "backpressure", "consumer_id": consumer.consumer_id}
        try:
            result = consumer.handler(event)  # type: ignore[arg-type]
        except Exception as exc:
            self._semaphore.release()
            return {
                "status": "error",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "error": f"{type(exc).__name__}:{exc}",
            }
        else:
            self._semaphore.release()

        with closing(sqlite3.connect(self.bus_path)) as db:
            self._record_receipt(db, consumer.consumer_id, event_id)
            db.commit()
        seq = int(event.get("sequence") or 0)
        if seq:
            self.set_checkpoint(consumer_id=consumer.consumer_id, sequence=seq, group=consumer.group)
        with self._lock:
            self._metrics.delivered += 1
            self._trace(
                "delivered",
                consumer_id=consumer.consumer_id,
                event_id=event_id,
                outbox_id=outbox_id,
                replay=replay,
            )
        return {
            "status": "delivered",
            "consumer_id": consumer.consumer_id,
            "event_id": event_id,
            "result": dict(result) if isinstance(result, Mapping) else {"ok": True},
            "physical_writes": False,
            "gate": gate,
        }

    def drain_outbox(self, *, max_batch: int = 100) -> dict[str, Any]:
        if self._shutdown.is_set():
            return {"ok": False, "status": "shutting_down", "delivered": 0, "retried": 0, "dlq": 0}

        batch_limit = max(1, min(int(max_batch), 500))
        now = time.time()
        with closing(sqlite3.connect(self.bus_path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                rows = db.execute(
                    """
                    SELECT outbox_id, event_id, sequence, aggregate_id, body, attempts
                    FROM bus_outbox
                    WHERE status IN ('pending', 'retry') AND available_at <= ?
                    ORDER BY aggregate_id ASC, sequence ASC, outbox_id ASC
                    LIMIT ?
                    """,
                    (now, batch_limit),
                ).fetchall()
                claimed: list[tuple] = []
                for row in rows:
                    db.execute(
                        "UPDATE bus_outbox SET status='processing' WHERE outbox_id=? AND status IN ('pending','retry')",
                        (row[0],),
                    )
                    if db.execute("SELECT changes()").fetchone()[0]:
                        claimed.append(row)
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

        delivered = 0
        retried = 0
        dlq = 0
        unavailable = 0
        results: list[dict[str, Any]] = []

        with self._lock:
            consumers = list(self._consumers.values())

        for outbox_id, event_id, sequence, aggregate_id, body, attempts in claimed:
            if self._shutdown.is_set():
                with closing(sqlite3.connect(self.bus_path)) as db:
                    db.execute(
                        "UPDATE bus_outbox SET status='pending', available_at=? WHERE outbox_id=? AND status='processing'",
                        (time.time(), outbox_id),
                    )
                    db.commit()
                break
            event = json.loads(body)
            clamp_event_authority(event)
            if sequence and not event.get("sequence"):
                event["sequence"] = sequence

            any_unavailable = False
            any_error = False
            last_error = None
            for consumer in consumers:
                outcome = self._deliver_one(
                    consumer=consumer,
                    event=event,
                    outbox_id=int(outbox_id),
                    replay=False,
                )
                results.append(outcome)
                status = outcome.get("status")
                if status == "delivered":
                    delivered += 1
                elif status == "unavailable":
                    any_unavailable = True
                    unavailable += 1
                elif status == "error":
                    any_error = True
                    last_error = outcome.get("error")
                elif status == "backpressure":
                    any_error = True
                    last_error = "backpressure"

            with closing(sqlite3.connect(self.bus_path)) as db:
                if any_unavailable:
                    # Leave pending for when consumer returns (immediately retryable).
                    db.execute(
                        "UPDATE bus_outbox SET status='pending', available_at=?, last_error=? WHERE outbox_id=?",
                        (time.time(), "consumer_unavailable", outbox_id),
                    )
                elif any_error:
                    nxt_attempts = int(attempts) + 1
                    if nxt_attempts >= self.max_attempts:
                        db.execute(
                            """
                            INSERT INTO bus_dlq(outbox_id, consumer_id, event_id, body, error, attempts, created_at)
                            VALUES(?,?,?,?,?,?,?)
                            """,
                            (
                                outbox_id,
                                None,
                                event_id,
                                body,
                                str(last_error or "max_attempts"),
                                nxt_attempts,
                                time.time(),
                            ),
                        )
                        db.execute(
                            "UPDATE bus_outbox SET status='dlq', attempts=?, last_error=? WHERE outbox_id=?",
                            (nxt_attempts, str(last_error or "max_attempts"), outbox_id),
                        )
                        dlq += 1
                        with self._lock:
                            self._metrics.dlq += 1
                    else:
                        backoff = self.base_backoff_seconds * (2 ** (nxt_attempts - 1))
                        db.execute(
                            """
                            UPDATE bus_outbox
                            SET status='retry', attempts=?, available_at=?, last_error=?
                            WHERE outbox_id=?
                            """,
                            (nxt_attempts, time.time() + backoff, str(last_error), outbox_id),
                        )
                        retried += 1
                        with self._lock:
                            self._metrics.retries += 1
                else:
                    db.execute(
                        "UPDATE bus_outbox SET status='done', attempts=? WHERE outbox_id=?",
                        (int(attempts), outbox_id),
                    )
                db.commit()

        with self._lock:
            self._metrics.drain_batches += 1
            self._trace(
                "drain",
                claimed=len(claimed),
                delivered=delivered,
                retried=retried,
                dlq=dlq,
                unavailable=unavailable,
            )

        return {
            "ok": True,
            "status": "drained",
            "claimed": len(claimed),
            "delivered": delivered,
            "retried": retried,
            "dlq": dlq,
            "unavailable": unavailable,
            "results": results,
            "physical_writes": False,
            "execution_authorization": False,
        }

    def replay(
        self,
        *,
        sequence: int = 0,
        up_to: int | None = None,
        consumer_ids: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            consumers = list(self._consumers.values())
        if consumer_ids is not None:
            allow = set(str(c) for c in consumer_ids)
            consumers = [c for c in consumers if c.consumer_id in allow]

        delivered = 0
        denied = 0
        duplicates = 0
        count = 0
        for event in self.store.iter_since(sequence=sequence, batch_size=500, up_to=up_to):
            count += 1
            row = dict(event)
            clamp_event_authority(row)
            for consumer in consumers:
                outcome = self._deliver_one(
                    consumer=consumer,
                    event=row,
                    outbox_id=None,
                    replay=True,
                )
                status = outcome.get("status")
                if status == "delivered":
                    delivered += 1
                elif status == "policy_denied":
                    denied += 1
                elif status == "duplicate_receipt":
                    duplicates += 1
        with self._lock:
            self._metrics.replayed += count
            self._trace(
                "replay",
                events=count,
                delivered=delivered,
                denied=denied,
                duplicates=duplicates,
                physical_writes=False,
            )
        return {
            "ok": True,
            "status": "replayed",
            "events": count,
            "delivered": delivered,
            "policy_denied": denied,
            "duplicates": duplicates,
            "physical_writes": False,
            "physical_writes_requested": False,
            "execution_authorization": False,
            "simulated_only": True,
        }

    def retain_below_checkpoint(self, *, floor_sequence: int = 0) -> dict[str, Any]:
        floor = max(0, int(floor_sequence))
        with closing(sqlite3.connect(self.bus_path)) as db:
            row = db.execute(
                "SELECT COALESCE(MIN(last_sequence), 0) FROM bus_checkpoints"
            ).fetchone()
            min_cp = int(row[0] if row else 0)
            deleted = 0
            cutoff = min_cp
            if min_cp > floor:
                cur = db.execute(
                    """
                    DELETE FROM bus_outbox
                    WHERE status='done'
                      AND sequence IS NOT NULL
                      AND sequence < ?
                      AND sequence > ?
                    """,
                    (min_cp, floor),
                )
                deleted = int(cur.rowcount or 0)
                db.commit()
            else:
                cutoff = floor
                db.commit()
        with self._lock:
            self._metrics.retained += deleted
            self._trace("retain", deleted=deleted, cutoff=cutoff, floor=floor, min_checkpoint=min_cp)
        return {
            "ok": True,
            "deleted": deleted,
            "cutoff": cutoff,
            "floor_sequence": floor,
            "min_checkpoint": min_cp,
        }

    def recover_inflight(self) -> dict[str, Any]:
        now = time.time()
        with closing(sqlite3.connect(self.bus_path)) as db:
            cur = db.execute(
                """
                UPDATE bus_outbox
                SET status='pending', available_at=?
                WHERE status='processing'
                """,
                (now,),
            )
            n = int(cur.rowcount or 0)
            db.commit()
        self._trace("recover_inflight", requeued=n)
        return {"ok": True, "requeued": n}
