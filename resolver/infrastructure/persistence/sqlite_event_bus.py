"""P2-G in-process SQLite event bus — NUC-compatible, no Kafka/Rabbit/Redis.

Atomic append+outbox (same DB file), durable leased claims with worker fencing,
at-least-once drain, idempotent consumer receipts, checkpoints, retry/backoff,
DLQ, bounded concurrency, per-aggregate ordering, crash recovery, graceful
shutdown, retention.

Replay never invokes physical write adapters. Mutating consumers must pass
``evaluate_and_enforce`` with ``physical_writes_requested=False``.
Delivery semantics are **at-least-once** with durable receipts — never claimed
as exactly-once without stronger evidence.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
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
    recoveries: int = 0
    fenced_rejects: int = 0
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
            "recoveries": self.recoveries,
            "fenced_rejects": self.fenced_rejects,
            "trace": list(self.trace[-100:]),
            "physical_writes": False,
            "execution_authorization": False,
            "delivery_semantics": "at_least_once",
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
        worker_id: str | None = None,
        lease_seconds: float = 30.0,
        auto_recover_on_start: bool = True,
        single_process: bool = False,
    ):
        self.path = Path(database)
        self.store = event_store or SqliteEventStore(self.path)
        if self.store.path.resolve() != self.path.resolve():
            # Split DB cannot participate in a single SQLite transaction.
            self.bus_path = Path(str(self.path) + ".bus.db")
            self._split_db = True
        else:
            self.bus_path = self.path
            self._split_db = False
        self.max_in_flight = max(1, int(max_in_flight))
        self.max_attempts = max(1, int(max_attempts))
        self.base_backoff_seconds = float(base_backoff_seconds)
        self.persist_on_publish = bool(persist_on_publish)
        self.worker_id = str(worker_id or f"worker-{uuid.uuid4().hex[:12]}")
        self.lease_seconds = max(0.05, float(lease_seconds))
        self.single_process = bool(single_process)
        self._consumers: dict[str, _Consumer] = {}
        self._reg_keys: set[str] = set()
        self._lock = threading.RLock()
        self._semaphore = threading.Semaphore(self.max_in_flight)
        self._shutdown = threading.Event()
        self._metrics = _Metrics()
        self.ensure_schema()
        if auto_recover_on_start:
            self.recover_inflight(only_expired=True)

    def ensure_schema(self) -> None:
        self.bus_path.parent.mkdir(parents=True, exist_ok=True)
        self.store.ensure_schema()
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
                    schema_version TEXT NOT NULL,
                    claimed_by TEXT,
                    lease_expires_at REAL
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
            cols = {row[1] for row in db.execute("PRAGMA table_info(bus_outbox)").fetchall()}
            if "claimed_by" not in cols:
                db.execute("ALTER TABLE bus_outbox ADD COLUMN claimed_by TEXT")
            if "lease_expires_at" not in cols:
                db.execute("ALTER TABLE bus_outbox ADD COLUMN lease_expires_at REAL")
            db.commit()

    def _trace(self, kind: str, **fields: Any) -> None:
        self._metrics.trace.append({"kind": kind, "ts": time.time(), **fields})

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.bus_path, timeout=30.0)

    def publish(
        self,
        event: Mapping[str, Any],
        *,
        _fail_after_append: bool = False,
    ) -> dict[str, Any]:
        """Persist + enqueue atomically when store and bus share one SQLite file.

        ``_fail_after_append`` is a test hook: when True, raises after append SQL
        but before outbox insert inside the same transaction (must roll back both).
        """
        if self._shutdown.is_set():
            return {"ok": False, "status": "shutting_down", "published": False}
        if self.persist_on_publish and self._split_db:
            return {
                "ok": False,
                "status": "split_db_unsupported",
                "published": False,
                "detail": "append+outbox atomicity requires store.path == bus database",
            }

        row = SqliteEventStore.normalize_event(event)
        now = time.time()
        appended = False
        sequence = int(row.get("sequence") or 0)
        aggregate_id = str(row.get("subject") or row.get("aggregate_id") or "unknown")

        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if self.persist_on_publish:
                    store_result = self.store.append_on_connection(db, row)
                    row = dict(store_result.get("row") or row)
                    sequence = int(store_result["sequence"])
                    appended = bool(store_result.get("appended"))
                    row["sequence"] = sequence
                if _fail_after_append:
                    raise RuntimeError("injected_crash_after_append")

                sequence = int(row.get("sequence") or sequence or 0)
                aggregate_id = str(row.get("subject") or row.get("aggregate_id") or "unknown")
                dup = db.execute(
                    """
                    SELECT outbox_id FROM bus_outbox
                    WHERE event_id=? AND status IN ('pending','processing','retry')
                    """,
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
                        "appended": appended,
                        "atomic": True,
                    }
                cur = db.execute(
                    """
                    INSERT INTO bus_outbox(
                        event_id, sequence, aggregate_id, body, created_at,
                        available_at, attempts, status, schema_version,
                        claimed_by, lease_expires_at
                    ) VALUES (?,?,?,?,?,?,0,'pending',?,NULL,NULL)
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
                if _fail_after_append:
                    return {
                        "ok": False,
                        "status": "rolled_back",
                        "published": False,
                        "appended": False,
                        "atomic": True,
                        "error": "injected_crash_after_append",
                    }
                raise

        with self._lock:
            self._metrics.published += 1
            self._trace("publish", event_id=row["event_id"], outbox_id=outbox_id, sequence=sequence, atomic=True)
        return {
            "ok": True,
            "status": "published",
            "published": True,
            "outbox_id": outbox_id,
            "event_id": row["event_id"],
            "sequence": sequence,
            "appended": appended if self.persist_on_publish else False,
            "authority": row.get("authority") or "none",
            "physical_writes": False,
            "atomic": True,
            "worker_id": self.worker_id,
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
        with closing(self._connect()) as db:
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

    def reload_consumer_registrations(self) -> dict[str, Any]:
        """Load durable consumer metadata after process restart (handlers still injected)."""
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT consumer_id, group_name, idempotency_key, event_types, mutates FROM bus_consumers"
            ).fetchall()
        return {
            "ok": True,
            "registered_ids": [r[0] for r in rows],
            "count": len(rows),
            "handlers_required": True,
            "detail": "Handlers must be re-injected via register_consumer after restart",
        }

    def set_consumer_available(self, consumer_id: str, available: bool) -> None:
        with self._lock:
            consumer = self._consumers.get(str(consumer_id))
            if consumer:
                consumer.available = bool(available)

    def request_shutdown(self) -> None:
        self._shutdown.set()
        requeued = self.recover_inflight(only_expired=False, worker_id=self.worker_id)
        with self._lock:
            self._metrics.shutdown_stops += 1
            self._trace("shutdown", requeued=requeued.get("requeued", 0))

    def checkpoint(self, *, consumer_id: str, group: str | None = None) -> dict[str, Any]:
        grp = str(group or "default")
        with closing(self._connect()) as db:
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
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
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
                    (str(consumer_id), grp, int(sequence), now),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return self.checkpoint(consumer_id=consumer_id, group=grp)

    def dead_letters(self, *, limit: int = 100) -> Sequence[Mapping[str, Any]]:
        lim = max(1, min(int(limit), 1000))
        with closing(self._connect()) as db:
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
        base["worker_id"] = self.worker_id
        base["lease_seconds"] = self.lease_seconds
        return base

    def _policy_gate(self, consumer: _Consumer, event: Mapping[str, Any], *, replay: bool) -> dict[str, Any]:
        if not consumer.mutates:
            return {"allow": True, "halt_reason": "ok", "skipped": True}
        payload = event.get("payload") if isinstance(event.get("payload"), Mapping) else {}
        physical_requested = bool(payload.get("physical_writes_requested"))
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
                    "worker_id": self.worker_id,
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

    def _complete_outbox(
        self,
        *,
        outbox_id: int,
        status: str,
        attempts: int | None = None,
        last_error: str | None = None,
        available_at: float | None = None,
        body: str | None = None,
        event_id: str | None = None,
        to_dlq: bool = False,
    ) -> bool:
        """Complete/retry/dlq only if this worker still owns the lease (fencing)."""
        now = time.time()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT claimed_by, lease_expires_at FROM bus_outbox WHERE outbox_id=? AND status='processing'",
                    (outbox_id,),
                ).fetchone()
                if not row:
                    db.execute("ROLLBACK")
                    return False
                claimed_by, lease_expires = row
                if claimed_by != self.worker_id and not (
                    lease_expires is not None and float(lease_expires) <= now
                ):
                    db.execute("ROLLBACK")
                    with self._lock:
                        self._metrics.fenced_rejects += 1
                    return False
                if to_dlq:
                    db.execute(
                        """
                        INSERT INTO bus_dlq(outbox_id, consumer_id, event_id, body, error, attempts, created_at)
                        VALUES(?,?,?,?,?,?,?)
                        """,
                        (
                            outbox_id,
                            None,
                            event_id,
                            body or "{}",
                            str(last_error or "max_attempts"),
                            int(attempts or 0),
                            now,
                        ),
                    )
                sets = ["status=?", "claimed_by=NULL", "lease_expires_at=NULL"]
                params: list[Any] = [status]
                if attempts is not None:
                    sets.append("attempts=?")
                    params.append(int(attempts))
                if last_error is not None:
                    sets.append("last_error=?")
                    params.append(str(last_error))
                if available_at is not None:
                    sets.append("available_at=?")
                    params.append(float(available_at))
                sql = (
                    f"UPDATE bus_outbox SET {', '.join(sets)} "
                    "WHERE outbox_id=? AND status='processing' AND ("
                    "claimed_by=? OR lease_expires_at IS NULL OR lease_expires_at<=?"
                    ")"
                )
                db.execute(sql, (*params, outbox_id, self.worker_id, now))
                changed = db.execute("SELECT changes()").fetchone()[0]
                db.execute("COMMIT")
                return bool(changed)
            except Exception:
                db.execute("ROLLBACK")
                raise

    def _deliver_one(
        self,
        *,
        consumer: _Consumer,
        event: dict[str, Any],
        outbox_id: int | None,
        replay: bool,
        skip_receipt: bool = False,
    ) -> dict[str, Any]:
        event_id = str(event.get("event_id") or "")
        if consumer.event_types is not None and str(event.get("type") or "") not in consumer.event_types:
            return {"status": "filtered", "consumer_id": consumer.consumer_id}

        if not consumer.available:
            return {"status": "unavailable", "consumer_id": consumer.consumer_id}

        with closing(self._connect()) as db:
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
            if not skip_receipt:
                with closing(self._connect()) as db:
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

        if skip_receipt:
            # Test / crash-injection: handler succeeded but receipt not durable yet.
            return {
                "status": "delivered_unacked",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "physical_writes": False,
                "gate": gate,
            }

        with closing(self._connect()) as db:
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
            return {
                "ok": False,
                "status": "shutting_down",
                "delivered": 0,
                "retried": 0,
                "dlq": 0,
                "worker_id": self.worker_id,
            }

        batch_limit = max(1, min(int(max_batch), 500))
        now = time.time()
        lease_until = now + self.lease_seconds
        with closing(self._connect()) as db:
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
                        """
                        UPDATE bus_outbox
                        SET status='processing', claimed_by=?, lease_expires_at=?
                        WHERE outbox_id=? AND status IN ('pending','retry')
                        """,
                        (self.worker_id, lease_until, row[0]),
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
        deferred_no_consumer = 0
        results: list[dict[str, Any]] = []
        blocked_aggregates: dict[str, float] = {}

        with self._lock:
            consumers = list(self._consumers.values())

        for outbox_id, event_id, sequence, aggregate_id, body, attempts in claimed:
            if self._shutdown.is_set():
                # Requeue all remaining claimed rows owned by this worker (not only current).
                self.recover_inflight(only_expired=False, worker_id=self.worker_id)
                break
            agg = str(aggregate_id)
            if agg in blocked_aggregates:
                # Preserve per-aggregate order under retry: do not leapfrog.
                self._complete_outbox(
                    outbox_id=int(outbox_id),
                    status="pending",
                    last_error="aggregate_blocked_by_prior_retry",
                    available_at=blocked_aggregates[agg],
                )
                results.append({"status": "aggregate_blocked", "outbox_id": outbox_id, "aggregate_id": agg})
                continue
            event = json.loads(body)
            clamp_event_authority(event)
            if sequence and not event.get("sequence"):
                event["sequence"] = sequence

            if not consumers:
                # Do not mark done when no handlers are registered — leave recoverable.
                self._complete_outbox(
                    outbox_id=int(outbox_id),
                    status="pending",
                    last_error="no_consumers_registered",
                    available_at=time.time(),
                )
                deferred_no_consumer += 1
                results.append({"status": "no_consumers", "outbox_id": outbox_id})
                continue

            any_unavailable = False
            any_error = False
            last_error = None
            matched = 0
            for consumer in consumers:
                outcome = self._deliver_one(
                    consumer=consumer,
                    event=event,
                    outbox_id=int(outbox_id),
                    replay=False,
                )
                results.append(outcome)
                status = outcome.get("status")
                if status == "filtered":
                    continue
                matched += 1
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

            if matched == 0:
                # Typed filters excluded everyone — leave pending for future consumers.
                self._complete_outbox(
                    outbox_id=int(outbox_id),
                    status="pending",
                    last_error="no_matching_consumers",
                    available_at=time.time(),
                )
                deferred_no_consumer += 1
                continue

            if any_unavailable:
                resume_at = time.time()
                blocked_aggregates[agg] = resume_at
                self._complete_outbox(
                    outbox_id=int(outbox_id),
                    status="pending",
                    last_error="consumer_unavailable",
                    available_at=resume_at,
                )
            elif any_error:
                nxt_attempts = int(attempts) + 1
                if nxt_attempts >= self.max_attempts:
                    # DLQ head still blocks later sequences until operator intervention;
                    # mark aggregate blocked briefly so this batch does not leapfrog.
                    blocked_aggregates[agg] = time.time() + 3600.0
                    ok = self._complete_outbox(
                        outbox_id=int(outbox_id),
                        status="dlq",
                        attempts=nxt_attempts,
                        last_error=str(last_error or "max_attempts"),
                        body=body,
                        event_id=str(event_id),
                        to_dlq=True,
                    )
                    if ok:
                        dlq += 1
                        with self._lock:
                            self._metrics.dlq += 1
                else:
                    backoff = self.base_backoff_seconds * (2 ** (nxt_attempts - 1))
                    resume_at = time.time() + backoff
                    blocked_aggregates[agg] = resume_at
                    ok = self._complete_outbox(
                        outbox_id=int(outbox_id),
                        status="retry",
                        attempts=nxt_attempts,
                        last_error=str(last_error),
                        available_at=resume_at,
                    )
                    if ok:
                        retried += 1
                        with self._lock:
                            self._metrics.retries += 1
            else:
                self._complete_outbox(
                    outbox_id=int(outbox_id),
                    status="done",
                    attempts=int(attempts),
                )

        with self._lock:
            self._metrics.drain_batches += 1
            self._trace(
                "drain",
                claimed=len(claimed),
                delivered=delivered,
                retried=retried,
                dlq=dlq,
                unavailable=unavailable,
                deferred_no_consumer=deferred_no_consumer,
                worker_id=self.worker_id,
            )

        return {
            "ok": True,
            "status": "drained",
            "claimed": len(claimed),
            "delivered": delivered,
            "retried": retried,
            "dlq": dlq,
            "unavailable": unavailable,
            "deferred_no_consumer": deferred_no_consumer,
            "results": results,
            "physical_writes": False,
            "execution_authorization": False,
            "worker_id": self.worker_id,
            "delivery_semantics": "at_least_once",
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
        errors = 0
        unavailable = 0
        backpressure = 0
        filtered = 0
        count = 0
        last_error: str | None = None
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
                elif status == "error":
                    errors += 1
                    last_error = str(outcome.get("error") or last_error)
                elif status == "unavailable":
                    unavailable += 1
                elif status == "backpressure":
                    backpressure += 1
                elif status == "filtered":
                    filtered += 1

        ok = errors == 0 and unavailable == 0 and backpressure == 0
        status = "replayed" if ok else "replay_incomplete"
        with self._lock:
            self._metrics.replayed += count
            self._trace(
                "replay",
                events=count,
                delivered=delivered,
                denied=denied,
                duplicates=duplicates,
                errors=errors,
                unavailable=unavailable,
                backpressure=backpressure,
                physical_writes=False,
                ok=ok,
            )
        return {
            "ok": ok,
            "status": status,
            "events": count,
            "delivered": delivered,
            "policy_denied": denied,
            "duplicates": duplicates,
            "errors": errors,
            "unavailable": unavailable,
            "backpressure": backpressure,
            "filtered": filtered,
            "last_error": last_error,
            "checkpoint_advanced": delivered > 0 and ok,
            "physical_writes": False,
            "physical_writes_requested": False,
            "execution_authorization": False,
            "simulated_only": True,
            "delivery_semantics": "at_least_once",
        }

    def retain_below_checkpoint(self, *, floor_sequence: int = 0) -> dict[str, Any]:
        floor = max(0, int(floor_sequence))
        with closing(self._connect()) as db:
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

    def recover_inflight(
        self,
        *,
        only_expired: bool = True,
        worker_id: str | None = None,
    ) -> dict[str, Any]:
        """Requeue processing rows. Never steals active non-expired foreign leases."""
        now = time.time()
        wid = worker_id
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if self.single_process and not only_expired and wid is None:
                    cur = db.execute(
                        """
                        UPDATE bus_outbox
                        SET status='pending', available_at=?, claimed_by=NULL, lease_expires_at=NULL
                        WHERE status='processing'
                        """,
                        (now,),
                    )
                elif wid is not None and not only_expired:
                    cur = db.execute(
                        """
                        UPDATE bus_outbox
                        SET status='pending', available_at=?, claimed_by=NULL, lease_expires_at=NULL
                        WHERE status='processing' AND claimed_by=?
                        """,
                        (now, wid),
                    )
                elif only_expired:
                    # Expired leases OR null lease (legacy) — do not touch active foreign leases.
                    cur = db.execute(
                        """
                        UPDATE bus_outbox
                        SET status='pending', available_at=?, claimed_by=NULL, lease_expires_at=NULL
                        WHERE status='processing'
                          AND (
                            lease_expires_at IS NULL
                            OR lease_expires_at <= ?
                            OR claimed_by = ?
                          )
                        """,
                        (now, now, self.worker_id),
                    )
                else:
                    cur = db.execute(
                        """
                        UPDATE bus_outbox
                        SET status='pending', available_at=?, claimed_by=NULL, lease_expires_at=NULL
                        WHERE status='processing' AND claimed_by=?
                        """,
                        (now, self.worker_id),
                    )
                n = int(cur.rowcount or 0)
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        with self._lock:
            self._metrics.recoveries += n
            self._trace("recover_inflight", requeued=n, only_expired=only_expired, worker_id=wid or self.worker_id)
        return {"ok": True, "requeued": n, "only_expired": only_expired, "worker_id": wid or self.worker_id}

    def outbox_status_counts(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT status, COUNT(*) FROM bus_outbox GROUP BY status"
            ).fetchall()
        return {str(status): int(count) for status, count in rows}


class EventBusDispatcher:
    """Bounded lifecycle for drain loops — start / stop / restart-safe."""

    def __init__(self, bus: SqliteEventBus, *, idle_sleep: float = 0.01):
        self.bus = bus
        self.idle_sleep = float(idle_sleep)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._running = False

    def start(self) -> dict[str, Any]:
        if self._running:
            return {"ok": True, "status": "already_running", "worker_id": self.bus.worker_id}
        self._stop.clear()
        self.bus._shutdown.clear()  # noqa: SLF001 — lifecycle owns bus shutdown flag
        self._running = True

        def _loop() -> None:
            while not self._stop.is_set() and not self.bus._shutdown.is_set():  # noqa: SLF001
                result = self.bus.drain_outbox(max_batch=50)
                if result.get("claimed", 0) == 0:
                    time.sleep(self.idle_sleep)

        self._thread = threading.Thread(target=_loop, name=f"eda-dispatcher-{self.bus.worker_id}", daemon=True)
        self._thread.start()
        return {"ok": True, "status": "started", "worker_id": self.bus.worker_id}

    def stop(self, *, timeout: float = 2.0) -> dict[str, Any]:
        self._stop.set()
        self.bus.request_shutdown()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._running = False
        alive = bool(self._thread and self._thread.is_alive())
        return {
            "ok": not alive,
            "status": "stopped" if not alive else "stop_timeout",
            "worker_id": self.bus.worker_id,
            "outbox": self.bus.outbox_status_counts(),
        }
