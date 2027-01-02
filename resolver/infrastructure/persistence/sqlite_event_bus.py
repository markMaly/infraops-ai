"""P2-G in-process SQLite event bus — NUC-compatible, no Kafka/Rabbit/Redis.

Atomic append+outbox (same DB file), durable leased claims with strict fencing
tokens + lease renewal (EDA-006), **persistent consumer claims** keyed by
``(consumer_id, event_id)`` (EDA-002 — not receipt/outbox-only), at-least-once
drain, idempotent consumer receipts, checkpoints, retry/backoff, DLQ, bounded
concurrency, persistent per-aggregate ordering across workers (EDA-008), crash
recovery, graceful shutdown that retains active handler claims (EDA-009),
cooperative cancel on lease-renewal failure (EDA-010), ``lease_expires_at``
enforcement on renew/process/ack/complete (EDA-011), retention.

Replay never invokes physical write adapters. Mutating consumers must pass
``evaluate_and_enforce`` with ``physical_writes_requested=False``.
Delivery semantics are **at-least-once** with durable receipts — never claimed
as exactly-once without stronger evidence.
"""
from __future__ import annotations

import copy
import json
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from resolver.domain.contracts.bus_policy import (
    BusPolicyContext,
    ConsumerKind,
    resolve_consumer_kind,
)
from resolver.domain.contracts.bus_state_machine import (
    DISPATCHER_STATES,
    InvalidBusTransition,
    OUTBOX_UNRESOLVED,
    assert_dispatcher_transition,
    assert_outbox_transition,
)
from resolver.domain.contracts.delivery_fence import (
    DeliveryContext,
    ExecutionContext,
    LeaseCancelledError,
    make_execution_context,
)
from resolver.domain.contracts.bus_policy import AuthIdentity
from resolver.domain.contracts.compensation_evidence import (
    CompensationVerifier,
    HermeticCompensationVerifier,
)
from resolver.domain.contracts.projection_effects import validate_effect_overlay
from resolver.domain.contracts.persistence_outcome import (
    UowEvidenceLedger,
    effect_outcome_allows_finalize,
    strip_seal_for_public,
)
from resolver.domain.contracts.events import (
    EVENT_SCHEMA_VERSION,
    InfrastructureEvent,
    clamp_event_authority,
    infrastructure_event,
)
from resolver.domain.policies.enforcement import evaluate_and_enforce
from resolver.infrastructure.persistence.event_store import (
    SqliteEventStore,
    _event_identity_matches,
)
from resolver.infrastructure.persistence.lease_renewal import (
    next_renewal_wait_seconds,
    renewal_interval_seconds,
    renewal_join_timeout_seconds,
)

# Re-export for tests / callers (EDA-010 redesign surface).
__all__ = (
    "SqliteEventBus",
    "EventBusDispatcher",
    "DeliveryContext",
    "ExecutionContext",
    "LeaseCancelledError",
    "is_placeholder_ack",
)

ConsumerHandler = Callable[[InfrastructureEvent], Mapping[str, Any] | None]


def is_placeholder_ack(result: Mapping[str, Any] | None) -> bool:
    """True when a consumer ack looks like a non-durable placeholder (ARCH-003 local)."""
    if not isinstance(result, Mapping):
        return True
    if result.get("placeholder") is True:
        return True
    if result.get("persisted") is True:
        return False
    keys = {k for k in result.keys() if k not in {"ok", "status"}}
    return result.get("ok") is True and not keys


_EVENT_CONTENT_BIND_KEYS = (
    "event_id",
    "type",
    "source",
    "subject",
    "sequence",
    "idempotency_key",
    "causation_id",
    "correlation_id",
    "payload",
    "authority",
    "schema_version",
    "observed_at",
    "aggregate_id",
)


def _authoritative_event_snapshot(event: Mapping[str, Any]) -> dict[str, Any]:
    """Frozen delivery event for EDA-030 content binding (no fence private keys)."""
    out: dict[str, Any] = {}
    for key, value in dict(event).items():
        if str(key).startswith("__"):
            continue
        out[str(key)] = copy.deepcopy(value)
    return out


def _event_content_bound(
    candidate: Mapping[str, Any], authoritative: Mapping[str, Any]
) -> bool:
    """True when candidate matches authoritative delivery content (EDA-030)."""
    for key in _EVENT_CONTENT_BIND_KEYS:
        left = candidate.get(key, _MISSING)
        right = authoritative.get(key, _MISSING)
        if left is _MISSING and right is _MISSING:
            continue
        if key == "payload":
            try:
                left_s = json.dumps(left if left is not _MISSING else None, sort_keys=True, default=str)
                right_s = json.dumps(
                    right if right is not _MISSING else None, sort_keys=True, default=str
                )
            except (TypeError, ValueError):
                return False
            if left_s != right_s:
                return False
            continue
        if left != right:
            return False
    return True


_MISSING = object()


@dataclass
class _Consumer:
    consumer_id: str
    group: str
    handler: ConsumerHandler
    event_types: frozenset[str] | None
    idempotency_key: str
    mutates: bool = False
    available: bool = True
    require_durable_ack: bool = False
    kind: ConsumerKind = "observational"
    # EDA-031: mutates/simulation cannot replace mandatory ops with bare noop
    # unless explicitly opted in (and never when require_durable_ack).
    allow_noop: bool = False
    # EDA-030: permitted projection names for this consumer (empty → none).
    allowed_projections: frozenset[str] = field(default_factory=frozenset)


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
    lease_renewals: int = 0
    lease_renewal_failures: int = 0
    lease_cancellations: int = 0
    placeholder_acks_rejected: int = 0
    consumer_claims_acquired: int = 0
    consumer_claims_completed: int = 0
    consumer_claims_conflicts: int = 0
    consumer_claims_released: int = 0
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
            "lease_renewals": self.lease_renewals,
            "lease_renewal_failures": self.lease_renewal_failures,
            "lease_cancellations": self.lease_cancellations,
            "placeholder_acks_rejected": self.placeholder_acks_rejected,
            "consumer_claims_acquired": self.consumer_claims_acquired,
            "consumer_claims_completed": self.consumer_claims_completed,
            "consumer_claims_conflicts": self.consumer_claims_conflicts,
            "consumer_claims_released": self.consumer_claims_released,
            "trace": list(self.trace[-100:]),
            "physical_writes": False,
            "execution_authorization": False,
            "delivery_semantics": "at_least_once",
            "fencing": "strict_token",
            "consumer_claims": "persistent_consumer_id_event_id",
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
        policy_context: BusPolicyContext | None = None,
        allow_test_faults: bool = False,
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
        # SEC-001: trusted runtime context only — fail-closed default when unset.
        self.policy_context = policy_context or BusPolicyContext.fail_closed_default()
        # ARCH-005: test-only fault injection on protected port (never production default).
        self.allow_test_faults = bool(allow_test_faults)
        self.bus_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.bus_path)) as policy_probe:
            self._policy_table_existed_before_schema = policy_probe.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='bus_runtime_policy'"
            ).fetchone() is not None
        # SEC-002: trusted compensation verifier (None → deny compensated resolve).
        self.compensation_verifier: CompensationVerifier | None = None
        # ARCH-006: process cache of consumed request ids (durable table is source of truth).
        self._consumed_auth_request_ids: set[str] = set()
        self._policy_generation: int = int(getattr(self.policy_context, "policy_generation", 0) or 0)
        self._consumers: dict[str, _Consumer] = {}
        self._reg_keys: set[str] = set()
        self._lock = threading.RLock()
        self._semaphore = threading.Semaphore(self.max_in_flight)
        self._shutdown = threading.Event()
        # EDA-009: outbox_id → fencing_token for claims with an in-flight handler.
        self._active_handler_claims: dict[int, int] = {}
        # Active handler leases must not depend on the fence renewer alone.
        self._active_delivery_renewals: dict[int, dict[str, Any]] = {}
        # Drain publishes waiting-claim renewal here so the active handler renewer
        # can protect later claims if the batch heartbeat is late.
        self._renew_waiting_batch_claims: Callable[[int | None], float | None] | None = None
        # ARCH-006 test hooks (allow_test_faults only): pre-write and pre-commit.
        self._dlq_resolve_pre_write_hook: Callable[[], None] | None = None
        self._dlq_resolve_pre_commit_hook: Callable[[], None] | None = None
        self._metrics = _Metrics()
        # In-flight delivery renew workers; joined on delivery teardown / shutdown.
        self._renewal_threads: set[threading.Thread] = set()
        self.ensure_schema()
        # ARCH-006: sync durable policy generation across workers sharing the DB.
        self._policy_generation = self._load_or_init_durable_policy_generation(
            self._policy_generation
        )
        if auto_recover_on_start:
            self.recover_inflight(only_expired=True)

    def set_policy_context(self, context: BusPolicyContext) -> None:
        """Replace trusted runtime policy context (never from event payloads)."""
        if not isinstance(context, BusPolicyContext):
            raise TypeError("policy_context_must_be_BusPolicyContext")
        # ARCH-006: policy change bumps generation and clears consumed request ids.
        from dataclasses import replace as _dc_replace

        new_gen = self._bump_durable_policy_generation()
        caller = ""
        if isinstance(context.auth_identity, AuthIdentity):
            caller = str(context.auth_identity.caller)
        if not caller:
            caller = str((context.detail or {}).get("authenticated_caller") or "").strip()
        ident = (
            AuthIdentity.issue(caller, policy_generation=new_gen) if caller else None
        )
        updated = _dc_replace(
            context, policy_generation=new_gen, auth_identity=ident
        )
        self._policy_generation = new_gen
        self._consumed_auth_request_ids.clear()
        self.policy_context = updated
        self._trace("policy_context_set", source=context.source, policy_generation=new_gen)

    @staticmethod
    def _parse_durable_policy_generation(value: Any) -> int:
        if not isinstance(value, str) or not value.isascii() or not value.isdigit():
            raise RuntimeError("policy_generation_invalid")
        return int(value)

    def _load_or_init_durable_policy_generation(self, seed: int) -> int:
        """ARCH-006: durable policy generation shared by all workers on this DB."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT value FROM bus_runtime_policy WHERE key='policy_generation'"
                ).fetchone()
                if row is None:
                    if self._policy_table_existed_before_schema:
                        raise RuntimeError("policy_generation_missing")
                    gen = max(0, int(seed or 0))
                    db.execute(
                        """
                        INSERT INTO bus_runtime_policy(key, value, updated_at)
                        VALUES('policy_generation', ?, ?)
                        """,
                        (str(gen), time.time()),
                    )
                else:
                    gen = self._parse_durable_policy_generation(row[0])
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return int(gen)

    def _read_durable_policy_generation(
        self, db: sqlite3.Connection | None = None
    ) -> int | None:
        own = db is None
        conn = db if db is not None else self._connect()
        try:
            row = conn.execute(
                "SELECT value FROM bus_runtime_policy WHERE key='policy_generation'"
            ).fetchone()
            return self._parse_durable_policy_generation(row[0]) if row is not None else None
        finally:
            if own:
                conn.close()

    def _bump_durable_policy_generation(self) -> int:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT value FROM bus_runtime_policy WHERE key='policy_generation'"
                ).fetchone()
                if row is None:
                    raise RuntimeError("policy_generation_missing")
                current = self._parse_durable_policy_generation(row[0])
                new_gen = current + 1
                db.execute(
                    """
                    INSERT INTO bus_runtime_policy(key, value, updated_at)
                    VALUES('policy_generation', ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value=excluded.value,
                        updated_at=excluded.updated_at
                    """,
                    (str(new_gen), time.time()),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return int(new_gen)

    def set_compensation_verifier(self, verifier: CompensationVerifier | None) -> None:
        """SEC-002: install/remove trusted compensation evidence verifier."""
        self.compensation_verifier = verifier
        self._trace(
            "compensation_verifier_set",
            present=verifier is not None,
            verifier_id=getattr(verifier, "verifier_id", None),
        )

    def ensure_schema(self) -> None:
        self.bus_path.parent.mkdir(parents=True, exist_ok=True)
        self.store.ensure_schema()
        with closing(sqlite3.connect(self.bus_path)) as db:
            db.executescript(
                """
                BEGIN IMMEDIATE;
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
                    lease_expires_at REAL,
                    fencing_token INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_bus_outbox_drain
                    ON bus_outbox(status, available_at, aggregate_id, sequence, outbox_id);
                CREATE INDEX IF NOT EXISTS idx_bus_outbox_aggregate
                    ON bus_outbox(aggregate_id, sequence, outbox_id);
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
                CREATE TABLE IF NOT EXISTS bus_consumer_claims (
                    consumer_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    outbox_id INTEGER,
                    worker_id TEXT NOT NULL,
                    fencing_token INTEGER NOT NULL DEFAULT 0,
                    lease_expires_at REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'processing',
                    claimed_at REAL NOT NULL,
                    completed_at REAL,
                    PRIMARY KEY (consumer_id, event_id)
                );
                CREATE INDEX IF NOT EXISTS idx_bus_consumer_claims_lease
                    ON bus_consumer_claims(status, lease_expires_at);
                CREATE TABLE IF NOT EXISTS bus_dlq_resolutions (
                    resolution_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    outbox_id INTEGER,
                    event_id TEXT NOT NULL,
                    resolution_type TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    authorized_by TEXT NOT NULL,
                    auth_source TEXT NOT NULL,
                    compensation_evidence TEXT,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_bus_dlq_resolutions_event
                    ON bus_dlq_resolutions(event_id, created_at);
                CREATE TABLE IF NOT EXISTS bus_auth_consumed_requests (
                    request_id TEXT PRIMARY KEY,
                    caller TEXT NOT NULL,
                    policy_generation INTEGER NOT NULL,
                    worker_id TEXT NOT NULL,
                    consumed_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS bus_runtime_policy (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                """
            )
            cols = {row[1] for row in db.execute("PRAGMA table_info(bus_outbox)").fetchall()}
            if "claimed_by" not in cols:
                db.execute("ALTER TABLE bus_outbox ADD COLUMN claimed_by TEXT")
            if "lease_expires_at" not in cols:
                db.execute("ALTER TABLE bus_outbox ADD COLUMN lease_expires_at REAL")
            if "fencing_token" not in cols:
                db.execute(
                    "ALTER TABLE bus_outbox ADD COLUMN fencing_token INTEGER NOT NULL DEFAULT 0"
                )
            res_cols = {
                row[1]
                for row in db.execute("PRAGMA table_info(bus_dlq_resolutions)").fetchall()
            }
            if res_cols and "compensation_evidence" not in res_cols:
                db.execute(
                    "ALTER TABLE bus_dlq_resolutions ADD COLUMN compensation_evidence TEXT"
                )
            db.commit()

    def _trace(self, kind: str, **fields: Any) -> None:
        trace = self._metrics.trace
        trace.append({"kind": kind, "ts": time.time(), **fields})
        # Metrics expose only the latest 100 entries. Retaining every publish
        # keeps one dict per event for the life of the process.
        if len(trace) > 100:
            del trace[:-100]

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.bus_path, timeout=30.0)

    def _execution_policy_alive(self, expected_generation: int) -> bool:
        policy = self.policy_context
        if not isinstance(policy, BusPolicyContext):
            return False
        if policy.unknown_safety_fields() or policy.emergency_stop or policy.unified_stop_active:
            return False
        if policy.action_authorized is not True or policy.fencing_ok is not True:
            return False
        if int(self._policy_generation) != int(expected_generation):
            return False
        return self._read_durable_policy_generation() == int(expected_generation)

    def _validate_policy_generation_on_conn(
        self, db: sqlite3.Connection, ctx: ExecutionContext
    ) -> None:
        policy = self.policy_context
        if not isinstance(policy, BusPolicyContext):
            raise LeaseCancelledError("execution_policy_unavailable")
        if policy.unknown_safety_fields():
            raise LeaseCancelledError("execution_policy_unknown")
        if policy.emergency_stop or policy.unified_stop_active:
            raise LeaseCancelledError("emergency_stop_active")
        if policy.action_authorized is not True or policy.fencing_ok is not True:
            raise LeaseCancelledError("execution_policy_revoked")
        expected = int(ctx.policy_generation)
        if int(self._policy_generation) != expected:
            raise LeaseCancelledError("policy_generation_changed")
        if self._read_durable_policy_generation(db) != expected:
            raise LeaseCancelledError("policy_generation_missing_or_changed")

    def _validate_ownership_on_conn(
        self,
        db: sqlite3.Connection,
        ctx: ExecutionContext,
    ) -> None:
        """EDA-010/021: ownership checks inside the fenced UoW transaction."""
        now = time.time()
        row = db.execute(
            """
            SELECT worker_id, fencing_token, lease_expires_at, status
            FROM bus_consumer_claims
            WHERE consumer_id=? AND event_id=?
            """,
            (ctx.consumer_id, ctx.event_id),
        ).fetchone()
        if not row:
            raise LeaseCancelledError("consumer_claim_missing")
        wid, ftok, lease_exp, status = row
        if status != "processing":
            raise LeaseCancelledError("consumer_claim_not_processing")
        if wid != self.worker_id or int(ftok or 0) != int(ctx.consumer_fence):
            raise LeaseCancelledError("consumer_fence_mismatch")
        if lease_exp is None or float(lease_exp) <= now:
            raise LeaseCancelledError("consumer_lease_expired")
        if ctx.require_outbox_ownership:
            if ctx.outbox_id is None or ctx.outbox_fence is None:
                raise LeaseCancelledError("incomplete_outbox_ownership")
            orow = db.execute(
                """
                SELECT claimed_by, fencing_token, lease_expires_at, status
                FROM bus_outbox WHERE outbox_id=?
                """,
                (int(ctx.outbox_id),),
            ).fetchone()
            if not orow:
                raise LeaseCancelledError("outbox_claim_missing")
            claimed_by, otok, olease, ostatus = orow
            if ostatus != "processing":
                raise LeaseCancelledError("outbox_not_processing")
            if claimed_by != self.worker_id or int(otok or 0) != int(ctx.outbox_fence):
                raise LeaseCancelledError("outbox_fence_mismatch")
            if olease is None or float(olease) <= now:
                raise LeaseCancelledError("outbox_lease_expired")

    def _finalize_consumer_delivery_on_conn(
        self,
        db: sqlite3.Connection,
        *,
        consumer_id: str,
        event_id: str,
        fencing_token: int,
        sequence: int,
        group: str,
        skip_receipt: bool = False,
    ) -> dict[str, Any]:
        """Finalize claim + receipt + checkpoint on an open UoW connection."""
        now = time.time()
        cur = db.execute(
            """
            UPDATE bus_consumer_claims
            SET status='completed', completed_at=?
            WHERE consumer_id=? AND event_id=?
              AND worker_id=? AND fencing_token=?
              AND status='processing'
              AND lease_expires_at IS NOT NULL
              AND lease_expires_at > ?
            """,
            (now, consumer_id, event_id, self.worker_id, int(fencing_token), now),
        )
        if int(cur.rowcount or 0) != 1:
            raise LeaseCancelledError("claim_finalize_rejected")
        if not skip_receipt:
            self._record_receipt(db, consumer_id, event_id)
        if sequence:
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
                (consumer_id, group, int(sequence), now),
            )
        return {
            "ok": True,
            "status": "delivered_unacked" if skip_receipt else "delivered",
            "consumer_id": consumer_id,
            "event_id": event_id,
        }

    def _effect_outcome_ok(
        self, applied: Any, ledger: UowEvidenceLedger | None
    ) -> bool:
        """EDA-028: only this UoW's ledger-bound evidence may finalize."""
        return effect_outcome_allows_finalize(applied, ledger)

    def _run_fenced_uow(
        self,
        ctx: ExecutionContext,
        effect: Callable[[Any], Any],
        *,
        skip_receipt: bool = False,
        allow_noop: bool = False,
        require_durable_ack: bool = False,
        mutates: bool = False,
        enforce_execution_policy: bool = True,
        authoritative_event: Mapping[str, Any] | None = None,
        allowed_projections: frozenset[str] | None = None,
    ) -> dict[str, Any]:
        """EDA-010: ownership + business + receipt/checkpoint in one SQLite txn."""
        if self._split_db:
            raise RuntimeError("fenced_uow_requires_shared_db")
        if ctx.cancelled():
            raise LeaseCancelledError(ctx.cancel_reason())

        allow_faults = self.allow_test_faults
        txn_nonce = uuid.uuid4().hex
        uow_allow_noop = bool(allow_noop)
        uow_require_durable_ack = bool(require_durable_ack)
        uow_mutates = bool(mutates)
        auth_event = dict(authoritative_event or {})
        allowed_proj = (
            frozenset(allowed_projections)
            if allowed_projections is not None
            else frozenset()
        )

        class _Port:
            """ARCH-005: authorized write port only — no raw SQLite / no test faults."""

            def __init__(
                port_self,
                store: SqliteEventStore,
                db: sqlite3.Connection,
                ledger: UowEvidenceLedger,
            ):
                port_self._store = store
                port_self._db = db
                port_self._ctx = ctx
                port_self._ledger = ledger

            @property
            def db(self) -> Any:  # noqa: ANN401 — intentional hard reject
                raise RuntimeError("raw_sqlite_forbidden")

            def apply_projection(
                port_self,
                name: str,
                event: Mapping[str, Any],
                *,
                effect_overlay: Mapping[str, Any] | None = None,
            ) -> Mapping[str, Any]:
                # EDA-030: bind projection write to this UoW's event + consumer + content.
                proj = str(name or "").strip()
                if not proj:
                    raise LeaseCancelledError("effect_outcome_rejected:projection_unbound")
                if proj not in allowed_proj:
                    raise LeaseCancelledError(
                        "effect_outcome_rejected:projection_not_permitted"
                    )
                bound_event_id = str(port_self._ctx.event_id)
                bound_consumer = str(port_self._ctx.consumer_id)
                incoming_id = str(event.get("event_id") or "")
                if not incoming_id or incoming_id != bound_event_id:
                    raise LeaseCancelledError(
                        "effect_outcome_rejected:event_projection_binding_mismatch"
                    )
                if not auth_event or not _event_content_bound(event, auth_event):
                    raise LeaseCancelledError(
                        "effect_outcome_rejected:event_content_binding_mismatch"
                    )
                # EDA-032: authorize/normalize overlay before persist.
                try:
                    authorized_overlay = validate_effect_overlay(
                        proj, auth_event, effect_overlay
                    )
                except ValueError as exc:
                    raise LeaseCancelledError(
                        f"effect_outcome_rejected:{exc}"
                    ) from exc
                # Persist authoritative delivery content only (reject mutated body).
                raw = port_self._store.apply_projection_event_on_connection(
                    port_self._db,
                    proj,
                    auth_event,
                    effect_overlay=authorized_overlay,
                )
                raw_event_id = str(raw.get("event_id") or "")
                if raw_event_id != bound_event_id:
                    raise LeaseCancelledError(
                        "effect_outcome_rejected:event_projection_binding_mismatch"
                    )
                kind = str(raw.get("outcome_kind") or "")
                # Bind op identity: projection + consumer + event (EDA-030).
                operation = (
                    f"apply_projection:{proj}:consumer:{bound_consumer}:event:{bound_event_id}"
                )
                if kind == "idempotent_duplicate":
                    return port_self._ledger.issue(
                        "idempotent_duplicate",
                        operation=operation,
                        detail=raw,
                    )
                if kind == "verified_write":
                    return port_self._ledger.issue(
                        "verified_write",
                        operation=operation,
                        detail=raw,
                    )
                # filter_miss is not an authorized no-op — require explicit noop_outcome.
                raise LeaseCancelledError(f"effect_outcome_rejected:{kind or 'unbound'}")

            def noop_outcome(port_self, *, reason: str = "noop") -> Mapping[str, Any]:
                # EDA-031: noop cannot replace mandatory mutating / durable-ack ops.
                if uow_require_durable_ack:
                    raise LeaseCancelledError(
                        "effect_outcome_rejected:noop_forbidden_require_durable_ack"
                    )
                if uow_mutates and not uow_allow_noop:
                    raise LeaseCancelledError(
                        "effect_outcome_rejected:noop_forbidden_mandatory_ops"
                    )
                why = str(reason or "noop").strip() or "noop"
                return port_self._ledger.issue(
                    "noop",
                    operation=f"noop:{why}",
                    detail={
                        "reason": why,
                        "consumer_id": str(port_self._ctx.consumer_id),
                        "event_id": str(port_self._ctx.event_id),
                    },
                )

            def fail_outcome(
                port_self, *, status: str = "business_failed"
            ) -> Mapping[str, Any]:
                return port_self._ledger.issue(
                    "fail",
                    operation=f"fail:{status}",
                    detail={"status": status, "business_status": status},
                )

        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                self._validate_ownership_on_conn(db, ctx)
                if enforce_execution_policy:
                    self._validate_policy_generation_on_conn(db, ctx)
                if ctx.cancelled():
                    raise LeaseCancelledError(ctx.cancel_reason())
                ledger = UowEvidenceLedger(
                    consumer_id=ctx.consumer_id,
                    event_id=ctx.event_id,
                    consumer_fence=int(ctx.consumer_fence),
                    worker_id=self.worker_id,
                    txn_nonce=txn_nonce,
                )
                port: Any = _Port(self.store, db, ledger)
                # ARCH-005: fault injection lives in test adapter, not prod UoW port.
                if allow_faults:
                    from resolver.infrastructure.persistence.bus_test_faults import (
                        FaultInjectingPort,
                    )

                    port = FaultInjectingPort(port, enabled=True)
                applied = effect(port)
                # EDA-028: reject fabricated/reused/unrelated/failed before finalize.
                if not self._effect_outcome_ok(applied, ledger):
                    detail = (
                        str(
                            (applied or {}).get("outcome_kind")
                            or (applied or {}).get("status")
                            or "unbound_or_failed"
                        )
                        if isinstance(applied, Mapping)
                        else type(applied).__name__
                    )
                    raise LeaseCancelledError(f"effect_outcome_rejected:{detail}")
                assert isinstance(applied, Mapping)
                ledger.mark_finalized(applied)
                # Re-validate after effect — stale ownership must ROLLBACK writes.
                self._validate_ownership_on_conn(db, ctx)
                if enforce_execution_policy:
                    self._validate_policy_generation_on_conn(db, ctx)
                if ctx.cancelled():
                    raise LeaseCancelledError(ctx.cancel_reason())
                public_applied = strip_seal_for_public(applied)
                if skip_receipt:
                    db.execute("COMMIT")
                    return {
                        "ok": True,
                        "persisted": True,
                        "uow_finalized": False,
                        "uow_committed_unacked": True,
                        "applied": public_applied,
                    }
                self._finalize_consumer_delivery_on_conn(
                    db,
                    consumer_id=ctx.consumer_id,
                    event_id=ctx.event_id,
                    fencing_token=ctx.consumer_fence,
                    sequence=int(ctx.sequence or 0),
                    group=str(ctx.group or "default"),
                    skip_receipt=False,
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        with self._lock:
            self._metrics.consumer_claims_completed += 1
            self._metrics.delivered += 1
        applied_map = strip_seal_for_public(applied) if isinstance(applied, Mapping) else {"ok": True}
        return {
            "ok": True,
            "persisted": True,
            "placeholder": False,
            "uow_finalized": True,
            "physical_writes": False,
            "durable_attempt": {
                "consumer_id": ctx.consumer_id,
                "event_id": ctx.event_id,
                "consumer_fence": int(ctx.consumer_fence),
                "worker_id": self.worker_id,
            },
            **{k: v for k, v in applied_map.items() if k not in {"ok"}},
            "applied": applied_map,
        }

    def publish(
        self,
        event: Mapping[str, Any],
        *,
        _fail_after_append: bool = False,
        _admit: Callable[[sqlite3.Connection], None] | None = None,
        _followups: Sequence[Mapping[str, Any]] | None = None,
        _admit_duplicate_ok: bool = False,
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
                if _admit is not None:
                    if not self.persist_on_publish:
                        raise RuntimeError("atomic_event_publish_required")
                    _admit(db)
                if self.persist_on_publish:
                    store_result = self.store.append_on_connection(db, row)
                    row = dict(store_result.get("row") or row)
                    sequence = int(store_result["sequence"])
                    appended = bool(store_result.get("appended"))
                    row["sequence"] = sequence
                    if _admit is not None and not appended and not _admit_duplicate_ok:
                        raise RuntimeError("incident_event_conflict")
                if _fail_after_append:
                    raise RuntimeError("injected_crash_after_append")

                sequence = int(row.get("sequence") or sequence or 0)
                aggregate_id = str(row.get("subject") or row.get("aggregate_id") or "unknown")
                dup = db.execute(
                    """
                    SELECT outbox_id, body FROM bus_outbox
                    WHERE event_id=? ORDER BY outbox_id ASC LIMIT 1
                    """,
                    (str(row["event_id"]),),
                ).fetchone()
                if dup:
                    prior = json.loads(dup[1])
                    if not isinstance(prior, dict) or not _event_identity_matches(prior, row):
                        raise ValueError("event_id_identity_conflict")
                    if _admit is not None and not _admit_duplicate_ok:
                        raise RuntimeError("incident_outbox_conflict")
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
                        claimed_by, lease_expires_at, fencing_token
                    ) VALUES (?,?,?,?,?,?,0,'pending',?,NULL,NULL,0)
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
                for follow in _followups or ():
                    follow_row = SqliteEventStore.normalize_event(follow)
                    follow_store = self.store.append_on_connection(db, follow_row) if self.persist_on_publish else {"row": follow_row, "sequence": follow_row.get("sequence") or 0, "appended": False}
                    follow_row = dict(follow_store.get("row") or follow_row)
                    follow_sequence = int(follow_store.get("sequence") or follow_row.get("sequence") or 0)
                    follow_row["sequence"] = follow_sequence
                    follow_dup = db.execute(
                        "SELECT outbox_id FROM bus_outbox WHERE event_id=? ORDER BY outbox_id ASC LIMIT 1",
                        (str(follow_row["event_id"]),),
                    ).fetchone()
                    if follow_dup:
                        raise RuntimeError("incident_outbox_conflict")
                    db.execute(
                        """
                        INSERT INTO bus_outbox(
                            event_id, sequence, aggregate_id, body, created_at,
                            available_at, attempts, status, schema_version,
                            claimed_by, lease_expires_at, fencing_token
                        ) VALUES (?,?,?,?,?,?,0,'pending',?,NULL,NULL,0)
                        """,
                        (
                            str(follow_row["event_id"]),
                            follow_sequence,
                            str(follow_row.get("subject") or follow_row.get("aggregate_id") or "unknown"),
                            json.dumps(follow_row, sort_keys=True, default=str),
                            now,
                            now,
                            str(follow_row.get("schema_version") or EVENT_SCHEMA_VERSION),
                        ),
                    )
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
        require_durable_ack: bool = False,
        kind: str | None = None,
        allow_noop: bool = False,
        allowed_projections: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        cid = str(consumer_id)
        grp = str(group or "default")
        key = str(idempotency_key or f"consumer:{cid}:{grp}")
        types = frozenset(str(t) for t in event_types) if event_types else None
        consumer_kind = resolve_consumer_kind(mutates=bool(mutates), kind=kind)
        # EDA-030: empty allowlist denies all projection writes (opt-in per consumer).
        allowed = (
            frozenset(str(p) for p in allowed_projections)
            if allowed_projections is not None
            else frozenset()
        )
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
                mutates=bool(mutates) or consumer_kind != "observational",
                available=True,
                require_durable_ack=bool(require_durable_ack),
                kind=consumer_kind,
                allow_noop=bool(allow_noop),
                allowed_projections=allowed,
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
        self._trace(
            "register_consumer",
            consumer_id=cid,
            group=grp,
            mutates=bool(mutates),
            consumer_kind=consumer_kind,
        )
        return {
            "ok": True,
            "status": "registered",
            "consumer_id": cid,
            "group": grp,
            "mutates": bool(mutates) or consumer_kind != "observational",
            "kind": consumer_kind,
        }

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
        """EDA-009: stop new claims; requeue idle owned work; keep active handler claims."""
        self._shutdown.set()
        with self._lock:
            active = set(self._active_handler_claims)
        requeued = self.recover_inflight(
            only_expired=False,
            worker_id=self.worker_id,
            exclude_outbox_ids=active,
        )
        with self._lock:
            # Active handler renewers keep running until that delivery tears down.
            workers = [
                thread
                for thread in self._renewal_threads
                if thread.is_alive() and str(thread.name).startswith("eda-batch-renew-")
            ]
            self._metrics.shutdown_stops += 1
            self._trace(
                "shutdown",
                requeued=requeued.get("requeued", 0),
                active_handler_claims=len(active),
                retained_active=len(active),
            )
        join_timeout = renewal_join_timeout_seconds(self.lease_seconds)
        for thread in workers:
            if thread.is_alive() and thread is not threading.current_thread():
                thread.join(timeout=join_timeout)

    def renew_lease(
        self,
        outbox_id: int,
        fencing_token: int,
        *,
        record_failure: bool = True,
    ) -> dict[str, Any]:
        """EDA-006/011/026: extend lease only with fresh time after write lock.

        Expired leases must not renew (EDA-011). EDA-027: never rewrite consumer
        claims using the outbox fencing token — consumer fences are independent.
        """
        reason = "fencing_token_mismatch_or_lost_claim"
        changed = 0
        lease_until = 0.0
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                # EDA-026: sample time only after the write lock is held.
                now = time.time()
                lease_until = now + self.lease_seconds
                row = db.execute(
                    """
                    SELECT claimed_by, fencing_token, lease_expires_at, status
                    FROM bus_outbox WHERE outbox_id=?
                    """,
                    (int(outbox_id),),
                ).fetchone()
                if not row:
                    reason = "claim_missing"
                    changed = 0
                else:
                    claimed_by, current_token, lease_exp, status = row
                    if status != "processing":
                        reason = "not_processing"
                        changed = 0
                    elif claimed_by != self.worker_id or int(current_token or 0) != int(fencing_token):
                        reason = "fencing_token_mismatch_or_lost_claim"
                        changed = 0
                    elif lease_exp is None or float(lease_exp) <= now:
                        # EDA-011: never renew an already-expired lease.
                        reason = "lease_expired"
                        changed = 0
                    else:
                        cur = db.execute(
                            """
                            UPDATE bus_outbox
                            SET lease_expires_at=?
                            WHERE outbox_id=? AND status='processing'
                              AND claimed_by=? AND fencing_token=?
                              AND lease_expires_at IS NOT NULL
                              AND lease_expires_at > ?
                            """,
                            (
                                lease_until,
                                int(outbox_id),
                                self.worker_id,
                                int(fencing_token),
                                now,
                            ),
                        )
                        changed = int(cur.rowcount or 0)
                        reason = "ok" if changed else "lease_race_lost"
                        # EDA-027: do NOT update bus_consumer_claims here — outbox
                        # fence ≠ consumer fence; renew_consumer_claim owns that path.
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        if changed:
            with self._lock:
                self._metrics.lease_renewals += 1
                self._trace(
                    "lease_renew",
                    outbox_id=outbox_id,
                    fencing_token=fencing_token,
                    lease_expires_at=lease_until,
                )
            return {
                "ok": True,
                "renewed": True,
                "outbox_id": int(outbox_id),
                "fencing_token": int(fencing_token),
                "lease_expires_at": lease_until,
                "worker_id": self.worker_id,
            }
        if record_failure:
            with self._lock:
                self._metrics.fenced_rejects += 1
                self._metrics.lease_renewal_failures += 1
        return {
            "ok": False,
            "renewed": False,
            "outbox_id": int(outbox_id),
            "fencing_token": int(fencing_token),
            "reason": reason,
            "worker_id": self.worker_id,
        }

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
        base["active_handler_claims"] = len(self._active_handler_claims)
        base["strict_fencing_tokens"] = True
        base["policy_context_source"] = self.policy_context.source
        base["policy_unknown_safety"] = self.policy_context.unknown_safety_fields()
        return base

    def _policy_gate(self, consumer: _Consumer, event: Mapping[str, Any], *, replay: bool) -> dict[str, Any]:
        """SEC-001: trusted runtime policy context only — never event-payload defaults."""
        kind = consumer.kind
        # Observational consumers skip mutation gates but still never authorize physical writes.
        if kind == "observational" and not consumer.mutates:
            return {
                "allow": True,
                "halt_reason": "ok",
                "skipped": True,
                "kind": kind,
                "allow_physical": False,
                "execution_authorization": False,
                "physical_writes": False,
            }

        ctx = self.policy_context
        # Payload may *request* physical writes (adversarial); never trust it for safety flags.
        payload = event.get("payload") if isinstance(event.get("payload"), Mapping) else {}
        physical_requested = bool(payload.get("physical_writes_requested")) or bool(
            ctx.physical_writes_authorized
        )
        if physical_requested or ctx.physical_writes_authorized:
            return {
                "allow": False,
                "halt_reason": "physical_writes_forbidden",
                "allow_physical": False,
                "requires_admission": True,
                "execution_authorization": False,
                "skipped": False,
                "kind": kind,
                "physical_writes": False,
                "detail": "physical_writes_held_on_bus_path",
            }

        unknown = ctx.unknown_safety_fields()
        if unknown:
            return {
                "allow": False,
                "halt_reason": "fail_closed",
                "allow_physical": False,
                "requires_admission": False,
                "execution_authorization": False,
                "skipped": False,
                "kind": kind,
                "unknown_safety": unknown,
                "detail": "unknown_safety_deny:" + ",".join(unknown),
            }

        # authorized_execution still cannot get physical writes on the bus path (held).
        if kind == "authorized_execution":
            return {
                "allow": False,
                "halt_reason": "physical_writes_forbidden",
                "allow_physical": False,
                "requires_admission": True,
                "execution_authorization": False,
                "skipped": False,
                "kind": kind,
                "detail": "authorized_execution_requires_admission_not_bus",
            }

        # simulation / mutating: evaluate from trusted context only (no payload mode/auth).
        mode = str(ctx.operating_mode or "").strip()
        if not mode or mode.lower() in {"", "unknown"}:
            return {
                "allow": False,
                "halt_reason": "fail_closed",
                "allow_physical": False,
                "requires_admission": False,
                "execution_authorization": False,
                "skipped": False,
                "kind": kind,
                "detail": "operating_mode_unknown",
            }
        # Never default empty/full to autonomous from payload — mode comes from ctx only.
        decision = evaluate_and_enforce(
            {
                "intent": "recover" if kind == "simulation" else "observe",
                "operating_mode": mode,
                "emergency_stop": ctx.emergency_stop,
                "unified_stop_active": ctx.unified_stop_active,
                "freeze_intact": ctx.freeze_intact,
                "physical_writes_requested": False,
                "path_kind": ctx.path_kind or "primary",
                "evidence_age_seconds": ctx.evidence_age_seconds,
                "max_evidence_age_seconds": ctx.max_evidence_age_seconds,
                "budget_remaining": ctx.budget_remaining,
                "in_maintenance_window": ctx.in_maintenance_window,
                "device_authorized": ctx.device_authorized,
                "action_authorized": ctx.action_authorized,
                "blast_radius_ok": ctx.blast_radius_ok,
                "enrollment_ok": ctx.enrollment_ok,
                "fencing_ok": ctx.fencing_ok,
                "detail": {
                    "consumer_id": consumer.consumer_id,
                    "event_id": event.get("event_id"),
                    "replay": replay,
                    "simulated_only": kind == "simulation",
                    "worker_id": self.worker_id,
                    "policy_source": ctx.source,
                    # Explicit: payload safety fields are ignored.
                    "payload_safety_ignored": True,
                },
            }
        )
        return {
            "allow": bool(decision.allow) and not decision.allow_physical,
            "halt_reason": decision.halt_reason,
            "allow_physical": False,
            "requires_admission": bool(decision.requires_admission),
            "execution_authorization": False,
            "skipped": False,
            "kind": kind,
            "physical_writes": False,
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

    def _acquire_consumer_claim(
        self,
        *,
        consumer_id: str,
        event_id: str,
        outbox_id: int | None,
        fencing_token: int | None,
    ) -> dict[str, Any]:
        """EDA-002/026: durable claim — clock sampled after write lock."""
        token = int(fencing_token) if fencing_token is not None else 1
        claim_token = 1
        lease_until = 0.0
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                # EDA-026: sample time only after the write lock is held.
                now = time.time()
                lease_until = now + self.lease_seconds
                if self._already_delivered(db, consumer_id, event_id):
                    db.execute("COMMIT")
                    with self._lock:
                        self._metrics.duplicates_skipped += 1
                    return {
                        "ok": False,
                        "status": "duplicate_receipt",
                        "consumer_id": consumer_id,
                        "event_id": event_id,
                    }
                row = db.execute(
                    """
                    SELECT worker_id, fencing_token, lease_expires_at, status
                    FROM bus_consumer_claims
                    WHERE consumer_id=? AND event_id=?
                    """,
                    (consumer_id, event_id),
                ).fetchone()
                if row is not None:
                    wid, ftok, lease_exp, status = row
                    if status == "completed":
                        db.execute("COMMIT")
                        with self._lock:
                            self._metrics.duplicates_skipped += 1
                            self._metrics.consumer_claims_conflicts += 1
                        return {
                            "ok": False,
                            "status": "duplicate_claim",
                            "consumer_id": consumer_id,
                            "event_id": event_id,
                            "fencing_token": int(ftok or 0),
                        }
                    active = (
                        status == "processing"
                        and lease_exp is not None
                        and float(lease_exp) > now
                    )
                    if active:
                        # EDA-002: in-flight claim blocks concurrent dispatch/replay
                        # even for the same worker (no reaffirm→double-handler).
                        db.execute("COMMIT")
                        with self._lock:
                            self._metrics.consumer_claims_conflicts += 1
                        return {
                            "ok": False,
                            "status": "claim_held",
                            "consumer_id": consumer_id,
                            "event_id": event_id,
                            "held_by": wid,
                        }
                    # Expired / released — reclaim with explicit fence.
                    # EDA-017: independently monotonic — never reuse outbox fence (no ABA).
                    next_token = int(ftok or 0) + 1
                    db.execute(
                        """
                        UPDATE bus_consumer_claims
                        SET outbox_id=?, worker_id=?, fencing_token=?, lease_expires_at=?,
                            status='processing', claimed_at=?, completed_at=NULL
                        WHERE consumer_id=? AND event_id=?
                        """,
                        (
                            outbox_id,
                            self.worker_id,
                            next_token,
                            lease_until,
                            now,
                            consumer_id,
                            event_id,
                        ),
                    )
                    db.execute("COMMIT")
                    with self._lock:
                        self._metrics.consumer_claims_acquired += 1
                    return {
                        "ok": True,
                        "status": "reclaimed",
                        "consumer_id": consumer_id,
                        "event_id": event_id,
                        "fencing_token": next_token,
                        "lease_expires_at": lease_until,
                    }
                # Fresh claim: start at 1 (independent of outbox fence).
                claim_token = 1
                db.execute(
                    """
                    INSERT INTO bus_consumer_claims(
                        consumer_id, event_id, outbox_id, worker_id, fencing_token,
                        lease_expires_at, status, claimed_at, completed_at
                    ) VALUES(?,?,?,?,?,?, 'processing', ?, NULL)
                    """,
                    (
                        consumer_id,
                        event_id,
                        outbox_id,
                        self.worker_id,
                        claim_token,
                        lease_until,
                        now,
                    ),
                )
                db.execute("COMMIT")
            except sqlite3.IntegrityError:
                db.execute("ROLLBACK")
                with self._lock:
                    self._metrics.consumer_claims_conflicts += 1
                return {
                    "ok": False,
                    "status": "claim_conflict",
                    "consumer_id": consumer_id,
                    "event_id": event_id,
                }
            except Exception:
                db.execute("ROLLBACK")
                raise
        with self._lock:
            self._metrics.consumer_claims_acquired += 1
            self._trace(
                "consumer_claim_acquired",
                consumer_id=consumer_id,
                event_id=event_id,
                outbox_id=outbox_id,
                fencing_token=claim_token,
            )
        return {
            "ok": True,
            "status": "acquired",
            "consumer_id": consumer_id,
            "event_id": event_id,
            "fencing_token": claim_token,
            "lease_expires_at": lease_until,
        }

    def _finalize_consumer_delivery(
        self,
        *,
        consumer_id: str,
        event_id: str,
        fencing_token: int,
        sequence: int,
        group: str,
        skip_receipt: bool = False,
    ) -> dict[str, Any]:
        """Complete claim + receipt; clock after write lock (EDA-002/026)."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                # EDA-026: sample time only after the write lock is held.
                now = time.time()
                cur = db.execute(
                    """
                    UPDATE bus_consumer_claims
                    SET status='completed', completed_at=?
                    WHERE consumer_id=? AND event_id=?
                      AND worker_id=? AND fencing_token=?
                      AND status='processing'
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at > ?
                    """,
                    (now, consumer_id, event_id, self.worker_id, int(fencing_token), now),
                )
                if int(cur.rowcount or 0) != 1:
                    db.execute("ROLLBACK")
                    with self._lock:
                        self._metrics.fenced_rejects += 1
                    return {
                        "ok": False,
                        "status": "claim_finalize_rejected",
                        "consumer_id": consumer_id,
                        "event_id": event_id,
                    }
                if not skip_receipt:
                    self._record_receipt(db, consumer_id, event_id)
                if sequence:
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
                        (consumer_id, group, int(sequence), now),
                    )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        with self._lock:
            self._metrics.consumer_claims_completed += 1
            if not skip_receipt:
                self._metrics.delivered += 1
        return {
            "ok": True,
            "status": "delivered_unacked" if skip_receipt else "delivered",
            "consumer_id": consumer_id,
            "event_id": event_id,
        }

    def _release_consumer_claim(
        self,
        *,
        consumer_id: str,
        event_id: str,
        fencing_token: int,
        reason: str,
    ) -> None:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                db.execute(
                    """
                    UPDATE bus_consumer_claims
                    SET status='released', completed_at=?
                    WHERE consumer_id=? AND event_id=?
                      AND worker_id=? AND fencing_token=?
                      AND status='processing'
                    """,
                    (now, consumer_id, event_id, self.worker_id, int(fencing_token)),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        with self._lock:
            self._metrics.consumer_claims_released += 1
            self._trace(
                "consumer_claim_released",
                consumer_id=consumer_id,
                event_id=event_id,
                reason=reason,
                fencing_token=fencing_token,
            )

    def consumer_claim_alive(
        self,
        *,
        consumer_id: str,
        event_id: str,
        fencing_token: int,
    ) -> bool:
        """True when this worker still owns a non-expired processing claim (EDA-010/016/026)."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                row = db.execute(
                    """
                    SELECT 1 FROM bus_consumer_claims
                    WHERE consumer_id=? AND event_id=?
                      AND worker_id=? AND fencing_token=?
                      AND status='processing'
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at > ?
                    """,
                    (consumer_id, event_id, self.worker_id, int(fencing_token), now),
                ).fetchone()
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return row is not None

    def consumer_delivery_lease_live(
        self,
        *,
        consumer_id: str,
        event_id: str,
        fencing_token: int,
    ) -> bool:
        """False when the durable consumer claim is missing or no longer live.

        Completed/released claims return True so post-UoW ``cancelled()`` does
        not treat successful finalize as cooperative cancel (EDA-010).
        A missing processing claim is fail-closed (EDA-010/011).
        """
        # Read-only snapshot: never BEGIN IMMEDIATE here — cancelled() runs on
        # the handler path and must not contend with renew/UoW write locks.
        with closing(self._connect()) as db:
            now = time.time()
            row = db.execute(
                """
                SELECT worker_id, fencing_token, lease_expires_at, status
                FROM bus_consumer_claims
                WHERE consumer_id=? AND event_id=?
                """,
                (consumer_id, event_id),
            ).fetchone()
        if not row:
            return False
        worker_id, current_token, lease_exp, status = row
        if status in {"completed", "released"}:
            return True
        if status != "processing":
            return False
        if worker_id != self.worker_id or int(current_token or 0) != int(fencing_token):
            return False
        if lease_exp is None or float(lease_exp) <= now:
            return False
        return True

    def outbox_delivery_lease_live(
        self,
        *,
        outbox_id: int,
        fencing_token: int,
    ) -> bool:
        """False when the durable outbox claim is missing or no longer live.

        Terminal ``done`` / ``dlq`` rows return True so post-UoW ``cancelled()``
        does not treat successful finalize as cooperative cancel. A missing
        processing outbox row is fail-closed.
        """
        with closing(self._connect()) as db:
            now = time.time()
            row = db.execute(
                """
                SELECT claimed_by, fencing_token, lease_expires_at, status
                FROM bus_outbox WHERE outbox_id=?
                """,
                (int(outbox_id),),
            ).fetchone()
        if not row:
            return False
        claimed_by, current_token, lease_exp, status = row
        if status in {"done", "dlq", "dlq_resolved"}:
            return True
        if status != "processing":
            return False
        if claimed_by != self.worker_id or int(current_token or 0) != int(fencing_token):
            return False
        if lease_exp is None or float(lease_exp) <= now:
            return False
        return True

    def renew_consumer_claim(
        self,
        *,
        consumer_id: str,
        event_id: str,
        fencing_token: int,
    ) -> dict[str, Any]:
        """EDA-016/026: extend consumer-claim lease; time sampled after write lock."""
        lease_until = 0.0
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                lease_until = now + self.lease_seconds
                cur = db.execute(
                    """
                    UPDATE bus_consumer_claims
                    SET lease_expires_at=?
                    WHERE consumer_id=? AND event_id=?
                      AND worker_id=? AND fencing_token=?
                      AND status='processing'
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at > ?
                    """,
                    (
                        lease_until,
                        consumer_id,
                        event_id,
                        self.worker_id,
                        int(fencing_token),
                        now,
                    ),
                )
                changed = int(cur.rowcount or 0)
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        if changed:
            with self._lock:
                self._metrics.lease_renewals += 1
                self._trace(
                    "consumer_claim_renew",
                    consumer_id=consumer_id,
                    event_id=event_id,
                    fencing_token=fencing_token,
                    lease_expires_at=lease_until,
                )
            return {
                "ok": True,
                "renewed": True,
                "consumer_id": consumer_id,
                "event_id": event_id,
                "fencing_token": int(fencing_token),
                "lease_expires_at": lease_until,
            }
        with self._lock:
            self._metrics.lease_renewal_failures += 1
            self._metrics.fenced_rejects += 1
        return {
            "ok": False,
            "renewed": False,
            "consumer_id": consumer_id,
            "event_id": event_id,
            "fencing_token": int(fencing_token),
            "reason": "consumer_claim_renew_failed",
        }

    def renew_delivery_leases(
        self,
        *,
        consumer_id: str,
        event_id: str,
        consumer_fence: int,
        outbox_id: int | None = None,
        outbox_fence: int | None = None,
    ) -> dict[str, Any]:
        """Extend consumer-claim and outbox leases in one writer transaction.

        A partial renew must not leave one lease live and the other expired.
        Expired claims are never revived (EDA-011). Time is sampled after the
        write lock (EDA-026). Replay without an outbox renews only the claim.
        """
        claim_until = 0.0
        outbox_until = 0.0
        reason = "consumer_claim_renew_failed"
        claim_changed = 0
        outbox_changed = 0
        require_outbox = outbox_id is not None and outbox_fence is not None
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                claim_until = now + self.lease_seconds
                outbox_until = claim_until
                claim_row = db.execute(
                    """
                    SELECT worker_id, fencing_token, lease_expires_at, status
                    FROM bus_consumer_claims
                    WHERE consumer_id=? AND event_id=?
                    """,
                    (consumer_id, event_id),
                ).fetchone()
                if not claim_row:
                    reason = "consumer_claim_renew_failed"
                else:
                    wid, ftok, lease_exp, status = claim_row
                    if status != "processing":
                        reason = "consumer_claim_renew_failed"
                    elif wid != self.worker_id or int(ftok or 0) != int(consumer_fence):
                        reason = "consumer_claim_renew_failed"
                    elif lease_exp is None or float(lease_exp) <= now:
                        reason = "consumer_lease_expired"
                    else:
                        cur = db.execute(
                            """
                            UPDATE bus_consumer_claims
                            SET lease_expires_at=?
                            WHERE consumer_id=? AND event_id=?
                              AND worker_id=? AND fencing_token=?
                              AND status='processing'
                              AND lease_expires_at IS NOT NULL
                              AND lease_expires_at > ?
                            """,
                            (
                                claim_until,
                                consumer_id,
                                event_id,
                                self.worker_id,
                                int(consumer_fence),
                                now,
                            ),
                        )
                        claim_changed = int(cur.rowcount or 0)
                        if not claim_changed:
                            reason = "consumer_claim_renew_failed"
                if claim_changed and require_outbox:
                    out_row = db.execute(
                        """
                        SELECT claimed_by, fencing_token, lease_expires_at, status
                        FROM bus_outbox WHERE outbox_id=?
                        """,
                        (int(outbox_id),),
                    ).fetchone()
                    if not out_row:
                        reason = "claim_missing"
                        claim_changed = 0
                    else:
                        claimed_by, current_token, lease_exp, status = out_row
                        if status != "processing":
                            reason = "not_processing"
                            claim_changed = 0
                        elif claimed_by != self.worker_id or int(current_token or 0) != int(
                            outbox_fence
                        ):
                            reason = "fencing_token_mismatch_or_lost_claim"
                            claim_changed = 0
                        elif lease_exp is None or float(lease_exp) <= now:
                            reason = "lease_expired"
                            claim_changed = 0
                        else:
                            cur = db.execute(
                                """
                                UPDATE bus_outbox
                                SET lease_expires_at=?
                                WHERE outbox_id=? AND status='processing'
                                  AND claimed_by=? AND fencing_token=?
                                  AND lease_expires_at IS NOT NULL
                                  AND lease_expires_at > ?
                                """,
                                (
                                    outbox_until,
                                    int(outbox_id),
                                    self.worker_id,
                                    int(outbox_fence),
                                    now,
                                ),
                            )
                            outbox_changed = int(cur.rowcount or 0)
                            if not outbox_changed:
                                reason = "lease_race_lost"
                                claim_changed = 0
                if claim_changed and (outbox_changed or not require_outbox):
                    db.execute("COMMIT")
                    reason = "ok"
                else:
                    db.execute("ROLLBACK")
            except Exception:
                db.execute("ROLLBACK")
                raise
        if reason == "ok":
            renew_count = 1 + (1 if require_outbox else 0)
            with self._lock:
                self._metrics.lease_renewals += renew_count
                self._trace(
                    "delivery_lease_renew",
                    consumer_id=consumer_id,
                    event_id=event_id,
                    outbox_id=outbox_id,
                    consumer_fence=int(consumer_fence),
                    outbox_fence=int(outbox_fence) if outbox_fence is not None else None,
                    lease_expires_at=claim_until,
                )
            payload = {
                "ok": True,
                "renewed": True,
                "consumer_id": consumer_id,
                "event_id": event_id,
                "fencing_token": int(consumer_fence),
                "lease_expires_at": claim_until,
                "worker_id": self.worker_id,
            }
            if require_outbox:
                payload["outbox_id"] = int(outbox_id)
                payload["outbox_fence"] = int(outbox_fence)
                payload["outbox_lease_expires_at"] = outbox_until
            return payload
        with self._lock:
            self._metrics.lease_renewal_failures += 1
            self._metrics.fenced_rejects += 1
        return {
            "ok": False,
            "renewed": False,
            "consumer_id": consumer_id,
            "event_id": event_id,
            "fencing_token": int(consumer_fence),
            "outbox_id": int(outbox_id) if outbox_id is not None else None,
            "reason": reason,
            "worker_id": self.worker_id,
        }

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
        fencing_token: int | None = None,
    ) -> bool:
        """Complete/retry/dlq only with explicit worker + fencing + non-expired lease (EDA-006/011).

        EDA-011: fencing_token is required — never inferred from DB or active-claim map.
        Match worker + fence + claim and enforce ``lease_expires_at > now`` with
        fresh time after the write lock (EDA-026).
        """
        if fencing_token is None:
            with self._lock:
                self._metrics.fenced_rejects += 1
            self._trace("fenced_reject", outbox_id=outbox_id, reason="fencing_token_required")
            return False
        token = int(fencing_token)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                row = db.execute(
                    """
                    SELECT claimed_by, lease_expires_at, fencing_token
                    FROM bus_outbox WHERE outbox_id=? AND status='processing'
                    """,
                    (outbox_id,),
                ).fetchone()
                if not row:
                    db.execute("ROLLBACK")
                    return False
                claimed_by, lease_expires, current_token = row
                current_token = int(current_token or 0)
                # Strict fencing: owner + explicit token must match (EDA-011).
                if claimed_by != self.worker_id or token != current_token:
                    db.execute("ROLLBACK")
                    with self._lock:
                        self._metrics.fenced_rejects += 1
                    return False
                lease_valid = lease_expires is not None and float(lease_expires) > now
                # Ack / DLQ require a live lease. Requeue (retry/pending) may release an
                # expired owned claim so recover/drain can continue (still fenced).
                ack_like = to_dlq or status in {"done", "dlq"}
                if ack_like and not lease_valid:
                    db.execute("ROLLBACK")
                    with self._lock:
                        self._metrics.fenced_rejects += 1
                    self._trace(
                        "fenced_reject",
                        outbox_id=outbox_id,
                        reason="lease_expired",
                        fencing_token=token,
                    )
                    return False
                try:
                    assert_outbox_transition("processing", str(status))
                except InvalidBusTransition:
                    db.execute("ROLLBACK")
                    self._trace(
                        "invalid_outbox_transition",
                        outbox_id=outbox_id,
                        from_status="processing",
                        to_status=status,
                    )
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
                if ack_like:
                    sql = (
                        f"UPDATE bus_outbox SET {', '.join(sets)} "
                        "WHERE outbox_id=? AND status='processing' "
                        "AND claimed_by=? AND fencing_token=? "
                        "AND lease_expires_at IS NOT NULL AND lease_expires_at > ?"
                    )
                    db.execute(sql, (*params, outbox_id, self.worker_id, int(token), now))
                else:
                    sql = (
                        f"UPDATE bus_outbox SET {', '.join(sets)} "
                        "WHERE outbox_id=? AND status='processing' "
                        "AND claimed_by=? AND fencing_token=?"
                    )
                    db.execute(sql, (*params, outbox_id, self.worker_id, int(token)))
                changed = db.execute("SELECT changes()").fetchone()[0]
                db.execute("COMMIT")
                return bool(changed)
            except Exception:
                db.execute("ROLLBACK")
                raise
            finally:
                with self._lock:
                    self._active_handler_claims.pop(int(outbox_id), None)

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
        # SEC-001: non-observational (and any mutate) must pass; deny on unknown safety.
        needs_gate = consumer.kind != "observational" or consumer.mutates
        if needs_gate and not gate.get("allow"):
            with self._lock:
                self._metrics.policy_denied += 1
                self._trace(
                    "policy_denied",
                    consumer_id=consumer.consumer_id,
                    event_id=event_id,
                    halt_reason=gate.get("halt_reason"),
                    replay=replay,
                    consumer_kind=consumer.kind,
                )
            halt = str(gate.get("halt_reason") or "")
            # Unknown safety / physical deny / active stop must not acknowledge the event.
            if halt in {"fail_closed", "physical_writes_forbidden", "emergency_stop"}:
                return {
                    "status": "error",
                    "consumer_id": consumer.consumer_id,
                    "event_id": event_id,
                    "error": f"policy:{halt}",
                    "physical_writes": False,
                    "gate": gate,
                }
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

        if replay or consumer.mutates or consumer.kind != "observational":
            event = dict(event)
            payload = dict(event.get("payload") or {})
            payload["physical_writes_requested"] = False
            payload["simulated_recovery"] = consumer.kind == "simulation"
            payload["replay"] = bool(replay)
            event["payload"] = payload

        # EDA-002/011: persistent consumer claim before effects; outbox fence when present.
        outbox_fence: int | None = None
        if outbox_id is not None:
            with self._lock:
                outbox_fence = self._active_handler_claims.get(int(outbox_id))
            if outbox_fence is None:
                # Process path requires matching worker+fence+claim (EDA-011).
                return {
                    "status": "error",
                    "consumer_id": consumer.consumer_id,
                    "event_id": event_id,
                    "error": "outbox_claim_fence_required",
                    "physical_writes": False,
                }

        claim = self._acquire_consumer_claim(
            consumer_id=consumer.consumer_id,
            event_id=event_id,
            outbox_id=int(outbox_id) if outbox_id is not None else None,
            fencing_token=outbox_fence,
        )
        if not claim.get("ok"):
            status = str(claim.get("status") or "claim_conflict")
            if status in {"duplicate_receipt", "duplicate_claim"}:
                return {
                    "status": "duplicate_receipt",
                    "consumer_id": consumer.consumer_id,
                    "event_id": event_id,
                }
            if status == "claim_held":
                return {
                    "status": "backpressure",
                    "consumer_id": consumer.consumer_id,
                    "event_id": event_id,
                    "error": "consumer_claim_held",
                    "held_by": claim.get("held_by"),
                }
            return {
                "status": "error",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "error": status,
            }
        claim_token = int(claim["fencing_token"])

        acquired = self._semaphore.acquire(blocking=False)
        if not acquired:
            self._release_consumer_claim(
                consumer_id=consumer.consumer_id,
                event_id=event_id,
                fencing_token=claim_token,
                reason="backpressure",
            )
            return {"status": "backpressure", "consumer_id": consumer.consumer_id}

        # EDA-010/026: renew immediately after claim+semaphore. Building the
        # execution context must not sit between claim and first renew.
        # Pair claim+outbox in one transaction so the two leases cannot diverge.
        try:
            claimed_delivery = self.renew_delivery_leases(
                consumer_id=consumer.consumer_id,
                event_id=event_id,
                consumer_fence=claim_token,
                outbox_id=int(outbox_id) if outbox_id is not None else None,
                outbox_fence=int(outbox_fence) if outbox_fence is not None else None,
            )
        except Exception as exc:  # noqa: BLE001
            claimed_delivery = {
                "renewed": False,
                "reason": f"renew_exception:{type(exc).__name__}:{exc}",
            }
        if not claimed_delivery.get("renewed"):
            self._semaphore.release()
            self._release_consumer_claim(
                consumer_id=consumer.consumer_id,
                event_id=event_id,
                fencing_token=claim_token,
                reason=str(claimed_delivery.get("reason") or "consumer_claim_renew_failed"),
            )
            return {
                "status": "error",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "error": str(claimed_delivery.get("reason") or "consumer_claim_renew_failed"),
                "physical_writes": False,
                "cancelled": True,
            }

        # EDA-010/016/017 redesign: fenced ExecutionContext + continuous claim renew
        # (dispatch outbox AND replay consumer claims). Cancel stops effects via fence.
        fencing_token = claim_token
        cid = consumer.consumer_id
        policy_generation = int(self._policy_generation)
        policy_snap: dict[str, Any] | None = None
        if self.policy_context is not None:
            pc = self.policy_context
            policy_snap = {
                "source": getattr(pc, "source", None),
                "policy_generation": policy_generation,
                "operating_mode": getattr(pc, "operating_mode", None),
                "emergency_stop": getattr(pc, "emergency_stop", None),
                "unified_stop_active": getattr(pc, "unified_stop_active", None),
                "physical_writes_authorized": getattr(
                    pc, "physical_writes_authorized", False
                ),
            }
        authoritative_event = _authoritative_event_snapshot(event)

        def _uow(effect: Callable[[Any], Any]) -> Any:
            return self._run_fenced_uow(
                delivery_holder[0],
                effect,
                skip_receipt=skip_receipt,
                allow_noop=bool(consumer.allow_noop),
                require_durable_ack=bool(consumer.require_durable_ack),
                mutates=bool(consumer.mutates),
                enforce_execution_policy=(consumer.kind != "observational" or consumer.mutates),
                authoritative_event=authoritative_event,
                allowed_projections=consumer.allowed_projections,
            )

        delivery_holder: list[ExecutionContext] = []
        delivery = make_execution_context(
            event_id=event_id,
            consumer_id=cid,
            worker_id=self.worker_id,
            consumer_fence=claim_token,
            outbox_fence=int(outbox_fence) if outbox_fence is not None else None,
            outbox_id=int(outbox_id) if outbox_id is not None else None,
            lease_owner=self.worker_id,
            idempotency_key=str(
                event.get("idempotency_key") or consumer.idempotency_key or ""
            ),
            correlation_id=event.get("correlation_id"),
            causation_id=event.get("causation_id"),
            policy_context=policy_snap,
            policy_generation=policy_generation,
            lease_seconds=self.lease_seconds,
            claim_alive=lambda: self.consumer_delivery_lease_live(
                consumer_id=cid,
                event_id=event_id,
                fencing_token=claim_token,
            ),
            policy_alive=(
                lambda generation=policy_generation: self._execution_policy_alive(generation)
            )
            if consumer.kind != "observational" or consumer.mutates
            else None,
            outbox_alive=(
                (
                    lambda oid=int(outbox_id), tok=int(outbox_fence): self.outbox_delivery_lease_live(
                        outbox_id=oid,
                        fencing_token=tok,
                    )
                )
                if outbox_id is not None and outbox_fence is not None
                else None
            ),
            run_protected=_uow,
            group=consumer.group,
            sequence=int(event.get("sequence") or 0),
            require_outbox_ownership=outbox_id is not None,
        )
        delivery_holder.append(delivery)
        if outbox_id is not None:
            with self._lock:
                self._active_delivery_renewals[int(outbox_id)] = {
                    "consumer_id": cid,
                    "event_id": event_id,
                    "consumer_fence": claim_token,
                    "outbox_id": int(outbox_id),
                    "outbox_fence": int(outbox_fence) if outbox_fence is not None else None,
                }
        renew_stop = threading.Event()
        renew_ready = threading.Event()
        last_lease_expires_at = float(claimed_delivery.get("lease_expires_at") or 0.0)

        def _signal_cancel(reason: str) -> None:
            delivery.signal_cancel(reason)
            with self._lock:
                self._metrics.lease_cancellations += 1
                self._trace(
                    "lease_renew_cancel",
                    consumer_id=cid,
                    event_id=event_id,
                    outbox_id=outbox_id,
                    fencing_token=claim_token,
                    reason=reason,
                )

        def _renew_once() -> dict[str, Any]:
            return self.renew_delivery_leases(
                consumer_id=cid,
                event_id=event_id,
                consumer_fence=claim_token,
                outbox_id=int(outbox_id) if outbox_id is not None else None,
                outbox_fence=int(outbox_fence) if outbox_fence is not None else None,
            )

        def _renew_loop() -> None:
            # Renew-then-wait. Probe cooperative cancel without treating a
            # concurrent durable-lease read as a reason to skip a still-valid
            # renew: expiry is decided by the writer transaction (EDA-011).
            nonlocal last_lease_expires_at
            first_cycle = True
            while not renew_stop.is_set():
                try:
                    if delivery.cancel_token.is_set():
                        _signal_cancel(delivery.cancel_reason())
                        break
                    if delivery._policy_alive is not None and not delivery._policy_alive():
                        _signal_cancel("policy_changed_or_stop_active")
                        break
                    renewed = _renew_once()
                    if not renewed.get("renewed"):
                        _signal_cancel(
                            str(renewed.get("reason") or "consumer_claim_renew_failed")
                        )
                        break
                    if renewed.get("lease_expires_at") is not None:
                        last_lease_expires_at = float(renewed["lease_expires_at"])
                        delivery.extend_deadline(last_lease_expires_at)
                    # Waiting batch claims must not depend on the heartbeat thread
                    # alone. This renewer is already running for the active handler.
                    waiting_renew = self._renew_waiting_batch_claims
                    if waiting_renew is not None and not self._shutdown.is_set():
                        try:
                            # This thread has just renewed its own paired leases.
                            # The independent heartbeat still covers active claims.
                            waiting_renew(outbox_id)
                        except Exception:
                            # A waiting-claim renew failure is recorded by the
                            # drain path. It must not cancel the active handler.
                            pass
                    if first_cycle:
                        renew_ready.set()
                        first_cycle = False
                except Exception as exc:  # noqa: BLE001 — renew death must cancel
                    _signal_cancel(f"renew_exception:{type(exc).__name__}:{exc}")
                    break
                remaining = (
                    last_lease_expires_at - time.time()
                    if last_lease_expires_at
                    else None
                )
                wait_s = next_renewal_wait_seconds(
                    lease_seconds=self.lease_seconds,
                    remaining_wall_seconds=remaining,
                )
                if renew_stop.wait(wait_s):
                    break
            renew_ready.set()

        # Initial paired renew before effects.
        try:
            first_delivery = _renew_once()
        except Exception as exc:  # noqa: BLE001
            first_delivery = {
                "renewed": False,
                "reason": f"renew_exception:{type(exc).__name__}:{exc}",
            }
        if not first_delivery.get("renewed"):
            _signal_cancel(
                str(first_delivery.get("reason") or "consumer_claim_renew_failed")
            )
        elif first_delivery.get("lease_expires_at") is not None:
            last_lease_expires_at = float(first_delivery["lease_expires_at"])
            delivery.extend_deadline(last_lease_expires_at)

        renew_thread: threading.Thread | None = None
        if not delivery.cancel_token.is_set():
            renew_thread = threading.Thread(
                target=_renew_loop,
                name=f"eda-fence-renew-{cid}-{event_id[:8]}",
                daemon=True,
            )
            with self._lock:
                self._renewal_threads.add(renew_thread)
            renew_thread.start()
            # Handler must not start until the renew worker has completed its
            # first cycle or the start budget elapsed. Pre-handler renew already
            # refreshed ownership, so a slow start cannot consume the whole lease.
            renew_ready.wait(timeout=renewal_interval_seconds(self.lease_seconds) * 2.0)

        handler_error: str | None = None
        result: Mapping[str, Any] | None = None
        # Propagate fence into handler event (domain-visible __delivery__/__execution__).
        fenced_event = dict(event)
        fenced_event["__delivery__"] = delivery
        fenced_event["__execution__"] = delivery
        try:
            if delivery.cancelled():
                handler_error = delivery.cancel_reason()
            else:
                delivery.ensure_active()
                result = consumer.handler(fenced_event)  # type: ignore[arg-type]
                # After fenced UoW, claim may already be completed. Ownership is
                # re-checked after the renew worker joins (EDA-010).
        except LeaseCancelledError as exc:
            handler_error = str(exc) or "lease_renewal_failed_cancelled"
        except Exception as exc:
            handler_error = f"{type(exc).__name__}:{exc}"
        finally:
            renew_stop.set()
            try:
                if renew_thread is not None and renew_thread.is_alive():
                    renew_thread.join(
                        timeout=renewal_join_timeout_seconds(self.lease_seconds)
                    )
            finally:
                if renew_thread is not None:
                    with self._lock:
                        self._renewal_threads.discard(renew_thread)
                if outbox_id is not None:
                    with self._lock:
                        self._active_delivery_renewals.pop(int(outbox_id), None)
                self._semaphore.release()

        if handler_error is None:
            # Teardown renewal is skipped once cancellation is already signalled,
            # but a cancelled delivery must still be rejected before ack even if
            # the original lease has not yet expired.
            if not delivery.cancel_token.is_set():
                claim_still_processing = False
                with closing(self._connect()) as db:
                    row = db.execute(
                        """
                        SELECT status FROM bus_consumer_claims
                        WHERE consumer_id=? AND event_id=?
                        """,
                        (cid, event_id),
                    ).fetchone()
                claim_still_processing = bool(row) and str(row[0]) == "processing"
                if claim_still_processing:
                    # Refresh ownership after the handler and after the renew worker
                    # stops so acknowledgement is not racing an in-flight renew.
                    try:
                        teardown_renew = _renew_once()
                    except Exception as exc:  # noqa: BLE001
                        teardown_renew = {
                            "renewed": False,
                            "reason": f"renew_exception:{type(exc).__name__}:{exc}",
                        }
                    if teardown_renew.get("renewed"):
                        if teardown_renew.get("lease_expires_at") is not None:
                            delivery.extend_deadline(float(teardown_renew["lease_expires_at"]))
                    else:
                        handler_error = str(
                            teardown_renew.get("reason") or "lease_renewal_failed_cancelled"
                        )
                        delivery.signal_cancel(handler_error)
            # After fenced UoW, claim may already be completed — only cancel
            # signal rejects a stale handler return (EDA-010). Check this even
            # when the renew worker already set the cancellation token.
            if handler_error is None and (
                delivery.cancel_token.is_set() or delivery.cancelled()
            ):
                handler_error = delivery.cancel_reason()
                result = None

        if handler_error is not None:
            err = handler_error
            # UoW may have already completed or rolled back the claim.
            self._release_consumer_claim(
                consumer_id=consumer.consumer_id,
                event_id=event_id,
                fencing_token=claim_token,
                reason=err,
            )
            return {
                "status": "error",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "error": err,
                "physical_writes": False,
                "cancelled": delivery.cancelled(),
            }

        result_map = dict(result) if isinstance(result, Mapping) else {"ok": True}
        if consumer.require_durable_ack and is_placeholder_ack(result_map):
            with self._lock:
                self._metrics.placeholder_acks_rejected += 1
            self._release_consumer_claim(
                consumer_id=consumer.consumer_id,
                event_id=event_id,
                fencing_token=claim_token,
                reason="placeholder_ack_forbidden",
            )
            return {
                "status": "error",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "error": "placeholder_ack_forbidden",
                "physical_writes": False,
            }

        seq = int(event.get("sequence") or 0)
        # EDA-029: never trust result_map uow_finalized — verify durable DB completion.
        durable = self._verify_durable_completion(
            consumer_id=consumer.consumer_id,
            event_id=event_id,
            fencing_token=claim_token,
            sequence=seq,
            group=consumer.group,
            require_receipt=not skip_receipt,
        )
        if durable.get("ok"):
            with self._lock:
                self._trace(
                    "delivered",
                    consumer_id=consumer.consumer_id,
                    event_id=event_id,
                    outbox_id=outbox_id,
                    replay=replay,
                    fencing_token=fencing_token,
                    uow=True,
                    durable_verified=True,
                )
            return {
                "status": "delivered",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "result": result_map,
                "physical_writes": False,
                "gate": gate,
                "uow_finalized": True,
                "durable_verified": True,
            }

        claimed_uow = bool(
            result_map.get("uow_finalized") or result_map.get("uow_committed_unacked")
        )
        if claimed_uow and not durable.get("ok"):
            # Fabricated / unrelated txn success flag without durable evidence.
            self._release_consumer_claim(
                consumer_id=consumer.consumer_id,
                event_id=event_id,
                fencing_token=claim_token,
                reason="fabricated_uow_finalized",
            )
            return {
                "status": "error",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "error": f"fabricated_uow_finalized:{durable.get('reason')}",
                "physical_writes": False,
            }

        if skip_receipt:
            # Crash-injection: effects ran but claim+receipt not finalized → redelivery.
            self._release_consumer_claim(
                consumer_id=consumer.consumer_id,
                event_id=event_id,
                fencing_token=claim_token,
                reason="delivered_unacked_crash_inject",
            )
            return {
                "status": "delivered_unacked",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "physical_writes": False,
                "gate": gate,
            }

        finalized = self._finalize_consumer_delivery(
            consumer_id=consumer.consumer_id,
            event_id=event_id,
            fencing_token=claim_token,
            sequence=seq,
            group=consumer.group,
            skip_receipt=False,
        )
        if not finalized.get("ok"):
            return {
                "status": "error",
                "consumer_id": consumer.consumer_id,
                "event_id": event_id,
                "error": str(finalized.get("status") or "claim_finalize_rejected"),
                "physical_writes": False,
            }

        with self._lock:
            self._trace(
                "delivered",
                consumer_id=consumer.consumer_id,
                event_id=event_id,
                outbox_id=outbox_id,
                replay=replay,
                fencing_token=fencing_token,
            )
        return {
            "status": str(finalized.get("status") or "delivered"),
            "consumer_id": consumer.consumer_id,
            "event_id": event_id,
            "result": result_map,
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
        # claimed rows: (outbox_id, event_id, sequence, aggregate_id, body, attempts, fencing_token)
        claimed: list[tuple] = []
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                # EDA-026: sample availability/lease clocks after write lock.
                now = time.time()
                lease_until = now + self.lease_seconds
                # EDA-008/019: only claim aggregate heads — unfinished includes DLQ.
                unresolved = tuple(sorted(OUTBOX_UNRESOLVED))
                placeholders = ",".join("?" for _ in unresolved)
                rows = db.execute(
                    f"""
                    SELECT outbox_id, event_id, sequence, aggregate_id, body, attempts, fencing_token
                    FROM bus_outbox AS o
                    WHERE status IN ('pending', 'retry') AND available_at <= ?
                      AND NOT EXISTS (
                        SELECT 1 FROM bus_outbox AS earlier
                        WHERE earlier.aggregate_id = o.aggregate_id
                          AND earlier.status IN ({placeholders})
                          AND (
                            COALESCE(earlier.sequence, 0) < COALESCE(o.sequence, 0)
                            OR (
                              COALESCE(earlier.sequence, 0) = COALESCE(o.sequence, 0)
                              AND earlier.outbox_id < o.outbox_id
                            )
                          )
                      )
                    ORDER BY aggregate_id ASC, sequence ASC, outbox_id ASC
                    LIMIT ?
                    """,
                    (now, *unresolved, batch_limit),
                ).fetchall()
                for row in rows:
                    next_token = int(row[6] or 0) + 1
                    db.execute(
                        """
                        UPDATE bus_outbox
                        SET status='processing', claimed_by=?, lease_expires_at=?, fencing_token=?
                        WHERE outbox_id=? AND status IN ('pending','retry')
                        """,
                        (self.worker_id, lease_until, next_token, row[0]),
                    )
                    if db.execute("SELECT changes()").fetchone()[0]:
                        claimed.append(
                            (row[0], row[1], row[2], row[3], row[4], row[5], next_token)
                        )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

        # EDA-010: refresh every claimed outbox lease before any delivery setup.
        # Batch claim starts the lease clock; later json/policy work must not be
        # the first renew. EDA-011 still refuses an already-expired lease.
        # Record each result: a failed row must not dispatch. Successful rows
        # continue only while that row's own lease is still owned.
        pending_deadlines: dict[int, float] = {}
        failed_batch_renew: dict[int, str] = {}
        for claimed_row in claimed:
            claimed_oid = int(claimed_row[0])
            claimed_tok = int(claimed_row[6])
            try:
                batch_renew = self.renew_lease(claimed_oid, claimed_tok)
            except Exception as exc:  # noqa: BLE001 — fail closed; do not leave processing
                failed_batch_renew[claimed_oid] = (
                    f"renew_exception:{type(exc).__name__}:{exc}"
                )
                continue
            if batch_renew.get("renewed") and batch_renew.get("lease_expires_at") is not None:
                pending_deadlines[claimed_oid] = float(batch_renew["lease_expires_at"])
            if not batch_renew.get("renewed"):
                failed_batch_renew[claimed_oid] = str(
                    batch_renew.get("reason") or "outbox_claim_renew_failed"
                )

        delivered = 0
        retried = 0
        dlq = 0
        unavailable = 0
        deferred_no_consumer = 0
        completion_rejected = 0
        results: list[dict[str, Any]] = []
        blocked_aggregates: dict[str, float] = {}

        with self._lock:
            consumers = list(self._consumers.values())

        # Later claimed rows must not expire while an earlier handler runs.
        heartbeat_stop = threading.Event()
        pending_claimed = {
            int(row[0]): int(row[6])
            for row in claimed
            if int(row[0]) not in failed_batch_renew
        }
        heartbeat_failed = failed_batch_renew

        fresh_window = renewal_interval_seconds(self.lease_seconds) / 2

        def _renew_pending_claims(already_renewed: int | None = None) -> float | None:
            """Renew waiting batch claims. Pending ownership must not depend on handler progress."""
            with self._lock:
                snapshot = list(pending_claimed.items())
                active = set(self._active_handler_claims)
            soonest = None
            for claimed_oid, claimed_tok in snapshot:
                if claimed_oid in active:
                    continue
                with self._lock:
                    if claimed_oid not in pending_claimed:
                        continue
                    # Coalesce redundant writes immediately after a successful
                    # renewal. A cached deadline never authorizes delivery.
                    remaining = pending_deadlines.get(claimed_oid, 0.0) - time.time()
                    if self.lease_seconds - fresh_window < remaining <= self.lease_seconds:
                        soonest = remaining if soonest is None else min(soonest, remaining)
                        continue
                try:
                    renewed = self.renew_lease(
                        claimed_oid, claimed_tok, record_failure=False
                    )
                except Exception as exc:  # noqa: BLE001
                    with self._lock:
                        heartbeat_failed[claimed_oid] = (
                            f"renew_exception:{type(exc).__name__}:{exc}"
                        )
                        pending_claimed.pop(claimed_oid, None)
                        pending_deadlines.pop(claimed_oid, None)
                        self._metrics.fenced_rejects += 1
                        self._metrics.lease_renewal_failures += 1
                    continue
                if not renewed.get("renewed"):
                    reason = str(
                        renewed.get("reason") or "outbox_claim_renew_failed"
                    )
                    with self._lock:
                        pending_claimed.pop(claimed_oid, None)
                        pending_deadlines.pop(claimed_oid, None)
                        # A row that already left processing is no longer a
                        # heartbeat target; do not treat that as lease loss.
                        if reason not in {"not_processing"}:
                            heartbeat_failed[claimed_oid] = reason
                            self._metrics.fenced_rejects += 1
                            self._metrics.lease_renewal_failures += 1
                    continue
                expires = renewed.get("lease_expires_at")
                if expires is not None:
                    deadline = float(expires)
                    with self._lock:
                        if claimed_oid in pending_claimed:
                            pending_deadlines[claimed_oid] = deadline
                    remaining = deadline - time.time()
                    soonest = remaining if soonest is None else min(soonest, remaining)
            # The drain thread is inside the handler, and the batch skip above
            # leaves the active claim on the fence renewer alone. Renew it here
            # too so one stalled renewer cannot expire a live handler lease.
            # An already-expired lease still fails closed inside renew_delivery_leases.
            with self._lock:
                active_specs = list(self._active_delivery_renewals.items())
            for active_oid, spec in active_specs:
                if active_oid == already_renewed:
                    continue
                try:
                    active_renewed = self.renew_delivery_leases(
                        consumer_id=spec["consumer_id"],
                        event_id=spec["event_id"],
                        consumer_fence=spec["consumer_fence"],
                        outbox_id=spec["outbox_id"],
                        outbox_fence=spec["outbox_fence"],
                    )
                except Exception:
                    continue
                if not active_renewed.get("renewed"):
                    reason = str(active_renewed.get("reason") or "consumer_claim_renew_failed")
                    if reason not in {"not_processing", "consumer_claim_renew_failed"}:
                        with self._lock:
                            heartbeat_failed[int(active_oid)] = reason
                            self._metrics.fenced_rejects += 1
                            self._metrics.lease_renewal_failures += 1
                    continue
                expires = active_renewed.get("lease_expires_at")
                if expires is not None:
                    remaining = float(expires) - time.time()
                    soonest = remaining if soonest is None else min(soonest, remaining)
            return soonest

        self._renew_waiting_batch_claims = _renew_pending_claims

        def _heartbeat_claimed_outbox() -> None:
            # Renew immediately. Waiting a full interval first lets a short lease
            # expire before the heartbeat has protected later claims.
            while not heartbeat_stop.is_set() and not self._shutdown.is_set():
                remaining = _renew_pending_claims()
                wait_s = next_renewal_wait_seconds(
                    lease_seconds=self.lease_seconds,
                    remaining_wall_seconds=remaining,
                )
                # Wake for drain completion or shutdown. Waiting only on
                # heartbeat_stop leaves shutdown blocked until the handler's
                # own timeout, and the active claim is no longer processing.
                deadline = time.monotonic() + wait_s
                while not heartbeat_stop.is_set() and not self._shutdown.is_set():
                    left = deadline - time.monotonic()
                    if left <= 0:
                        break
                    if heartbeat_stop.wait(min(0.05, left)):
                        break

        heartbeat_thread: threading.Thread | None = None
        if pending_claimed:
            heartbeat_thread = threading.Thread(
                target=_heartbeat_claimed_outbox,
                name=f"eda-batch-renew-{self.worker_id}",
                daemon=True,
            )
            with self._lock:
                self._renewal_threads.add(heartbeat_thread)
            heartbeat_thread.start()

        try:
                for outbox_id, event_id, sequence, aggregate_id, body, attempts, fencing_token in claimed:
                    # Refresh waiting claims on the drain thread before this row
                    # starts. Heartbeat remains responsible while the handler runs.
                    _renew_pending_claims()
                    if self._shutdown.is_set():
                        # EDA-009: requeue idle remaining claims; keep any active handler claims.
                        with self._lock:
                            active = set(self._active_handler_claims)
                        self.recover_inflight(
                            only_expired=False,
                            worker_id=self.worker_id,
                            exclude_outbox_ids=active,
                        )
                        break
                    agg = str(aggregate_id)
                    token = int(fencing_token)
                    if int(outbox_id) in failed_batch_renew:
                        with self._lock:
                            pending_claimed.pop(int(outbox_id), None)
                            pending_deadlines.pop(int(outbox_id), None)
                        # Confirmed lease loss / failed batch renew: never dispatch.
                        # Do not renew again here — that would attempt to resurrect.
                        reason = failed_batch_renew[int(outbox_id)]
                        ok = self._complete_outbox(
                            outbox_id=int(outbox_id),
                            status="retry",
                            last_error=reason,
                            available_at=time.time(),
                            fencing_token=token,
                        )
                        if ok:
                            retried += 1
                            with self._lock:
                                self._metrics.retries += 1
                        else:
                            # Requeue failed (lost fence or DB error): recover this row
                            # only. Sibling claimed rows must keep their own leases.
                            completion_rejected += 1
                            sibling_ids = {
                                int(row[0]) for row in claimed if int(row[0]) != int(outbox_id)
                            }
                            with self._lock:
                                active = set(self._active_handler_claims)
                            self.recover_inflight(
                                only_expired=False,
                                worker_id=self.worker_id,
                                exclude_outbox_ids=sibling_ids | active,
                            )
                        results.append(
                            {
                                "status": "error",
                                "outbox_id": outbox_id,
                                "error": reason,
                                "dispatched": False,
                            }
                        )
                        continue
                    if agg in blocked_aggregates:
                        with self._lock:
                            pending_claimed.pop(int(outbox_id), None)
                            pending_deadlines.pop(int(outbox_id), None)
                        # Preserve per-aggregate order under retry: do not leapfrog.
                        self._complete_outbox(
                            outbox_id=int(outbox_id),
                            status="pending",
                            last_error="aggregate_blocked_by_prior_retry",
                            available_at=blocked_aggregates[agg],
                            fencing_token=token,
                        )
                        results.append({"status": "aggregate_blocked", "outbox_id": outbox_id, "aggregate_id": agg})
                        continue
                    event = json.loads(body)
                    clamp_event_authority(event)
                    if sequence and not event.get("sequence"):
                        event["sequence"] = sequence

                    if not consumers:
                        with self._lock:
                            pending_claimed.pop(int(outbox_id), None)
                            pending_deadlines.pop(int(outbox_id), None)
                        # Do not mark done when no handlers are registered — leave recoverable.
                        self._complete_outbox(
                            outbox_id=int(outbox_id),
                            status="pending",
                            last_error="no_consumers_registered",
                            available_at=time.time(),
                            fencing_token=token,
                        )
                        deferred_no_consumer += 1
                        results.append({"status": "no_consumers", "outbox_id": outbox_id})
                        continue

                    # Mark claim active before handlers run (EDA-009 retention under shutdown).
                    # Keep the row in the pending set until this handoff renew succeeds,
                    # so the heartbeat still covers the gap before the handler renewer starts.
                    with self._lock:
                        self._active_handler_claims[int(outbox_id)] = token
                    # EDA-010: refresh the outbox lease immediately after claim. Delivery
                    # setup must not be the first renew — scheduler delay can exceed a
                    # short lease and EDA-011 then correctly refuses the expired renew.
                    claimed_renew = self.renew_lease(int(outbox_id), token)
                    with self._lock:
                        pending_claimed.pop(int(outbox_id), None)
                        pending_deadlines.pop(int(outbox_id), None)
                    if not claimed_renew.get("renewed"):
                        self._complete_outbox(
                            outbox_id=int(outbox_id),
                            status="retry",
                            last_error=str(claimed_renew.get("reason") or "outbox_claim_renew_failed"),
                            available_at=time.time(),
                            fencing_token=token,
                        )
                        retried += 1
                        results.append(
                            {
                                "status": "error",
                                "outbox_id": outbox_id,
                                "error": str(claimed_renew.get("reason") or "outbox_claim_renew_failed"),
                            }
                        )
                        with self._lock:
                            self._active_handler_claims.pop(int(outbox_id), None)
                        continue

                    any_unavailable = False
                    any_error = False
                    last_error = None
                    matched = 0
                    try:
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
                                fencing_token=token,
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
                                fencing_token=token,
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
                                    fencing_token=token,
                                )
                                if ok:
                                    dlq += 1
                                    with self._lock:
                                        self._metrics.dlq += 1
                                else:
                                    completion_rejected += 1
                                    results.append(
                                        {
                                            "status": "completion_rejected",
                                            "outbox_id": outbox_id,
                                            "intended": "dlq",
                                        }
                                    )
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
                                    fencing_token=token,
                                )
                                if ok:
                                    retried += 1
                                    with self._lock:
                                        self._metrics.retries += 1
                                else:
                                    completion_rejected += 1
                                    results.append(
                                        {
                                            "status": "completion_rejected",
                                            "outbox_id": outbox_id,
                                            "intended": "retry",
                                        }
                                    )
                        else:
                            # EDA-020: never pretend done when fenced complete rejects.
                            ok = self._complete_outbox(
                                outbox_id=int(outbox_id),
                                status="done",
                                attempts=int(attempts),
                                fencing_token=token,
                            )
                            if not ok:
                                completion_rejected += 1
                                results.append(
                                    {
                                        "status": "completion_rejected",
                                        "outbox_id": outbox_id,
                                        "intended": "done",
                                    }
                                )
                                # Leave recoverable — expire→recover path; do not mark done.
                    finally:
                        with self._lock:
                            self._active_handler_claims.pop(int(outbox_id), None)

        finally:
            self._renew_waiting_batch_claims = None
            heartbeat_stop.set()
            if heartbeat_thread is not None and heartbeat_thread.is_alive():
                heartbeat_thread.join(
                    timeout=renewal_join_timeout_seconds(self.lease_seconds)
                )
            if heartbeat_thread is not None:
                with self._lock:
                    self._renewal_threads.discard(heartbeat_thread)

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
                completion_rejected=completion_rejected,
                worker_id=self.worker_id,
            )

        incomplete = completion_rejected > 0
        return {
            "ok": not incomplete,
            "status": "incomplete" if incomplete else "drained",
            "claimed": len(claimed),
            "delivered": delivered,
            "retried": retried,
            "dlq": dlq,
            "unavailable": unavailable,
            "deferred_no_consumer": deferred_no_consumer,
            "completion_rejected": completion_rejected,
            "results": results,
            "physical_writes": False,
            "execution_authorization": False,
            "worker_id": self.worker_id,
            "delivery_semantics": "at_least_once",
        }

    def _verify_durable_completion(
        self,
        *,
        consumer_id: str,
        event_id: str,
        fencing_token: int,
        sequence: int,
        group: str,
        require_receipt: bool = True,
    ) -> dict[str, Any]:
        """EDA-029: verify durable claim(+receipt)+checkpoint for this attempt."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    """
                    SELECT worker_id, fencing_token, status
                    FROM bus_consumer_claims
                    WHERE consumer_id=? AND event_id=?
                    """,
                    (consumer_id, event_id),
                ).fetchone()
                if row is None:
                    db.execute("COMMIT")
                    return {"ok": False, "reason": "claim_missing"}
                wid, ftok, status = row
                if status != "completed":
                    db.execute("COMMIT")
                    return {"ok": False, "reason": "claim_not_completed"}
                if wid != self.worker_id or int(ftok or 0) != int(fencing_token):
                    db.execute("COMMIT")
                    return {"ok": False, "reason": "claim_attempt_mismatch"}
                if require_receipt:
                    receipt = db.execute(
                        "SELECT 1 FROM bus_receipts WHERE consumer_id=? AND event_id=?",
                        (consumer_id, event_id),
                    ).fetchone()
                    if receipt is None:
                        db.execute("COMMIT")
                        return {"ok": False, "reason": "receipt_missing"}
                if sequence:
                    cp = db.execute(
                        """
                        SELECT last_sequence FROM bus_checkpoints
                        WHERE consumer_id=? AND group_name=?
                        """,
                        (consumer_id, group),
                    ).fetchone()
                    if cp is None or int(cp[0] or 0) < int(sequence):
                        db.execute("COMMIT")
                        return {"ok": False, "reason": "checkpoint_missing"}
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {
            "ok": True,
            "consumer_id": consumer_id,
            "event_id": event_id,
            "fencing_token": int(fencing_token),
        }

    def _validate_auth_identity(
        self, policy: BusPolicyContext, *, authorized_by: str
    ) -> AuthIdentity:
        """ARCH-006: request-scoped identity; reject reuse / stale generation."""
        ident = policy.auth_identity
        if not isinstance(ident, AuthIdentity):
            # Migrate detail.authenticated_caller only when a fresh request_id is present.
            detail = dict(policy.detail or {})
            caller = str(detail.get("authenticated_caller") or "").strip()
            req = str(detail.get("auth_request_id") or "").strip()
            if not caller or not req:
                raise ValueError("dlq_resolve_requires_auth_identity")
            ident = AuthIdentity(
                caller=caller,
                request_id=req,
                issued_at=float(detail.get("auth_issued_at") or time.time()),
                policy_generation=int(policy.policy_generation or 0),
            )
        if str(ident.caller) != str(authorized_by):
            raise ValueError("dlq_resolve_impersonation_rejected")
        if int(ident.policy_generation) != int(policy.policy_generation or 0):
            raise ValueError("dlq_resolve_stale_auth_identity")
        if int(ident.policy_generation) != int(self._policy_generation):
            raise ValueError("dlq_resolve_policy_changed")
        with self._lock:
            if ident.request_id in self._consumed_auth_request_ids:
                raise ValueError("dlq_resolve_auth_identity_reused")
        # Durable reuse check (cross-worker / process restart).
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT 1 FROM bus_auth_consumed_requests WHERE request_id=?",
                (str(ident.request_id),),
            ).fetchone()
            if row is not None:
                raise ValueError("dlq_resolve_auth_identity_reused")
        return ident

    def _assert_dlq_policy_still_allows(
        self,
        *,
        who: str,
        src: str,
        expected_generation: int,
        pending_identity: AuthIdentity,
        db: sqlite3.Connection | None = None,
    ) -> None:
        """ARCH-006: re-validate E-Stop / revoke / policy-gen inside write txn."""
        policy = self.policy_context
        if not isinstance(policy, BusPolicyContext):
            raise ValueError("dlq_resolve_policy_unavailable")
        unknown = policy.unknown_safety_fields()
        if unknown:
            raise ValueError(f"dlq_resolve_fail_closed:{','.join(unknown)}")
        if policy.emergency_stop or policy.unified_stop_active:
            raise ValueError("dlq_resolve_denied_stop_active")
        if policy.action_authorized is not True or policy.fencing_ok is not True:
            raise ValueError("dlq_resolve_denied_policy")
        if src != str(policy.source or ""):
            raise ValueError("dlq_resolve_fabricated_auth_source")
        if int(self._policy_generation) != int(expected_generation):
            raise ValueError("dlq_resolve_policy_changed")
        if int(policy.policy_generation or 0) != int(expected_generation):
            raise ValueError("dlq_resolve_policy_changed")
        if int(pending_identity.policy_generation) != int(expected_generation):
            raise ValueError("dlq_resolve_stale_auth_identity")
        # Durable generation must match across workers sharing this DB.
        durable_gen = self._read_durable_policy_generation(db)
        if durable_gen is None or int(durable_gen) != int(expected_generation):
            raise ValueError("dlq_resolve_policy_changed")
        detail = dict(policy.detail or {})
        allowed_ops = detail.get("authorized_operators")
        if not isinstance(allowed_ops, (list, tuple, set, frozenset)):
            raise ValueError("dlq_resolve_requires_authorized_operators")
        if who not in {str(x) for x in allowed_ops}:
            raise ValueError("dlq_resolve_fabricated_authorized_by")
        revoked_raw = detail.get("revoked_operators") or ()
        revoked_set = (
            {str(x) for x in revoked_raw}
            if isinstance(revoked_raw, (list, tuple, set, frozenset))
            else set()
        )
        if who in revoked_set:
            raise ValueError("dlq_resolve_operator_revoked")

    def _consume_auth_identity_on_conn(
        self, db: sqlite3.Connection, ident: AuthIdentity
    ) -> None:
        """ARCH-006: durable single-use request_id inside the write txn."""
        try:
            db.execute(
                """
                INSERT INTO bus_auth_consumed_requests(
                    request_id, caller, policy_generation, worker_id, consumed_at
                ) VALUES(?,?,?,?,?)
                """,
                (
                    str(ident.request_id),
                    str(ident.caller),
                    int(ident.policy_generation),
                    self.worker_id,
                    time.time(),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError("dlq_resolve_auth_identity_reused") from exc

    def resolve_dlq(
        self,
        *,
        event_id: str | None = None,
        resolution_type: str | None = None,
        reason: str | None = None,
        authorized_by: str | None = None,
        auth_source: str | None = None,
        compensation_evidence: Mapping[str, Any] | str | None = None,
        limit: int = 100,
        resolution: str | None = None,
    ) -> dict[str, Any]:
        """EDA-019/023/SEC-002/ARCH-006: auditable DLQ resolve via trusted policy.

        Requires ``event_id``, typed resolution, reason, and request-scoped
        ``AuthIdentity`` bound to the authenticated caller + operator allowlist.
        Compensated requires production-grade verifier attestation (hermetic mint
        alone is not actual-compensation proof). Auth is revalidated and request_id
        consumed durably inside the write transaction.
        """
        # Reject legacy silent / incomplete resolve (EDA-023).
        if resolution is not None and resolution_type is None:
            raise ValueError("dlq_resolve_requires_explicit_resolution_type")
        if not event_id:
            raise ValueError("dlq_resolve_requires_event_id")
        rtype = str(resolution_type or "").strip()
        if rtype not in {"retry", "compensated", "approved_skip"}:
            raise ValueError(f"invalid_dlq_resolution_type:{rtype}")
        why = str(reason or "").strip()
        if not why:
            raise ValueError("dlq_resolve_requires_reason")
        who = str(authorized_by or "").strip()
        src = str(auth_source or "").strip()
        if not who or not src:
            raise ValueError("dlq_resolve_requires_trusted_auth")
        # SEC-002: policy boundary — authenticated caller + op auth.
        policy = self.policy_context
        if not isinstance(policy, BusPolicyContext):
            raise ValueError("dlq_resolve_policy_unavailable")
        unknown = policy.unknown_safety_fields()
        if unknown:
            raise ValueError(f"dlq_resolve_fail_closed:{','.join(unknown)}")
        if policy.emergency_stop or policy.unified_stop_active:
            raise ValueError("dlq_resolve_denied_stop_active")
        if policy.action_authorized is not True or policy.fencing_ok is not True:
            raise ValueError("dlq_resolve_denied_policy")
        if src != str(policy.source or ""):
            raise ValueError("dlq_resolve_fabricated_auth_source")
        detail = dict(policy.detail or {})
        allowed_ops = detail.get("authorized_operators")
        if not isinstance(allowed_ops, (list, tuple, set, frozenset)):
            raise ValueError("dlq_resolve_requires_authorized_operators")
        allowed_set = {str(x) for x in allowed_ops}
        if who not in allowed_set:
            raise ValueError("dlq_resolve_fabricated_authorized_by")
        revoked_raw = detail.get("revoked_operators") or ()
        if isinstance(revoked_raw, (list, tuple, set, frozenset)):
            revoked_set = {str(x) for x in revoked_raw}
        else:
            revoked_set = set()
        if who in revoked_set:
            raise ValueError("dlq_resolve_operator_revoked")
        # ARCH-006: validate identity; durable consume happens inside write txn.
        pending_identity = self._validate_auth_identity(policy, authorized_by=who)
        expected_generation = int(self._policy_generation)
        evidence_json: str | None = None
        if rtype == "compensated":
            verifier = self.compensation_verifier
            if verifier is None:
                raise ValueError("compensation_verifier_unavailable")
            # SEC-002: hermetic cannot enable prod compensation.
            if isinstance(verifier, HermeticCompensationVerifier):
                if not self.allow_test_faults:
                    raise ValueError(
                        "compensation_hermetic_forbidden_outside_test_faults"
                    )
                if not bool(getattr(verifier, "accept_as_actual_proof", False)):
                    raise ValueError("compensation_hermetic_not_actual_proof")
            attested = verifier.verify(
                compensation_evidence,
                event_id=str(event_id),
                operator=who,
                outcome="compensated",
            )
            evidence_json = json.dumps(attested.as_dict(), sort_keys=True, default=str)
        dest = "pending" if rtype == "retry" else "dlq_resolved"
        try:
            assert_outbox_transition("dlq", dest)
        except InvalidBusTransition as exc:
            raise ValueError(f"invalid_dlq_resolution_status:{dest}") from exc
        lim = max(1, min(int(limit), 1000))
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                # ARCH-006: re-check revoke / E-Stop / policy-gen under write lock.
                self._assert_dlq_policy_still_allows(
                    who=who,
                    src=src,
                    expected_generation=expected_generation,
                    pending_identity=pending_identity,
                    db=db,
                )
                if self.allow_test_faults and callable(self._dlq_resolve_pre_write_hook):
                    hook = self._dlq_resolve_pre_write_hook
                    try:
                        hook(db)  # type: ignore[misc]
                    except TypeError:
                        hook()
                    self._assert_dlq_policy_still_allows(
                        who=who,
                        src=src,
                        expected_generation=expected_generation,
                        pending_identity=pending_identity,
                        db=db,
                    )
                self._consume_auth_identity_on_conn(db, pending_identity)
                now = time.time()
                rows = db.execute(
                    """
                    SELECT outbox_id, event_id FROM bus_outbox
                    WHERE status='dlq' AND event_id=?
                    ORDER BY aggregate_id ASC, sequence ASC, outbox_id ASC
                    LIMIT ?
                    """,
                    (str(event_id), lim),
                ).fetchall()
                n = 0
                for oid, eid in rows:
                    if dest == "pending":
                        cur = db.execute(
                            """
                            UPDATE bus_outbox
                            SET status='pending', claimed_by=NULL, lease_expires_at=NULL,
                                available_at=?, attempts=0, last_error=?
                            WHERE outbox_id=? AND status='dlq'
                            """,
                            (now, f"dlq_resolved_retry:{why}", int(oid)),
                        )
                    else:
                        cur = db.execute(
                            """
                            UPDATE bus_outbox
                            SET status='dlq_resolved', claimed_by=NULL, lease_expires_at=NULL
                            WHERE outbox_id=? AND status='dlq'
                            """,
                            (int(oid),),
                        )
                    changed = int(cur.rowcount or 0)
                    if changed:
                        db.execute(
                            """
                            INSERT INTO bus_dlq_resolutions(
                                outbox_id, event_id, resolution_type, reason,
                                authorized_by, auth_source, compensation_evidence, created_at
                            ) VALUES(?,?,?,?,?,?,?,?)
                            """,
                            (
                                int(oid),
                                str(eid),
                                rtype,
                                why,
                                who,
                                src,
                                evidence_json,
                                now,
                            ),
                        )
                        n += changed
                # ARCH-006 linearization: final auth check at commit boundary.
                if self.allow_test_faults and callable(self._dlq_resolve_pre_commit_hook):
                    hook = self._dlq_resolve_pre_commit_hook
                    try:
                        hook(db)  # type: ignore[misc]
                    except TypeError:
                        hook()
                self._assert_dlq_policy_still_allows(
                    who=who,
                    src=src,
                    expected_generation=expected_generation,
                    pending_identity=pending_identity,
                    db=db,
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        with self._lock:
            self._consumed_auth_request_ids.add(str(pending_identity.request_id))
        self._trace(
            "dlq_resolved",
            resolved=n,
            resolution_type=rtype,
            event_id=event_id,
            authorized_by=who,
            auth_source=src,
        )
        return {
            "ok": True,
            "resolved": n,
            "resolution_type": rtype,
            "resolution": dest,
            "event_id": str(event_id),
            "reason": why,
            "authorized_by": who,
            "auth_source": src,
            "compensation_evidence": evidence_json,
            "physical_writes": False,
        }

    def replay(
        self,
        *,
        sequence: int = 0,
        up_to: int | None = None,
        consumer_ids: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            registered = dict(self._consumers)
            consumers = list(registered.values())
        # EDA-024: reject replay with no required consumers — including [].
        if consumer_ids is not None and len(list(consumer_ids)) == 0:
            return {
                "ok": False,
                "status": "no_replay_consumers",
                "events": 0,
                "delivered": 0,
                "errors": 1,
                "physical_writes": False,
                "execution_authorization": False,
                "simulated_only": True,
                "delivery_semantics": "at_least_once",
            }
        if not consumers and consumer_ids is None:
            return {
                "ok": False,
                "status": "no_replay_consumers",
                "events": 0,
                "delivered": 0,
                "errors": 1,
                "physical_writes": False,
                "execution_authorization": False,
                "simulated_only": True,
                "delivery_semantics": "at_least_once",
            }
        # EDA-014: reject unknown replay consumer ids (fail closed).
        if consumer_ids is not None:
            allow = [str(c) for c in consumer_ids]
            unknown = [cid for cid in allow if cid not in registered]
            if unknown:
                return {
                    "ok": False,
                    "status": "unknown_replay_consumers",
                    "unknown_consumers": unknown,
                    "events": 0,
                    "delivered": 0,
                    "errors": len(unknown),
                    "physical_writes": False,
                    "execution_authorization": False,
                    "simulated_only": True,
                    "delivery_semantics": "at_least_once",
                }
            allow_set = set(allow)
            consumers = [c for c in consumers if c.consumer_id in allow_set]
            if not consumers:
                return {
                    "ok": False,
                    "status": "no_replay_consumers",
                    "events": 0,
                    "delivered": 0,
                    "errors": 1,
                    "physical_writes": False,
                    "execution_authorization": False,
                    "simulated_only": True,
                    "delivery_semantics": "at_least_once",
                }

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
        exclude_outbox_ids: set[int] | Sequence[int] | None = None,
    ) -> dict[str, Any]:
        """Requeue processing rows. Never steals active non-expired foreign leases.

        ``exclude_outbox_ids`` (EDA-009) keeps active handler claims leased.
        """
        wid = worker_id
        excluded = {int(x) for x in (exclude_outbox_ids or ())}
        exclude_sql = ""
        exclude_params: list[Any] = []
        if excluded:
            placeholders = ",".join("?" for _ in excluded)
            exclude_sql = f" AND outbox_id NOT IN ({placeholders})"
            exclude_params = list(excluded)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                # EDA-026: expiry clock sampled after write lock under contention.
                now = time.time()
                if self.single_process and not only_expired and wid is None:
                    cur = db.execute(
                        f"""
                        UPDATE bus_outbox
                        SET status='pending', available_at=?, claimed_by=NULL, lease_expires_at=NULL
                        WHERE status='processing'{exclude_sql}
                        """,
                        (now, *exclude_params),
                    )
                elif wid is not None and not only_expired:
                    cur = db.execute(
                        f"""
                        UPDATE bus_outbox
                        SET status='pending', available_at=?, claimed_by=NULL, lease_expires_at=NULL
                        WHERE status='processing' AND claimed_by=?{exclude_sql}
                        """,
                        (now, wid, *exclude_params),
                    )
                elif only_expired:
                    # Expired leases OR null lease (legacy) — do not touch active foreign leases.
                    # Do not reclaim this worker's non-expired active handler claims when excluded.
                    cur = db.execute(
                        f"""
                        UPDATE bus_outbox
                        SET status='pending', available_at=?, claimed_by=NULL, lease_expires_at=NULL
                        WHERE status='processing'
                          AND (
                            lease_expires_at IS NULL
                            OR lease_expires_at <= ?
                            OR claimed_by = ?
                          ){exclude_sql}
                        """,
                        (now, now, self.worker_id, *exclude_params),
                    )
                else:
                    cur = db.execute(
                        f"""
                        UPDATE bus_outbox
                        SET status='pending', available_at=?, claimed_by=NULL, lease_expires_at=NULL
                        WHERE status='processing' AND claimed_by=?{exclude_sql}
                        """,
                        (now, self.worker_id, *exclude_params),
                    )
                n = int(cur.rowcount or 0)
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        with self._lock:
            self._metrics.recoveries += n
            self._trace(
                "recover_inflight",
                requeued=n,
                only_expired=only_expired,
                worker_id=wid or self.worker_id,
                excluded=len(excluded),
            )
        return {
            "ok": True,
            "requeued": n,
            "only_expired": only_expired,
            "worker_id": wid or self.worker_id,
            "excluded": len(excluded),
        }

    def outbox_status_counts(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT status, COUNT(*) FROM bus_outbox GROUP BY status"
            ).fetchall()
        return {str(status): int(count) for status, count in rows}


class EventBusDispatcher:
    """Bounded lifecycle for drain loops — start / stop / restart-safe (EDA-013).

    ARCH-004 / redesign: formal states configured → healthy → processing → degraded → stopped.
    Invalid jumps are rejected via ``assert_dispatcher_transition``.
    """

    LIFECYCLE_STATES = DISPATCHER_STATES

    def __init__(
        self,
        bus: SqliteEventBus,
        *,
        idle_sleep: float = 0.01,
        max_backoff_seconds: float = 2.0,
    ):
        self.bus = bus
        self.idle_sleep = float(idle_sleep)
        self.max_backoff_seconds = max(idle_sleep, float(max_backoff_seconds))
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._running = False
        self._ever_started = False
        self._lock = threading.RLock()
        self._consecutive_errors = 0
        self._last_drain_at: float | None = None
        self._last_error: str | None = None
        self._last_ok_at: float | None = None
        self._drains = 0
        self._last_claimed: int = 0
        self._processing = False
        self._lifecycle_state = "configured"

    def _set_lifecycle(self, nxt: str) -> None:
        """Apply a formal dispatcher transition (no-op when already in ``nxt``)."""
        cur = self._lifecycle_state
        if cur == nxt:
            return
        assert_dispatcher_transition(cur, nxt)
        self._lifecycle_state = nxt

    def start(self) -> dict[str, Any]:
        with self._lock:
            # EDA-013: no duplicate threads — alive thread wins over stale _running flag.
            if self._thread is not None and self._thread.is_alive():
                self._running = True
                derived = self._derive_state_unlocked()
                try:
                    self._set_lifecycle(derived)
                except InvalidBusTransition:
                    self._lifecycle_state = derived
                return {
                    "ok": True,
                    "status": "already_running",
                    "worker_id": self.bus.worker_id,
                    "duplicate_prevented": True,
                    "lifecycle_state": self._lifecycle_state,
                }
            self._stop.clear()
            self.bus._shutdown.clear()  # noqa: SLF001 — lifecycle owns bus shutdown flag
            self._running = True
            self._ever_started = True
            self._consecutive_errors = 0
            # Restart path: stopped → healthy is legal; configured → healthy too.
            try:
                self._set_lifecycle("healthy")
            except InvalidBusTransition:
                self._lifecycle_state = "healthy"

            def _loop() -> None:
                backoff = self.idle_sleep
                while not self._stop.is_set() and not self.bus._shutdown.is_set():  # noqa: SLF001
                    try:
                        with self._lock:
                            self._processing = True
                            try:
                                self._set_lifecycle("processing")
                            except InvalidBusTransition:
                                self._lifecycle_state = "processing"
                        result = self.bus.drain_outbox(max_batch=50)
                        claimed = int(result.get("claimed", 0) or 0)
                        with self._lock:
                            self._last_drain_at = time.time()
                            self._drains += 1
                            self._consecutive_errors = 0
                            self._last_error = None
                            self._last_ok_at = self._last_drain_at
                            self._last_claimed = claimed
                            self._processing = claimed > 0
                            nxt = "processing" if claimed > 0 else "healthy"
                            try:
                                self._set_lifecycle(nxt)
                            except InvalidBusTransition:
                                self._lifecycle_state = nxt
                        backoff = self.idle_sleep
                        if claimed == 0:
                            time.sleep(self.idle_sleep)
                    except Exception as exc:  # noqa: BLE001 — dispatcher must stay alive
                        with self._lock:
                            self._consecutive_errors += 1
                            self._last_error = f"{type(exc).__name__}:{exc}"
                            self._last_drain_at = time.time()
                            self._processing = False
                            try:
                                self._set_lifecycle("degraded")
                            except InvalidBusTransition:
                                self._lifecycle_state = "degraded"
                        time.sleep(backoff)
                        backoff = min(self.max_backoff_seconds, max(self.idle_sleep, backoff * 2))

            self._thread = threading.Thread(
                target=_loop,
                name=f"eda-dispatcher-{self.bus.worker_id}",
                daemon=True,
            )
            self._thread.start()
            return {
                "ok": True,
                "status": "started",
                "worker_id": self.bus.worker_id,
                "lifecycle_state": self._lifecycle_state,
            }

    def stop(self, *, timeout: float = 2.0) -> dict[str, Any]:
        with self._lock:
            self._stop.set()
            self.bus.request_shutdown()
            thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=timeout)
        with self._lock:
            alive = bool(self._thread and self._thread.is_alive())
            if not alive:
                self._running = False
                self._thread = None
                self._processing = False
                try:
                    self._set_lifecycle("stopped")
                except InvalidBusTransition:
                    self._lifecycle_state = "stopped"
        return {
            "ok": not alive,
            "status": "stopped" if not alive else "stop_timeout",
            "worker_id": self.bus.worker_id,
            "outbox": self.bus.outbox_status_counts(),
            "lifecycle_state": self._lifecycle_state,
            "health": self.health(),
        }

    def _derive_state_unlocked(self) -> str:
        alive = bool(self._thread and self._thread.is_alive())
        if self._stop.is_set() or (self._ever_started and not self._running and not alive):
            return "stopped"
        if not self._ever_started:
            return "configured"
        if self._consecutive_errors > 0:
            return "degraded"
        if self._processing or self._last_claimed > 0 and alive:
            if self._processing:
                return "processing"
        if alive and self._running:
            return "healthy"
        if self._ever_started:
            return "stopped"
        return "configured"

    def health(self) -> dict[str, Any]:
        """EDA-013 liveness + ARCH-004 lifecycle snapshot."""
        with self._lock:
            alive = bool(self._thread and self._thread.is_alive())
            state = self._derive_state_unlocked()
            self._lifecycle_state = state
            return {
                "ok": alive and self._consecutive_errors == 0,
                "alive": alive,
                "running": self._running,
                "lifecycle_state": state,
                "lifecycle_states": list(self.LIFECYCLE_STATES),
                "worker_id": self.bus.worker_id,
                "drains": self._drains,
                "last_claimed": self._last_claimed,
                "consecutive_errors": self._consecutive_errors,
                "last_drain_at": self._last_drain_at,
                "last_ok_at": self._last_ok_at,
                "last_error": self._last_error,
                "shutdown": self.bus._shutdown.is_set(),  # noqa: SLF001
            }
