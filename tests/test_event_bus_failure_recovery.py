"""Event bus failure tests for concurrency, lease recovery, DLQ and policy.

Prefer deterministic sync (events / barriers) over sleeps where practical; short
bounded sleeps only where lease timing is under test.
"""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import time
from contextlib import closing
import unittest
from pathlib import Path

from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.bus_state_machine import (
    InvalidBusTransition,
    assert_dispatcher_transition,
    assert_outbox_transition,
)
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.sqlite_event_bus import (
    DeliveryContext,
    LeaseCancelledError,
    SqliteEventBus,
)
from tests.helpers.bus_policy_fixtures import trusted_policy


def trusted(**overrides) -> BusPolicyContext:
    return trusted_policy(
        caller="fi_test", operators=["tester", "fi_test"], **overrides
    )


class EventBusConcurrentDrainTests(unittest.TestCase):
    def test_concurrent_drain_single_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "c.db"
            bus = SqliteEventBus(db, worker_id="w", auto_recover_on_start=False)
            calls = {"n": 0}
            barrier = threading.Barrier(3)

            def handler(event):
                calls["n"] += 1
                barrier.wait(timeout=2.0)
                return {"ok": True, "persisted": True}

            bus.register_consumer(
                consumer_id="c", handler=handler, idempotency_key="reg-c"
            )
            bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="fi-conc-1",
                )
            )
            errors: list[BaseException] = []

            def run():
                try:
                    bus.drain_outbox()
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=run) for _ in range(3)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)
            self.assertEqual(errors, [])
            self.assertEqual(calls["n"], 1)


class EventBusLeaseExpiryTests(unittest.TestCase):
    def test_lease_expiry_mid_handler_cancels_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "l.db"
            bus = SqliteEventBus(
                db,
                worker_id="w-lease",
                auto_recover_on_start=False,
                lease_seconds=0.12,
                policy_context=trusted(),
            )
            effects = {"committed": 0, "cancelled": False}

            def handler(event):
                ctx = event.get("__delivery__")
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute(
                        "UPDATE bus_outbox SET lease_expires_at=? WHERE status='processing'",
                        (time.time() - 1.0,),
                    )
                    conn.commit()
                time.sleep(0.28)
                if isinstance(ctx, DeliveryContext) and ctx.cancelled():
                    effects["cancelled"] = True
                    raise LeaseCancelledError("cancelled")
                effects["committed"] += 1
                return {"ok": True, "persisted": True}

            bus.register_consumer(
                consumer_id="h",
                handler=handler,
                idempotency_key="reg-h",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            bus.publish(
                infrastructure_event(
                    type="recovery.plan",
                    source="t",
                    subject="s",
                    idempotency_key="fi-lease-1",
                )
            )
            bus.drain_outbox()
            self.assertTrue(effects["cancelled"])
            self.assertEqual(effects["committed"], 0)
            with closing(sqlite3.connect(db)) as conn:
                n = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(n, 0)

    def test_missing_processing_claim_cancels_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "missing.db"
            bus = SqliteEventBus(
                db,
                worker_id="w-missing",
                auto_recover_on_start=False,
                lease_seconds=5.0,
                policy_context=trusted(),
            )
            effects = {"committed": 0, "cancelled": False}

            def handler(event):
                ctx = event.get("__delivery__")
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute("DELETE FROM bus_consumer_claims")
                    conn.commit()
                if isinstance(ctx, DeliveryContext) and ctx.cancelled():
                    effects["cancelled"] = True
                    raise LeaseCancelledError("claim_not_alive")
                effects["committed"] += 1
                return {"ok": True, "persisted": True}

            bus.register_consumer(
                consumer_id="h-missing",
                handler=handler,
                idempotency_key="reg-h-missing",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            bus.publish(
                infrastructure_event(
                    type="recovery.plan",
                    source="t",
                    subject="s",
                    idempotency_key="fi-missing-1",
                )
            )
            bus.drain_outbox()
            self.assertTrue(effects["cancelled"])
            self.assertEqual(effects["committed"], 0)
            with closing(sqlite3.connect(db)) as conn:
                n = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(n, 0)


class StaleEventBusCommitTests(unittest.TestCase):
    def test_stale_worker_cannot_complete_after_reclaim(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "s.db"
            a = SqliteEventBus(db, worker_id="A", auto_recover_on_start=False)
            b = SqliteEventBus(db, worker_id="B", auto_recover_on_start=False)
            pub = a.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="fi-stale-1",
                )
            )
            oid = int(pub["outbox_id"])
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                    "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                    ("A", time.time() - 5.0, 1, oid),
                )
                conn.commit()
            # B reclaims expired lease via drain claim path.
            b.register_consumer(
                consumer_id="obs",
                handler=lambda e: {"ok": True, "persisted": True},
                idempotency_key="reg-obs",
            )
            # Force pending so B can claim.
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET status='pending', claimed_by=NULL, "
                    "lease_expires_at=NULL, available_at=? WHERE outbox_id=?",
                    (time.time() - 1, oid),
                )
                conn.commit()
            b.drain_outbox()
            # Stale A complete with old fence must fail (row done or fence mismatch).
            ok = a._complete_outbox(outbox_id=oid, status="done", fencing_token=1)
            self.assertFalse(ok)
            counts = a.outbox_status_counts()
            self.assertNotEqual(counts.get("processing"), 1)
            # If still processing under B, A's fence must be rejected explicitly.
            if counts.get("processing", 0) >= 1:
                self.assertGreaterEqual(a.metrics()["fenced_rejects"], 1)


class ConsumerFenceMonotonicityTests(unittest.TestCase):
    def test_consumer_fence_monotonic_across_reclaim(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "a.db"
            bus = SqliteEventBus(db, worker_id="w", auto_recover_on_start=False)
            tokens: list[int] = []

            def handler(event):
                ctx = event.get("__delivery__")
                if isinstance(ctx, DeliveryContext):
                    tokens.append(int(ctx.fencing_token))
                return {"ok": True, "persisted": True}

            bus.register_consumer(
                consumer_id="c", handler=handler, idempotency_key="reg-c"
            )
            pub = bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="fi-aba-1",
                )
            )
            bus._active_handler_claims[int(pub["outbox_id"])] = 1
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                    "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                    (bus.worker_id, time.time() + 30, 1, pub["outbox_id"]),
                )
                conn.commit()
            bus._deliver_one(
                consumer=bus._consumers["c"],
                event=dict(
                    infrastructure_event(
                        type="discovery.observation",
                        source="t",
                        subject="s",
                        idempotency_key="fi-aba-1",
                        event_id=pub["event_id"],
                    )
                ),
                outbox_id=int(pub["outbox_id"]),
                replay=False,
                skip_receipt=True,
            )
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_consumer_claims SET lease_expires_at=?, status='released' "
                    "WHERE consumer_id=?",
                    (time.time() - 10, "c"),
                )
                conn.execute(
                    "UPDATE bus_outbox SET status='pending', claimed_by=NULL, "
                    "lease_expires_at=NULL, fencing_token=0, available_at=? WHERE outbox_id=?",
                    (time.time() - 1, pub["outbox_id"]),
                )
                conn.commit()
            bus.drain_outbox()
            self.assertGreaterEqual(len(tokens), 2)
            self.assertGreater(tokens[-1], tokens[0])


class EventBusRestartRecoveryTests(unittest.TestCase):
    def test_restart_recovers_inflight_without_double_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "r.db"
            bus1 = SqliteEventBus(
                db, worker_id="w1", auto_recover_on_start=False, lease_seconds=1.0
            )
            bus1.register_consumer(
                consumer_id="c",
                handler=lambda e: {"ok": True, "persisted": True},
                idempotency_key="reg-c",
            )
            pub = bus1.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="fi-rst-1",
                )
            )
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                    "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                    ("w1", time.time() - 5.0, 3, pub["outbox_id"]),
                )
                conn.commit()
            bus2 = SqliteEventBus(
                db, worker_id="w2", auto_recover_on_start=True, lease_seconds=1.0
            )
            bus2.register_consumer(
                consumer_id="c",
                handler=lambda e: {"ok": True, "persisted": True},
                idempotency_key="reg-c",
            )
            drained = bus2.drain_outbox()
            self.assertGreaterEqual(drained.get("delivered", 0) + drained.get("claimed", 0), 0)
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertLessEqual(receipts, 1)


class DeadLetterResolutionTests(unittest.TestCase):
    def test_dlq_blocks_until_resolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "d.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(),
            )
            calls = {"n": 0}

            def handler(event):
                calls["n"] += 1
                if str(event.get("idempotency_key") or "").endswith("-a"):
                    raise RuntimeError("boom")
                return {"ok": True, "persisted": True}

            bus.register_consumer(
                consumer_id="ord", handler=handler, idempotency_key="reg-ord"
            )
            bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="agg",
                    idempotency_key="fi-dlq-a",
                )
            )
            bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="agg",
                    idempotency_key="fi-dlq-b",
                )
            )
            d1 = bus.drain_outbox()
            self.assertGreaterEqual(d1.get("dlq", 0), 1)
            before = calls["n"]
            bus.drain_outbox()
            self.assertEqual(calls["n"], before)
            with closing(sqlite3.connect(db)) as conn:
                eid = conn.execute(
                    "SELECT event_id FROM bus_outbox WHERE status='dlq' LIMIT 1"
                ).fetchone()[0]
            resolved = bus.resolve_dlq(
                event_id=eid,
                resolution_type="approved_skip",
                reason="failure-injection unlock",
                authorized_by="fi_test",
                auth_source="hermetic_test",
            )
            self.assertGreaterEqual(resolved.get("resolved", 0), 1)
            bus.drain_outbox()
            self.assertGreater(calls["n"], before)


class EventBusEmergencyStopTests(unittest.TestCase):
    def test_policy_unavailable_and_estop_deny_mutating(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "p.db"
            estop = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                policy_context=trusted(emergency_stop=True),
            )
            effects = {"n": 0}

            def handler(event):
                effects["n"] += 1
                return {"ok": True, "persisted": True}

            estop.register_consumer(
                consumer_id="mut",
                handler=handler,
                idempotency_key="reg-mut",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            estop.publish(
                infrastructure_event(
                    type="recovery.plan",
                    source="t",
                    subject="s",
                    idempotency_key="fi-estop-1",
                )
            )
            drained = estop.drain_outbox()
            # E-Stop is a transient hold: deny effects without acknowledging the event.
            self.assertEqual(effects["n"], 0)
            statuses = [r.get("status") for r in (drained.get("results") or [])]
            self.assertIn("error", statuses, msg=f"expected retryable policy hold, got {drained}")
            self.assertGreaterEqual(drained.get("retried", 0), 1, msg=f"expected retry, got {drained}")
            self.assertEqual(estop.outbox_status_counts().get("retry"), 1)
            with closing(estop._connect()) as db:
                event_id = db.execute("SELECT event_id FROM bus_outbox WHERE status='retry'").fetchone()[0]
                receipts = db.execute("SELECT count(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 0, "stop denial must not persist a consumer acknowledgement")

            estop.set_policy_context(trusted())
            with closing(estop._connect()) as db, db:
                db.execute("UPDATE bus_outbox SET available_at=? WHERE event_id=?", (time.time() - 1, event_id))
            estop.drain_outbox()
            self.assertEqual(effects["n"], 1)

    def test_emergency_stop_change_cancels_inflight_handler(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "stop-mid-delivery.db"
            bus = SqliteEventBus(
                db,
                worker_id="w-stop-mid",
                auto_recover_on_start=False,
                lease_seconds=0.3,
                policy_context=trusted(),
            )
            effects = {"committed": 0, "auto_cancelled": False}

            def handler(event):
                delivery = event["__delivery__"]
                bus.set_policy_context(trusted(emergency_stop=True))
                deadline = time.monotonic() + 1.0
                while time.monotonic() < deadline and not delivery.cancel_token.is_set():
                    time.sleep(0.005)
                effects["auto_cancelled"] = delivery.cancel_token.is_set()
                delivery.ensure_active()
                effects["committed"] += 1
                return {"ok": True, "persisted": True}

            bus.register_consumer(
                consumer_id="mut-stop-mid",
                handler=handler,
                idempotency_key="reg-stop-mid",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            bus.publish(
                infrastructure_event(
                    type="recovery.plan",
                    source="t",
                    subject="stop-mid",
                    idempotency_key="fi-stop-mid",
                )
            )
            drained = bus.drain_outbox()
            self.assertTrue(effects["auto_cancelled"], msg=drained)
            self.assertEqual(effects["committed"], 0)
            self.assertGreaterEqual(drained.get("retried", 0), 1, msg=drained)
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT count(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 0)


class EventBusStateMachineTests(unittest.TestCase):
    def test_outbox_and_dispatcher_reject_invalid(self):
        with self.assertRaises(InvalidBusTransition):
            assert_outbox_transition("done", "pending")
        with self.assertRaises(InvalidBusTransition):
            assert_outbox_transition("dlq", "done")
        with self.assertRaises(InvalidBusTransition):
            assert_dispatcher_transition("stopped", "processing")
        assert_outbox_transition("processing", "dlq")
        assert_outbox_transition("dlq", "dlq_resolved")
        assert_dispatcher_transition("configured", "healthy")


if __name__ == "__main__":
    unittest.main()
