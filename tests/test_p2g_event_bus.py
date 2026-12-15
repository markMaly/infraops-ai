"""P2-G — SQLite event bus: outbox, idempotency, DLQ, retry, checkpoint, retention."""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


def _hermetic_ctx() -> BusPolicyContext:
    return BusPolicyContext(
        operating_mode="autonomous",
        emergency_stop=False,
        unified_stop_active=False,
        freeze_intact=True,
        evidence_age_seconds=0.0,
        budget_remaining=1.0,
        in_maintenance_window=True,
        device_authorized=True,
        action_authorized=True,
        blast_radius_ok=True,
        enrollment_ok=True,
        fencing_ok=True,
        source="hermetic_test",
    )


class EventBusTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "bus.db"
        self.store = SqliteEventStore(self.db)
        self.bus = SqliteEventBus(
            self.db,
            event_store=self.store,
            max_attempts=3,
            base_backoff_seconds=0.001,
            max_in_flight=4,
            policy_context=_hermetic_ctx(),
        )
        self.seen: list[str] = []

    def tearDown(self):
        self.tmp.cleanup()

    def _handler(self, event):
        self.seen.append(str(event.get("event_id")))
        return {"ok": True}

    def test_outbox_publish_and_drain(self):
        self.bus.register_consumer(
            consumer_id="c1",
            handler=self._handler,
            event_types=["discovery.observation"],
            idempotency_key="reg-c1",
        )
        event = infrastructure_event(
            type="discovery.observation",
            source="test",
            subject="dev-1",
            idempotency_key="e1",
        )
        pub = self.bus.publish(event)
        self.assertTrue(pub["published"])
        drained = self.bus.drain_outbox()
        self.assertEqual(drained["delivered"], 1)
        self.assertEqual(len(self.seen), 1)
        # Second drain is idle.
        idle = self.bus.drain_outbox()
        self.assertEqual(idle["claimed"], 0)

    def test_idempotent_consumer_receipts(self):
        calls = {"n": 0}

        def counting(event):
            calls["n"] += 1
            return {"ok": True}

        self.bus.register_consumer(
            consumer_id="idem",
            handler=counting,
            idempotency_key="reg-idem",
        )
        event = infrastructure_event(
            type="incident.evidence_pack",
            source="test",
            subject="i1",
            idempotency_key="idem-evt",
        )
        self.bus.publish(event)
        self.bus.drain_outbox()
        # Force re-delivery path via replay (receipts skip duplicate work).
        replay = self.bus.replay()
        self.assertEqual(calls["n"], 1)
        self.assertGreaterEqual(replay["duplicates"], 1)
        self.assertEqual(self.bus.metrics()["duplicates_skipped"], replay["duplicates"])

    def test_retry_then_dlq(self):
        def boom(_event):
            raise RuntimeError("boom")

        self.bus.register_consumer(
            consumer_id="fail",
            handler=boom,
            idempotency_key="reg-fail",
        )
        self.bus.publish(
            infrastructure_event(
                type="incident.evidence_pack",
                source="test",
                subject="x",
                idempotency_key="fail-1",
            )
        )
        # attempts 1,2 → retry; 3 → dlq (max_attempts=3)
        for _ in range(5):
            self.bus.drain_outbox()
            time.sleep(0.005)
        dlq = self.bus.dead_letters()
        self.assertGreaterEqual(len(dlq), 1)
        self.assertGreaterEqual(self.bus.metrics()["dlq"], 1)
        self.assertGreaterEqual(self.bus.metrics()["retries"], 1)

    def test_checkpoint_advances(self):
        self.bus.register_consumer(
            consumer_id="cp",
            group="g1",
            handler=self._handler,
            idempotency_key="reg-cp",
        )
        for i in range(3):
            self.bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="test",
                    subject=f"s{i}",
                    idempotency_key=f"cp-{i}",
                )
            )
        self.bus.drain_outbox(max_batch=10)
        cp = self.bus.checkpoint(consumer_id="cp", group="g1")
        self.assertGreaterEqual(cp["last_sequence"], 3)

    def test_shutdown_stops_drain(self):
        self.bus.register_consumer(
            consumer_id="sh",
            handler=self._handler,
            idempotency_key="reg-sh",
        )
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="s",
                idempotency_key="sh-1",
            )
        )
        self.bus.request_shutdown()
        out = self.bus.drain_outbox()
        self.assertEqual(out["status"], "shutting_down")
        self.assertFalse(self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="s2",
                idempotency_key="sh-2",
            )
        )["published"])

    def test_retention_below_checkpoint_with_floor(self):
        self.bus.register_consumer(
            consumer_id="ret",
            group="default",
            handler=self._handler,
            idempotency_key="reg-ret",
        )
        for i in range(10):
            self.bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="test",
                    subject=f"r{i}",
                    idempotency_key=f"ret-{i}",
                )
            )
        self.bus.drain_outbox(max_batch=20)
        # Floor=5 → only delete sequences 6..min_cp-1? sequence > 5 and < min_cp
        retained = self.bus.retain_below_checkpoint(floor_sequence=5)
        self.assertGreaterEqual(retained["min_checkpoint"], 10)
        self.assertGreaterEqual(retained["deleted"], 1)

    def test_policy_gate_on_mutate_intent_denies_physical(self):
        calls = {"n": 0}

        def mutate_handler(event):
            calls["n"] += 1
            return {"ok": True, "physical": False}

        self.bus.register_consumer(
            consumer_id="mut",
            handler=mutate_handler,
            event_types=["recovery.plan"],
            idempotency_key="reg-mut",
            mutates=True,
            kind="simulation",
        )
        # Payload requests physical writes → bus must deny and not invoke unauthorized action.
        self.bus.publish(
            infrastructure_event(
                type="recovery.plan",
                source="test",
                subject="plan-1",
                idempotency_key="mut-phys",
                payload={"physical_writes_requested": True},
            )
        )
        drained = self.bus.drain_outbox()
        self.assertEqual(calls["n"], 0)
        self.assertGreaterEqual(self.bus.metrics()["policy_denied"], 1)
        self.assertFalse(drained["physical_writes"])
        self.assertFalse(drained["execution_authorization"])

        # Trusted context allows simulation; payload mode must not be required.
        self.bus.publish(
            infrastructure_event(
                type="recovery.plan",
                source="test",
                subject="plan-2",
                idempotency_key="mut-ok",
                payload={"physical_writes_requested": False},
            )
        )
        drained2 = self.bus.drain_outbox()
        self.assertEqual(calls["n"], 1)
        self.assertFalse(drained2["physical_writes"])
        metrics = self.bus.metrics()
        self.assertFalse(metrics["physical_writes"])
        self.assertFalse(metrics["execution_authorization"])

    def test_crash_recovery_requeues_processing(self):
        self.bus.register_consumer(
            consumer_id="cr",
            handler=self._handler,
            idempotency_key="reg-cr",
        )
        pub = self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="crash",
                idempotency_key="crash-1",
            )
        )
        # Simulate crash: mark outbox processing without completing.
        import sqlite3
        from contextlib import closing

        with closing(sqlite3.connect(self.bus.bus_path)) as db:
            db.execute(
                "UPDATE bus_outbox SET status='processing' WHERE outbox_id=?",
                (pub["outbox_id"],),
            )
            db.commit()
        recovered = self.bus.recover_inflight()
        self.assertEqual(recovered["requeued"], 1)
        drained = self.bus.drain_outbox()
        self.assertEqual(drained["delivered"], 1)

    def test_duplicate_consumer_registration(self):
        a = self.bus.register_consumer(
            consumer_id="dup",
            handler=self._handler,
            idempotency_key="same-key",
        )
        b = self.bus.register_consumer(
            consumer_id="dup",
            handler=self._handler,
            idempotency_key="same-key",
        )
        self.assertEqual(a["status"], "registered")
        self.assertEqual(b["status"], "duplicate_registration")

    def test_unavailable_consumer_leaves_pending(self):
        """Unavailable consumers stay pending and are immediately retryable.

        Regression for rejected side-branch fix 34ebe28: do not schedule
        available_at into the future (base_backoff) or resume drains stall.
        """
        import sqlite3
        from contextlib import closing
        import time

        self.bus.register_consumer(
            consumer_id="unavail",
            handler=self._handler,
            idempotency_key="reg-unavail",
        )
        self.bus.set_consumer_available("unavail", False)
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="u",
                idempotency_key="u-1",
            )
        )
        before = time.time()
        out = self.bus.drain_outbox()
        self.assertGreaterEqual(out["unavailable"], 1)
        self.assertEqual(len(self.seen), 0)
        with closing(sqlite3.connect(self.bus.bus_path)) as db:
            row = db.execute(
                "SELECT status, available_at, last_error FROM bus_outbox LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "pending")
        self.assertEqual(row[2], "consumer_unavailable")
        # Immediately retryable: available_at must not be deferred into the future
        # beyond a tiny clock skew (side-branch used time.time() not +backoff).
        self.assertLessEqual(float(row[1]), before + 1.0)
        self.bus.set_consumer_available("unavail", True)
        out2 = self.bus.drain_outbox()
        self.assertEqual(out2["delivered"], 1)


if __name__ == "__main__":
    unittest.main()
