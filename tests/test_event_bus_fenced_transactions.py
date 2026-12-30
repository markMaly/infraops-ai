"""Fenced transactions, replay ownership and audited dead-letter resolution."""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path

from resolver.application.use_cases.event_bus_domain_consumers import (
    make_policy_observe_consumer,
)
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.delivery_fence import (
    DeliveryContext,
    LeaseCancelledError,
)
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.projection_effects import policy_observe_effect
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
from tests.helpers.bus_policy_fixtures import trusted_policy


def trusted() -> BusPolicyContext:
    return trusted_policy(caller="tester", operators=["tester", "round6_op"])


class Eda010FencedUnitOfWorkTests(unittest.TestCase):
    """P1: ensure→effect→ensure is not enough — verify DB after mid-effect lease loss."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-uow",
            auto_recover_on_start=False,
            lease_seconds=30.0,
            policy_context=trusted(),
            allow_test_faults=True,
        )
        self.store = self.bus.store

    def tearDown(self):
        self.tmp.cleanup()

    def test_forced_lease_loss_mid_effect_rolls_back_projection_and_receipt(self):
        applied = {"entered": False}

        def handler(event):
            ctx = event.get("__delivery__")
            self.assertIsInstance(ctx, DeliveryContext)

            def effect(port):
                applied["entered"] = True
                # ARCH-005: fault injection via authorized test fixture (no raw SQLite).
                port.inject_test_fault("expire_ownership")
                return port.apply_projection(
                    "policy", event, effect_overlay=policy_observe_effect(event)
                )

            return ctx.run_protected(effect)

        self.bus.register_consumer(
            consumer_id="pol",
            handler=handler,
            idempotency_key="reg-pol",
            mutates=True,
            kind="simulation",
            allowed_projections=("policy",),
        )
        pub = self.bus.publish(
            infrastructure_event(
                type="policy.decision",
                source="test",
                subject="s",
                idempotency_key="r6-010-1",
            )
        )
        drained = self.bus.drain_outbox()
        self.assertTrue(applied["entered"], msg="effect must start so lease-loss race is exercised")
        with closing(sqlite3.connect(self.db)) as conn, conn:
            items = conn.execute(
                "SELECT COUNT(*) FROM infra_projection_items WHERE name='policy'"
            ).fetchone()[0]
            receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            claims = conn.execute(
                "SELECT status FROM bus_consumer_claims WHERE event_id=?",
                (pub["event_id"],),
            ).fetchall()
        self.assertEqual(items, 0, msg="stale UoW must ROLLBACK projection writes")
        self.assertEqual(receipts, 0, msg="stale UoW must not durable-ack")
        self.assertTrue(
            all(c[0] != "completed" for c in claims),
            msg=f"claim must not complete after lease loss: {claims}",
        )
        statuses = [r.get("status") for r in (drained.get("results") or [])]
        self.assertTrue(any(s == "error" for s in statuses), msg=drained)

    def test_missing_durable_policy_generation_rolls_back_protected_effect(self):
        applied = {"entered": False}

        def handler(event):
            ctx = event["__delivery__"]
            with closing(sqlite3.connect(self.db)) as conn, conn:
                conn.execute(
                    "DELETE FROM bus_runtime_policy WHERE key='policy_generation'"
                )

            def effect(port):
                applied["entered"] = True
                return port.apply_projection(
                    "policy", event, effect_overlay=policy_observe_effect(event)
                )

            return ctx.run_protected(effect)

        self.bus.register_consumer(
            consumer_id="pol-missing-generation",
            handler=handler,
            idempotency_key="reg-pol-missing-generation",
            mutates=True,
            kind="simulation",
            allowed_projections=("policy",),
        )
        published = self.bus.publish(
            infrastructure_event(
                type="policy.decision",
                source="test",
                subject="missing-generation",
                idempotency_key="eda-missing-policy-generation",
            )
        )

        drained = self.bus.drain_outbox()

        with closing(sqlite3.connect(self.db)) as conn:
            items = conn.execute(
                "SELECT COUNT(*) FROM infra_projection_items WHERE name='policy'"
            ).fetchone()[0]
            receipts = conn.execute(
                "SELECT COUNT(*) FROM bus_receipts WHERE event_id=?",
                (published["event_id"],),
            ).fetchone()[0]
        self.assertFalse(applied["entered"])
        self.assertEqual(items, 0)
        self.assertEqual(receipts, 0)
        self.assertTrue(
            any(row.get("status") == "error" for row in drained.get("results", [])),
            msg=drained,
        )


class Eda021OwnershipParityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-own",
            auto_recover_on_start=False,
            policy_context=trusted(),
            allow_test_faults=True,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_dispatch_requires_outbox_and_consumer_ownership(self):
        def handler(event):
            ctx = event["__delivery__"]
            return ctx.run_protected(
                lambda port: port.apply_projection(
                    "policy", event, effect_overlay=policy_observe_effect(event)
                )
            )

        self.bus.register_consumer(
            consumer_id="pol",
            handler=handler,
            idempotency_key="reg-pol",
            mutates=True,
            kind="simulation",
            allowed_projections=("policy",),
        )
        pub = self.bus.publish(
            infrastructure_event(
                type="policy.decision",
                source="t",
                subject="s",
                idempotency_key="r6-021-d",
            )
        )
        # Strip outbox ownership mid-flight via direct deliver with fake active fence
        # then clear outbox claim before protected effect.
        self.bus._active_handler_claims[int(pub["outbox_id"])] = 1
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() + 30, 1, pub["outbox_id"]),
            )
            conn.commit()

        saw = {"validated": False}

        def handler2(event):
            ctx = event["__delivery__"]
            saw["validated"] = True

            def effect(port):
                # ARCH-005: authorized test fault — drop outbox ownership in-UoW.
                port.inject_test_fault("drop_outbox_ownership")
                return port.apply_projection(
                    "policy", event, effect_overlay=policy_observe_effect(event)
                )

            return ctx.run_protected(effect)

        self.bus._consumers["pol"].handler = handler2
        outcome = self.bus._deliver_one(
            consumer=self.bus._consumers["pol"],
            event=dict(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r6-021-d",
                    event_id=pub["event_id"],
                )
            ),
            outbox_id=int(pub["outbox_id"]),
            replay=False,
        )
        self.assertTrue(saw["validated"])
        self.assertEqual(outcome.get("status"), "error")
        with closing(sqlite3.connect(self.db)) as conn, conn:
            items = conn.execute(
                "SELECT COUNT(*) FROM infra_projection_items WHERE name='policy'"
            ).fetchone()[0]
        self.assertEqual(items, 0)

    def test_replay_validates_independent_consumer_claim_only(self):
        tokens = {"fence": None}

        def handler(event):
            ctx = event["__delivery__"]
            tokens["fence"] = ctx.consumer_fence
            self.assertIsNone(ctx.outbox_fence)
            return ctx.run_protected(
                lambda port: port.apply_projection(
                    "policy", event, effect_overlay=policy_observe_effect(event)
                )
            )

        self.bus.register_consumer(
            consumer_id="pol",
            handler=handler,
            idempotency_key="reg-pol",
            mutates=True,
            kind="simulation",
            allowed_projections=("policy",),
        )
        self.bus.store.append(
            infrastructure_event(
                type="policy.decision",
                source="t",
                subject="s",
                idempotency_key="r6-021-r",
            )
        )
        result = self.bus.replay()
        self.assertTrue(result.get("ok"))
        self.assertIsNotNone(tokens["fence"])
        with closing(sqlite3.connect(self.db)) as conn, conn:
            items = conn.execute(
                "SELECT COUNT(*) FROM infra_projection_items WHERE name='policy'"
            ).fetchone()[0]
            claims = conn.execute(
                "SELECT status, fencing_token FROM bus_consumer_claims"
            ).fetchall()
        self.assertEqual(items, 1)
        self.assertEqual(claims[0][0], "completed")


class Eda022RenewExceptionCancelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-ren",
            auto_recover_on_start=False,
            lease_seconds=0.12,
            policy_context=trusted(),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_renew_db_exception_cancels_before_protected_commit(self):
        original = self.bus.renew_delivery_leases
        calls = {"n": 0}

        def boom(**kwargs):
            calls["n"] += 1
            if calls["n"] >= 2:
                raise sqlite3.OperationalError("database is locked")
            return original(**kwargs)

        self.bus.renew_delivery_leases = boom  # type: ignore[method-assign]
        effects = {"committed": 0}

        def handler(event):
            ctx = event["__delivery__"]
            time.sleep(0.28)

            def effect(port):
                effects["committed"] += 1
                return port.apply_projection(
                    "policy", event, effect_overlay=policy_observe_effect(event)
                )

            try:
                return ctx.run_protected(effect)
            except LeaseCancelledError:
                raise

        self.bus.register_consumer(
            consumer_id="pol",
            handler=handler,
            idempotency_key="reg-pol",
            mutates=True,
            kind="simulation",
            allowed_projections=("policy",),
        )
        self.bus.publish(
            infrastructure_event(
                type="policy.decision",
                source="t",
                subject="s",
                idempotency_key="r6-022-1",
            )
        )
        drained = self.bus.drain_outbox()
        with closing(sqlite3.connect(self.db)) as conn, conn:
            items = conn.execute(
                "SELECT COUNT(*) FROM infra_projection_items WHERE name='policy'"
            ).fetchone()[0]
            receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
        self.assertEqual(items, 0)
        self.assertEqual(receipts, 0)
        self.assertGreaterEqual(self.bus.metrics()["lease_cancellations"], 1)
        statuses = [r.get("status") for r in (drained.get("results") or [])]
        self.assertTrue(any(s == "error" for s in statuses))


class Eda023AuditableDlqResolveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-dlq",
            auto_recover_on_start=False,
            max_attempts=1,
            base_backoff_seconds=0.001,
            policy_context=trusted(),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_silent_resolve_rejected_and_typed_resolve_audited(self):
        def handler(event):
            raise RuntimeError("boom")

        self.bus.register_consumer(
            consumer_id="ord", handler=handler, idempotency_key="reg-ord"
        )
        pub = self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="t",
                subject="agg",
                idempotency_key="r6-023-a",
            )
        )
        self.bus.drain_outbox()
        # Silent / incomplete resolve must fail closed.
        with self.assertRaises(ValueError):
            self.bus.resolve_dlq(limit=10)
        with self.assertRaises(ValueError):
            self.bus.resolve_dlq(
                event_id=pub["event_id"],
                resolution_type="approved_skip",
                reason="",
                authorized_by="tester",
                auth_source="hermetic_test",
            )
        resolved = self.bus.resolve_dlq(
            event_id=pub["event_id"],
            resolution_type="approved_skip",
            reason="operator approved skip after RCA",
            authorized_by="tester",
            auth_source="hermetic_test",
        )
        self.assertTrue(resolved.get("ok"))
        self.assertEqual(resolved.get("resolution_type"), "approved_skip")
        with closing(sqlite3.connect(self.db)) as conn, conn:
            rows = conn.execute(
                "SELECT event_id, resolution_type, reason, authorized_by, auth_source "
                "FROM bus_dlq_resolutions"
            ).fetchall()
            status = conn.execute(
                "SELECT status FROM bus_outbox WHERE event_id=?",
                (pub["event_id"],),
            ).fetchone()[0]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], pub["event_id"])
        self.assertEqual(rows[0][1], "approved_skip")
        self.assertTrue(rows[0][2])
        self.assertEqual(status, "dlq_resolved")

    def test_retry_resolution_requeues_pending(self):
        def handler(event):
            raise RuntimeError("boom")

        self.bus.register_consumer(
            consumer_id="ord", handler=handler, idempotency_key="reg-ord"
        )
        pub = self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="t",
                subject="agg",
                idempotency_key="r6-023-b",
            )
        )
        self.bus.drain_outbox()
        out = self.bus.resolve_dlq(
            event_id=pub["event_id"],
            resolution_type="retry",
            reason="transient fixed",
            authorized_by="tester",
            auth_source="hermetic_test",
        )
        self.assertTrue(out.get("ok"))
        counts = self.bus.outbox_status_counts()
        self.assertGreaterEqual(counts.get("pending", 0), 1)


class Eda024ReplayRequiresConsumersTests(unittest.TestCase):
    def test_replay_without_consumers_not_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(db, auto_recover_on_start=False)
            bus.store.append(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="r6-024-1",
                )
            )
            result = bus.replay()
            self.assertFalse(result.get("ok"))
            self.assertEqual(result.get("status"), "no_replay_consumers")
            self.assertEqual(result.get("delivered", 0), 0)


class Eda025NoUnfencedFallbackTests(unittest.TestCase):
    def test_domain_consumer_rejects_unfenced_protected_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SqliteEventStore(Path(tmp) / "p.db")
            handler = make_policy_observe_consumer(store.apply_projection_event)
            ev = infrastructure_event(
                type="policy.decision",
                source="t",
                subject="s",
                idempotency_key="r6-025-1",
            )
            row = store.append(ev)
            with self.assertRaises(RuntimeError) as ctx:
                handler(row)
            self.assertIn("unfenced", str(ctx.exception).lower())
            # Maintenance/rebuild remains a separate authorized contract.
            rebuilt = store.rebuild_projection("policy")
            self.assertGreaterEqual(rebuilt.get("count", 0), 1)


class Eda018RebuildStillEquivalentTests(unittest.TestCase):
    """Preserve EDA-018 without unfenced consumer fallback."""

    def test_incremental_apply_matches_rebuild_overlays(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SqliteEventStore(Path(tmp) / "p.db")
            for i in range(5):
                appended = store.append(
                    infrastructure_event(
                        type="policy.decision",
                        source="t",
                        subject=f"p-{i}",
                        idempotency_key=f"r6-018-{i}",
                    )
                )
                row = store.get(appended["event_id"])
                self.assertIsNotNone(row)
                store.apply_projection_event(
                    "policy", row, effect_overlay=policy_observe_effect(row)
                )
            snap_inc = store.projection_snapshot("policy")
            with closing(sqlite3.connect(Path(tmp) / "p.db")) as conn, conn:
                conn.execute("DELETE FROM infra_projection_items WHERE name='policy'")
                conn.execute("DELETE FROM infra_projections WHERE name='policy'")
                conn.commit()
            rebuilt = store.rebuild_projection("policy")
            snap_rb = store.projection_snapshot("policy")
            self.assertEqual(
                snap_inc["snapshot"]["item_count"],
                snap_rb["snapshot"]["item_count"],
            )
            for item in snap_rb["snapshot"]["items"]:
                self.assertIn("effect", item)
            self.assertEqual(rebuilt.get("storage"), "infra_projection_items")


if __name__ == "__main__":
    unittest.main()
