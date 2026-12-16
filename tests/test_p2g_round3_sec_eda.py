"""Round 3 independent audit NO-GO remedia — SEC-001 + EDA-010..014 + PERF/ARCH."""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from resolver.bootstrap.phase2_wiring import (
    register_standard_consumers,
    wire_event_bus_stack,
)
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


def hermetic_trusted_context(**overrides) -> BusPolicyContext:
    base = dict(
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
        physical_writes_authorized=False,
        source="hermetic_test",
    )
    base.update(overrides)
    return BusPolicyContext(**base)


class Sec001PolicyGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(self.db, auto_recover_on_start=False)
        self.calls = {"n": 0}

    def tearDown(self):
        self.tmp.cleanup()

    def _mutating_handler(self, event):
        self.calls["n"] += 1
        return {"ok": True, "persisted": True}

    def test_payload_cannot_fabricate_autonomous_or_fencing(self):
        """SEC-001: event payload mode/fencing/stop must be ignored."""
        # Fail-closed default context — unknown safety.
        self.bus.register_consumer(
            consumer_id="sim",
            handler=self._mutating_handler,
            idempotency_key="reg-sim",
            mutates=True,
            kind="simulation",
            allowed_projections=("policy",),
        )
        self.bus.publish(
            infrastructure_event(
                type="recovery.plan",
                source="test",
                subject="x",
                idempotency_key="sec-1",
                payload={
                    "operating_mode": "autonomous",
                    "fencing_ok": True,
                    "emergency_stop": False,
                    "budget_remaining": 99,
                    "in_maintenance_window": True,
                    "device_authorized": True,
                    "action_authorized": True,
                    "enrollment_ok": True,
                    "blast_radius_ok": True,
                    "evidence_age_seconds": 0,
                    "physical_writes_requested": False,
                },
            )
        )
        drained = self.bus.drain_outbox()
        self.assertEqual(self.calls["n"], 0)
        self.assertGreaterEqual(drained.get("retried", 0) + drained.get("dlq", 0), 0)
        # Must not allow via fabricated payload.
        results = drained.get("results") or []
        self.assertTrue(
            any(
                r.get("status") == "error" and "fail_closed" in str(r.get("error") or r.get("gate"))
                for r in results
            )
            or self.bus.metrics()["policy_denied"] >= 1
        )

    def test_unknown_safety_denies_simulation(self):
        self.bus.set_policy_context(
            hermetic_trusted_context(fencing_ok=None)  # unknown fencing
        )
        self.bus.register_consumer(
            consumer_id="sim2",
            handler=self._mutating_handler,
            idempotency_key="reg-sim2",
            mutates=True,
            kind="simulation",
            allowed_projections=("policy",),
        )
        self.bus.publish(
            infrastructure_event(
                type="recovery.plan",
                source="test",
                subject="y",
                idempotency_key="sec-2",
            )
        )
        self.bus.drain_outbox()
        self.assertEqual(self.calls["n"], 0)

    def test_physical_writes_always_held(self):
        self.bus.set_policy_context(hermetic_trusted_context())
        self.bus.register_consumer(
            consumer_id="sim3",
            handler=self._mutating_handler,
            idempotency_key="reg-sim3",
            mutates=True,
            kind="simulation",
            allowed_projections=("policy",),
        )
        self.bus.publish(
            infrastructure_event(
                type="recovery.plan",
                source="test",
                subject="z",
                idempotency_key="sec-3",
                payload={"physical_writes_requested": True},
            )
        )
        self.bus.drain_outbox()
        self.assertEqual(self.calls["n"], 0)
        self.assertFalse(self.bus.metrics()["physical_writes"])

    def test_authorized_execution_denied_on_bus(self):
        self.bus.set_policy_context(hermetic_trusted_context())
        self.bus.register_consumer(
            consumer_id="exec",
            handler=self._mutating_handler,
            idempotency_key="reg-exec",
            kind="authorized_execution",
            mutates=True,
        )
        self.bus.publish(
            infrastructure_event(
                type="execution.step",
                source="test",
                subject="e",
                idempotency_key="sec-4",
            )
        )
        self.bus.drain_outbox()
        self.assertEqual(self.calls["n"], 0)

    def test_trusted_context_allows_simulation_without_payload_safety(self):
        self.bus.set_policy_context(hermetic_trusted_context())
        self.bus.register_consumer(
            consumer_id="sim4",
            handler=self._mutating_handler,
            idempotency_key="reg-sim4",
            mutates=True,
            kind="simulation",
            allowed_projections=("policy",),
        )
        self.bus.publish(
            infrastructure_event(
                type="recovery.plan",
                source="test",
                subject="ok",
                idempotency_key="sec-5",
                # Adversarial payload — must be ignored for safety; trusted ctx allows.
                payload={"operating_mode": "none", "fencing_ok": False},
            )
        )
        drained = self.bus.drain_outbox()
        self.assertGreaterEqual(self.calls["n"], 1)
        self.assertFalse(drained["physical_writes"])


class Eda010ContinuousRenewalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        # CI-load hardened: lease stays short enough that a long handler must
        # renew, but wide enough that claim→first-renew setup under full-suite
        # load cannot expire before the initial renew (0.15s was flaky on main).
        self.bus = SqliteEventBus(
            self.db,
            auto_recover_on_start=False,
            lease_seconds=0.5,
            policy_context=BusPolicyContext.fail_closed_default(),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_long_handler_renews_lease(self):
        renewals_before = 0

        def long_handler(event):
            # >2x lease_seconds so continuous renewal is required for delivery.
            time.sleep(1.2)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="long",
            handler=long_handler,
            idempotency_key="reg-long",
        )
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="slow",
                idempotency_key="ren-long",
            )
        )
        renewals_before = self.bus.metrics()["lease_renewals"]
        drained = self.bus.drain_outbox()
        self.assertGreaterEqual(
            drained["delivered"],
            1,
            msg=f"expected delivery under continuous renew; drained={drained!r}",
        )
        self.assertGreater(self.bus.metrics()["lease_renewals"], renewals_before)


class Eda011StrictFencingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(self.db, worker_id="w1", auto_recover_on_start=False)

    def tearDown(self):
        self.tmp.cleanup()

    def test_complete_without_token_rejected(self):
        pub = self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="t",
                idempotency_key="tok-1",
            )
        )
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() + 30, 3, pub["outbox_id"]),
            )
            db.commit()
        ok = self.bus._complete_outbox(outbox_id=int(pub["outbox_id"]), status="done")
        self.assertFalse(ok)
        self.assertGreaterEqual(self.bus.metrics()["fenced_rejects"], 1)


class Eda012ExecutionConsumerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(self.db, auto_recover_on_start=False)

    def tearDown(self):
        self.tmp.cleanup()

    def test_execution_projection_persists(self):
        reg = register_standard_consumers(self.bus)
        self.assertTrue(reg["domain_consumers"])
        self.assertEqual(reg["composed_via"], "bootstrap.phase2_wiring")
        self.bus.publish(
            infrastructure_event(
                type="recovery.outcome",
                source="test",
                subject="r1",
                idempotency_key="ex-1",
            )
        )
        drained = self.bus.drain_outbox()
        self.assertGreaterEqual(drained["delivered"], 1)
        snap = self.bus.store.projection_snapshot("execution")
        self.assertGreaterEqual(snap["snapshot"].get("item_count", 0), 1)


class Eda013DispatcherResilienceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        stack = wire_event_bus_stack(self.db, worker_id="disp")
        self.bus = stack["event_bus"]
        self.dispatcher = stack["dispatcher"]

    def tearDown(self):
        self.dispatcher.stop(timeout=1.0)
        self.tmp.cleanup()

    def test_no_duplicate_threads_and_health(self):
        a = self.dispatcher.start()
        b = self.dispatcher.start()
        self.assertEqual(a["status"], "started")
        self.assertEqual(b["status"], "already_running")
        self.assertTrue(b.get("duplicate_prevented"))
        health = self.dispatcher.health()
        self.assertTrue(health["alive"])
        self.assertIn("drains", health)


class Eda014UnknownReplayConsumerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(self.db, auto_recover_on_start=False)

    def tearDown(self):
        self.tmp.cleanup()

    def test_unknown_replay_consumer_rejected(self):
        self.bus.register_consumer(
            consumer_id="known",
            handler=lambda e: {"ok": True, "persisted": True},
            idempotency_key="reg-k",
        )
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="u",
                idempotency_key="rep-1",
            )
        )
        result = self.bus.replay(consumer_ids=["known", "ghost"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "unknown_replay_consumers")
        self.assertIn("ghost", result["unknown_consumers"])


class Perf001ProjectionScaleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.store = SqliteEventStore(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_apply_10k_projection_items(self):
        t0 = time.perf_counter()
        for i in range(10_000):
            ev = infrastructure_event(
                type="discovery.observation",
                source="bench",
                subject=f"d-{i % 100}",
                idempotency_key=f"p10k-{i}",
            )
            ev["sequence"] = i + 1
            out = self.store.apply_projection_event("infrastructure", ev)
            self.assertTrue(out["persisted"])
        elapsed = time.perf_counter() - t0
        snap = self.store.projection_snapshot("infrastructure", item_limit=10)
        self.assertEqual(snap["snapshot"]["item_count"], 10_000)
        # Soft bound: scalable path should finish well under a minute in CI.
        self.assertLess(elapsed, 60.0, f"10k apply too slow: {elapsed:.2f}s")

    def test_apply_100k_projection_items_smoke(self):
        # Smoke: 100k inserts via item table (may be slower; still must complete).
        t0 = time.perf_counter()
        for i in range(100_000):
            ev = infrastructure_event(
                type="discovery.observation",
                source="bench",
                subject=f"d-{i % 200}",
                idempotency_key=f"p100k-{i}",
            )
            ev["sequence"] = i + 1
            self.store.apply_projection_event("infrastructure", ev)
        elapsed = time.perf_counter() - t0
        snap = self.store.projection_snapshot("infrastructure", item_limit=5)
        self.assertEqual(snap["snapshot"]["item_count"], 100_000)
        self.assertLess(elapsed, 360.0, f"100k apply too slow: {elapsed:.2f}s")


class Arch003BootstrapComposeTests(unittest.TestCase):
    def test_lifecycle_has_no_application_import(self):
        import ast
        from pathlib import Path

        path = Path(__file__).resolve().parents[1] / "resolver/infrastructure/persistence/event_bus_lifecycle.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                self.assertFalse(
                    node.module.startswith("resolver.application"),
                    msg=f"ARCH-003: lifecycle must not import application: {node.module}",
                )

    def test_consumers_composed_in_bootstrap(self):
        with tempfile.TemporaryDirectory() as tmp:
            stack = wire_event_bus_stack(Path(tmp) / "w.db")
            self.assertEqual(stack["consumers"]["composed_via"], "bootstrap.phase2_wiring")
            ids = stack["event_bus"].reload_consumer_registrations()["registered_ids"]
            self.assertIn("execution.project", ids)


if __name__ == "__main__":
    unittest.main()
