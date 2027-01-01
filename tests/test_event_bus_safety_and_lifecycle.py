"""Event-bus safety, lease renewal, projection and lifecycle regressions."""
from __future__ import annotations

from contextlib import closing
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
        self.bus = SqliteEventBus(
            self.db,
            auto_recover_on_start=False,
            lease_seconds=0.15,
            policy_context=BusPolicyContext.fail_closed_default(),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_long_handler_renews_lease(self):
        renewals_before = 0

        def long_handler(event):
            time.sleep(0.35)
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
        metrics = self.bus.metrics()
        self.assertGreaterEqual(
            drained["delivered"],
            1,
            msg=(
                "expected delivery under continuous renew; "
                f"drained={drained!r} renewals={metrics.get('lease_renewals')} "
                f"renewal_failures={metrics.get('lease_renewal_failures')}"
            ),
        )
        self.assertGreater(metrics["lease_renewals"], renewals_before)


class DrainBatchRenewFailClosedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            auto_recover_on_start=False,
            lease_seconds=30,
            policy_context=BusPolicyContext.fail_closed_default(),
        )
        self.calls: list[str] = []

        def handler(event):
            self.calls.append(str(event.get("idempotency_key") or event.get("event_id")))
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="obs",
            handler=handler,
            idempotency_key="reg-obs",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _publish(self, key: str, subject: str) -> dict:
        return self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject=subject,
                idempotency_key=key,
            )
        )

    def test_unsuccessful_batch_renew_does_not_dispatch(self):
        self._publish("batch-fail-1", "agg-fail")
        real = self.bus.renew_lease
        seen = {"n": 0}

        def fail_first(outbox_id, fencing_token, record_failure=True):
            seen["n"] += 1
            if seen["n"] == 1:
                return {
                    "ok": False,
                    "renewed": False,
                    "outbox_id": int(outbox_id),
                    "fencing_token": int(fencing_token),
                    "reason": "lease_race_lost",
                    "worker_id": self.bus.worker_id,
                }
            return real(outbox_id, fencing_token, record_failure=record_failure)

        self.bus.renew_lease = fail_first  # type: ignore[method-assign]
        drained = self.bus.drain_outbox()
        self.assertEqual(self.calls, [])
        self.assertEqual(drained["delivered"], 0)
        self.assertTrue(
            any(r.get("dispatched") is False for r in (drained.get("results") or [])),
            drained,
        )

    def test_partial_batch_renew_failure_skips_only_failed_row(self):
        first = self._publish("batch-ok", "agg-ok")
        second = self._publish("batch-bad", "agg-bad")
        fail_id = int(second["outbox_id"])
        real = self.bus.renew_lease

        def fail_one(outbox_id, fencing_token, record_failure=True):
            if int(outbox_id) == fail_id:
                # Fail the batch renew for this row only. Later renews must not
                # resurrect a skipped dispatch in this drain.
                return {
                    "ok": False,
                    "renewed": False,
                    "outbox_id": int(outbox_id),
                    "fencing_token": int(fencing_token),
                    "reason": "fencing_token_mismatch_or_lost_claim",
                    "worker_id": self.bus.worker_id,
                }
            return real(outbox_id, fencing_token, record_failure=record_failure)

        self.bus.renew_lease = fail_one  # type: ignore[method-assign]
        drained = self.bus.drain_outbox()
        self.assertEqual(self.calls, ["batch-ok"])
        self.assertEqual(drained["delivered"], 1)
        self.assertNotIn("batch-bad", self.calls)
        failed = [
            r
            for r in (drained.get("results") or [])
            if r.get("outbox_id") == fail_id or r.get("error")
        ]
        self.assertTrue(any(r.get("dispatched") is False for r in failed), drained)
        with closing(sqlite3.connect(self.db)) as db, db:
            row = db.execute(
                "SELECT status, claimed_by FROM bus_outbox WHERE outbox_id=?",
                (fail_id,),
            ).fetchone()
        self.assertNotEqual(row[0], "done")
        self.assertEqual(int(first["outbox_id"]) != fail_id, True)

    def test_expired_lease_batch_renew_does_not_dispatch_or_resurrect(self):
        pub = self._publish("batch-expired", "agg-exp")
        oid = int(pub["outbox_id"])
        real = self.bus.renew_lease
        seen = {"n": 0}

        def expire_then_renew(outbox_id, fencing_token, record_failure=True):
            seen["n"] += 1
            if seen["n"] == 1 and int(outbox_id) == oid:
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute(
                        "UPDATE bus_outbox SET lease_expires_at=? WHERE outbox_id=?",
                        (time.time() - 1.0, oid),
                    )
                    db.commit()
            return real(outbox_id, fencing_token, record_failure=record_failure)

        self.bus.renew_lease = expire_then_renew  # type: ignore[method-assign]
        drained = self.bus.drain_outbox()
        self.assertEqual(self.calls, [])
        self.assertEqual(drained["delivered"], 0)
        with closing(sqlite3.connect(self.db)) as db, db:
            status, lease_exp = db.execute(
                "SELECT status, lease_expires_at FROM bus_outbox WHERE outbox_id=?",
                (oid,),
            ).fetchone()
        self.assertNotEqual(status, "done")
        # Expired lease must not be extended back into the future by drain.
        if lease_exp is not None and status == "processing":
            self.assertLessEqual(float(lease_exp), time.time())

    def test_batch_renew_exception_does_not_dispatch_or_stay_processing(self):
        pub = self._publish("batch-exc", "agg-exc")
        oid = int(pub["outbox_id"])

        def boom(outbox_id, fencing_token, record_failure=True):
            raise RuntimeError("forced_batch_renew_failure")

        self.bus.renew_lease = boom  # type: ignore[method-assign]
        drained = self.bus.drain_outbox()
        self.assertEqual(self.calls, [])
        self.assertEqual(drained["delivered"], 0)
        self.assertTrue(
            any(r.get("dispatched") is False for r in (drained.get("results") or [])),
            drained,
        )
        with closing(sqlite3.connect(self.db)) as db, db:
            status = db.execute(
                "SELECT status FROM bus_outbox WHERE outbox_id=?",
                (oid,),
            ).fetchone()[0]
            receipts = db.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
        self.assertNotEqual(status, "processing")
        self.assertNotEqual(status, "done")
        self.assertEqual(receipts, 0)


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
        with closing(sqlite3.connect(self.db)) as db, db:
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
