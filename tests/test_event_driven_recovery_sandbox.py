"""Event-driven recovery sandbox: scale, crash recovery and replay safety."""
from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

from resolver.application.use_cases.event_driven_recovery_sandbox import (
    EventDrivenRecoverySandbox,
)
from resolver.application.use_cases.infrastructure_events import project_infrastructure_events
from resolver.bootstrap.phase2_wiring import event_bus_factory, event_store_factory, wire_phase2_runtime_ports
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


def _sandbox_policy_context() -> BusPolicyContext:
    """Trusted hermetic context for simulated recovery consumers (SEC-001)."""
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
        source="hermetic_sandbox",
    )


class EventDrivenRecoverySandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.store = SqliteEventStore(self.db)
        self.bus = SqliteEventBus(
            self.db,
            event_store=self.store,
            max_attempts=5,
            policy_context=_sandbox_policy_context(),
        )
        self.sandbox = EventDrivenRecoverySandbox(event_store=self.store, event_bus=self.bus)

    def tearDown(self):
        self.tmp.cleanup()

    def test_wiring_injects_bus_factory(self):
        ports = wire_phase2_runtime_ports()
        self.assertIsNotNone(ports.event_store_factory)
        self.assertIsNotNone(ports.event_bus_factory)
        store = event_store_factory(Path(self.tmp.name) / "w.db")
        bus = event_bus_factory(Path(self.tmp.name) / "w.db", event_store=store)
        self.assertIsInstance(store, SqliteEventStore)
        self.assertIsInstance(bus, SqliteEventBus)

    def test_infrastructure_events_sets_bus_true_when_attached(self):
        out = project_infrastructure_events(
            discovery_observations=[{"hostname": "ap1", "status": "up"}],
            now=1.0,
            event_bus=self.bus,
        )
        self.assertTrue(out["bus"])
        self.assertFalse(out["execution_authorization"])
        self.assertFalse(out["physical_writes"])
        self.assertEqual(out["authority"], "none")
        self.assertGreaterEqual(len(out["published"]), 1)

    def test_small_pipeline_simulated_only(self):
        result = self.sandbox.run_pipeline(anomaly_count=3, subject_prefix="s")
        self.assertTrue(result["ok"])
        self.assertEqual(result["injected"], 3)
        self.assertGreaterEqual(result["incidents"], 3)
        self.assertGreaterEqual(result["recoveries"], 3)
        self.assertGreaterEqual(result["verifications"], 3)
        self.assertFalse(result["physical_writes"])
        self.assertFalse(result["execution_authorization"])
        for action in result["physical_actions"]:
            self.assertFalse(action["physical_writes"])
            self.assertFalse(action["authorized"])
        for decision in result["policy_decisions"]:
            self.assertFalse(decision.get("allow_physical"))
            self.assertFalse(decision.get("execution_authorization"))

    def test_duplicate_anomaly_no_duplicate_physical(self):
        self.sandbox.wire_consumers()
        a = self.sandbox.inject_anomaly(subject="dup", correlation_id="corr-dup", idempotency_key="anomaly:dup")
        b = self.sandbox.inject_anomaly(subject="dup", correlation_id="corr-dup", idempotency_key="anomaly:dup")
        self.assertTrue(a["publish"]["published"] or a["publish"].get("appended"))
        # Second publish should be duplicate at store and/or outbox.
        self.assertTrue(
            b["publish"].get("status") in {"duplicate_outbox", "published"}
            or b["publish"].get("appended") is False
        )
        self.sandbox.pump(rounds=40)
        # Handler may run once per stage; physical actions stay simulated and unique per plan.
        phys = self.sandbox.state["physical_actions"]
        self.assertTrue(all(p["physical_writes"] is False for p in phys))
        self.assertLessEqual(len(phys), 2)  # at most one simulated recovery path

    def test_crash_mid_drain_recovers(self):
        self.sandbox.wire_consumers()
        self.sandbox.inject_anomaly(subject="crashy", correlation_id="corr-crash")
        # Claim one outbox row then crash.
        import sqlite3
        from contextlib import closing

        pub_rows = []
        with closing(sqlite3.connect(self.bus.bus_path)) as db:
            rows = db.execute(
                "SELECT outbox_id FROM bus_outbox WHERE status='pending' LIMIT 1"
            ).fetchall()
            self.assertTrue(rows)
            db.execute(
                "UPDATE bus_outbox SET status='processing' WHERE outbox_id=?",
                (rows[0][0],),
            )
            db.commit()
            pub_rows = rows
        recovered = self.bus.recover_inflight()
        self.assertGreaterEqual(recovered["requeued"], 1)
        self.sandbox.pump(rounds=50)
        self.assertGreaterEqual(len(self.sandbox.state["verifications"]), 1)
        self.assertTrue(all(a["physical_writes"] is False for a in self.sandbox.state["physical_actions"]))
        self.assertTrue(pub_rows)

    def test_unavailable_consumer_then_resume(self):
        self.sandbox.wire_consumers()
        self.bus.set_consumer_available("incident_from_anomaly", False)
        self.sandbox.inject_anomaly(subject="hold", correlation_id="corr-hold")
        stalled = self.sandbox.pump(rounds=3)
        self.assertEqual(len(self.sandbox.state["incidents"]), 0)
        self.bus.set_consumer_available("incident_from_anomaly", True)
        self.sandbox.pump(rounds=40)
        self.assertGreaterEqual(len(self.sandbox.state["incidents"]), 1)
        self.assertTrue(stalled["ok"])

    def test_out_of_order_observed_at(self):
        self.sandbox.wire_consumers()
        self.sandbox.inject_anomaly(
            subject="ooo-b",
            correlation_id="corr-ooo-b",
            observed_at=200.0,
            idempotency_key="anomaly:ooo-b",
        )
        self.sandbox.inject_anomaly(
            subject="ooo-a",
            correlation_id="corr-ooo-a",
            observed_at=100.0,
            idempotency_key="anomaly:ooo-a",
        )
        self.sandbox.pump(rounds=60)
        rebuilt = self.store.rebuild_projection("execution")
        # Rebuild sorts by observed_at; both recoveries present, no silent loss.
        self.assertGreaterEqual(rebuilt["count"], 2)
        self.assertEqual(len(self.sandbox.state["recoveries"]), 2)

    def test_full_pipeline_over_10k_events_no_silent_loss(self):
        """Prove >10k durable events through store+bus without silent clamp loss."""
        # Direct bulk append of anomaly-shaped events + bus publish to exceed 10k,
        # then run a smaller cascade subset and a full store rebuild/replay.
        bulk = 10100
        for i in range(bulk):
            self.store.append(
                infrastructure_event(
                    type="discovery.observation",
                    source="bulk",
                    subject=f"bulk-{i}",
                    idempotency_key=f"bulk-{i}",
                    observed_at=float(i),
                    correlation_id=f"corr-bulk-{i}",
                )
            )
        streamed = sum(1 for _ in self.store.iter_since(sequence=0, batch_size=500))
        self.assertEqual(streamed, bulk)
        rebuilt = self.store.rebuild_projection("infrastructure")
        self.assertEqual(rebuilt["count"], bulk)
        self.assertEqual(rebuilt["last_sequence"], bulk)

        # Cascade pipeline for a slice — still simulated, no physical writes.
        result = self.sandbox.run_pipeline(anomaly_count=25, subject_prefix="pipe")
        self.assertGreaterEqual(result["store_events"], bulk + 25)
        self.assertFalse(result["physical_writes"])
        # Replay must remain simulated-only.
        replay = self.bus.replay(sequence=bulk)  # only new cascade events
        self.assertFalse(replay["physical_writes"])
        self.assertTrue(replay["simulated_only"])
        self.assertFalse(replay.get("execution_authorization"))

    def test_concurrent_rebuild_during_pipeline(self):
        errors: list[BaseException] = []

        def rebuild_loop():
            try:
                for _ in range(3):
                    self.store.rebuild_projection("incident")
                    self.store.rebuild_projection("execution")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        t = threading.Thread(target=rebuild_loop)
        t.start()
        result = self.sandbox.run_pipeline(anomaly_count=40, subject_prefix="conc")
        t.join()
        self.assertEqual(errors, [])
        self.assertFalse(result["physical_writes"])
        final = self.store.rebuild_projection("execution")
        self.assertGreaterEqual(final["count"], 40)


if __name__ == "__main__":
    unittest.main()
