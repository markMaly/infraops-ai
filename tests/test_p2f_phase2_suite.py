"""P2-F — regression + concurrency/idempotency/compat smoke for Phase 2 expansion."""
from __future__ import annotations

import threading
import unittest
from pathlib import Path
import tempfile

from resolver.domain.contracts.catalog import SCHEMA_VERSION, new_asset
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.policies.enforcement import evaluate_and_enforce
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.application.orchestration.composition import build_runtime_ports


class Phase2SuiteTests(unittest.TestCase):
    def test_contract_schema_compat(self):
        asset = new_asset(kind="switch", name="sw-1")
        self.assertEqual(asset.schema_version, SCHEMA_VERSION)

    def test_event_store_concurrent_idempotent_append(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SqliteEventStore(Path(tmp) / "e.db")
            event = infrastructure_event(
                type="incident.evidence_pack",
                source="conc",
                subject="s",
                idempotency_key="same",
            )
            results = []

            def worker():
                results.append(store.append(event))

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            appended = [r for r in results if r.get("appended")]
            duplicates = [r for r in results if r.get("status") == "duplicate"]
            self.assertEqual(len(appended), 1)
            self.assertEqual(len(duplicates), 7)

    def test_policy_observe_allowed(self):
        d = evaluate_and_enforce({"intent": "observe", "operating_mode": "shadow"})
        self.assertTrue(d.allow)
        self.assertFalse(d.requires_admission)

    def test_composition_event_store_roundtrip(self):
        from resolver.bootstrap.phase2_wiring import wire_phase2_runtime_ports

        ports = wire_phase2_runtime_ports()
        self.assertIsNotNone(ports.event_store_factory)
        with tempfile.TemporaryDirectory() as tmp:
            store = ports.event_store_factory(Path(tmp) / "c.db")
            out = store.append(
                infrastructure_event(
                    type="recovery.outcome",
                    source="comp",
                    subject="plan",
                    idempotency_key="c1",
                )
            )
            self.assertTrue(out["appended"])
            rebuilt = store.rebuild_projection("execution")
            self.assertEqual(rebuilt["count"], 1)

    def test_capability_helpers_still_unique(self):
        import resolver.domain.contracts.capability as cap

        self.assertTrue(callable(cap.capability_feature_run))
        self.assertTrue(callable(cap.capability_apply_stamp))
        self.assertTrue(callable(cap.capability_panel_ran))


if __name__ == "__main__":
    unittest.main()
