"""FIX-132 — Integrated E2E scenarios 1–14 on combined isolated runtime.

Composition via bootstrap; application use-case stays layer-clean.
Never treat DEPENDENCY_BLOCKED as PASS. Physical writes must stay false.
"""
from __future__ import annotations

import unittest

from resolver.application.use_cases.integrated_e2e_runtime import SCENARIO_CATALOG
from resolver.bootstrap.integrated_e2e import build_integrated_e2e_runtime


class IntegratedE2EScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rt = build_integrated_e2e_runtime()

    def tearDown(self) -> None:
        self.rt.close()

    def test_catalog_has_fourteen_scenarios(self) -> None:
        self.assertEqual(len(SCENARIO_CATALOG), 14)
        self.assertEqual([s["id"] for s in SCENARIO_CATALOG], [str(i) for i in range(1, 15)])

    def test_sole_bus_is_sqlite_event_bus(self) -> None:
        self.assertEqual(type(self.rt.bus).__name__, "SqliteEventBus")
        self.assertEqual(type(self.rt.store).__name__, "SqliteEventStore")

    def test_run_all_never_fabricates_or_writes(self) -> None:
        results = self.rt.run_all()
        self.assertEqual(len(results), 14)
        by_id = {r.scenario_id: r for r in results}
        for r in results:
            self.assertFalse(r.physical_writes, r.scenario_id)
            self.assertEqual(r.authority, "none", r.scenario_id)
            self.assertFalse(r.invented_data, r.scenario_id)
            self.assertIn(
                r.status,
                {"PASSED", "DEPENDENCY_BLOCKED", "UNAVAILABLE", "FAILED"},
                r.as_dict(),
            )

        for sid in ("2", "3", "11", "12", "13"):
            self.assertEqual(by_id[sid].status, "PASSED", by_id[sid].as_dict())

        self.assertEqual(by_id["6"].status, "UNAVAILABLE", by_id["6"].as_dict())
        self.assertNotEqual(by_id["6"].detail, "capacity_forecast_evidence_based")

        for sid in ("1", "5", "7", "8", "9", "10", "14"):
            self.assertEqual(
                by_id[sid].status,
                "DEPENDENCY_BLOCKED",
                by_id[sid].as_dict(),
            )

    def test_blast_radius_simulation_only(self) -> None:
        result = self.rt.run_scenario("3")
        self.assertEqual(result.status, "PASSED")
        blast = result.evidence.get("blast") or {}
        self.assertTrue(blast.get("simulation_only"))
        self.assertFalse(blast.get("physical_writes"))

    def test_capacity_prediction_unavailable_without_bound_memory(self) -> None:
        self.assertIsNone(getattr(self.rt.predictive, "memory", None))
        result = self.rt.run_scenario("6")
        self.assertEqual(result.status, "UNAVAILABLE", result.as_dict())
        self.assertNotEqual(result.detail, "capacity_forecast_evidence_based")
        self.assertEqual(result.authority, "none")
        self.assertFalse(result.invented_data)
        self.assertFalse(result.physical_writes)
        self.assertFalse(result.evidence.get("memory_bound"))
        forecast = result.evidence.get("forecast") or {}
        self.assertEqual(forecast.get("status"), "unavailable")
        self.assertEqual(forecast.get("authority"), "none")
        self.assertFalse(forecast.get("invented_data"))
        self.assertFalse(forecast.get("authorizes_physical_execution"))



class CapacityMemoryIntegrationTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        from resolver.infrastructure.persistence.memory_store import SqliteMemoryStore
        from resolver.application.use_cases.memory_intelligence import MemoryIntelligenceService

        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "memory.sqlite"
        self.path.touch(mode=0o600)
        self.store = SqliteMemoryStore(self.path)
        self.service = MemoryIntelligenceService(self.store)
        self.now = 1_700_000_000.0
        self.target = ("qnap_ts673a", "disk_used_percent")

    def test_persisted_capacity_reaches_twin_via_bootstrap(self):
        from resolver.infrastructure.persistence.memory_store import SqliteMemoryStore
        # Test series only. The runtime never seeds Memory or manufactures observations.
        self.service.forecast_capacity_from_samples(
            asset_id=self.target[0], metric=self.target[1], threshold=90,
            samples=[[self.now - 300 * i, 80 - i * 0.1] for i in range(289)],
            evidence_ids=("fixture-disk-series",), now=self.now,
        )
        with build_integrated_e2e_runtime(
            memory_store=SqliteMemoryStore(self.path), capacity_target=self.target,
        ) as runtime:
            result = runtime.run_scenario("6", now=self.now)
            self.assertEqual(result.status, "PASSED", result.as_dict())
            forecast = result.evidence["forecast"]
            self.assertIn("fixture-disk-series", forecast["evidence_ids"])
            self.assertEqual(forecast["forecast"]["capacity"]["status"], "projected_threshold")
            self.assertTrue(forecast["forecast"]["simulation_only"])
            self.assertFalse(result.physical_writes)

    def test_missing_target_empty_memory_and_unknown_asset(self):
        for target in (None, self.target, ("unknown-host", self.target[1])):
            with self.subTest(target=target), build_integrated_e2e_runtime(
                memory_store=self.store, capacity_target=target,
            ) as runtime:
                self.assertEqual(runtime.run_scenario("6", now=self.now).status, "UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
