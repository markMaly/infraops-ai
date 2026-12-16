"""FIX-132 — Integrated E2E scenarios 1–14 on combined isolated runtime.

Combined SqliteEventBus + Digital Twin + stacked Phase services. Never treat
DEPENDENCY_BLOCKED as PASS. Physical writes must stay false.
"""
from __future__ import annotations

import unittest

from resolver.application.use_cases.integrated_e2e_runtime import (
    SCENARIO_CATALOG,
    IntegratedE2ERuntime,
)


class IntegratedE2EScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rt = IntegratedE2ERuntime()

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

        # Currently runnable on stacked #39 without INT tip folds:
        for sid in ("2", "3", "11", "12", "13"):
            self.assertEqual(by_id[sid].status, "PASSED", by_id[sid].as_dict())

        # Honestly blocked until INT workers land evidence-based adapters:
        for sid in ("1", "5", "6", "7", "8", "9", "10", "14"):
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

    def test_capacity_prediction_refuse_closed_until_int001(self) -> None:
        result = self.rt.run_scenario("6")
        self.assertEqual(result.status, "DEPENDENCY_BLOCKED")
        self.assertIn("INT-001", result.detail)


if __name__ == "__main__":
    unittest.main()
