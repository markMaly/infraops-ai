"""Honesty checks for JARVIS self-healing lab integration.

Integration PASS is not release PASS. Command success is not recovery.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from lab.honesty import recovery_verified
from lab.self_healing_runner import (
    ALL_SCENARIOS,
    CORE_SCENARIOS,
    EXTRA_SCENARIOS,
    INTEGRATION_PASS,
    blocked_report,
)
from resolver.application.adapters.self_healing_lab_cascade import LabCascadePrecheckAdapter
from resolver.application.use_cases.self_healing_detection import HealDetectionService
from resolver.domain.contracts.self_healing import HealSignal, new_heal_observation
from resolver.infrastructure.persistence.self_heal_lab_memory import (
    SqliteHealBudgetPort,
    SqliteHealLabIncidentMemory,
)


class SelfHealingLabHonestyTests(unittest.TestCase):
    def test_scenario_catalog(self):
        self.assertEqual(len(CORE_SCENARIOS), 10)
        self.assertEqual(len(EXTRA_SCENARIOS), 10)
        self.assertEqual(len(ALL_SCENARIOS), 20)

    def test_blocked_report_is_not_release_pass(self):
        report = blocked_report("docker_cli_missing")
        self.assertEqual(report["production_go"], False)
        self.assertEqual(report["production_pass"], False)
        self.assertEqual(report["release_pass"], False)
        self.assertNotEqual(report["result"], "PASS")
        self.assertNotEqual(report["result"], INTEGRATION_PASS)
        self.assertEqual(report["executed"], False)

    def test_command_success_is_not_recovery(self):
        self.assertFalse(
            recovery_verified(
                {
                    "source": "http_observe",
                    "observed_by": "independent_observer",
                    "healthy": False,
                    "used_remediator_exit_code": True,
                }
            )
        )

    def test_lab_cascade_allows_enrolled_http_b(self):
        adapter = LabCascadePrecheckAdapter()
        signal = HealDetectionService().detect(
            new_heal_observation(
                subject="http-b",
                source="lab_http_monitor",
                status="unhealthy",
                evidence_class="observed",
            )
        )
        self.assertIsInstance(signal, HealSignal)
        os_mode = __import__("os")
        previous = os_mode.environ.get("INFRAOPS_OPERATING_MODE")
        os_mode.environ["INFRAOPS_OPERATING_MODE"] = "1"
        try:
            evidence = adapter.precheck(target="http-b", signal=signal)
        finally:
            if previous is None:
                os_mode.environ.pop("INFRAOPS_OPERATING_MODE", None)
            else:
                os_mode.environ["INFRAOPS_OPERATING_MODE"] = previous
        self.assertTrue(evidence.completed)
        self.assertTrue(evidence.allowed, evidence.reason)

    def test_incident_memory_detects_recurrence(self):
        with tempfile.TemporaryDirectory() as tmp:
            memory = SqliteHealLabIncidentMemory(Path(tmp) / "m.db")
            first = memory.open_incident(
                fingerprint="service_unavailable:http-b",
                subject="http-b",
                scenario="service_unavailable",
                observation_id="obs1",
                idempotency_key="k1",
            )
            memory.resolve_incident(
                incident_id=first["id"],
                verified=True,
                rolled_back=False,
                status="resolved",
            )
            second = memory.open_incident(
                fingerprint="service_unavailable:http-b",
                subject="http-b",
                scenario="service_unavailable",
                observation_id="obs2",
                idempotency_key="k2",
            )
            self.assertTrue(second["recurrence"])
            self.assertEqual(second["recurrence_of"], first["id"])
            self.assertEqual(second["recurrence_count"], 2)

    def test_duplicate_receipt_does_not_create_second_delivery_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            memory = SqliteHealLabIncidentMemory(Path(tmp) / "m.db")
            first = memory.record_delivery(idempotency_key="dup", incident_id="inc1")
            second = memory.record_delivery(idempotency_key="dup", incident_id="inc2")
            self.assertFalse(first["duplicate"])
            self.assertTrue(second["duplicate"])
            self.assertEqual(second["incident_id"], "inc1")
            self.assertEqual(second["deliveries"], 2)

    def test_durable_budget_exhausts(self):
        with tempfile.TemporaryDirectory() as tmp:
            budget = SqliteHealBudgetPort(Path(tmp) / "b.db", budget_per_hour=1, cooldown_seconds=0)
            budget.record_attempt("http-b")
            state = budget.budget_for("http-b")
            self.assertTrue(state.exhausted)


if __name__ == "__main__":
    unittest.main()
