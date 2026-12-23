"""Regression tests for isolated evidence. No Docker or browser required here."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.bootstrap.integrated_e2e import build_integrated_e2e_runtime
from resolver.infrastructure.persistence.memory_store import SqliteMemoryStore
from scripts.isolated_e2e.recovery import checked_recovery, persist_recovery
from scripts.isolated_e2e.runtime import IsolatedRuntime


class IsolatedEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "memory.sqlite"
        self.memory = SqliteMemoryStore(self.path)
        self.runtime = self.enterContext(build_integrated_e2e_runtime(
            memory_store=self.memory, runtime_type=IsolatedRuntime,
        ))

    def test_isolated_paths(self):
        for sid in ("1", "4", "5", "9", "10"):
            with self.subTest(scenario=sid):
                row = self.runtime.run_scenario(sid)
                self.assertEqual(row.status, "PASSED", row.as_dict())
                self.assertFalse(row.physical_writes)
                self.assertEqual(row.authority, "none")

    def test_no_docker_report(self):
        for sid in ("7", "8", "14"):
            self.assertEqual(self.runtime.run_scenario(sid).status, "UNAVAILABLE")

    def test_command_exit_alone_and_empty_reports_are_rejected(self):
        for obj in ({}, {"scenarios": [{"id": "recovery_verification", "exit_code": 0}]},
                    {"scenarios": [], "result": "INTEGRATION_PASS"}):
            self.assertIsNone(checked_recovery(obj, recovered=True))
            self.assertIsNone(checked_recovery(obj, recovered=False))

    def test_plex_substring_cannot_substitute_for_registry_identity(self):
        self.runtime.ensure_reconciled()
        nas = self.runtime.twin.registry.get_by_adapter("qnap_ts673a")
        impact = dict(origin_asset_ids=[nas.asset.id], impacted_asset_ids=["not-plex"],
                      physical_writes=False, authority="none", blast={"simulation_only": True})
        with patch.object(self.runtime.twin, "incident_impact_analysis", return_value=impact):
            self.assertNotEqual(self.runtime.run_scenario("4").status, "PASSED")

    def test_deterministic_rca_needs_observation(self):
        self.assertEqual(self.runtime.run_scenario("10").status, "UNAVAILABLE")

    def test_memory_replay_deduplicates_and_conflicts_are_rejected(self):
        evidence = dict(incident_id="test-id", fingerprint="test-fp", run_id="run",
                        observation_id="obs", verified=True, rolled_back=False)
        self.assertTrue(persist_recovery(self.path, evidence))
        self.assertTrue(persist_recovery(self.path, evidence))
        self.assertFalse(persist_recovery(self.path, dict(evidence, run_id="unrelated")))
        self.assertFalse(persist_recovery(self.path, dict(evidence, rolled_back=True)))
        self.assertEqual(len(self.memory.list_remediations("test-fp")), 1)
