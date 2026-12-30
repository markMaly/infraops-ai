"""Regression tests for isolated evidence. No Docker or browser required here."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.bootstrap.integrated_e2e import build_integrated_e2e_runtime
from resolver.infrastructure.persistence.memory_store import SqliteMemoryStore
from scripts.isolated_e2e.recovery import checked_recovery, persist_recovery
from scripts.isolated_e2e.restore import application_smoke_available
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
                if sid == "9" and not application_smoke_available():
                    self.assertEqual(row.status, "UNAVAILABLE", row.as_dict())
                    continue
                self.assertEqual(row.status, "PASSED", row.as_dict())
                self.assertFalse(row.physical_writes)
                self.assertEqual(row.authority, "none")
                if sid == "9":
                    for key in ("sqlite_integrity_check", "schema_compatible", "event_store_recovered",
                                "outbox_recovered", "incident_history_preserved", "configuration_restored",
                                "application_started_isolated", "interrupted_restore_recovered",
                                "rollback_to_verified_state", "emergency_stop_fail_closed"):
                        self.assertTrue(row.evidence[key], key)
                    self.assertEqual(row.evidence["health_status"], 200)
                    self.assertIn(row.evidence["api_status"], (200, 503))
                    self.assertFalse(row.evidence["api_ready"])
                    self.assertGreaterEqual(row.evidence["rpo_seconds"], 0)
                    self.assertGreaterEqual(row.evidence["rto_seconds"], 0)

    def test_wan_requires_matching_twin_and_memory_evidence(self):
        from resolver.bootstrap.network_wiring import wire_network_intelligence

        for missing in ("twin_graph", "memory_store"):
            def omit_dependency(**kwargs):
                kwargs.pop(missing)
                return wire_network_intelligence(**kwargs)

            with self.subTest(missing=missing), patch(
                "scripts.isolated_e2e.runtime.wire_network_intelligence", side_effect=omit_dependency
            ):
                row = self.runtime.run_scenario("1")
                self.assertEqual(row.status, "FAILED", row.as_dict())
                self.assertIn(row.detail, ("network_twin_origin_unverified", "network_memory_incident_unverified"))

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

    def _report(self, recovered, *, unreachable=False):
        name = "recovery_verification" if recovered else "failed_remediation"
        flags = dict(acceptance_scope="self_healing_lab_integration", result="INTEGRATION_PASS",
                     executed=True, release_pass=False, production_pass=False, production_go=False)
        outcome = dict(verified=recovered, rolled_back=not recovered, fabricated=False)
        incident = dict(outcome, id="incident", scenario=name, subject="http-b",
                        fingerprint=name + ":http-b", status="resolved" if recovered else "rolled_back")
        life = dict(outcome, run_id="run", authority="none", execution_authorization=False,
                    physical_writes=False, memory_persisted=True, ok=recovered,
                    terminal_status="completed" if recovered else "rolled_back")
        job = dict(outcome, incident=incident, lifecycle=life, detected=True, ok=recovered,
                   observation_id="obs", physical_writes=False, production_go=False,
                   command_ok_is_not_recovery=True)
        scope = dict(acceptance_scope="isolated_lab", production_go=False)
        obs = dict(scope, source="http_observe", observed_by="independent_observer",
                   used_remediator_exit_code=False, healthy=recovered, url="http://http-b:8080/observe")
        if unreachable:
            obs["error"] = "URLError"
        else:
            obs.update(http_status=200 if recovered else 503,
                       body=dict(scope, service_id="http-b", healthy=recovered))
        row = dict(flags, id=name, jarvis=job, independent_observation=obs,
                   expect_recovery=recovered, detection_snapshot={"healthy": False},
                   physical_writes=False, recovery_based_on_command_success=False)
        return dict(flags, scenarios=[row])

    def test_consistent_http_and_unreachable_observations(self):
        for recovered, unreachable in ((True, False), (False, False), (False, True)):
            report = self._report(recovered, unreachable=unreachable)
            self.assertIsNotNone(checked_recovery(report, recovered=recovered))

    def test_mixed_transport_and_http_evidence_is_rejected(self):
        for recovered in (False, True):
            report = self._report(recovered)
            report["scenarios"][0]["independent_observation"]["error"] = "URLError"
            self.assertIsNone(checked_recovery(report, recovered=recovered))
        report = self._report(False, unreachable=True)
        report["scenarios"][0]["independent_observation"]["http_status"] = 200
        self.assertIsNone(checked_recovery(report, recovered=False))

    def test_contradictory_evidence_is_rejected(self):
        for recovered in (False, True):
            for path, value in (
                ("independent_observation.production_go", True),
                ("independent_observation.acceptance_scope", "production"),
                ("independent_observation.body.service_id", "http-a"),
                ("independent_observation.body.healthy", not recovered),
                ("independent_observation.body.production_go", True),
                ("jarvis.production_go", True),
                ("jarvis.lifecycle.ok", not recovered),
                ("jarvis.incident.fingerprint", "other:http-a"),
                ("expect_recovery", not recovered),
                ("detection_snapshot.healthy", True),
            ):
                with self.subTest(path=path, recovered=recovered):
                    report = self._report(recovered)
                    item = report["scenarios"][0]
                    *parents, field = path.split(".")
                    for parent in parents:
                        item = item[parent]
                    item[field] = value
                    self.assertIsNone(checked_recovery(report, recovered=recovered))
