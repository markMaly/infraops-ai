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

    def test_atomic_claim_concurrent_workers(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from resolver.application.ports.self_healing import HealIncidentClaimConflict
        with tempfile.TemporaryDirectory() as tmp:
            memory = SqliteHealLabIncidentMemory(Path(tmp) / "m.db")
            barrier = Barrier(2)
            def claim():
                barrier.wait(timeout=5)
                try:
                    return memory.open_incident(
                        fingerprint="failure:http-b", subject="http-b",
                        scenario="failure", observation_id="obs",
                        idempotency_key="same", claim_delivery=True,
                    )["id"]
                except HealIncidentClaimConflict:
                    return None
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: claim(), range(2)))
            winners = [value for value in results if value is not None]
            self.assertEqual(len(winners), 1)
            self.assertEqual(memory.receipt("same")["incident_id"], winners[0])

    def test_atomic_claim_rolls_back_incident_on_receipt_failure(self):
        import sqlite3
        from contextlib import closing
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.db"
            memory = SqliteHealLabIncidentMemory(path)
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TRIGGER reject_receipt BEFORE INSERT ON "
                           "self_heal_lab_event_receipts BEGIN "
                           "SELECT RAISE(ABORT, 'injected failure'); END")
                db.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                memory.open_incident(
                    fingerprint="failure:http-b", subject="http-b",
                    scenario="failure", observation_id="obs",
                    idempotency_key="rollback", claim_delivery=True,
                )
            self.assertIsNone(memory.receipt("rollback"))
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute(
                    "SELECT COUNT(*) FROM self_heal_lab_incidents"
                ).fetchone()[0], 0)

    def test_outbox_failure_rolls_back_admission_and_allows_clean_retry(self):
        import sqlite3
        from contextlib import closing
        from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
        from resolver.domain.contracts.self_healing_events import heal_detected_event

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lab.db"
            memory = SqliteHealLabIncidentMemory(path)
            bus = SqliteEventBus(path)

            def admit():
                return memory.open_incident(
                    fingerprint="failure:http-b", subject="http-b", scenario="failure",
                    observation_id="obs", idempotency_key="key", claim_delivery=True,
                    event_bus=bus, event_factory=lambda identity: heal_detected_event(
                        subject="http-b", signal_id="signal", kind="failure",
                        correlation_id=identity, idempotency_key="key"),
                )

            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TRIGGER reject_outbox BEFORE INSERT ON bus_outbox "
                           "BEGIN SELECT RAISE(ABORT, 'outbox failure'); END")
                with self.assertRaisesRegex(sqlite3.IntegrityError, "outbox failure"):
                    admit()
                self.assertIsNone(memory.receipt("key"))
                self.assertIsNone(memory.find_open("failure:http-b"))
                db.execute("DROP TRIGGER reject_outbox")
                incident = admit()
                self.assertTrue(incident["publication"]["appended"])
                self.assertEqual(memory.receipt("key")["incident_id"], incident["id"])
                self.assertEqual(db.execute("SELECT COUNT(*) FROM bus_outbox").fetchone()[0], 1)
                memory.resolve_incident(incident_id=incident["id"], verified=False,
                                        rolled_back=False, status="failed")
                with self.assertRaisesRegex(ValueError, "incident_not_open"):
                    memory.resolve_incident(incident_id=incident["id"], verified=True,
                                            rolled_back=False, status="resolved")

    def test_one_worker_reserves_last_attempt(self):
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory() as tmp:
            budget = SqliteHealBudgetPort(Path(tmp) / "b.db", budget_per_hour=1, cooldown_seconds=0)
            with ThreadPoolExecutor(max_workers=6) as pool:
                self.assertEqual(sum(pool.map(budget.reserve_attempt, ["dns"] * 6)), 1)
            self.assertTrue(budget.budget_for("dns").exhausted)

    def test_restart_requires_matching_independent_verification(self):
        from resolver.infrastructure.persistence.self_heal_sandbox_store import SqliteSelfHealSandboxStore
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lab.db"
            memory = SqliteHealLabIncidentMemory(path)
            store = SqliteSelfHealSandboxStore(path)
            for proof in (False, True):
                key = str(proof)
                incident = memory.open_incident(
                    fingerprint="failure:dns", subject="dns", scenario="failure",
                    observation_id=key, idempotency_key=key, claim_delivery=True)
                lease = store.begin_run(run_id=key, subject="dns", correlation_id=key,
                                         worker_id=f"lab-worker-{key}")
                lease_args = {"worker_id": lease["worker_id"],
                              "fencing_token": lease["fencing_token"]}
                if proof:
                    store.advance_stage(run_id=key, stage="independent_verification",
                                        status="ok", **lease_args,
                                        detail=dict(verify_id="v", verified=True,
                                        independent_evidence=True, command_ok_ignored=True))
                store.record_outcome(run_id=key, verified=True, rolled_back=False,
                                     **lease_args,
                                     memory_persisted=True, memory_status="ok", reason="ok",
                                     evidence={"verify_id": "v"})
                restarted = SqliteHealLabIncidentMemory(path)
                result = restarted.reconcile_delivery(idempotency_key=key,
                    incident_id=incident["id"], fingerprint="failure:dns")
                self.assertEqual(result["verified"], proof)
                self.assertEqual(result["status"], "resolved" if proof else "open")
                with self.assertRaises(RuntimeError):
                    store.advance_stage(run_id=key, stage="sandbox_execution", status="ok",
                                        **lease_args)

    def test_durable_budget_exhausts(self):
        with tempfile.TemporaryDirectory() as tmp:
            budget = SqliteHealBudgetPort(Path(tmp) / "b.db", budget_per_hour=1, cooldown_seconds=0)
            budget.record_attempt("http-b")
            state = budget.budget_for("http-b")
            self.assertTrue(state.exhausted)



class ComposeVerificationTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import patch
        from lab.verification import ComposeRecoveryVerifier
        from resolver.infrastructure.adapters.self_healing_lab import (
            LabComposeControl, LabIndependentObserver, LabLiveHealProbeCollector, PROBES_BY_SUBJECT,
        )
        self.verifier = ComposeRecoveryVerifier()
        self.params = dict(plan_id="plan", subject="http-b", expected_probes=PROBES_BY_SUBJECT["http-b"],
                           independent_observer=LabIndependentObserver(LabLiveHealProbeCollector(LabComposeControl())))
        self.enterContext(patch("lab.verification.wait_until", lambda check, timeout: check()))
        self.http = dict(healthy=True, url="http://http-b:8080/observe",
                         body=dict(service_id="http-b", acceptance_scope="isolated_lab"))
        self.observe = self.enterContext(patch.object(LabComposeControl, "observe", return_value=self.http))
        self.enterContext(patch.object(LabComposeControl, "inspect_running",
                                       return_value=dict(service="http-b", running=True)))

    def test_matching_service(self):
        self.assertTrue(self.verifier.verify(**self.params).verified)

    def test_healthy_decoy_is_rejected(self):
        self.http["body"]["service_id"] = "http-a"
        self.assertFalse(self.verifier.verify(**self.params, http_status_ok=True).verified)

    def test_incomplete_probe_set_and_redirect_are_rejected(self):
        for change in (dict(expected_probes=["http_health"]), dict(probe_binding={"probe_url": "http://http-a"}), dict(emergency_stop=True)):
            with self.subTest(change=change):
                self.assertFalse(self.verifier.verify(**(self.params | change)).verified)
        self.observe.assert_not_called()

    def test_conflicting_second_read_fails(self):
        self.observe.side_effect = [self.http, dict(self.http, healthy=False)]
        self.assertFalse(self.verifier.verify(**self.params).verified)

    def test_monitoring_needs_real_metric(self):
        self.params.update(subject="prometheus", expected_probes=("prometheus_ready",))
        self.observe.return_value = dict(healthy=True, ready=True)
        self.assertFalse(self.verifier.verify(**self.params).verified)


if __name__ == "__main__":
    unittest.main()
