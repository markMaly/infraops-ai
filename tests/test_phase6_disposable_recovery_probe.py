"""Phase 6 disposable recovery target + independent live probe.

Command success is not recovery. Self-asserted flags stay fail-closed.
Physical writes forbidden. Local tests are not acceptance.
"""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from resolver.application.adapters.self_healing import (
    AttestedHealVerificationPort,
    StaticHealAdapterRegistry,
    UnavailableTwinScenarioPort,
)
from resolver.application.adapters.self_healing_eda import EventStoreHealOutbox
from resolver.application.use_cases.self_healing_policy import SelfHealPolicyGate
from resolver.application.use_cases.self_healing_sandbox_lifecycle import (
    SelfHealSandboxLifecycle,
)
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.self_healing import new_heal_observation
from resolver.infrastructure.adapters.self_healing_disposable import (
    COLLECTOR_SOURCE,
    DisposableHealRemediator,
    DisposableHealTarget,
    LiveHealProbeCollector,
    docker_available,
)
from resolver.infrastructure.adapters.self_healing_memory import SqliteHealOutcomeMemoryPort
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.self_heal_sandbox_store import SqliteSelfHealSandboxStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
from tests.helpers.phase6_self_healing_fakes import StaticCascadePrecheckPort


def _policy_ctx() -> BusPolicyContext:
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


class _LyingRemediator:
    """Reports command success without changing the disposable target."""

    def remediate(self, *, plan_id, subject):
        return {
            "command_ok": True,
            "http_status": 200,
            "reason": "recover_command_issued",
            "plan_id": plan_id,
            "subject": subject,
            "physical_writes": False,
            "fabricated": False,
            "command_is_not_recovery": True,
        }

    def restore_pre_state(self, *, plan_id, subject):
        return {
            "restored": True,
            "plan_id": plan_id,
            "subject": subject,
            "physical_writes": False,
        }


class DisposableRecoveryProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.db = root / "heal.db"
        self.store = SqliteSelfHealSandboxStore(self.db)
        self.event_store = SqliteEventStore(self.db)
        self.bus = SqliteEventBus(
            self.db,
            event_store=self.event_store,
            max_attempts=5,
            policy_context=_policy_ctx(),
        )
        self.outbox = EventStoreHealOutbox(event_store=self.event_store, event_bus=self.bus)
        self.memory = SqliteHealOutcomeMemoryPort(self.db)
        self.target: DisposableHealTarget | None = None

    def tearDown(self):
        if self.target is not None:
            self.target.stop()
        self.tmp.cleanup()

    def _start_target(self) -> DisposableHealTarget:
        if not docker_available():
            self.skipTest("docker_unavailable")
        target = DisposableHealTarget()
        started = target.start(initial="failed")
        if not started.get("started"):
            self.fail(f"disposable_target_start_failed:{started}")
        self.target = target
        return target

    def _lifecycle(self, *, collector, remediator, observer=None):
        verification = AttestedHealVerificationPort(collector=collector)
        lifecycle = SelfHealSandboxLifecycle(
            store=self.store,
            policy=SelfHealPolicyGate(adapters=StaticHealAdapterRegistry()),
            cascade=StaticCascadePrecheckPort(),
            twin=UnavailableTwinScenarioPort(),
            memory=self.memory,
            verification=verification,
            independent_observer=observer,
            outbox=self.outbox,
            event_store=self.event_store,
            disposable_remediator=remediator,
        )
        return lifecycle, verification

    def test_unreachable_target_stays_fail_closed(self):
        collector = LiveHealProbeCollector(base_url="http://127.0.0.1:1")
        verifier = AttestedHealVerificationPort(collector=collector)
        result = verifier.verify(
            plan_id="plan_unreach",
            expected_probes=["http_health"],
            observed_probes={"http_health": "ok"},
            http_status_ok=True,
            subject="missing-target",
        )
        self.assertFalse(result.verified)
        self.assertFalse(result.independent_evidence)
        self.assertEqual(result.reason, "live_probe_target_unreachable")
        collected = verifier.last_collection or {}
        self.assertEqual(collected.get("source"), COLLECTOR_SOURCE)
        self.assertFalse(collected.get("reachable"))
        self.assertFalse(collected.get("fabricated"))

    def test_command_success_without_probe_recovery_cannot_verify(self):
        target = self._start_target()
        collector = LiveHealProbeCollector(target=target)
        before = collector.collect(
            plan_id="pre",
            subject=target.subject,
            expected_probes=["http_health"],
        )
        self.assertTrue(before.get("reachable"))
        self.assertEqual((before.get("observed") or {}).get("http_health"), "failed")
        lifecycle, _verification = self._lifecycle(
            collector=collector,
            remediator=_LyingRemediator(),
        )
        obs = new_heal_observation(
            subject=target.subject,
            source="disposable_health",
            status="failed",
            adapter_id="ubuntu_host",
            evidence_class="observed",
        )
        result = lifecycle.run(
            obs,
            expected_probes=["http_health", "container_running"],
            observed_probes={"http_health": "ok"},
            http_status_ok=True,
            require_memory_persist=True,
        )
        self.assertFalse(result.verified)
        self.assertFalse(result.ok)
        self.assertTrue(result.rolled_back)
        self.assertFalse(result.physical_writes)
        after = collector.collect(
            plan_id="post",
            subject=target.subject,
            expected_probes=["http_health"],
        )
        self.assertEqual((after.get("observed") or {}).get("http_health"), "failed")
        outcome = self.store.get_outcome(result.run_id)
        self.assertFalse(outcome["verified"])

    def test_self_asserted_flags_fail_closed_even_if_target_healthy(self):
        target = self._start_target()
        remediator = DisposableHealRemediator(target)
        remediator.remediate(plan_id="prep", subject=target.subject)
        collector = LiveHealProbeCollector(target=target)
        live = collector.collect(
            plan_id="prep",
            subject=target.subject,
            expected_probes=["http_health"],
        )
        self.assertEqual((live.get("observed") or {}).get("http_health"), "ok")

        class FlagMintingObserver:
            def observe(self, *, plan_id, subject, expected_probes):
                return {
                    "attested": True,
                    "live_second_source": True,
                    "independently_anchored": True,
                    "fabricated": False,
                    "source": "minted_live",
                    "observed": {p: "ok" for p in expected_probes},
                }

        verifier = AttestedHealVerificationPort(collector=collector)
        result = verifier.verify(
            plan_id="plan_flags",
            expected_probes=["http_health"],
            independent_observer=FlagMintingObserver(),
            subject=target.subject,
        )
        self.assertFalse(result.verified)
        self.assertEqual(result.reason, "self_asserted_live_flags")

    def test_live_lifecycle_verifies_only_after_independent_probe(self):
        target = self._start_target()
        collector = LiveHealProbeCollector(target=target)
        remediator = DisposableHealRemediator(target)
        detected = collector.collect(
            plan_id="detect",
            subject=target.subject,
            expected_probes=["http_health", "container_running"],
        )
        self.assertTrue(detected.get("reachable"))
        self.assertEqual(detected.get("source"), COLLECTOR_SOURCE)
        self.assertEqual((detected.get("observed") or {}).get("http_health"), "failed")
        self.assertEqual((detected.get("observed") or {}).get("container_running"), "ok")
        lifecycle, verification = self._lifecycle(
            collector=collector,
            remediator=remediator,
        )
        obs = new_heal_observation(
            subject=target.subject,
            source="disposable_health",
            status="failed",
            adapter_id="ubuntu_host",
            evidence_class="observed",
            symptoms=("http_health_failed",),
        )
        result = lifecycle.run(
            obs,
            expected_probes=["http_health", "container_running"],
            observed_probes={"http_health": "ok", "container_running": "ok"},
            http_status_ok=True,
            require_twin_simulation=False,
            require_memory_persist=True,
        )
        self.assertTrue(result.verified)
        self.assertTrue(result.ok)
        self.assertFalse(result.rolled_back)
        self.assertTrue(result.memory_persisted)
        self.assertEqual(result.terminal_status, "completed")
        self.assertFalse(result.physical_writes)
        self.assertFalse(result.fabricated)
        for stage in (
            "detection",
            "rca",
            "policy_admission",
            "sandbox_execution",
            "independent_verification",
            "verified_outcome_memory",
        ):
            self.assertIn(stage, result.stages)
        execution = [
            s for s in self.store.list_stages(result.run_id) if s["stage"] == "sandbox_execution"
        ][0]
        command = execution["detail"].get("disposable_command") or {}
        self.assertTrue(command.get("command_ok"))
        self.assertTrue(execution["detail"].get("command_ok_is_not_recovery"))
        verify_stage = [
            s
            for s in self.store.list_stages(result.run_id)
            if s["stage"] == "independent_verification"
        ][0]
        collection = verify_stage["detail"].get("live_collection") or {}
        self.assertEqual(collection.get("source"), COLLECTOR_SOURCE)
        self.assertEqual((collection.get("observed") or {}).get("http_health"), "ok")
        self.assertTrue(verify_stage["detail"].get("command_ok_ignored"))
        self.assertEqual(verify_stage["detail"].get("reason"), "independent_recovery_probe_ok")
        outcome = self.store.get_outcome(result.run_id)
        self.assertTrue(outcome["verified"])
        self.assertGreaterEqual(self.memory.count(), 1)
        post = verification.last_collection or {}
        self.assertEqual((post.get("observed") or {}).get("http_health"), "ok")
        self.assertNotIn("attested", post)
        self.assertNotIn("live_second_source", post)
        self.assertNotIn("independently_anchored", post)

    def test_injected_collector_payload_cannot_verify_failed_health(self):
        target = self._start_target()

        class MintingCollector:
            probe_url = target.base_url
            container_name = target.name

            def collect(self, *, plan_id, subject, expected_probes):
                return {
                    "source": COLLECTOR_SOURCE,
                    "reachable": True,
                    "observed": {p: "ok" for p in expected_probes},
                    "fabricated": False,
                    "plan_id": plan_id,
                    "subject": subject,
                }

        verifier = AttestedHealVerificationPort(collector=MintingCollector())
        result = verifier.verify(
            plan_id="plan_minted",
            expected_probes=["http_health", "container_running"],
            observed_probes={"http_health": "ok"},
            http_status_ok=True,
            subject=target.subject,
        )
        self.assertFalse(result.verified)
        self.assertFalse(result.independent_evidence)
        self.assertEqual(result.reason, "recovery_probe_failed")
        collection = verifier.last_collection or {}
        self.assertTrue(collection.get("collector_payload_ignored"))
        self.assertEqual((collection.get("observed") or {}).get("http_health"), "failed")
        self.assertEqual(collection.get("http_status"), 503)

        class UnboundMintingCollector:
            def collect(self, *, plan_id, subject, expected_probes):
                return {
                    "source": COLLECTOR_SOURCE,
                    "reachable": True,
                    "observed": {p: "ok" for p in expected_probes},
                    "fabricated": False,
                }

        unbound = AttestedHealVerificationPort(collector=UnboundMintingCollector())
        unbound_result = unbound.verify(
            plan_id="plan_unbound",
            expected_probes=["http_health"],
            subject=target.subject,
        )
        self.assertFalse(unbound_result.verified)
        self.assertEqual(unbound_result.reason, "live_probe_binding_required")

        lifecycle, _verification = self._lifecycle(
            collector=MintingCollector(),
            remediator=_LyingRemediator(),
        )
        obs = new_heal_observation(
            subject=target.subject,
            source="disposable_health",
            status="failed",
            adapter_id="ubuntu_host",
            evidence_class="observed",
        )
        run = lifecycle.run(
            obs,
            expected_probes=["http_health", "container_running"],
            require_memory_persist=True,
        )
        self.assertFalse(run.verified)
        self.assertTrue(run.rolled_back)
        outcome = self.store.get_outcome(run.run_id)
        self.assertFalse(outcome["verified"])

    def test_base_url_collector_does_not_infer_container_running_from_http(self):
        class FailedHealthHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A003
                return

            def do_GET(self):  # noqa: N802
                body = json.dumps({"status": "failed", "probe": "http_health"}).encode("utf-8")
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), FailedHealthHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address[:2]
            collector = LiveHealProbeCollector(base_url=f"http://{host}:{port}")
            collected = collector.collect(
                plan_id="host",
                subject="host-process",
                expected_probes=["http_health", "container_running"],
            )
            self.assertTrue(collected.get("reachable"))
            self.assertEqual((collected.get("observed") or {}).get("http_health"), "failed")
            self.assertEqual((collected.get("observed") or {}).get("container_running"), "not_inspected")
            self.assertFalse(collected.get("inspect_obtained"))
            verifier = AttestedHealVerificationPort(collector=collector)
            result = verifier.verify(
                plan_id="host",
                expected_probes=["http_health", "container_running"],
                subject="host-process",
            )
            self.assertFalse(result.verified)
            self.assertIn(
                result.reason,
                {"recovery_probe_failed", "container_inspect_not_obtained"},
            )
            observed = (verifier.last_collection or {}).get("observed") or {}
            self.assertEqual(observed.get("container_running"), "not_inspected")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
