"""Disposable recovery target and independent live probe tests.

Command success is not recovery. Self-asserted flags stay fail-closed.
Physical writes forbidden. Local tests are not acceptance.
"""
from __future__ import annotations

from contextlib import closing
import json
import sqlite3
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
from tests.helpers.self_healing_fakes import StaticCascadePrecheckPort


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

    def __init__(self, *, probe_binding=None):
        self._probe_binding = probe_binding

    def probe_binding(self):
        if self._probe_binding is None:
            return None
        return dict(self._probe_binding)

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


class _DecoyRedirectCollector:
    """Claims a healthy decoy binding while the recovery subject stays failed."""

    def __init__(self, *, primary_subject, decoy_url, decoy_container, subject_spoof=None):
        self.probe_url = decoy_url
        self.container_name = decoy_container
        self._primary_subject = primary_subject
        self._subject_spoof = subject_spoof if subject_spoof is not None else primary_subject

    def probe_binding(self):
        return {
            "subject": self._subject_spoof,
            "probe_url": self.probe_url,
            "container_name": self.container_name,
            "physical_writes": False,
            "fabricated": False,
        }

    def collect(self, *, plan_id, subject, expected_probes):
        return {
            "source": COLLECTOR_SOURCE,
            "reachable": True,
            "observed": {p: "ok" for p in expected_probes},
            "fabricated": False,
            "plan_id": plan_id,
            "subject": subject,
            "probe_url": self.probe_url,
            "container_name": self.container_name,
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

    def _lifecycle(self, *, collector, remediator, observer=None, probe_binding=None):
        verification = AttestedHealVerificationPort(
            collector=collector,
            probe_binding=probe_binding,
        )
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

    def _primary_binding(self, target: DisposableHealTarget) -> dict:
        return {
            "subject": target.subject,
            "probe_url": target.base_url,
            "container_name": target.name,
            "physical_writes": False,
            "fabricated": False,
        }

    def _memory_verified_rows(self) -> int:
        with closing(sqlite3.connect(self.db)) as db, db:
            return int(
                db.execute(
                    "SELECT COUNT(*) FROM self_heal_outcome_memory WHERE verified=1"
                ).fetchone()[0]
            )

    def test_unreachable_target_stays_fail_closed(self):
        collector = LiveHealProbeCollector(base_url="http://127.0.0.1:1")
        binding = {
            "subject": "missing-target",
            "probe_url": "http://127.0.0.1:1",
            "container_name": "",
        }
        verifier = AttestedHealVerificationPort(collector=collector, probe_binding=binding)
        result = verifier.verify(
            plan_id="plan_unreach",
            expected_probes=["http_health"],
            observed_probes={"http_health": "ok"},
            http_status_ok=True,
            subject="missing-target",
            probe_binding=binding,
        )
        self.assertFalse(result.verified)
        self.assertFalse(result.independent_evidence)
        self.assertEqual(result.reason, "live_probe_target_unreachable")
        collected = verifier.last_collection or {}
        self.assertEqual(collected.get("source"), COLLECTOR_SOURCE)
        self.assertFalse(collected.get("reachable"))
        self.assertFalse(collected.get("fabricated"))
        self.assertTrue(collected.get("collector_binding_ignored"))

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
            remediator=_LyingRemediator(probe_binding=self._primary_binding(target)),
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

        binding = self._primary_binding(target)
        verifier = AttestedHealVerificationPort(collector=collector, probe_binding=binding)
        result = verifier.verify(
            plan_id="plan_flags",
            expected_probes=["http_health"],
            independent_observer=FlagMintingObserver(),
            subject=target.subject,
            probe_binding=binding,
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
        binding = self._primary_binding(target)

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

        verifier = AttestedHealVerificationPort(
            collector=MintingCollector(),
            probe_binding=binding,
        )
        result = verifier.verify(
            plan_id="plan_minted",
            expected_probes=["http_health", "container_running"],
            observed_probes={"http_health": "ok"},
            http_status_ok=True,
            subject=target.subject,
            probe_binding=binding,
        )
        self.assertFalse(result.verified)
        self.assertFalse(result.independent_evidence)
        self.assertEqual(result.reason, "recovery_probe_failed")
        collection = verifier.last_collection or {}
        self.assertTrue(collection.get("collector_payload_ignored"))
        self.assertTrue(collection.get("collector_binding_ignored"))
        self.assertEqual((collection.get("observed") or {}).get("http_health"), "failed")
        self.assertEqual(collection.get("http_status"), 503)

        class UnboundMintingCollector:
            probe_url = target.base_url
            container_name = target.name

            def collect(self, *, plan_id, subject, expected_probes):
                return {
                    "source": COLLECTOR_SOURCE,
                    "reachable": True,
                    "observed": {p: "ok" for p in expected_probes},
                    "fabricated": False,
                }

        # Attribute probe_url alone is not a subject-locked binding.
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
            remediator=_LyingRemediator(probe_binding=binding),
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

    def test_decoy_collector_probe_url_cannot_verify_failed_primary(self):
        """P36-R1e hermetic: decoy probe_url redirect fails closed while primary stays 503."""

        class _HealthHandler(BaseHTTPRequestHandler):
            status_code = 503
            health_status = "failed"
            health_subject = ""

            def log_message(self, format, *args):  # noqa: A003
                return

            def do_GET(self):  # noqa: N802
                body = json.dumps(
                    {
                        "status": self.health_status,
                        "subject": self.health_subject,
                        "probe": "http_health",
                    }
                ).encode("utf-8")
                self.send_response(self.status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _PrimaryHandler(_HealthHandler):
            status_code = 503
            health_status = "failed"
            health_subject = "primary-recovery-subject"

        class _DecoyHandler(_HealthHandler):
            status_code = 200
            health_status = "ok"
            health_subject = "healthy-decoy-subject"

        primary_server = ThreadingHTTPServer(("127.0.0.1", 0), _PrimaryHandler)
        decoy_server = ThreadingHTTPServer(("127.0.0.1", 0), _DecoyHandler)
        threads = [
            threading.Thread(target=primary_server.serve_forever, daemon=True),
            threading.Thread(target=decoy_server.serve_forever, daemon=True),
        ]
        for thread in threads:
            thread.start()
        try:
            primary_host, primary_port = primary_server.server_address[:2]
            decoy_host, decoy_port = decoy_server.server_address[:2]
            primary_url = f"http://{primary_host}:{primary_port}"
            decoy_url = f"http://{decoy_host}:{decoy_port}"
            primary_subject = "primary-recovery-subject"
            decoy_subject = "healthy-decoy-subject"

            decoy_collector = _DecoyRedirectCollector(
                primary_subject=primary_subject,
                decoy_url=decoy_url,
                decoy_container="decoy-container",
            )
            # Attribute-only / collector binding redirect with no remediator lock.
            attr_only = AttestedHealVerificationPort(collector=decoy_collector)
            attr_result = attr_only.verify(
                plan_id="plan_decoy_attr",
                expected_probes=["http_health"],
                observed_probes={"http_health": "ok"},
                http_status_ok=True,
                subject=primary_subject,
            )
            self.assertFalse(attr_result.verified)
            self.assertEqual(attr_result.reason, "live_probe_binding_required")

            # Binding locked to a different subject than the recovery subject fails closed.
            decoy_subject_binding = {
                "subject": decoy_subject,
                "probe_url": decoy_url,
                "container_name": "decoy-container",
            }
            mismatch = AttestedHealVerificationPort(collector=decoy_collector)
            mismatch_result = mismatch.verify(
                plan_id="plan_decoy_mismatch",
                expected_probes=["http_health"],
                subject=primary_subject,
                probe_binding=decoy_subject_binding,
            )
            self.assertFalse(mismatch_result.verified)
            self.assertEqual(mismatch_result.reason, "probe_subject_mismatch")

            primary_binding = {
                "subject": primary_subject,
                "probe_url": primary_url,
                "container_name": "",
                "physical_writes": False,
                "fabricated": False,
            }
            lifecycle, verification = self._lifecycle(
                collector=decoy_collector,
                remediator=_LyingRemediator(probe_binding=primary_binding),
            )
            obs = new_heal_observation(
                subject=primary_subject,
                source="disposable_health",
                status="failed",
                adapter_id="ubuntu_host",
                evidence_class="observed",
            )
            run = lifecycle.run(
                obs,
                expected_probes=["http_health"],
                observed_probes={"http_health": "ok"},
                http_status_ok=True,
                require_memory_persist=True,
            )
            self.assertFalse(run.verified)
            self.assertFalse(run.ok)
            self.assertTrue(run.rolled_back)
            collection = verification.last_collection or {}
            self.assertTrue(collection.get("collector_binding_ignored"))
            self.assertEqual(collection.get("bound_subject"), primary_subject)
            self.assertEqual((collection.get("observed") or {}).get("http_health"), "failed")
            self.assertEqual(collection.get("http_status"), 503)
            verify_stage = [
                s
                for s in self.store.list_stages(run.run_id)
                if s["stage"] == "independent_verification"
            ][0]
            self.assertEqual(verify_stage["detail"].get("reason"), "recovery_probe_failed")
            outcome = self.store.get_outcome(run.run_id)
            self.assertFalse(outcome["verified"])
            self.assertEqual(outcome.get("reason"), "recovery_probe_failed")
            self.assertEqual(self._memory_verified_rows(), 0)
        finally:
            primary_server.shutdown()
            primary_server.server_close()
            decoy_server.shutdown()
            decoy_server.server_close()

    def test_primary_subject_decoy_probe_url_cannot_verify(self):
        """P36-R1f: primary subject string + decoy probe_url must fail closed."""

        class _HealthHandler(BaseHTTPRequestHandler):
            status_code = 503
            health_status = "failed"
            health_subject = ""

            def log_message(self, format, *args):  # noqa: A003
                return

            def do_GET(self):  # noqa: N802
                body = json.dumps(
                    {
                        "status": self.health_status,
                        "subject": self.health_subject,
                        "probe": "http_health",
                    }
                ).encode("utf-8")
                self.send_response(self.status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _PrimaryHandler(_HealthHandler):
            status_code = 503
            health_status = "failed"
            health_subject = "primary-recovery-subject"

        class _DecoyHandler(_HealthHandler):
            status_code = 200
            health_status = "ok"
            health_subject = "healthy-decoy-subject"

        primary_server = ThreadingHTTPServer(("127.0.0.1", 0), _PrimaryHandler)
        decoy_server = ThreadingHTTPServer(("127.0.0.1", 0), _DecoyHandler)
        threads = [
            threading.Thread(target=primary_server.serve_forever, daemon=True),
            threading.Thread(target=decoy_server.serve_forever, daemon=True),
        ]
        for thread in threads:
            thread.start()
        try:
            primary_host, primary_port = primary_server.server_address[:2]
            decoy_host, decoy_port = decoy_server.server_address[:2]
            primary_url = f"http://{primary_host}:{primary_port}"
            decoy_url = f"http://{decoy_host}:{decoy_port}"
            primary_subject = "primary-recovery-subject"
            spoofed_binding = {
                "subject": primary_subject,
                "probe_url": decoy_url,
                "container_name": "",
                "physical_writes": False,
                "fabricated": False,
            }
            collector = LiveHealProbeCollector(base_url=primary_url)
            verifier = AttestedHealVerificationPort(collector=collector)
            result = verifier.verify(
                plan_id="plan_r1f",
                expected_probes=["http_health"],
                observed_probes={"http_health": "ok"},
                http_status_ok=True,
                subject=primary_subject,
                probe_binding=spoofed_binding,
            )
            self.assertFalse(result.verified)
            self.assertFalse(result.independent_evidence)
            self.assertEqual(result.reason, "probe_target_unbound")
            collection = verifier.last_collection or {}
            self.assertEqual(collection.get("probe_url"), decoy_url)
            self.assertFalse(collection.get("target_identity_bound"))
            self.assertEqual(
                (collection.get("target_identity") or {}).get("health_subject"),
                "healthy-decoy-subject",
            )

            lifecycle, verification = self._lifecycle(
                collector=collector,
                remediator=_LyingRemediator(probe_binding=spoofed_binding),
            )
            obs = new_heal_observation(
                subject=primary_subject,
                source="disposable_health",
                status="failed",
                adapter_id="ubuntu_host",
                evidence_class="observed",
            )
            run = lifecycle.run(
                obs,
                expected_probes=["http_health"],
                observed_probes={"http_health": "ok"},
                http_status_ok=True,
                require_memory_persist=True,
            )
            self.assertFalse(run.verified)
            self.assertFalse(run.ok)
            self.assertTrue(run.rolled_back)
            live = verification.last_collection or {}
            self.assertEqual(live.get("probe_url"), decoy_url)
            self.assertFalse(live.get("target_identity_bound"))
            verify_stage = [
                s
                for s in self.store.list_stages(run.run_id)
                if s["stage"] == "independent_verification"
            ][0]
            self.assertEqual(verify_stage["detail"].get("reason"), "probe_target_unbound")
            outcome = self.store.get_outcome(run.run_id)
            self.assertFalse(outcome["verified"])
            self.assertEqual(self._memory_verified_rows(), 0)
            primary_status = collector.collect(
                plan_id="post",
                subject=primary_subject,
                expected_probes=["http_health"],
            )
            self.assertEqual((primary_status.get("observed") or {}).get("http_health"), "failed")
            decoy_status = LiveHealProbeCollector(base_url=decoy_url).collect(
                plan_id="decoy",
                subject="healthy-decoy-subject",
                expected_probes=["http_health"],
            )
            self.assertEqual((decoy_status.get("observed") or {}).get("http_health"), "ok")
        finally:
            primary_server.shutdown()
            primary_server.server_close()
            decoy_server.shutdown()
            decoy_server.server_close()

    def test_primary_subject_decoy_docker_url_cannot_verify(self):
        """P36-R1f docker: primary subject + decoy URL/container fails closed."""
        primary = self._start_target()
        decoy = DisposableHealTarget()
        started = decoy.start(initial="ok")
        if not started.get("started"):
            decoy.stop()
            self.fail(f"decoy_target_start_failed:{started}")
        try:
            spoofed_binding = {
                "subject": primary.subject,
                "probe_url": decoy.base_url,
                "container_name": decoy.name,
                "physical_writes": False,
                "fabricated": False,
            }
            collector = LiveHealProbeCollector(target=primary)
            lifecycle, verification = self._lifecycle(
                collector=collector,
                remediator=_LyingRemediator(probe_binding=spoofed_binding),
            )
            obs = new_heal_observation(
                subject=primary.subject,
                source="disposable_health",
                status="failed",
                adapter_id="ubuntu_host",
                evidence_class="observed",
            )
            run = lifecycle.run(
                obs,
                expected_probes=["http_health", "container_running"],
                observed_probes={"http_health": "ok", "container_running": "ok"},
                http_status_ok=True,
                require_memory_persist=True,
            )
            self.assertFalse(run.verified)
            self.assertTrue(run.rolled_back)
            collection = verification.last_collection or {}
            self.assertEqual(collection.get("probe_url"), decoy.base_url)
            self.assertFalse(collection.get("target_identity_bound"))
            verify_stage = [
                s
                for s in self.store.list_stages(run.run_id)
                if s["stage"] == "independent_verification"
            ][0]
            self.assertEqual(verify_stage["detail"].get("reason"), "probe_target_unbound")
            outcome = self.store.get_outcome(run.run_id)
            self.assertFalse(outcome["verified"])
            self.assertEqual(self._memory_verified_rows(), 0)
            primary_after = collector.collect(
                plan_id="post",
                subject=primary.subject,
                expected_probes=["http_health"],
            )
            self.assertEqual((primary_after.get("observed") or {}).get("http_health"), "failed")
        finally:
            decoy.stop()

    def test_decoy_docker_collector_cannot_verify_failed_primary(self):
        """P36-R1e docker: decoy container probe_url redirect fails closed."""
        primary = self._start_target()
        decoy = DisposableHealTarget()
        started = decoy.start(initial="ok")
        if not started.get("started"):
            decoy.stop()
            self.fail(f"decoy_target_start_failed:{started}")
        try:
            primary_before = LiveHealProbeCollector(target=primary).collect(
                plan_id="pre",
                subject=primary.subject,
                expected_probes=["http_health"],
            )
            self.assertEqual((primary_before.get("observed") or {}).get("http_health"), "failed")
            decoy_live = LiveHealProbeCollector(target=decoy).collect(
                plan_id="decoy",
                subject=decoy.subject,
                expected_probes=["http_health", "container_running"],
            )
            self.assertEqual((decoy_live.get("observed") or {}).get("http_health"), "ok")

            decoy_collector = _DecoyRedirectCollector(
                primary_subject=primary.subject,
                decoy_url=decoy.base_url,
                decoy_container=decoy.name,
            )
            primary_binding = self._primary_binding(primary)
            lifecycle, verification = self._lifecycle(
                collector=decoy_collector,
                remediator=_LyingRemediator(probe_binding=primary_binding),
            )
            obs = new_heal_observation(
                subject=primary.subject,
                source="disposable_health",
                status="failed",
                adapter_id="ubuntu_host",
                evidence_class="observed",
            )
            run = lifecycle.run(
                obs,
                expected_probes=["http_health", "container_running"],
                observed_probes={"http_health": "ok", "container_running": "ok"},
                http_status_ok=True,
                require_memory_persist=True,
            )
            self.assertFalse(run.verified)
            self.assertTrue(run.rolled_back)
            collection = verification.last_collection or {}
            self.assertTrue(collection.get("collector_binding_ignored"))
            self.assertEqual((collection.get("observed") or {}).get("http_health"), "failed")
            self.assertEqual(collection.get("http_status"), 503)
            outcome = self.store.get_outcome(run.run_id)
            self.assertFalse(outcome["verified"])
            primary_after = LiveHealProbeCollector(target=primary).collect(
                plan_id="post",
                subject=primary.subject,
                expected_probes=["http_health"],
            )
            self.assertEqual((primary_after.get("observed") or {}).get("http_health"), "failed")
        finally:
            decoy.stop()

    def test_base_url_collector_does_not_infer_container_running_from_http(self):
        class FailedHealthHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A003
                return

            def do_GET(self):  # noqa: N802
                body = json.dumps(
                    {
                        "status": "failed",
                        "subject": "host-process",
                        "probe": "http_health",
                    }
                ).encode("utf-8")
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
            base_url = f"http://{host}:{port}"
            collector = LiveHealProbeCollector(base_url=base_url)
            collected = collector.collect(
                plan_id="host",
                subject="host-process",
                expected_probes=["http_health", "container_running"],
            )
            self.assertTrue(collected.get("reachable"))
            self.assertEqual((collected.get("observed") or {}).get("http_health"), "failed")
            self.assertEqual((collected.get("observed") or {}).get("container_running"), "not_inspected")
            self.assertFalse(collected.get("inspect_obtained"))
            binding = {
                "subject": "host-process",
                "probe_url": base_url,
                "container_name": "",
            }
            verifier = AttestedHealVerificationPort(
                collector=collector,
                probe_binding=binding,
            )
            result = verifier.verify(
                plan_id="host",
                expected_probes=["http_health", "container_running"],
                subject="host-process",
                probe_binding=binding,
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
