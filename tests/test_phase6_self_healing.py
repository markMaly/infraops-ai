"""JARVIS 3.0 Phase 6 — autonomous self-healing READY slices (hermetic).

No physical writes. Twin/memory remain DEPENDENCY_BLOCKED via typed fakes.
"""
from __future__ import annotations

import unittest

from resolver.application.adapters.self_healing import (
    AttestedHealVerificationPort,
    BlockedHealDeviceAdapter,
    HealDeviceAdapterRouter,
    StaticHealAdapterRegistry,
)
from resolver.application.use_cases.self_healing_detection import HealDetectionService
from resolver.application.use_cases.self_healing_planner import SelfHealDryRunPlanner
from resolver.application.use_cases.self_healing_policy import SelfHealPolicyGate
from resolver.domain.contracts.self_healing import (
    AdapterDryRunResult,
    CascadePrecheckEvidence,
    HealObservation,
    HealSignal,
    HealVerifyResult,
    SimulatedHealAttempt,
    new_heal_observation,
    new_heal_signal,
)
from tests.helpers.phase6_self_healing_fakes import (
    FakeHealOutcomeMemoryPort,
    FakeIndependentProbePort,
    FakeTwinScenarioPort,
    InMemoryHealBudgetPort,
    InMemoryHealEventOutbox,
    StaticCascadePrecheckPort,
)
from resolver.domain.contracts.self_healing_events import (
    HEAL_EVENT_TYPES,
    heal_detected_event,
    recovery_plan_proposed_event,
)


class Phase6ContractsTests(unittest.TestCase):
    def test_heal_signal_forbids_physical_and_admission(self):
        with self.assertRaises(ValueError):
            new_heal_signal(
                kind="dns_path_loss",
                subject="dns-1",
                severity="high",
                physical_writes=True,
            )
        with self.assertRaises(ValueError):
            HealSignal(
                id="hsig_x",
                kind="dns_path_loss",
                subject="dns-1",
                severity="high",
                authority="admission",
            )

    def test_http_200_alone_cannot_verify(self):
        with self.assertRaises(ValueError):
            HealVerifyResult(
                id="hver_1",
                plan_id="plan_1",
                verified=True,
                reason="http_ok",
                http_status_ok=True,
                independent_evidence=False,
            )

    def test_cascade_allowed_requires_completed(self):
        with self.assertRaises(ValueError):
            CascadePrecheckEvidence(
                completed=False,
                allowed=True,
                reason="bad",
                target="x",
            )

    def test_simulated_attempt_forbids_physical(self):
        with self.assertRaises(ValueError):
            SimulatedHealAttempt(
                id="a1",
                plan_id="p1",
                status="simulated",
                verified=False,
                physical_writes=True,
            )

    def test_event_catalog_and_payload_clamps(self):
        self.assertIn("recovery.plan.proposed", HEAL_EVENT_TYPES)
        evt = heal_detected_event(
            subject="dns-1",
            signal_id="hsig_1",
            kind="dns_path_loss",
            payload={"physical_writes": True, "token": "secret-value"},
        )
        self.assertEqual(evt["authority"], "none")
        self.assertFalse(evt["payload"]["physical_writes"])
        self.assertFalse(evt["payload"]["execution_authorized"])
        self.assertFalse(evt["payload"]["admission_auto_granted"])
        # Secret-ish keys redacted by infrastructure_event
        self.assertEqual(evt["payload"].get("token"), "[redacted]")
        self.assertTrue(evt.get("redacted"))

        plan_evt = recovery_plan_proposed_event(
            subject="dns-1",
            plan_id="hplan_1",
            signal_id="hsig_1",
            objective="restore",
            cascade_completed=True,
        )
        self.assertEqual(plan_evt["type"], "recovery.plan.proposed")
        self.assertTrue(plan_evt["payload"]["dry_run"])


class Phase6DetectionTests(unittest.TestCase):
    def setUp(self):
        self.detector = HealDetectionService()

    def test_detect_dns_unhealthy(self):
        obs = new_heal_observation(
            subject="technitium-primary",
            source="dns_health",
            status="failed",
            adapter_id="technitium",
            symptoms=("resolve_timeout",),
        )
        signal = self.detector.detect(obs)
        self.assertEqual(signal.kind, "dns_path_loss")
        self.assertEqual(signal.disposition, "detect")
        self.assertFalse(signal.physical_writes)

    def test_healthy_observation_halts(self):
        obs = new_heal_observation(
            subject="svc-1",
            source="health",
            status="healthy",
        )
        signal = self.detector.detect(obs)
        self.assertEqual(signal.disposition, "halt")

    def test_invented_data_rejected(self):
        with self.assertRaises(ValueError):
            HealObservation(
                id="hob_1",
                subject="x",
                source="y",
                status="failed",
                attributes={"invented_data": True},
            )

    def test_none_observation_fail_closed(self):
        with self.assertRaises(ValueError):
            self.detector.detect(None)


class Phase6PolicyTests(unittest.TestCase):
    def setUp(self):
        self.adapters = StaticHealAdapterRegistry()
        self.budgets = InMemoryHealBudgetPort(budget_per_hour=2, cooldown_seconds=30.0)
        self.gate = SelfHealPolicyGate(adapters=self.adapters, budgets=self.budgets)

    def _signal(self, **kwargs):
        defaults = dict(
            kind="service_unhealthy",
            subject="svc-1",
            severity="high",
            adapter_id="ubuntu_host",
        )
        defaults.update(kwargs)
        return new_heal_signal(**defaults)

    def test_estop_halts_recommend(self):
        verdict = self.gate.evaluate(
            signal=self._signal(),
            intent="recommend_recovery",
            emergency_stop=True,
        )
        self.assertFalse(verdict.allow)
        self.assertEqual(verdict.disposition, "halt")
        self.assertFalse(verdict.allow_physical)

    def test_shadow_halts_recommend(self):
        verdict = self.gate.evaluate(
            signal=self._signal(),
            intent="recommend_recovery",
            shadow=True,
        )
        self.assertFalse(verdict.allow)
        self.assertEqual(verdict.halt_reason, "shadow_blocks_mutation")

    def test_physical_writes_requested_denied(self):
        verdict = self.gate.evaluate(
            signal=self._signal(),
            intent="recommend_recovery",
            physical_writes_requested=True,
        )
        self.assertFalse(verdict.allow)
        self.assertEqual(verdict.halt_reason, "physical_writes_forbidden")

    def test_unsupported_adapter_escalates(self):
        verdict = self.gate.evaluate(
            signal=self._signal(adapter_id="exotic_vendor"),
            intent="recommend_recovery",
        )
        self.assertFalse(verdict.allow)
        self.assertTrue(verdict.escalate)
        self.assertEqual(verdict.disposition, "escalate")

    def test_budget_exhaustion_halts_loop(self):
        signal = self._signal()
        self.budgets.record_attempt(signal.subject)
        self.budgets.record_attempt(signal.subject)
        state = self.budgets.budget_for(signal.subject)
        self.assertTrue(state.exhausted)
        verdict = self.gate.evaluate(
            signal=signal,
            intent="recommend_recovery",
        )
        self.assertFalse(verdict.allow)
        self.assertEqual(verdict.halt_reason, "budget_exhausted")

    def test_allow_recommend_when_gates_clear(self):
        verdict = self.gate.evaluate(
            signal=self._signal(),
            intent="recommend_recovery",
            emergency_stop=False,
            unified_stop_active=False,
            operating_mode="1",
            freeze_intact=True,
        )
        self.assertTrue(verdict.allow)
        self.assertFalse(verdict.allow_physical)
        self.assertFalse(verdict.execution_authorization)


class Phase6PlannerTests(unittest.TestCase):
    def _planner(self, *, cascade=None, outbox=None):
        return SelfHealDryRunPlanner(
            cascade=cascade or StaticCascadePrecheckPort(),
            policy=SelfHealPolicyGate(
                adapters=StaticHealAdapterRegistry(),
                budgets=InMemoryHealBudgetPort(budget_per_hour=5, cooldown_seconds=0.0),
            ),
            verification=AttestedHealVerificationPort(),
            outbox=outbox or InMemoryHealEventOutbox(),
            twin=FakeTwinScenarioPort(),
            memory=FakeHealOutcomeMemoryPort(),
            independent_observer=FakeIndependentProbePort(
                {"dns_resolve": "ok", "dns_peer": "healthy", "process_active": "ok"}
            ),
        )

    def test_dry_run_happy_path_emits_events_and_blocks_physical(self):
        outbox = InMemoryHealEventOutbox()
        planner = self._planner(outbox=outbox)
        obs = new_heal_observation(
            subject="technitium-primary",
            source="dns_health",
            status="failed",
            adapter_id="technitium",
        )
        result = planner.plan_from_observation(
            obs,
            expected_probes=["dns_resolve", "dns_peer"],
            observed_probes={"dns_resolve": "ok", "dns_peer": "healthy"},
            http_status_ok=True,
        )
        self.assertIsNotNone(result.plan)
        self.assertFalse(result.physical_writes)
        self.assertFalse(result.execution_authorization)
        self.assertEqual(result.authority, "none")
        self.assertEqual(result.twin.status, "DEPENDENCY_BLOCKED")
        self.assertEqual(result.memory.get("status"), "DEPENDENCY_BLOCKED")
        self.assertFalse(result.verify.verified)
        self.assertFalse(result.verify.independent_evidence)
        self.assertIn("recovery.plan.proposed", result.events_emitted)
        self.assertIn("recovery.attempt.simulated", result.events_emitted)
        self.assertIn("recovery.verify.result", result.events_emitted)
        types = [e["type"] for e in outbox.list_events()]
        self.assertEqual(types, list(result.events_emitted))

    def test_blocks_without_completed_cascade(self):
        planner = self._planner(
            cascade=StaticCascadePrecheckPort(completed=False, allowed=False)
        )
        signal = new_heal_signal(
            kind="dns_path_loss",
            subject="dns-1",
            severity="high",
            adapter_id="technitium",
            disposition="detect",
        )
        result = planner.plan_from_signal(signal)
        self.assertIsNone(result.plan)
        self.assertFalse(result.cascade.completed)
        self.assertIn("recovery.heal.halted", result.events_emitted)

    def test_blocks_when_cascade_denies(self):
        planner = self._planner(
            cascade=StaticCascadePrecheckPort(
                completed=True, allowed=False, reason="blast_radius", blocks=("blast",)
            )
        )
        signal = new_heal_signal(
            kind="network_path_loss",
            subject="wan-1",
            severity="high",
            adapter_id="mikrotik",
        )
        result = planner.plan_from_signal(signal)
        self.assertIsNone(result.plan)
        self.assertTrue(result.cascade.completed)
        self.assertFalse(result.cascade.allowed)

    def test_estop_halts_before_plan(self):
        planner = self._planner()
        signal = new_heal_signal(
            kind="service_unhealthy",
            subject="svc-1",
            severity="high",
            adapter_id="ubuntu_host",
        )
        result = planner.plan_from_signal(signal, emergency_stop=True)
        self.assertIsNone(result.plan)
        self.assertFalse(result.policy.allow)
        self.assertIn("recovery.heal.halted", result.events_emitted)

    def test_http_200_without_probes_not_verified(self):
        planner = self._planner()
        signal = new_heal_signal(
            kind="service_unhealthy",
            subject="svc-1",
            severity="high",
            adapter_id="ubuntu_host",
        )
        result = planner.plan_from_signal(
            signal,
            expected_probes=["process_active"],
            observed_probes={"process_active": "ok"},  # caller claim must not verify
            http_status_ok=True,
            independent_observer=FakeIndependentProbePort({}),  # observer saw nothing
        )
        self.assertIsNotNone(result.plan)
        self.assertFalse(result.verify.verified)
        self.assertFalse(result.verify.independent_evidence)
        self.assertIn(
            result.verify.reason,
            {
                "http_200_is_not_verification",
                "live_probe_evidence_not_obtained",
                "observer_fabricated",
                "self_asserted_live_flags",
            },
        )

    def test_unsupported_adapter_escalates_no_plan(self):
        planner = self._planner()
        signal = new_heal_signal(
            kind="service_unhealthy",
            subject="weird",
            severity="high",
            adapter_id="not_a_real_adapter",
        )
        result = planner.plan_from_signal(signal)
        self.assertIsNone(result.plan)
        self.assertTrue(result.policy.escalate)
        self.assertIn("recovery.heal.escalated", result.events_emitted)

    def test_budget_prevents_unbounded_restarts(self):
        budgets = InMemoryHealBudgetPort(budget_per_hour=1, cooldown_seconds=999.0)
        gate = SelfHealPolicyGate(
            adapters=StaticHealAdapterRegistry(),
            budgets=budgets,
        )
        planner = SelfHealDryRunPlanner(
            cascade=StaticCascadePrecheckPort(),
            policy=gate,
            verification=AttestedHealVerificationPort(),
            outbox=InMemoryHealEventOutbox(),
        )
        signal = new_heal_signal(
            kind="control_plane_degraded",
            subject="watchdog-1",
            severity="high",
            adapter_id="watchdog",
        )
        first = planner.plan_from_signal(signal)
        self.assertIsNotNone(first.plan)
        budgets.record_attempt(signal.subject)
        second = planner.plan_from_signal(signal)
        self.assertIsNone(second.plan)
        self.assertEqual(second.policy.halt_reason, "budget_exhausted")

    def test_as_dict_never_claims_admission(self):
        planner = self._planner()
        obs = new_heal_observation(
            subject="svc-1",
            source="health",
            status="failed",
            adapter_id="ubuntu_host",
        )
        payload = planner.plan_from_observation(obs, run_simulated_attempt=False).as_dict()
        self.assertFalse(payload["physical_writes"])
        self.assertFalse(payload["execution_authorization"])
        self.assertFalse(payload["admission_auto_granted"])
        self.assertEqual(payload["twin_status"], "DEPENDENCY_BLOCKED")
        self.assertEqual(payload["adapter_dry_run_status"], "IMPLEMENTED")
        self.assertEqual(payload["adapter_execute_status"], "DEPENDENCY_BLOCKED")


class Phase6BlockedAdapterTests(unittest.TestCase):
    def test_known_adapters_dry_run_only(self):
        router = HealDeviceAdapterRouter()
        self.assertTrue(router.production_maps_empty())
        for aid in ("technitium", "mikrotik", "ubuntu_host", "watchdog", "continuous"):
            signal = new_heal_signal(
                kind="service_unhealthy",
                subject=f"{aid}-1",
                severity="high",
                adapter_id=aid,
            )
            dry = router.dry_run(signal=signal, plan_id="hplan_x")
            exe = router.execute(signal=signal, plan_id="hplan_x")
            self.assertEqual(dry.status, "IMPLEMENTED")
            self.assertFalse(dry.physical_writes)
            self.assertEqual(exe.mode, "execute")
            self.assertEqual(exe.status, "DEPENDENCY_BLOCKED")
            self.assertFalse(exe.execution_authorization)

    def test_execute_contract_rejects_non_blocked_status(self):
        with self.assertRaises(ValueError):
            AdapterDryRunResult(
                adapter_id="technitium",
                mode="execute",
                status="IMPLEMENTED",
                reason="must_fail",
            )

    def test_unsupported_adapter_escalates_on_dry_run(self):
        router = HealDeviceAdapterRouter()
        signal = new_heal_signal(
            kind="service_unhealthy",
            subject="x",
            severity="high",
            adapter_id="exotic",
        )
        dry = router.dry_run(signal=signal)
        self.assertEqual(dry.status, "DEPENDENCY_BLOCKED")
        self.assertIn("unsupported_adapter", dry.reason)

    def test_blocked_adapter_never_authorizes(self):
        adapter = BlockedHealDeviceAdapter("technitium")
        signal = new_heal_signal(
            kind="dns_path_loss",
            subject="dns-1",
            severity="high",
            adapter_id="technitium",
        )
        exe = adapter.execute(signal=signal, plan_id="p1")
        self.assertEqual(exe.status, "DEPENDENCY_BLOCKED")
        self.assertTrue(exe.production_maps_empty)

    def test_caller_probe_map_cannot_verify_without_observer(self):
        verifier = AttestedHealVerificationPort()
        result = verifier.verify(
            plan_id="plan_1",
            expected_probes=["dns_resolve"],
            observed_probes={"dns_resolve": "ok"},
            http_status_ok=True,
            independent_observer=None,
        )
        self.assertFalse(result.verified)
        self.assertFalse(result.independent_evidence)
        self.assertIn(
            result.reason,
            {"http_200_is_not_verification", "caller_probes_are_not_independent_evidence"},
        )

    def test_injected_attested_test_port_is_not_live_evidence(self):
        verifier = AttestedHealVerificationPort()
        result = verifier.verify(
            plan_id="plan_1",
            expected_probes=["dns_resolve"],
            observed_probes={},
            http_status_ok=True,
            independent_observer=FakeIndependentProbePort({"dns_resolve": "ok"}),
            subject="dns-1",
        )
        self.assertFalse(result.verified)
        self.assertFalse(result.independent_evidence)
        self.assertEqual(result.reason, "self_asserted_live_flags")

    def test_fabricated_observer_payload_rejected(self):
        verifier = AttestedHealVerificationPort()
        result = verifier.verify(
            plan_id="plan_1",
            expected_probes=["dns_resolve"],
            observed_probes={"dns_resolve": "ok"},
            http_status_ok=True,
            independent_observer=FakeIndependentProbePort(
                {"dns_resolve": "ok"}, fabricated=True
            ),
            subject="dns-1",
        )
        self.assertFalse(result.verified)
        self.assertFalse(result.independent_evidence)
        self.assertEqual(result.reason, "observer_fabricated")

    def test_self_asserted_live_flags_cannot_verify(self):
        class FlagMintingObserver:
            def observe(self, *, plan_id, subject, expected_probes):
                return {
                    "attested": True,
                    "live_second_source": True,
                    "independently_anchored": True,
                    "fabricated": False,
                    "source": "minted_live",
                    "observed": {p: "ok" for p in expected_probes},
                    "plan_id": plan_id,
                    "subject": subject,
                }

        verifier = AttestedHealVerificationPort()
        result = verifier.verify(
            plan_id="plan_1",
            expected_probes=["dns_resolve"],
            observed_probes={"dns_resolve": "ok"},
            http_status_ok=True,
            independent_observer=FlagMintingObserver(),
            subject="dns-1",
        )
        self.assertFalse(result.verified)
        self.assertFalse(result.independent_evidence)
        self.assertEqual(result.reason, "self_asserted_live_flags")


if __name__ == "__main__":
    unittest.main()
