"""Phase 6 READY — dry-run self-heal planner (diagnose → cascade → policy → simulate).

Physical writes are always false. Admission is never auto-granted.
Twin cascade sim and Phase 4 memory are DEPENDENCY_BLOCKED via typed ports.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from resolver.application.adapters.self_healing import (
    HealDeviceAdapterRouter,
    UnavailableHealOutcomeMemoryPort,
    UnavailableTwinScenarioPort,
)
from resolver.application.ports.self_healing import (
    CascadePrecheckPort,
    HealEventOutboxPort,
    HealIndependentProbePort,
    HealOutcomeMemoryPort,
    HealVerificationPort,
    TwinScenarioPort,
)
from resolver.domain.contracts.self_healing import AdapterDryRunResult
from resolver.application.use_cases.self_healing_detection import HealDetectionService
from resolver.application.use_cases.self_healing_policy import (
    SelfHealPolicyGate,
    SelfHealPolicyVerdict,
)
from resolver.domain.contracts.self_healing import (
    CascadePrecheckEvidence,
    DryRunHealPlan,
    HealDiagnosis,
    HealObservation,
    HealSignal,
    HealVerifyResult,
    SimulatedHealAttempt,
    TwinScenarioStatus,
    new_dry_run_plan,
    new_heal_diagnosis,
)
from resolver.domain.contracts.self_healing_events import (
    heal_diagnosed_event,
    heal_detected_event,
    heal_escalated_event,
    heal_halted_event,
    recovery_attempt_simulated_event,
    recovery_plan_proposed_event,
    recovery_verify_result_event,
)

_ACTION_BY_KIND = {
    "dns_path_loss": ("simulate_dns_recover", "verify_dns_probes"),
    "power_path_loss": ("simulate_poe_recover", "verify_link_up"),
    "network_path_loss": ("simulate_path_recover", "verify_path_probes"),
    "control_plane_degraded": ("simulate_watchdog_restart", "verify_control_plane"),
    "adapter_unavailable": ("escalate_unsupported_adapter",),
    "service_unhealthy": ("simulate_service_recover", "verify_service_probes"),
    "unknown": ("escalate_unknown_signal",),
}


@dataclass(frozen=True)
class SelfHealDryRunResult:
    signal: HealSignal
    diagnosis: HealDiagnosis | None
    policy: SelfHealPolicyVerdict
    cascade: CascadePrecheckEvidence | None
    plan: DryRunHealPlan | None
    attempt: SimulatedHealAttempt | None
    verify: HealVerifyResult | None
    twin: TwinScenarioStatus
    memory: Mapping[str, Any]
    events_emitted: tuple[str, ...]
    adapter_dry_run: AdapterDryRunResult | None = None
    adapter_execute: AdapterDryRunResult | None = None
    physical_writes: bool = False
    execution_authorization: bool = False
    authority: str = "none"

    def as_dict(self) -> dict[str, Any]:
        return {
            "signal_id": self.signal.id,
            "disposition": self.signal.disposition
            if self.plan is None
            else self.plan.disposition,
            "policy": self.policy.as_dict(),
            "cascade_completed": None if self.cascade is None else self.cascade.completed,
            "cascade_allowed": None if self.cascade is None else self.cascade.allowed,
            "plan_id": None if self.plan is None else self.plan.id,
            "attempt_id": None if self.attempt is None else self.attempt.id,
            "verified": None if self.verify is None else self.verify.verified,
            "twin_status": self.twin.status,
            "memory_status": self.memory.get("status"),
            "adapter_dry_run_status": None
            if self.adapter_dry_run is None
            else self.adapter_dry_run.status,
            "adapter_execute_status": None
            if self.adapter_execute is None
            else self.adapter_execute.status,
            "events_emitted": list(self.events_emitted),
            "physical_writes": False,
            "execution_authorization": False,
            "authority": "none",
            "admission_auto_granted": False,
        }


class SelfHealDryRunPlanner:
    """Simulation-first remediation planner. Never performs infrastructure writes."""

    def __init__(
        self,
        *,
        cascade: CascadePrecheckPort,
        policy: SelfHealPolicyGate,
        verification: HealVerificationPort,
        outbox: HealEventOutboxPort | None = None,
        twin: TwinScenarioPort | None = None,
        memory: HealOutcomeMemoryPort | None = None,
        detector: HealDetectionService | None = None,
        adapters: HealDeviceAdapterRouter | None = None,
        independent_observer: HealIndependentProbePort | None = None,
    ):
        self._cascade = cascade
        self._policy = policy
        self._verification = verification
        self._outbox = outbox
        self._twin = twin or UnavailableTwinScenarioPort()
        self._memory = memory or UnavailableHealOutcomeMemoryPort()
        self._detector = detector or HealDetectionService()
        self._adapters = adapters or HealDeviceAdapterRouter()
        self._observer = independent_observer

    def _emit(self, event: Mapping[str, Any], emitted: list[str]) -> None:
        emitted.append(str(event.get("type") or "unknown"))
        if self._outbox is not None:
            self._outbox.append(event)  # type: ignore[arg-type]

    def plan_from_observation(
        self,
        observation: HealObservation,
        *,
        emergency_stop: bool = False,
        unified_stop_active: bool = False,
        operating_mode: str | int | None = "1",
        shadow: bool = False,
        expected_probes: Sequence[str] | None = None,
        observed_probes: Mapping[str, object] | None = None,
        http_status_ok: bool | None = None,
        run_simulated_attempt: bool = True,
        independent_observer: HealIndependentProbePort | None = None,
    ) -> SelfHealDryRunResult:
        signal = self._detector.detect(observation)
        return self.plan_from_signal(
            signal,
            emergency_stop=emergency_stop,
            unified_stop_active=unified_stop_active,
            operating_mode=operating_mode,
            shadow=shadow,
            expected_probes=expected_probes,
            observed_probes=observed_probes,
            http_status_ok=http_status_ok,
            run_simulated_attempt=run_simulated_attempt,
            independent_observer=independent_observer,
        )

    def plan_from_signal(
        self,
        signal: HealSignal,
        *,
        emergency_stop: bool = False,
        unified_stop_active: bool = False,
        operating_mode: str | int | None = "1",
        shadow: bool = False,
        expected_probes: Sequence[str] | None = None,
        observed_probes: Mapping[str, object] | None = None,
        http_status_ok: bool | None = None,
        run_simulated_attempt: bool = True,
        independent_observer: HealIndependentProbePort | None = None,
    ) -> SelfHealDryRunResult:
        emitted: list[str] = []
        self._emit(
            heal_detected_event(
                subject=signal.subject,
                signal_id=signal.id,
                kind=signal.kind,
                observed_at=signal.observed_at,
            ),
            emitted,
        )

        twin = self._twin.run_cascade_scenario(
            scenario=f"heal:{signal.kind}",
            target=signal.subject,
        )
        memory_status: Mapping[str, Any] = {
            "status": "DEPENDENCY_BLOCKED",
            "reason": "phase4_memory_exit_required",
            "persisted": False,
        }

        # Healthy / halt dispositions short-circuit.
        if signal.disposition == "halt":
            verdict = self._policy.evaluate(
                signal=signal,
                intent="observe",
                emergency_stop=emergency_stop,
                unified_stop_active=unified_stop_active,
                operating_mode=operating_mode,
                shadow=shadow,
            )
            self._emit(
                heal_halted_event(
                    subject=signal.subject,
                    reason=signal.reason or "halt",
                    signal_id=signal.id,
                ),
                emitted,
            )
            return SelfHealDryRunResult(
                signal=signal,
                diagnosis=None,
                policy=verdict,
                cascade=None,
                plan=None,
                attempt=None,
                verify=None,
                twin=twin,
                memory=memory_status,
                events_emitted=tuple(emitted),
            )

        if signal.disposition == "escalate" or signal.kind == "adapter_unavailable":
            verdict = self._policy.evaluate(
                signal=signal,
                intent="recommend_recovery",
                emergency_stop=emergency_stop,
                unified_stop_active=unified_stop_active,
                operating_mode=operating_mode,
                shadow=shadow,
            )
            self._emit(
                heal_escalated_event(
                    subject=signal.subject,
                    reason=signal.reason or "escalate",
                    signal_id=signal.id,
                    adapter_id=signal.adapter_id,
                ),
                emitted,
            )
            return SelfHealDryRunResult(
                signal=signal,
                diagnosis=None,
                policy=verdict,
                cascade=None,
                plan=None,
                attempt=None,
                verify=None,
                twin=twin,
                memory=memory_status,
                events_emitted=tuple(emitted),
            )

        diagnosis = new_heal_diagnosis(
            signal_id=signal.id,
            hypothesis=f"dry_run:{signal.kind}:{signal.subject}",
            confidence=0.5 if signal.evidence_class in {"observed", "hermetic"} else 0.2,
            evidence_ids=(signal.observation_id,) if signal.observation_id else (),
        )
        self._emit(
            heal_diagnosed_event(
                subject=signal.subject,
                diagnosis_id=diagnosis.id,
                signal_id=signal.id,
                hypothesis=diagnosis.hypothesis,
            ),
            emitted,
        )

        verdict = self._policy.evaluate(
            signal=signal,
            intent="recommend_recovery",
            emergency_stop=emergency_stop,
            unified_stop_active=unified_stop_active,
            operating_mode=operating_mode,
            shadow=shadow,
            physical_writes_requested=False,
        )
        if not verdict.allow:
            evt_builder = heal_escalated_event if verdict.escalate else heal_halted_event
            self._emit(
                evt_builder(
                    subject=signal.subject,
                    reason=verdict.halt_reason,
                    signal_id=signal.id,
                    **(
                        {"adapter_id": signal.adapter_id}
                        if verdict.escalate
                        else {}
                    ),
                ),
                emitted,
            )
            return SelfHealDryRunResult(
                signal=signal,
                diagnosis=diagnosis,
                policy=verdict,
                cascade=None,
                plan=None,
                attempt=None,
                verify=None,
                twin=twin,
                memory=memory_status,
                events_emitted=tuple(emitted),
            )

        # P6-A2: cascade precheck required — block without completed precheck.
        cascade = self._cascade.precheck(
            target=signal.subject,
            signal=signal,
            emergency_stop=bool(emergency_stop),
            unified_stop_active=bool(unified_stop_active),
        )
        if not cascade.completed or not cascade.allowed:
            self._emit(
                heal_halted_event(
                    subject=signal.subject,
                    reason="cascade_precheck_blocked"
                    if cascade.completed
                    else "cascade_precheck_incomplete",
                    signal_id=signal.id,
                ),
                emitted,
            )
            return SelfHealDryRunResult(
                signal=signal,
                diagnosis=diagnosis,
                policy=verdict,
                cascade=cascade,
                plan=None,
                attempt=None,
                verify=None,
                twin=twin,
                memory=memory_status,
                events_emitted=tuple(emitted),
            )

        actions = _ACTION_BY_KIND.get(signal.kind, ("escalate_unknown_signal",))
        # Provisional adapter dry-run for action kinds (plan_id bound after create).
        provisional = self._adapters.dry_run(signal=signal, plan_id=None)
        if provisional.action_kinds and provisional.status != "DEPENDENCY_BLOCKED":
            actions = provisional.action_kinds
        plan = new_dry_run_plan(
            signal_id=signal.id,
            diagnosis_id=diagnosis.id,
            objective=f"simulate restore {signal.subject}",
            target=signal.subject,
            action_kinds=actions,
            cascade_precheck=cascade,
            disposition="simulate",
            twin_status=twin.status,
            memory_status="DEPENDENCY_BLOCKED",
        )
        # Bind plan id; execute path always DEPENDENCY_BLOCKED (no physical).
        adapter_dry = self._adapters.dry_run(signal=signal, plan_id=plan.id)
        adapter_exec = self._adapters.execute(signal=signal, plan_id=plan.id)
        self._emit(
            recovery_plan_proposed_event(
                subject=signal.subject,
                plan_id=plan.id,
                signal_id=signal.id,
                objective=plan.objective,
                cascade_completed=True,
                payload={
                    "action_kinds": list(actions),
                    "twin_status": twin.status,
                    "adapter_id": signal.adapter_id,
                    "adapter_dry_run_status": adapter_dry.status,
                    "adapter_execute_status": adapter_exec.status,
                },
            ),
            emitted,
        )

        attempt: SimulatedHealAttempt | None = None
        verify: HealVerifyResult | None = None
        if run_simulated_attempt:
            attempt = SimulatedHealAttempt(
                id=f"hatt_{plan.id}",
                plan_id=plan.id,
                status="simulated",
                verified=False,
                reason="simulated_only",
            )
            self._emit(
                recovery_attempt_simulated_event(
                    subject=signal.subject,
                    attempt_id=attempt.id,
                    plan_id=plan.id,
                    status=attempt.status,
                ),
                emitted,
            )
            probes = list(expected_probes or ())
            observed = dict(observed_probes or {})
            verify = self._verification.verify(
                plan_id=plan.id,
                expected_probes=probes,
                observed_probes=observed,
                http_status_ok=http_status_ok,
                emergency_stop=bool(emergency_stop),
                independent_observer=independent_observer or self._observer,
                subject=signal.subject,
            )
            self._emit(
                recovery_verify_result_event(
                    subject=signal.subject,
                    verify_id=verify.id,
                    plan_id=plan.id,
                    verified=verify.verified,
                    reason=verify.reason,
                ),
                emitted,
            )
            # Memory write only after verify — still DEPENDENCY_BLOCKED via fake/port.
            memory_status = dict(
                self._memory.record_verified_outcome(
                    plan_id=plan.id,
                    verified=verify.verified,
                    reason=verify.reason,
                    fingerprint=signal.subject,
                )
            )

        return SelfHealDryRunResult(
            signal=signal,
            diagnosis=diagnosis,
            policy=verdict,
            cascade=cascade,
            plan=plan,
            attempt=attempt,
            verify=verify,
            twin=twin,
            memory=memory_status,
            events_emitted=tuple(emitted),
            adapter_dry_run=adapter_dry,
            adapter_execute=adapter_exec,
        )
