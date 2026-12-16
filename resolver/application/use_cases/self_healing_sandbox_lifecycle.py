"""INT-003 — durable self-heal sandbox lifecycle.

Detection → RCA → dependency analysis → recovery plan → simulation →
policy admission → sandbox execution → independent verification →
rollback (when required) → verified outcome memory.

Connects Twin + Memory + Policy + durable EDA when ports are present.
Never fabricates successful repairs or twin simulation evidence.
Physical writes always false.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from resolver.application.ports.self_healing import (
    CascadePrecheckPort,
    CascadeProtectionHealAdapter,
    HealDeviceAdapterRouter,
    HealEventOutboxPort,
    HealOutcomeMemoryPort,
    HealSandboxStorePort,
    HealVerificationPort,
    ProbeHealVerificationPort,
    TwinScenarioPort,
    UnavailableHealOutcomeMemoryPort,
    UnavailableTwinScenarioPort,
)
from resolver.application.use_cases.self_healing_detection import HealDetectionService
from resolver.application.use_cases.self_healing_policy import SelfHealPolicyGate
from resolver.domain.contracts.self_healing import (
    SANDBOX_LIFECYCLE_STAGES,
    HealObservation,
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


@dataclass(frozen=True)
class SandboxLifecycleResult:
    run_id: str
    ok: bool
    stages: tuple[str, ...]
    halted_stage: str | None
    halt_reason: str | None
    verified: bool
    rolled_back: bool
    twin_status: str
    memory_status: str
    memory_persisted: bool
    events_emitted: tuple[str, ...]
    physical_writes: bool = False
    execution_authorization: bool = False
    fabricated: bool = False
    authority: str = "none"

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "ok": self.ok,
            "stages": list(self.stages),
            "halted_stage": self.halted_stage,
            "halt_reason": self.halt_reason,
            "verified": self.verified,
            "rolled_back": self.rolled_back,
            "twin_status": self.twin_status,
            "memory_status": self.memory_status,
            "memory_persisted": self.memory_persisted,
            "events_emitted": list(self.events_emitted),
            "physical_writes": False,
            "execution_authorization": False,
            "fabricated": False,
            "authority": "none",
            "lifecycle": list(SANDBOX_LIFECYCLE_STAGES),
        }


class SelfHealSandboxLifecycle:
    """Orchestrates INT-003 sandbox path with durable stage persistence."""

    def __init__(
        self,
        *,
        store: HealSandboxStorePort,
        policy: SelfHealPolicyGate,
        cascade: CascadePrecheckPort | None = None,
        twin: TwinScenarioPort | None = None,
        memory: HealOutcomeMemoryPort | None = None,
        verification: HealVerificationPort | None = None,
        outbox: HealEventOutboxPort | None = None,
        adapters: HealDeviceAdapterRouter | None = None,
        detector: HealDetectionService | None = None,
    ):
        self._store = store
        self._policy = policy
        self._cascade = cascade or CascadeProtectionHealAdapter()
        self._twin = twin or UnavailableTwinScenarioPort()
        self._memory = memory or UnavailableHealOutcomeMemoryPort()
        self._verification = verification or ProbeHealVerificationPort()
        self._outbox = outbox
        self._adapters = adapters or HealDeviceAdapterRouter()
        self._detector = detector or HealDetectionService()

    def _emit(self, event: Mapping[str, Any], emitted: list[str]) -> None:
        emitted.append(str(event.get("type") or "unknown"))
        if self._outbox is not None:
            self._outbox.append(event)  # type: ignore[arg-type]

    def _advance(
        self,
        run_id: str,
        stage: str,
        status: str,
        detail: Mapping[str, object] | None,
        completed: list[str],
    ) -> None:
        self._store.advance_stage(run_id=run_id, stage=stage, status=status, detail=detail)
        completed.append(stage)

    def _deps_from_twin(self, *, target: str) -> Mapping[str, object]:
        """Optional TwinTopologyPort soft-connect — honest unavailable when missing."""
        try:
            import importlib

            twin_mod = importlib.import_module("resolver.application.ports.twin")
        except ImportError:
            return {
                "status": "unavailable",
                "reason": "twin_topology_module_absent",
                "fabricated": False,
            }
        # Port type only — no concrete topology without injection.
        _ = twin_mod
        return {
            "status": "unavailable",
            "reason": "twin_topology_not_injected",
            "target": target,
            "fabricated": False,
        }

    def run(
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
        require_twin_simulation: bool = False,
        require_memory_persist: bool = False,
    ) -> SandboxLifecycleResult:
        self._store.ensure_schema()
        run_id = f"hsand_{uuid.uuid4().hex}"
        corr = observation.id
        self._store.begin_run(run_id=run_id, subject=observation.subject, correlation_id=corr)
        completed: list[str] = []
        emitted: list[str] = []
        twin_status = "unavailable"
        memory_status = "unavailable"
        memory_persisted = False
        verified = False
        rolled_back = False

        def _halt(stage: str, reason: str, *, escalate: bool = False) -> SandboxLifecycleResult:
            self._advance(run_id, stage, "halted" if not escalate else "blocked", {"reason": reason}, completed)
            builder = heal_escalated_event if escalate else heal_halted_event
            self._emit(
                builder(subject=observation.subject, reason=reason, signal_id=None),
                emitted,
            )
            return SandboxLifecycleResult(
                run_id=run_id,
                ok=False,
                stages=tuple(completed),
                halted_stage=stage,
                halt_reason=reason,
                verified=False,
                rolled_back=rolled_back,
                twin_status=twin_status,
                memory_status=memory_status,
                memory_persisted=False,
                events_emitted=tuple(emitted),
            )

        # 1) Detection
        signal = self._detector.detect(observation)
        self._emit(
            heal_detected_event(
                subject=signal.subject,
                signal_id=signal.id,
                kind=signal.kind,
                observed_at=signal.observed_at,
            ),
            emitted,
        )
        self._advance(
            run_id,
            "detection",
            "ok" if signal.disposition == "detect" else signal.disposition,
            {"signal_id": signal.id, "kind": signal.kind, "disposition": signal.disposition},
            completed,
        )
        if signal.disposition in {"halt", "escalate"}:
            return _halt("detection", signal.reason or signal.disposition, escalate=signal.disposition == "escalate")

        # 2) RCA
        diagnosis = new_heal_diagnosis(
            signal_id=signal.id,
            hypothesis=f"sandbox_rca:{signal.kind}:{signal.subject}",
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
        self._advance(
            run_id,
            "rca",
            "ok",
            {"diagnosis_id": diagnosis.id, "hypothesis": diagnosis.hypothesis, "fabricated": False},
            completed,
        )

        # 3) Dependency analysis (cascade + optional twin topology)
        cascade = self._cascade.precheck(
            target=signal.subject,
            signal=signal,
            emergency_stop=bool(emergency_stop),
            unified_stop_active=bool(unified_stop_active),
        )
        twin_deps = self._deps_from_twin(target=signal.subject)
        self._advance(
            run_id,
            "dependency_analysis",
            "ok" if cascade.completed and cascade.allowed else "blocked",
            {
                "cascade_completed": cascade.completed,
                "cascade_allowed": cascade.allowed,
                "cascade_reason": cascade.reason,
                "twin_deps": dict(twin_deps),
                "fabricated": False,
            },
            completed,
        )
        if not cascade.completed or not cascade.allowed:
            return _halt(
                "dependency_analysis",
                "cascade_precheck_incomplete" if not cascade.completed else "cascade_precheck_blocked",
            )

        # 4) Recovery plan (dry-run)
        adapter_dry = self._adapters.dry_run(signal=signal, plan_id=None)
        actions = adapter_dry.action_kinds or ("simulate_service_recover",)
        plan_id = f"hplan_{uuid.uuid4().hex}"
        self._emit(
            recovery_plan_proposed_event(
                subject=signal.subject,
                plan_id=plan_id,
                signal_id=signal.id,
                objective=f"sandbox restore {signal.subject}",
                cascade_completed=True,
                payload={"action_kinds": list(actions), "dry_run": True},
            ),
            emitted,
        )
        self._advance(
            run_id,
            "recovery_plan",
            "ok",
            {"plan_id": plan_id, "action_kinds": list(actions), "adapter_status": adapter_dry.status},
            completed,
        )

        # 5) Simulation (twin) — never fabricate evidence
        twin = self._twin.run_cascade_scenario(
            scenario=f"heal:{signal.kind}",
            target=signal.subject,
            plan_id=plan_id,
        )
        twin_status = twin.status
        sim_ok = twin.status in {"IMPLEMENTED", "VERIFIED", "ACCEPTED"}
        self._advance(
            run_id,
            "simulation",
            "ok" if sim_ok else "unavailable",
            {
                "twin_status": twin.status,
                "twin_reason": twin.reason,
                "fabricated": False,
                "physical_writes": False,
            },
            completed,
        )
        if require_twin_simulation and not sim_ok:
            return _halt("simulation", f"twin_simulation_unavailable:{twin.reason}")

        # 6) Policy admission
        verdict = self._policy.evaluate(
            signal=signal,
            intent="recommend_recovery",
            emergency_stop=emergency_stop,
            unified_stop_active=unified_stop_active,
            operating_mode=operating_mode,
            shadow=shadow,
            physical_writes_requested=False,
        )
        self._advance(
            run_id,
            "policy_admission",
            "ok" if verdict.allow else "blocked",
            {
                "allow": verdict.allow,
                "halt_reason": verdict.halt_reason,
                "allow_physical": False,
                "execution_authorization": False,
            },
            completed,
        )
        if not verdict.allow:
            return _halt("policy_admission", verdict.halt_reason, escalate=verdict.escalate)

        # 7) Sandbox execution (simulated only — physical execute stays blocked)
        adapter_exec = self._adapters.execute(signal=signal, plan_id=plan_id)
        attempt_id = f"hatt_{plan_id}"
        self._emit(
            recovery_attempt_simulated_event(
                subject=signal.subject,
                attempt_id=attempt_id,
                plan_id=plan_id,
                status="simulated",
            ),
            emitted,
        )
        self._advance(
            run_id,
            "sandbox_execution",
            "ok",
            {
                "attempt_id": attempt_id,
                "simulated": True,
                "adapter_execute_status": adapter_exec.status,
                "physical_writes": False,
                "fabricated": False,
            },
            completed,
        )
        if adapter_exec.status != "DEPENDENCY_BLOCKED":
            # Contract violation — fail closed rather than claim physical success.
            return _halt("sandbox_execution", "adapter_execute_must_remain_blocked")

        # 8) Independent verification
        probes = list(expected_probes or ())
        observed = dict(observed_probes or {})
        verify = self._verification.verify(
            plan_id=plan_id,
            expected_probes=probes,
            observed_probes=observed,
            http_status_ok=http_status_ok,
            emergency_stop=bool(emergency_stop),
        )
        verified = bool(verify.verified)
        self._emit(
            recovery_verify_result_event(
                subject=signal.subject,
                verify_id=verify.id,
                plan_id=plan_id,
                verified=verified,
                reason=verify.reason,
            ),
            emitted,
        )
        self._advance(
            run_id,
            "independent_verification",
            "ok" if verified else "failed",
            {
                "verify_id": verify.id,
                "verified": verified,
                "reason": verify.reason,
                "http_status_ok": http_status_ok,
                "independent_evidence": verify.independent_evidence,
                "fabricated": False,
            },
            completed,
        )

        # 9) Rollback when verification failed
        if not verified:
            rolled_back = True
            self._advance(
                run_id,
                "rollback",
                "ok",
                {
                    "rolled_back": True,
                    "reason": "verification_failed",
                    "simulated_rollback": True,
                    "physical_writes": False,
                    "fabricated": False,
                },
                completed,
            )
        else:
            self._advance(
                run_id,
                "rollback",
                "skipped",
                {"rolled_back": False, "reason": "verification_passed"},
                completed,
            )

        # 10) Verified outcome memory — only after verify; never fabricate persist
        mem = self._memory.record_verified_outcome(
            plan_id=plan_id,
            verified=verified,
            reason=verify.reason,
            fingerprint=signal.subject,
        )
        memory_status = str(mem.get("status") or "unavailable")
        memory_persisted = bool(mem.get("persisted")) and memory_status not in {
            "unavailable",
            "DEPENDENCY_BLOCKED",
        }
        if mem.get("fabricated") is True:
            return _halt("verified_outcome_memory", "fabricated_memory_forbidden")
        if require_memory_persist and not memory_persisted:
            self._advance(
                run_id,
                "verified_outcome_memory",
                "unavailable",
                {"memory": dict(mem), "fabricated": False},
                completed,
            )
            # Still record durable sandbox outcome honestly.
            self._store.record_outcome(
                run_id=run_id,
                verified=verified,
                rolled_back=rolled_back,
                memory_persisted=False,
                memory_status=memory_status,
                reason="memory_unavailable",
                evidence={"verify_id": verify.id, "plan_id": plan_id},
            )
            return _halt("verified_outcome_memory", f"memory_unavailable:{memory_status}")

        self._advance(
            run_id,
            "verified_outcome_memory",
            "ok" if memory_persisted else "unavailable",
            {"memory": dict(mem), "fabricated": False},
            completed,
        )
        self._store.record_outcome(
            run_id=run_id,
            verified=verified,
            rolled_back=rolled_back,
            memory_persisted=memory_persisted,
            memory_status=memory_status,
            reason=verify.reason,
            evidence={"verify_id": verify.id, "plan_id": plan_id, "signal_id": signal.id},
        )

        return SandboxLifecycleResult(
            run_id=run_id,
            ok=verified,
            stages=tuple(completed),
            halted_stage=None,
            halt_reason=None,
            verified=verified,
            rolled_back=rolled_back,
            twin_status=twin_status,
            memory_status=memory_status,
            memory_persisted=memory_persisted,
            events_emitted=tuple(emitted),
        )
