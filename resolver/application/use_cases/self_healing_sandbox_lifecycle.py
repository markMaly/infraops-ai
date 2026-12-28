"""INT-003 — durable self-heal sandbox lifecycle.

Detection → RCA → dependency analysis → recovery plan → simulation →
policy admission → sandbox execution → independent verification →
rollback (when required) → verified outcome memory.

Connects Twin + Memory + Policy + durable EDA when ports are present.
Never fabricates successful repairs or twin simulation evidence.
Caller probe maps are not independent evidence.
Physical writes always false.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from resolver.application.adapters.self_healing import (
    AttestedHealVerificationPort,
    CascadeProtectionHealAdapter,
    HealDeviceAdapterRouter,
    UnavailableHealOutcomeMemoryPort,
    UnavailableTwinScenarioPort,
)
from resolver.application.ports.self_healing import (
    HealAttemptReservationPort,
    CascadePrecheckPort,
    HealDeviceRouterPort,
    HealDisposableRemediatorPort,
    HealEventOutboxPort,
    HealIndependentProbePort,
    HealOutcomeMemoryPort,
    HealSandboxStorePort,
    HealVerificationPort,
    TwinScenarioPort,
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
    terminal_status: str | None = None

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
            "terminal_status": self.terminal_status,
            "lifecycle": list(SANDBOX_LIFECYCLE_STAGES),
        }


class _FencedSandboxRun:
    def __init__(self, store: HealSandboxStorePort, lease: Mapping[str, object]):
        self._store = store
        self._run_id = str(lease["run_id"])
        self._worker_id = str(lease["worker_id"])
        self._fencing_token = int(lease["fencing_token"])

    def advance_stage(
        self,
        *,
        run_id: str,
        stage: str,
        status: str,
        detail: Mapping[str, object] | None = None,
        event: Mapping[str, object] | None = None,
        event_bus: Any | None = None,
        event_store: Any | None = None,
    ) -> Mapping[str, object]:
        return self._store.advance_stage(
            run_id=run_id,
            worker_id=self._worker_id,
            fencing_token=self._fencing_token,
            stage=stage,
            status=status,
            detail=detail,
            event=event,
            event_bus=event_bus,
            event_store=event_store,
        )

    def record_outcome(
        self,
        *,
        run_id: str,
        verified: bool,
        rolled_back: bool,
        memory_persisted: bool,
        memory_status: str,
        reason: str,
        evidence: Mapping[str, object] | None = None,
        terminal_status: str | None = None,
    ) -> Mapping[str, object]:
        return self._store.record_outcome(
            run_id=run_id,
            worker_id=self._worker_id,
            fencing_token=self._fencing_token,
            verified=verified,
            rolled_back=rolled_back,
            memory_persisted=memory_persisted,
            memory_status=memory_status,
            reason=reason,
            evidence=evidence,
            terminal_status=terminal_status,
        )

    def save_sandbox_state(
        self, *, run_id: str, phase: str, state: Mapping[str, object]
    ) -> Mapping[str, object]:
        return self._store.save_sandbox_state(
            run_id=run_id,
            worker_id=self._worker_id,
            fencing_token=self._fencing_token,
            phase=phase,
            state=state,
        )

    def restore_sandbox_state(self, *, run_id: str) -> Mapping[str, object]:
        if run_id != self._run_id:
            raise RuntimeError("sandbox_lease_run_mismatch")
        return self._store.restore_sandbox_state(
            run_id=run_id, worker_id=self._worker_id, fencing_token=self._fencing_token
        )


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
        independent_observer: HealIndependentProbePort | None = None,
        outbox: HealEventOutboxPort | None = None,
        event_store: Any | None = None,
        adapters: HealDeviceRouterPort | None = None,
        detector: HealDetectionService | None = None,
        disposable_remediator: HealDisposableRemediatorPort | None = None,
        stop_check: Any | None = None,
    ):
        self._store = store
        self._policy = policy
        self._cascade = cascade or CascadeProtectionHealAdapter()
        self._twin = twin or UnavailableTwinScenarioPort()
        self._memory = memory or UnavailableHealOutcomeMemoryPort()
        self._verification = verification or AttestedHealVerificationPort()
        self._observer = independent_observer
        self._outbox = outbox
        self._event_store = event_store
        self._adapters = adapters or HealDeviceAdapterRouter()
        self._detector = detector or HealDetectionService()
        self._disposable_remediator = disposable_remediator
        self._stop_check = stop_check

    def _persist_stage(
        self,
        run_store: _FencedSandboxRun,
        run_id: str,
        stage: str,
        status: str,
        detail: Mapping[str, object] | None,
        completed: list[str],
        event: Mapping[str, Any] | None = None,
    ) -> None:
        run_store.advance_stage(
            run_id=run_id,
            stage=stage,
            status=status,
            detail=detail,
            event=event,
            event_store=self._event_store if event is not None else None,
            event_bus=getattr(self._outbox, "bus", None) if event is not None else None,
        )
        completed.append(stage)

    def _emit_after(self, event: Mapping[str, Any], emitted: list[str]) -> None:
        emitted.append(str(event.get("type") or "unknown"))
        # Durable append happens atomically with stage when event_store is shared.
        # Only update the in-process audit list after the durable commit.
        if self._outbox is not None and self._event_store is None:
            self._outbox.append(event)  # type: ignore[arg-type]
        elif self._outbox is not None and self._event_store is not None:
            remember = getattr(self._outbox, "remember", None)
            if callable(remember):
                remember(event)  # type: ignore[arg-type]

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
        stale_after_seconds: float = 30.0,
        reservation: HealAttemptReservationPort | None = None,
    ) -> SandboxLifecycleResult:
        self._store.ensure_schema()
        self._store.reconcile_orphaned_runs(stale_after_seconds=stale_after_seconds)
        run_id = f"hsand_{uuid.uuid4().hex}"
        corr = observation.id
        lease = self._store.begin_run(
            run_id=run_id,
            subject=observation.subject,
            correlation_id=corr,
            worker_id=f"heal-worker-{uuid.uuid4().hex}",
        )
        run_store = _FencedSandboxRun(self._store, lease)
        run_store.save_sandbox_state(
            run_id=run_id,
            phase="pre",
            state={"applied": False, "health": observation.status, "subject": observation.subject},
        )
        completed: list[str] = []
        emitted: list[str] = []
        twin_status = "unavailable"
        memory_status = "unavailable"

        try:
            return self._run_stages(
                observation,
                run_id=run_id,
                run_store=run_store,
                reservation=reservation,
                completed=completed,
                emitted=emitted,
                emergency_stop=emergency_stop,
                unified_stop_active=unified_stop_active,
                operating_mode=operating_mode,
                shadow=shadow,
                expected_probes=expected_probes,
                observed_probes=observed_probes,
                http_status_ok=http_status_ok,
                require_twin_simulation=require_twin_simulation,
                require_memory_persist=require_memory_persist,
            )
        except Exception as exc:
            restore = run_store.restore_sandbox_state(run_id=run_id)
            rolled = bool(restore.get("rolled_back"))
            run_store.record_outcome(
                run_id=run_id,
                verified=False,
                rolled_back=rolled,
                memory_persisted=False,
                memory_status="unavailable",
                reason=f"lifecycle_exception:{type(exc).__name__}",
                evidence={"error": str(exc), "restore": dict(restore)},
                terminal_status="quarantined",
            )
            raise

    def _run_stages(
        self,
        observation: HealObservation,
        *,
        run_id: str,
        run_store: _FencedSandboxRun,
        completed: list[str],
        emitted: list[str],
        emergency_stop: bool,
        unified_stop_active: bool,
        operating_mode: str | int | None,
        shadow: bool,
        expected_probes: Sequence[str] | None,
        observed_probes: Mapping[str, object] | None,
        http_status_ok: bool | None,
        require_twin_simulation: bool,
        require_memory_persist: bool,
        reservation: HealAttemptReservationPort | None,
    ) -> SandboxLifecycleResult:
        twin_status = "unavailable"
        memory_status = "unavailable"
        memory_persisted = False
        verified = False
        rolled_back = False
        terminal_status: str | None = None

        def _halt(stage: str, reason: str, *, escalate: bool = False) -> SandboxLifecycleResult:
            event = (
                heal_escalated_event(subject=observation.subject, reason=reason, signal_id=None)
                if escalate
                else heal_halted_event(subject=observation.subject, reason=reason, signal_id=None)
            )
            self._persist_stage(
                run_store,
                run_id,
                stage,
                "halted" if not escalate else "blocked",
                {"reason": reason, "rolled_back": rolled_back},
                completed,
                event=event,
            )
            self._emit_after(event, emitted)
            halt_terminal = "rolled_back" if rolled_back else ("halted" if not escalate else "blocked")
            run_store.record_outcome(
                run_id=run_id,
                verified=False,
                rolled_back=rolled_back,
                memory_persisted=False,
                memory_status=memory_status,
                reason=reason,
                evidence={"halted_stage": stage, "rolled_back": rolled_back},
                terminal_status=halt_terminal,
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
                terminal_status=halt_terminal,
            )

        # 1) Detection
        signal = self._detector.detect(observation)
        detect_event = heal_detected_event(
            subject=signal.subject,
            signal_id=signal.id,
            kind=signal.kind,
            observed_at=signal.observed_at,
        )
        self._persist_stage(
            run_store,
            run_id,
            "detection",
            "ok" if signal.disposition == "detect" else signal.disposition,
            {"signal_id": signal.id, "kind": signal.kind, "disposition": signal.disposition},
            completed,
            event=detect_event,
        )
        self._emit_after(detect_event, emitted)
        if signal.disposition in {"halt", "escalate"}:
            return _halt("detection", signal.reason or signal.disposition, escalate=signal.disposition == "escalate")

        # 2) RCA — use rca_assess when live context is present; never fabricate.
        hypothesis = f"sandbox_rca:{signal.kind}:{signal.subject}"
        confidence = 0.5 if signal.evidence_class in {"observed", "hermetic"} else 0.2
        rca_assessment: Mapping[str, object] | None = None
        attrs = observation.attributes if isinstance(observation.attributes, Mapping) else {}
        rca_context = attrs.get("rca_context")
        if isinstance(rca_context, Mapping) and rca_context:
            from resolver.rca_engine import rca_assess

            rca_assessment = rca_assess(
                dict(rca_context),
                list(attrs.get("drift") or []),
                attrs.get("recurrence"),
            )
            hypotheses = list(rca_assessment.get("hypotheses") or [])
            if hypotheses and isinstance(hypotheses[0], Mapping):
                top = str(hypotheses[0].get("hypothesis") or "").strip()
                if top:
                    hypothesis = top
                    confidence = 0.7 if hypotheses[0].get("confidence") == "supported_candidate" else 0.55
        diagnosis = new_heal_diagnosis(
            signal_id=signal.id,
            hypothesis=hypothesis,
            confidence=confidence,
            evidence_ids=(signal.observation_id,) if signal.observation_id else (),
        )
        diag_event = heal_diagnosed_event(
            subject=signal.subject,
            diagnosis_id=diagnosis.id,
            signal_id=signal.id,
            hypothesis=diagnosis.hypothesis,
        )
        self._persist_stage(
            run_store,
            run_id,
            "rca",
            "ok",
            {
                "diagnosis_id": diagnosis.id,
                "hypothesis": diagnosis.hypothesis,
                "rca_assessment": dict(rca_assessment) if isinstance(rca_assessment, Mapping) else None,
                "fabricated": False,
            },
            completed,
            event=diag_event,
        )
        self._emit_after(diag_event, emitted)

        # 3) Dependency analysis (cascade + optional twin topology)
        cascade = self._cascade.precheck(
            target=signal.subject,
            signal=signal,
            emergency_stop=bool(emergency_stop),
            unified_stop_active=bool(unified_stop_active),
        )
        twin_deps = self._deps_from_twin(target=signal.subject)
        self._persist_stage(
            run_store,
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
        plan_event = recovery_plan_proposed_event(
            subject=signal.subject,
            plan_id=plan_id,
            signal_id=signal.id,
            objective=f"sandbox restore {signal.subject}",
            cascade_completed=True,
            payload={"action_kinds": list(actions), "dry_run": True},
        )
        self._persist_stage(
            run_store,
            run_id,
            "recovery_plan",
            "ok",
            {"plan_id": plan_id, "action_kinds": list(actions), "adapter_status": adapter_dry.status},
            completed,
            event=plan_event,
        )
        self._emit_after(plan_event, emitted)

        # 5) Simulation (twin) — never fabricate evidence
        twin = self._twin.run_cascade_scenario(
            scenario=f"heal:{signal.kind}",
            target=signal.subject,
            plan_id=plan_id,
        )
        twin_status = twin.status
        sim_ok = twin.status in {"IMPLEMENTED", "VERIFIED", "ACCEPTED"}
        self._persist_stage(
            run_store,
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
        self._persist_stage(
            run_store,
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

        if self._stop_check is not None and bool(self._stop_check()):
            return _halt("sandbox_execution", "emergency_stop")

        # 7) Sandbox execution — device adapters stay blocked. Disposable
        # remediator command success is recorded and never treated as recovery.
        if reservation is not None and not reservation.reserve_attempt(signal.subject):
            return _halt("sandbox_execution", "budget_exhausted")
        adapter_exec = self._adapters.execute(signal=signal, plan_id=plan_id)
        attempt_id = f"hatt_{plan_id}"
        command_result: Mapping[str, object] | None = None
        if self._disposable_remediator is not None:
            command_result = self._disposable_remediator.remediate(
                plan_id=plan_id,
                subject=signal.subject,
            )
        run_store.save_sandbox_state(
            run_id=run_id,
            phase="applied",
            state={
                "applied": True,
                "simulated": self._disposable_remediator is None,
                "attempt_id": attempt_id,
                "health": "sandbox_applied",
                "subject": signal.subject,
                "command_ok": bool(command_result.get("command_ok")) if command_result else False,
                "command_is_not_recovery": True,
            },
        )
        attempt_event = recovery_attempt_simulated_event(
            subject=signal.subject,
            attempt_id=attempt_id,
            plan_id=plan_id,
            status="simulated",
        )
        self._persist_stage(
            run_store,
            run_id,
            "sandbox_execution",
            "ok",
            {
                "attempt_id": attempt_id,
                "simulated": self._disposable_remediator is None,
                "adapter_execute_status": adapter_exec.status,
                "disposable_command": dict(command_result) if command_result else None,
                "command_ok_is_not_recovery": True,
                "physical_writes": False,
                "fabricated": False,
            },
            completed,
            event=attempt_event,
        )
        self._emit_after(attempt_event, emitted)
        if adapter_exec.status != "DEPENDENCY_BLOCKED":
            return _halt("sandbox_execution", "adapter_execute_must_remain_blocked")

        stop_during_verify = bool(emergency_stop) or (
            self._stop_check is not None and bool(self._stop_check())
        )
        if stop_during_verify and not emergency_stop:
            restore = run_store.restore_sandbox_state(run_id=run_id)
            rolled_back = bool(restore.get("rolled_back"))
            if self._disposable_remediator is not None:
                self._disposable_remediator.restore_pre_state(
                    plan_id=plan_id,
                    subject=signal.subject,
                )
            return _halt("independent_verification", "emergency_stop")

        # 8) Independent verification — caller maps and command success are claims only.
        # Remediator probe_binding is a claim: verifier confirms URL/container
        # identity belongs to the recovery subject. Collector redirects are ignored.
        probes = list(expected_probes or ())
        remediator_binding: Mapping[str, object] | None = None
        if self._disposable_remediator is not None:
            binder = getattr(self._disposable_remediator, "probe_binding", None)
            if callable(binder):
                try:
                    remediator_binding = binder()
                except Exception:
                    remediator_binding = None
        verify = self._verification.verify(
            plan_id=plan_id,
            expected_probes=probes,
            observed_probes=observed_probes,
            http_status_ok=http_status_ok,
            emergency_stop=bool(emergency_stop),
            independent_observer=self._observer,
            subject=signal.subject,
            probe_binding=remediator_binding,
        )
        verified = bool(verify.verified)
        collection = getattr(self._verification, "last_collection", None)
        verify_event = recovery_verify_result_event(
            subject=signal.subject,
            verify_id=verify.id,
            plan_id=plan_id,
            verified=verified,
            reason=verify.reason,
        )
        self._persist_stage(
            run_store,
            run_id,
            "independent_verification",
            "ok" if verified else "failed",
            {
                "verify_id": verify.id,
                "verified": verified,
                "reason": verify.reason,
                "http_status_ok": http_status_ok,
                "independent_evidence": verify.independent_evidence,
                "caller_probes_ignored": True,
                "command_ok_ignored": True,
                "live_collection": dict(collection) if isinstance(collection, Mapping) else None,
                "fabricated": False,
            },
            completed,
            event=verify_event,
        )
        self._emit_after(verify_event, emitted)

        # 9) Rollback when verification failed — restore sandbox state if applied
        if not verified:
            restore = run_store.restore_sandbox_state(run_id=run_id)
            rolled_back = bool(restore.get("rolled_back"))
            if self._disposable_remediator is not None:
                self._disposable_remediator.restore_pre_state(
                    plan_id=plan_id,
                    subject=signal.subject,
                )
            self._persist_stage(
                run_store,
                run_id,
                "rollback",
                "ok" if rolled_back else "skipped",
                {
                    "rolled_back": rolled_back,
                    "reason": restore.get("reason"),
                    "sandbox_state_restored": bool(restore.get("sandbox_state_restored")),
                    "physical_rollback": False,
                    "adapter_undo": False,
                    "fabricated": False,
                },
                completed,
            )
        else:
            self._persist_stage(
                run_store,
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
        terminal_status = "completed" if verified else ("rolled_back" if rolled_back else "failed")
        if require_memory_persist and not memory_persisted:
            self._persist_stage(
                run_store,
                run_id,
                "verified_outcome_memory",
                "unavailable",
                {
                    "memory": dict(mem),
                    "fabricated": False,
                    "verified": verified,
                    "rolled_back": rolled_back,
                },
                completed,
            )
            return _halt("verified_outcome_memory", f"memory_unavailable:{memory_status}")

        self._persist_stage(
            run_store,
            run_id,
            "verified_outcome_memory",
            "ok" if memory_persisted else "unavailable",
            {
                "memory": dict(mem),
                "fabricated": False,
                "verified": verified,
                "rolled_back": rolled_back,
            },
            completed,
        )
        run_store.record_outcome(
            run_id=run_id,
            verified=verified,
            rolled_back=rolled_back,
            memory_persisted=memory_persisted,
            memory_status=memory_status,
            reason=verify.reason,
            evidence={"verify_id": verify.id, "plan_id": plan_id, "signal_id": signal.id},
            terminal_status=terminal_status,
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
            terminal_status=terminal_status,
        )
