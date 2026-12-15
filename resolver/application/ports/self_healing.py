"""Application ports for Phase 6 self-healing.

Twin scenario + Phase 4 memory ports are DEPENDENCY_BLOCKED until those phases
exit PASS. Callers must use fakes that report honest blocked status — never
fabricate cascade sim or memory writes.
"""
from __future__ import annotations

from typing import Mapping, Protocol, Sequence

from resolver.domain.contracts.events import InfrastructureEvent
from resolver.domain.contracts.self_healing import (
    CascadePrecheckEvidence,
    HealBudgetState,
    HealObservation,
    HealSignal,
    HealVerifyResult,
    SimulatedHealAttempt,
    TwinScenarioStatus,
)


class CascadePrecheckPort(Protocol):
    """Required before any dry-run plan recommendation (P6-A2)."""

    def precheck(
        self,
        *,
        target: str,
        signal: HealSignal,
        emergency_stop: bool = False,
        unified_stop_active: bool = False,
    ) -> CascadePrecheckEvidence: ...


class HealBudgetPort(Protocol):
    """Control-plane budget/cooldown (P6-A5)."""

    def budget_for(self, subject: str) -> HealBudgetState: ...

    def record_attempt(self, subject: str, *, now: float | None = None) -> HealBudgetState: ...


class HealEventOutboxPort(Protocol):
    """Publish heal lifecycle events onto the existing durable bus/outbox path.

    Implementations must not create a second bus; tests may use an in-memory collector.
    """

    def append(self, event: InfrastructureEvent) -> None: ...

    def list_events(self) -> Sequence[InfrastructureEvent]: ...


class TwinScenarioPort(Protocol):
    """Phase 3 twin cascade scenario runner — DEPENDENCY_BLOCKED until twin exit PASS."""

    def run_cascade_scenario(
        self,
        *,
        scenario: str,
        target: str,
        plan_id: str | None = None,
    ) -> TwinScenarioStatus: ...


class HealOutcomeMemoryPort(Protocol):
    """Phase 4 memory write for verified heal outcomes — DEPENDENCY_BLOCKED until memory exit."""

    def record_verified_outcome(
        self,
        *,
        plan_id: str,
        verified: bool,
        reason: str,
        fingerprint: str | None = None,
    ) -> Mapping[str, object]: ...


class HealVerificationPort(Protocol):
    """Independent verification (P6-A4). HTTP 200 alone must not verify."""

    def verify(
        self,
        *,
        plan_id: str,
        expected_probes: Sequence[str],
        observed_probes: Mapping[str, object],
        http_status_ok: bool | None = None,
        emergency_stop: bool = False,
    ) -> HealVerifyResult: ...


class HealAdapterRegistryPort(Protocol):
    """Fail-closed adapter support check (P6-A6)."""

    def is_supported(self, adapter_id: str | None) -> bool: ...

    def production_maps_empty(self) -> bool: ...


# --- Test fakes (honest DEPENDENCY_BLOCKED / hermetic) ---


class FakeTwinScenarioPort:
    """Always reports DEPENDENCY_BLOCKED — never fabricates cascade sim."""

    def run_cascade_scenario(
        self,
        *,
        scenario: str,
        target: str,
        plan_id: str | None = None,
    ) -> TwinScenarioStatus:
        return TwinScenarioStatus(
            status="DEPENDENCY_BLOCKED",
            reason=f"phase3_twin_exit_required:{scenario}:{target}:{plan_id or '-'}",
            physical_writes=False,
            admission_auto_granted=False,
        )


class FakeHealOutcomeMemoryPort:
    """Records calls but reports DEPENDENCY_BLOCKED — no Phase 4 store coupling."""

    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def record_verified_outcome(
        self,
        *,
        plan_id: str,
        verified: bool,
        reason: str,
        fingerprint: str | None = None,
    ) -> Mapping[str, object]:
        row = {
            "status": "DEPENDENCY_BLOCKED",
            "reason": "phase4_memory_exit_required",
            "plan_id": plan_id,
            "verified": verified,
            "outcome_reason": reason,
            "fingerprint": fingerprint,
            "physical_writes": False,
            "persisted": False,
        }
        self.calls.append(dict(row))
        return row


class InMemoryHealEventOutbox:
    """Hermetic outbox collector — not a competing bus."""

    def __init__(self) -> None:
        self._events: list[InfrastructureEvent] = []

    def append(self, event: InfrastructureEvent) -> None:
        self._events.append(event)

    def list_events(self) -> Sequence[InfrastructureEvent]:
        return tuple(self._events)


class InMemoryHealBudgetPort:
    """Hermetic budget/cooldown for control-plane heal loops."""

    def __init__(self, *, budget_per_hour: int = 3, cooldown_seconds: float = 60.0):
        self.budget_per_hour = int(budget_per_hour)
        self.cooldown_seconds = float(cooldown_seconds)
        self._attempts: dict[str, list[float]] = {}

    def budget_for(self, subject: str, *, now: float | None = None) -> HealBudgetState:
        import time

        now_ts = time.time() if now is None else float(now)
        stamps = [t for t in self._attempts.get(subject, []) if now_ts - t < 3600.0]
        self._attempts[subject] = stamps
        remaining = max(0, self.budget_per_hour - len(stamps))
        last = max(stamps) if stamps else None
        cooldown_ok = last is None or (now_ts - last) >= self.cooldown_seconds
        return HealBudgetState(
            subject=subject,
            budget_remaining=remaining,
            cooldown_ok=cooldown_ok,
            window_seconds=3600,
            observed_at=now_ts,
        )

    def record_attempt(self, subject: str, *, now: float | None = None) -> HealBudgetState:
        import time

        now_ts = time.time() if now is None else float(now)
        self._attempts.setdefault(subject, []).append(now_ts)
        return self.budget_for(subject, now=now_ts)


class StaticCascadePrecheckPort:
    """Deterministic cascade precheck for hermetic planner tests."""

    def __init__(
        self,
        *,
        completed: bool = True,
        allowed: bool = True,
        reason: str = "cascade_ok",
        blocks: tuple[str, ...] = (),
    ):
        self.completed = completed
        self.allowed = allowed
        self.reason = reason
        self.blocks = blocks

    def precheck(
        self,
        *,
        target: str,
        signal: HealSignal,
        emergency_stop: bool = False,
        unified_stop_active: bool = False,
    ) -> CascadePrecheckEvidence:
        if emergency_stop or unified_stop_active:
            return CascadePrecheckEvidence(
                completed=True,
                allowed=False,
                reason="emergency_stop",
                target=target,
                blocks=("emergency_stop",),
            )
        if not self.completed:
            return CascadePrecheckEvidence(
                completed=False,
                allowed=False,
                reason="cascade_precheck_incomplete",
                target=target,
                blocks=("precheck_incomplete",),
            )
        return CascadePrecheckEvidence(
            completed=self.completed,
            allowed=self.allowed,
            reason=self.reason,
            target=target,
            blocks=self.blocks,
        )


class ProbeHealVerificationPort:
    """Verification port wrapping independent probe rules (no HTTP-only verify)."""

    def verify(
        self,
        *,
        plan_id: str,
        expected_probes: Sequence[str],
        observed_probes: Mapping[str, object],
        http_status_ok: bool | None = None,
        emergency_stop: bool = False,
    ) -> HealVerifyResult:
        import uuid

        from resolver.domain.contracts.self_healing import HealVerifyResult

        if emergency_stop:
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="emergency_stop",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        expected = [p for p in expected_probes if isinstance(p, str) and p]
        if not expected:
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="expected_probes_required",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        ok_vals = (True, "ok", "pass", "healthy", "active")
        missing = [p for p in expected if observed_probes.get(p) not in ok_vals]
        independent = not missing
        # HTTP 200 alone never verifies.
        if http_status_ok is True and not independent:
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="http_200_is_not_verification",
                http_status_ok=True,
                independent_evidence=False,
            )
        return HealVerifyResult(
            id=f"hver_{uuid.uuid4().hex}",
            plan_id=plan_id,
            verified=independent,
            reason="verified" if independent else "probe_evidence_incomplete",
            http_status_ok=http_status_ok,
            independent_evidence=independent,
        )


class StaticHealAdapterRegistry:
    """Fail-closed adapter registry with empty production maps."""

    def __init__(self, supported: set[str] | None = None):
        self._supported = set(supported or {"technitium", "mikrotik", "ubuntu_host", "watchdog"})

    def is_supported(self, adapter_id: str | None) -> bool:
        if not adapter_id:
            return False
        return adapter_id in self._supported

    def production_maps_empty(self) -> bool:
        return True
