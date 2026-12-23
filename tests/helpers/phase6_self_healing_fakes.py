"""Test-only fakes for Phase 6 self-healing (INT-003 hardening).

Not imported by production application modules.
"""
from __future__ import annotations

import time
from typing import Mapping, Sequence

from resolver.domain.contracts.events import InfrastructureEvent
from resolver.domain.contracts.self_healing import (
    CascadePrecheckEvidence,
    HealBudgetState,
    HealSignal,
    TwinScenarioStatus,
)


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
        now_ts = time.time() if now is None else float(now)
        self._attempts.setdefault(subject, []).append(now_ts)
        return self.budget_for(subject, now=now_ts)


class FakeIndependentProbePort:
    """Hermetic second-source observer. Not a caller probe map."""

    def __init__(
        self,
        observed: Mapping[str, object] | None = None,
        *,
        source: str = "hermetic_observer",
        fabricated: bool = False,
    ):
        self._observed = dict(observed or {})
        self._source = source
        self._fabricated = fabricated
        self.calls = 0

    def observe(
        self,
        *,
        plan_id: str,
        subject: str,
        expected_probes: Sequence[str],
    ) -> Mapping[str, object]:
        self.calls += 1
        return {
            "attested": True,
            "source": self._source,
            "observed": dict(self._observed),
            "plan_id": plan_id,
            "subject": subject,
            "expected_probes": list(expected_probes),
            "fabricated": self._fabricated,
            "live_second_source": False,
            "independently_anchored": False,
        }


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
