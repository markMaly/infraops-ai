"""Application ports for Phase 6 self-healing (+ INT-003 lifecycle).

Protocols only. Concrete adapters live in ``resolver.application.adapters``
or infrastructure. Test fakes live in ``tests/helpers``.
"""
from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence

from resolver.domain.contracts.events import InfrastructureEvent
from resolver.domain.contracts.self_healing import (
    AdapterDryRunResult,
    CascadePrecheckEvidence,
    HealBudgetState,
    HealSignal,
    HealVerifyResult,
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


class HealAttemptReservationPort(Protocol):
    """Reserve one recovery attempt before invoking any external command."""

    def reserve_attempt(self, subject: str) -> bool: ...


class HealBudgetPort(Protocol):
    """Control-plane budget/cooldown (P6-A5)."""

    def budget_for(self, subject: str) -> HealBudgetState: ...

    def record_attempt(self, subject: str, *, now: float | None = None) -> HealBudgetState: ...


class HealEventOutboxPort(Protocol):
    """Publish heal lifecycle events onto the existing durable bus/outbox path."""

    def append(self, event: InfrastructureEvent) -> None: ...

    def list_events(self) -> Sequence[InfrastructureEvent]: ...


class TwinScenarioPort(Protocol):
    """Phase 3 twin cascade scenario runner."""

    def run_cascade_scenario(
        self,
        *,
        scenario: str,
        target: str,
        plan_id: str | None = None,
    ) -> TwinScenarioStatus: ...


class HealOutcomeMemoryPort(Protocol):
    """Phase 4 memory write for verified heal outcomes."""

    def record_verified_outcome(
        self,
        *,
        plan_id: str,
        verified: bool,
        reason: str,
        fingerprint: str | None = None,
    ) -> Mapping[str, object]: ...


class HealIndependentProbePort(Protocol):
    """Second-source probe observer. Caller maps are never independent evidence."""

    def observe(
        self,
        *,
        plan_id: str,
        subject: str,
        expected_probes: Sequence[str],
    ) -> Mapping[str, object]:
        """Return attested observation: source, attested, observed probes."""
        ...


class HealLiveProbeCollectorPort(Protocol):
    """Verifier-owned live probe collector. Flags and caller maps are not evidence."""

    def collect(
        self,
        *,
        plan_id: str,
        subject: str,
        expected_probes: Sequence[str],
    ) -> Mapping[str, object]:
        """Return live observations obtained by the collector itself."""
        ...


class HealDisposableRemediatorPort(Protocol):
    """Sandbox-only remediator for a disposable recovery target."""

    def remediate(self, *, plan_id: str, subject: str) -> Mapping[str, object]: ...

    def restore_pre_state(self, *, plan_id: str, subject: str) -> Mapping[str, object]: ...

    def probe_binding(self) -> Mapping[str, object]:
        """Return a probe binding claim. Verifier must confirm target identity."""
        ...


class HealVerificationPort(Protocol):
    """Independent verification (P6-A4). HTTP 200 and caller maps must not verify."""

    def verify(
        self,
        *,
        plan_id: str,
        expected_probes: Sequence[str],
        observed_probes: Mapping[str, object] | None = None,
        http_status_ok: bool | None = None,
        emergency_stop: bool = False,
        independent_observer: HealIndependentProbePort | None = None,
        subject: str = "",
        probe_binding: Mapping[str, object] | None = None,
    ) -> HealVerifyResult: ...


class HealAdapterRegistryPort(Protocol):
    """Fail-closed adapter support check (P6-A6)."""

    def is_supported(self, adapter_id: str | None) -> bool: ...

    def production_maps_empty(self) -> bool: ...


class HealDeviceAdapterPort(Protocol):
    """Device recovery adapter — dry-run only until operator GO."""

    adapter_id: str

    def dry_run(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult: ...

    def execute(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult: ...


class HealDeviceRouterPort(Protocol):
    """Route dry-run / blocked execute by adapter id."""

    def production_maps_empty(self) -> bool: ...

    def dry_run(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult: ...

    def execute(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult: ...


class HealSandboxStorePort(Protocol):
    """Durable sandbox lifecycle persistence (INT-003)."""

    def ensure_schema(self) -> None: ...

    def begin_run(
        self, *, run_id: str, subject: str, correlation_id: str, worker_id: str,
        lease_seconds: float = 30.0,
    ) -> Mapping[str, object]: ...

    def claim_run(
        self, *, run_id: str, worker_id: str, lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> Mapping[str, object]: ...

    def advance_stage(
        self,
        *,
        run_id: str,
        worker_id: str,
        fencing_token: int,
        stage: str,
        status: str,
        detail: Mapping[str, object] | None = None,
        event: Mapping[str, object] | None = None,
        event_bus: Any | None = None,
        event_store: Any | None = None,
    ) -> Mapping[str, object]: ...

    def get_run(self, run_id: str) -> Mapping[str, object] | None: ...

    def list_stages(self, run_id: str) -> Sequence[Mapping[str, object]]: ...

    def record_outcome(
        self,
        *,
        run_id: str,
        worker_id: str,
        fencing_token: int,
        verified: bool,
        rolled_back: bool,
        memory_persisted: bool,
        memory_status: str,
        reason: str,
        evidence: Mapping[str, object] | None = None,
        terminal_status: str | None = None,
    ) -> Mapping[str, object]: ...

    def save_sandbox_state(
        self, *, run_id: str, worker_id: str, fencing_token: int,
        phase: str, state: Mapping[str, object]
    ) -> Mapping[str, object]: ...

    def get_sandbox_state(self, run_id: str) -> Mapping[str, object] | None: ...

    def restore_sandbox_state(
        self, *, run_id: str, worker_id: str, fencing_token: int
    ) -> Mapping[str, object]: ...

    def list_running(self) -> Sequence[Mapping[str, object]]: ...

    def reconcile_orphaned_runs(
        self,
        *,
        stale_after_seconds: float = 30.0,
        now: float | None = None,
    ) -> Mapping[str, object]: ...


class HealIncidentClaimConflict(RuntimeError):
    """An incident delivery claim already exists for the requested identity."""
