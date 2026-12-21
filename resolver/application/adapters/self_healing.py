"""Concrete Phase 6 self-heal adapters (not ports).

Fail-closed / unavailable implementations. Test fakes stay in ``tests/helpers``.
Caller-supplied probe maps never establish independent recovery evidence.
"""
from __future__ import annotations

import uuid
from typing import Mapping, Sequence

from resolver.application.ports.self_healing import (
    HealAdapterRegistryPort,
    HealDeviceAdapterPort,
    HealIndependentProbePort,
    HealLiveProbeCollectorPort,
)
from resolver.domain.contracts.self_healing import (
    AdapterDryRunResult,
    CascadePrecheckEvidence,
    HealSignal,
    HealVerifyResult,
    TwinScenarioStatus,
)


class UnavailableTwinScenarioPort:
    """Honest unavailable twin — never fabricates cascade simulation evidence."""

    def run_cascade_scenario(
        self,
        *,
        scenario: str,
        target: str,
        plan_id: str | None = None,
    ) -> TwinScenarioStatus:
        return TwinScenarioStatus(
            status="DEPENDENCY_BLOCKED",
            reason=f"twin_unavailable:{scenario}:{target}:{plan_id or '-'}",
            physical_writes=False,
            admission_auto_granted=False,
        )


class UnavailableHealOutcomeMemoryPort:
    """Honest unavailable memory — never claims persisted verified outcomes."""

    def record_verified_outcome(
        self,
        *,
        plan_id: str,
        verified: bool,
        reason: str,
        fingerprint: str | None = None,
    ) -> Mapping[str, object]:
        return {
            "status": "unavailable",
            "reason": "memory_port_unavailable",
            "plan_id": plan_id,
            "verified": verified,
            "outcome_reason": reason,
            "fingerprint": fingerprint,
            "physical_writes": False,
            "persisted": False,
            "fabricated": False,
        }


class UnavailableHealIndependentProbePort:
    """No second-source observer — verification cannot claim independent evidence."""

    def observe(
        self,
        *,
        plan_id: str,
        subject: str,
        expected_probes: Sequence[str],
    ) -> Mapping[str, object]:
        return {
            "attested": False,
            "source": "unavailable",
            "observed": {},
            "plan_id": plan_id,
            "subject": subject,
            "expected_probes": list(expected_probes),
            "reason": "independent_observer_unavailable",
            "fabricated": False,
        }


_ADAPTER_DRY_RUN_ACTIONS: dict[str, tuple[str, ...]] = {
    "technitium": ("simulate_dns_recover", "verify_dns_probes"),
    "mikrotik": ("simulate_forward_recover", "verify_link_probes"),
    "ubuntu_host": ("simulate_unit_recover", "verify_systemd_probes"),
    "watchdog": ("simulate_watchdog_restart", "verify_control_plane"),
    "continuous": ("simulate_adapter_tick", "verify_adapter_health"),
}


class BlockedHealDeviceAdapter:
    """Hermetic device adapter: dry-run OK, execute always DEPENDENCY_BLOCKED."""

    def __init__(self, adapter_id: str):
        if not str(adapter_id or "").strip():
            raise ValueError("adapter_id_required")
        self.adapter_id = str(adapter_id).strip()

    def dry_run(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult:
        actions = _ADAPTER_DRY_RUN_ACTIONS.get(
            self.adapter_id, ("escalate_unsupported_adapter",)
        )
        if self.adapter_id not in _ADAPTER_DRY_RUN_ACTIONS:
            return AdapterDryRunResult(
                adapter_id=self.adapter_id,
                mode="dry_run",
                status="DEPENDENCY_BLOCKED",
                reason=f"unsupported_adapter:{self.adapter_id}",
                action_kinds=("escalate_unsupported_adapter",),
            )
        return AdapterDryRunResult(
            adapter_id=self.adapter_id,
            mode="dry_run",
            status="IMPLEMENTED",
            reason=f"dry_run_only:{self.adapter_id}:{plan_id or signal.id}",
            action_kinds=actions,
        )

    def execute(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult:
        return AdapterDryRunResult(
            adapter_id=self.adapter_id,
            mode="execute",
            status="DEPENDENCY_BLOCKED",
            reason=(
                f"physical_execute_blocked:{self.adapter_id}:"
                f"{plan_id or signal.id}:operator_go_required"
            ),
            action_kinds=(),
        )


class StaticHealAdapterRegistry:
    """Fail-closed adapter registry with empty production maps."""

    def __init__(self, supported: set[str] | None = None):
        self._supported = set(
            supported
            or {
                "technitium",
                "mikrotik",
                "ubuntu_host",
                "watchdog",
                "continuous",
            }
        )

    def is_supported(self, adapter_id: str | None) -> bool:
        if not adapter_id:
            return False
        return adapter_id in self._supported

    def production_maps_empty(self) -> bool:
        return True


class HealDeviceAdapterRouter:
    """Route by adapter_id; fail-closed; production maps always empty."""

    def __init__(
        self,
        *,
        adapters: Mapping[str, HealDeviceAdapterPort] | None = None,
        registry: HealAdapterRegistryPort | None = None,
    ):
        default = {aid: BlockedHealDeviceAdapter(aid) for aid in _ADAPTER_DRY_RUN_ACTIONS}
        self._adapters = dict(adapters or default)
        self._registry = registry or StaticHealAdapterRegistry(set(self._adapters))

    def production_maps_empty(self) -> bool:
        return self._registry.production_maps_empty()

    def dry_run(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult:
        if not self._registry.production_maps_empty():
            return AdapterDryRunResult(
                adapter_id=str(signal.adapter_id or "unknown"),
                mode="dry_run",
                status="DEPENDENCY_BLOCKED",
                reason="production_adapter_maps_must_remain_empty",
                action_kinds=("escalate",),
            )
        aid = signal.adapter_id
        if not aid or not self._registry.is_supported(aid) or aid not in self._adapters:
            return AdapterDryRunResult(
                adapter_id=str(aid or "unknown"),
                mode="dry_run",
                status="DEPENDENCY_BLOCKED",
                reason=f"unsupported_adapter:{aid or 'missing'}",
                action_kinds=("escalate_unsupported_adapter",),
            )
        return self._adapters[aid].dry_run(signal=signal, plan_id=plan_id)

    def execute(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult:
        aid = str(signal.adapter_id or "unknown")
        adapter = self._adapters.get(aid)
        if adapter is None:
            return AdapterDryRunResult(
                adapter_id=aid,
                mode="execute",
                status="DEPENDENCY_BLOCKED",
                reason=f"unsupported_adapter_execute:{aid}",
            )
        return adapter.execute(signal=signal, plan_id=plan_id)


_CALLER_SOURCES = frozenset({"", "caller", "orchestrator", "observed_probes"})
_HEALTHY_PROBE_VALUES = frozenset({"ok", "healthy", "recovered"})
_COLLECTOR_SOURCE = "verifier_owned_live_collector"
_SELF_ASSERTED_FLAGS = ("attested", "live_second_source", "independently_anchored")


def _observer_payload(raw: Mapping[str, object] | None) -> tuple[str, Mapping[str, object]]:
    """Inspect observer payload. Self-asserted flags never authorize verification."""
    if not isinstance(raw, Mapping):
        return "invalid_observation", {}
    observed = raw.get("observed") if isinstance(raw.get("observed"), Mapping) else {}
    if raw.get("fabricated") is True:
        return "observer_fabricated", observed
    source = str(raw.get("source") or "").strip().lower()
    if source in _CALLER_SOURCES:
        return "caller_source_not_independent", observed
    if any(raw.get(flag) is True for flag in _SELF_ASSERTED_FLAGS):
        return "self_asserted_live_flags", observed
    return "ok", observed


def _collector_evidence(
    raw: Mapping[str, object] | None,
    *,
    expected: Sequence[str],
) -> tuple[bool, str]:
    """Accept only collector-obtained live observations."""
    if not isinstance(raw, Mapping):
        return False, "live_probe_evidence_not_obtained"
    if raw.get("fabricated") is True:
        return False, "observer_fabricated"
    if any(raw.get(flag) is True for flag in _SELF_ASSERTED_FLAGS):
        return False, "self_asserted_live_flags"
    source = str(raw.get("source") or "").strip()
    if source != _COLLECTOR_SOURCE:
        return False, "live_probe_evidence_not_obtained"
    if raw.get("reachable") is not True:
        return False, "live_probe_target_unreachable"
    observed = raw.get("observed") if isinstance(raw.get("observed"), Mapping) else {}
    missing = [
        probe
        for probe in expected
        if str(observed.get(probe) or "").strip().lower() not in _HEALTHY_PROBE_VALUES
    ]
    if missing:
        return False, "recovery_probe_failed"
    return True, "independent_recovery_probe_ok"


class AttestedHealVerificationPort:
    """Verify only against verifier-owned live collector evidence.

    Caller maps, remediator HTTP 200, injected observers, and self-asserted
    flags never verify a run.
    """

    def __init__(self, collector: HealLiveProbeCollectorPort | None = None):
        self._collector = collector
        self.last_collection: Mapping[str, object] | None = None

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
    ) -> HealVerifyResult:
        # Caller-supplied maps are claims only — never independent evidence.
        _ = observed_probes
        self.last_collection = None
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
        observer = independent_observer or UnavailableHealIndependentProbePort()
        raw = observer.observe(
            plan_id=plan_id,
            subject=subject or plan_id,
            expected_probes=expected,
        )
        status, observed = _observer_payload(raw if isinstance(raw, Mapping) else None)
        _ = observed
        if status == "observer_fabricated":
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="observer_fabricated",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        if status == "caller_source_not_independent":
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="caller_source_not_independent",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        if status == "self_asserted_live_flags":
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="self_asserted_live_flags",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        if self._collector is None:
            if independent_observer is None:
                reason = (
                    "http_200_is_not_verification"
                    if http_status_ok is True
                    else (
                        "caller_probes_are_not_independent_evidence"
                        if observed_probes
                        else "independent_observer_required"
                    )
                )
            else:
                reason = "live_probe_evidence_not_obtained"
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason=reason,
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        collected = self._collector.collect(
            plan_id=plan_id,
            subject=subject or plan_id,
            expected_probes=expected,
        )
        self.last_collection = collected if isinstance(collected, Mapping) else None
        ok, reason = _collector_evidence(
            collected if isinstance(collected, Mapping) else None,
            expected=expected,
        )
        return HealVerifyResult(
            id=f"hver_{uuid.uuid4().hex}",
            plan_id=plan_id,
            verified=ok,
            reason=reason,
            http_status_ok=http_status_ok,
            independent_evidence=ok,
        )


class CascadeProtectionHealAdapter:
    """Wraps JI-15 cascade_protection_precheck for heal planners."""

    def precheck(
        self,
        *,
        target: str,
        signal: HealSignal,
        emergency_stop: bool = False,
        unified_stop_active: bool = False,
    ) -> CascadePrecheckEvidence:
        from resolver.application.use_cases.cascade_protection import cascade_protection_precheck

        raw = cascade_protection_precheck(
            target=target,
            emergency_stop=emergency_stop,
            unified_stop_active=unified_stop_active,
            plan_id=signal.id,
        )
        blocks = tuple(
            str(b.get("code") or b.get("reason") or b)
            for b in (raw.get("blocks") or [])
            if b is not None
        )
        completed = bool(raw.get("ok") is not False and raw.get("completed", True))
        allowed = bool(raw.get("allow") or raw.get("allowed")) and not blocks
        if emergency_stop or unified_stop_active:
            return CascadePrecheckEvidence(
                completed=True,
                allowed=False,
                reason="emergency_stop",
                target=target,
                blocks=("emergency_stop",),
            )
        reason = str(raw.get("reason") or ("cascade_ok" if allowed else "cascade_blocked"))
        return CascadePrecheckEvidence(
            completed=completed,
            allowed=allowed and completed,
            reason=reason,
            target=target,
            blocks=blocks,
        )
