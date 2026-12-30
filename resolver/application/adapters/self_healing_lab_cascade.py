"""Lab cascade precheck using enrolled disposable-lab topology.

Calls the real cascade_protection_precheck. Twin topology remains unavailable.
Never grants physical writes or admission.
"""
from __future__ import annotations

from typing import Mapping

from resolver.application.use_cases.cascade_protection import cascade_protection_precheck
from resolver.domain.contracts.self_healing import CascadePrecheckEvidence, HealSignal

# Child -> parents. Disposable compose lab only.
LAB_DEPENDENCIES: dict[str, list[str]] = {
    "http-a": [],
    "http-b": [],
    "http-dep": ["redis"],
    "redis": [],
    "dns": [],
    "prometheus": [],
    "loki": [],
    "grafana": ["prometheus", "loki"],
    "toxiproxy": ["http-a"],
    "loss-proxy": ["http-a"],
}


class LabCascadePrecheckAdapter:
    """Cascade precheck against the enrolled disposable-lab dependency map."""

    def __init__(self, dependencies: Mapping[str, list[str]] | None = None):
        self._dependencies = {
            key: list(value) for key, value in dict(dependencies or LAB_DEPENDENCIES).items()
        }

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
        raw = cascade_protection_precheck(
            target=target,
            dependencies=dict(self._dependencies),
            critical=[],
            management=[],
            monitoring=["prometheus", "grafana"],
            recovery=[],
            operation_scope="service",
            emergency_stop=False,
            unified_stop_active=False,
            management_verified=True,
        )
        blocks = tuple(
            str(item.get("code") or item.get("reason") or item)
            for item in (raw.get("blocks") or [])
            if item is not None
        )
        completed = bool(raw.get("ok") is not False and raw.get("completed", True))
        allowed = bool(raw.get("allow") or raw.get("allowed")) and not blocks
        reason = str(raw.get("reason") or ("cascade_ok" if allowed else "cascade_blocked"))
        return CascadePrecheckEvidence(
            completed=completed,
            allowed=allowed and completed,
            reason=reason,
            target=target,
            blocks=blocks,
        )
