"""Phase 6 READY — heal detection from observations (no twin / no physical)."""
from __future__ import annotations

from typing import Sequence

from resolver.domain.contracts.self_healing import (
    HealObservation,
    HealSignal,
    HealSignalKind,
    new_heal_signal,
)

_UNHEALTHY = frozenset(
    {
        "unhealthy",
        "down",
        "failed",
        "critical",
        "unreachable",
        "degraded",
        "offline",
        "error",
    }
)


def _kind_from_observation(obs: HealObservation) -> HealSignalKind:
    text = " ".join(
        [
            obs.source.lower(),
            obs.subject.lower(),
            obs.status.lower(),
            " ".join(s.lower() for s in obs.symptoms),
            str(obs.adapter_id or "").lower(),
        ]
    )
    if "dns" in text or "technitium" in text:
        return "dns_path_loss"
    if "power" in text or "poe" in text or "ups" in text:
        return "power_path_loss"
    if "wan" in text or "uplink" in text or "path" in text or "network" in text:
        return "network_path_loss"
    if "watchdog" in text or "control_plane" in text or "supervisor" in text:
        return "control_plane_degraded"
    if obs.adapter_id and ("unavailable" in obs.status.lower() or "unsupported" in text):
        return "adapter_unavailable"
    if obs.status.lower() in _UNHEALTHY:
        return "service_unhealthy"
    return "unknown"


def _severity(obs: HealObservation) -> str:
    status = obs.status.lower()
    if status in {"critical", "failed", "down", "unreachable", "offline"}:
        return "high"
    if status in {"degraded", "unhealthy", "error"}:
        return "medium"
    return "low"


class HealDetectionService:
    """Detect heal signals from typed observations — fail closed on empty/invalid."""

    def detect(self, observation: HealObservation | None) -> HealSignal:
        if observation is None:
            raise ValueError("observation_required")
        if observation.attributes.get("invented_data") is True:
            raise ValueError("invented_data_forbidden")
        status = observation.status.lower()
        if status in {"ok", "healthy", "up", "active", "pass"}:
            return new_heal_signal(
                kind="unknown",
                subject=observation.subject,
                severity="low",
                disposition="halt",
                observation_id=observation.id,
                adapter_id=observation.adapter_id,
                evidence_class=observation.evidence_class,
                reason="observation_healthy_no_heal",
                observed_at=observation.observed_at,
            )
        if status not in _UNHEALTHY and status not in {"unavailable", "unknown", "missing"}:
            # Unknown statuses fail closed — escalate rather than invent a heal.
            return new_heal_signal(
                kind="unknown",
                subject=observation.subject,
                severity="low",
                disposition="escalate",
                observation_id=observation.id,
                adapter_id=observation.adapter_id,
                evidence_class=observation.evidence_class,
                reason="observation_status_unrecognized",
                observed_at=observation.observed_at,
            )
        kind = _kind_from_observation(observation)
        return new_heal_signal(
            kind=kind,
            subject=observation.subject,
            severity=_severity(observation),
            disposition="detect",
            observation_id=observation.id,
            adapter_id=observation.adapter_id,
            evidence_class=observation.evidence_class,
            reason=f"detected:{kind}",
            observed_at=observation.observed_at,
        )

    def detect_many(self, observations: Sequence[HealObservation]) -> tuple[HealSignal, ...]:
        if not observations:
            return ()
        return tuple(self.detect(obs) for obs in observations)
