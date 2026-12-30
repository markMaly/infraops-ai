"""Grafana availability honesty — down/unavailable ≠ healthy incident zeros."""
from __future__ import annotations

from typing import Any, Mapping

from resolver.domain.contracts.incident_ops import (
    GrafanaIncidentHonesty,
    new_grafana_honesty_id,
)


def grafana_honesty_from_probe(
    probe: Mapping[str, Any] | None,
    *,
    incident_count: int | None = None,
    now: float | None = None,
) -> GrafanaIncidentHonesty:
    """Map probe/health dict into an honest GrafanaIncidentHonesty record."""
    if not isinstance(probe, Mapping):
        return GrafanaIncidentHonesty(
            id=new_grafana_honesty_id(),
            health="unavailable",
            available=False,
            incident_count=None,
            reason="grafana_probe_missing",
            observed_at=now,
            evidence_class="unavailable",
        )

    unavailable_status = {
        "down",
        "unavailable",
        "unreachable",
        "stale",
        "degraded",
        "unknown",
        "integration_unavailable",
        "auth_failed",
    }
    status = str(probe.get("status") or "").strip().lower()
    health_in = str(probe.get("health") or "").strip().lower()
    # Never OR probe_ok over explicit down/stale/degraded.
    if probe.get("available") is True:
        available = True
    elif probe.get("available") is False:
        available = False
    else:
        available = probe.get("ok") is True
    if status in unavailable_status or health_in in unavailable_status:
        available = False
    if probe.get("stale") is True:
        available = False
    if probe.get("auth_ok") is False:
        available = False

    if not available:
        health = "down" if probe.get("reachable") is False or status == "down" else "unavailable"
        return GrafanaIncidentHonesty(
            id=new_grafana_honesty_id(),
            health=health,  # type: ignore[arg-type]
            available=False,
            # Never fabricate healthy zeros when Grafana is down/stale.
            incident_count=None if incident_count == 0 else incident_count,
            reason=str(probe.get("reason") or status or "grafana_unavailable"),
            observed_at=now,
            evidence_class="unavailable",
        )

    count = incident_count
    if count is None and type(probe.get("incident_count")) is int:
        count = int(probe["incident_count"])
    # AUD-RC-11: zero alerts are visibility, not infra healthy.
    return GrafanaIncidentHonesty(
        id=new_grafana_honesty_id(),
        health="degraded",
        available=True,
        incident_count=count if count is not None else 0,
        reason="grafana_reachable",
        observed_at=now,
        evidence_class="observed",
    )
