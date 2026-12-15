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

    available = bool(probe.get("available") or probe.get("ok") or probe.get("probe_ok"))
    auth_ok = probe.get("auth_ok")
    if probe.get("status") in ("down", "unavailable") or probe.get("health") in (
        "down",
        "unavailable",
    ):
        available = False
    if auth_ok is False:
        available = False

    if not available:
        health = "down" if probe.get("reachable") is False or probe.get("status") == "down" else "unavailable"
        return GrafanaIncidentHonesty(
            id=new_grafana_honesty_id(),
            health=health,  # type: ignore[arg-type]
            available=False,
            # Never fabricate healthy zeros when Grafana is down.
            incident_count=None if incident_count == 0 else incident_count,
            reason=str(probe.get("reason") or "grafana_unavailable"),
            observed_at=now,
            evidence_class="unavailable",
        )

    count = incident_count
    if count is None and type(probe.get("incident_count")) is int:
        count = int(probe["incident_count"])
    return GrafanaIncidentHonesty(
        id=new_grafana_honesty_id(),
        health="healthy" if (count or 0) == 0 else "degraded",
        available=True,
        incident_count=count if count is not None else 0,
        reason="grafana_reachable",
        observed_at=now,
        evidence_class="observed",
    )
