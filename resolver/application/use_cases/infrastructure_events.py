"""Read-only InfrastructureEvent projections for JI / UX-19 consumers.

Does not persist, does not open a bus, does not upgrade authority.
"""
from __future__ import annotations

from typing import Any


def _call(module: str, name: str, *args, **kwargs):
    fn = globals().get(name)
    if not callable(fn):
        try:
            import importlib

            fn = getattr(importlib.import_module(module), name)
        except Exception:
            return None
    try:
        return fn(*args, **kwargs)
    except Exception:
        return None


def project_infrastructure_events(
    *,
    evidence_packs: dict[str, Any] | list | None = None,
    recovery_outcomes: list | None = None,
    discovery_observations: list | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Compose typed events from existing pack/outcome/discovery rows."""
    events: list[dict[str, Any]] = []

    packs: list = []
    if isinstance(evidence_packs, dict):
        packs = list(evidence_packs.get("packs") or [])
    elif isinstance(evidence_packs, list):
        packs = evidence_packs
    for pack in packs:
        event = _call(
            "resolver.domain.contracts.events",
            "project_grafana_pack",
            pack,
            now=now,
        )
        if isinstance(event, dict):
            events.append(event)

    for outcome in recovery_outcomes or []:
        event = _call(
            "resolver.domain.contracts.events",
            "project_recovery_outcome",
            outcome,
            now=now,
        )
        if isinstance(event, dict):
            events.append(event)

    for row in discovery_observations or []:
        event = _call(
            "resolver.domain.contracts.events",
            "project_discovery_observation",
            row,
            now=now,
        )
        if isinstance(event, dict):
            events.append(event)

    return {
        "ok": True,
        "feature": "P2-C",
        "events": events,
        "count": len(events),
        "authority": "none",
        "execution_authorization": False,
        "invented_data": False,
        "physical_writes": False,
        "bus": False,
        "parallel_db": False,
    }
