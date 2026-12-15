"""Read-only InfrastructureEvent projections for JI / UX-19 consumers.

Optional DI for durable store + event bus (P2-G). Authority stays none;
execution_authorization stays false. Physical writes never authorized here.
"""
from __future__ import annotations

from typing import Any, Mapping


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
    event_store: Any | None = None,
    event_bus: Any | None = None,
    publish: bool = True,
) -> dict[str, Any]:
    """Compose typed events from existing pack/outcome/discovery rows.

    When ``event_bus`` is attached, projected events are published through the bus
    and ``bus=True``. Persistence uses ``event_store`` when provided (or via bus).
    """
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

    published: list[dict[str, Any]] = []
    persisted: list[dict[str, Any]] = []
    bus_attached = event_bus is not None
    if publish and bus_attached:
        for event in events:
            result = event_bus.publish(event)
            if isinstance(result, Mapping):
                published.append(dict(result))
    elif publish and event_store is not None:
        for event in events:
            result = event_store.append(event)
            if isinstance(result, Mapping):
                persisted.append(dict(result))

    return {
        "ok": True,
        "feature": "P2-C" if not bus_attached else "P2-G",
        "events": events,
        "count": len(events),
        "authority": "none",
        "execution_authorization": False,
        "invented_data": False,
        "physical_writes": False,
        "bus": bool(bus_attached),
        "parallel_db": False,
        "published": published,
        "persisted": persisted,
    }
