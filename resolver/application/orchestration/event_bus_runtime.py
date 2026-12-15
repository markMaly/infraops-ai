"""Production EDA tick — application layer, flatten-safe, bus via DI only.

No infrastructure imports. Callers (bootstrap/composition) inject ``event_bus`` /
``event_store`` / ``dispatcher``. Physical writes and execution authorization
stay false. Exact freeze untouched.
"""
from __future__ import annotations

from typing import Any, Mapping

from resolver.application.use_cases.infrastructure_events import project_infrastructure_events


def run_event_bus_tick(
    *,
    event_bus: Any | None = None,
    event_store: Any | None = None,
    dispatcher: Any | None = None,
    discovery_observations: list | None = None,
    evidence_packs: dict[str, Any] | list | None = None,
    recovery_outcomes: list | None = None,
    now: float | None = None,
    drain: bool = True,
    publish: bool = True,
) -> dict[str, Any]:
    """One production-path EDA tick: project via bus when attached, then drain.

    When ``event_bus`` is None this still returns a fail-closed observational
    result (``bus=False``) — producers must not invent a bus.
    """
    projection = project_infrastructure_events(
        evidence_packs=evidence_packs,
        recovery_outcomes=recovery_outcomes,
        discovery_observations=discovery_observations,
        now=now,
        event_store=event_store if event_bus is None else None,
        event_bus=event_bus,
        publish=publish,
    )
    drained: dict[str, Any] | None = None
    if drain and event_bus is not None and hasattr(event_bus, "drain_outbox"):
        drained = dict(event_bus.drain_outbox())
    dispatcher_status: dict[str, Any] | None = None
    if dispatcher is not None and hasattr(dispatcher, "bus"):
        dispatcher_status = {
            "attached": True,
            "running": bool(getattr(dispatcher, "_running", False)),
            "worker_id": getattr(getattr(dispatcher, "bus", None), "worker_id", None),
        }
    return {
        "ok": True,
        "production_path": True,
        "sandbox": False,
        "feature": "P2-G",
        "projection": projection,
        "bus": bool(event_bus is not None),
        "drained": drained,
        "dispatcher": dispatcher_status,
        "physical_writes": False,
        "execution_authorization": False,
        "authority": "none",
        "authorize_mutation": False,
    }


def producer_project_with_bus(
    *,
    event_bus: Any | None,
    discovery_observations: list | None = None,
    evidence_packs: dict[str, Any] | list | None = None,
    recovery_outcomes: list | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Producer helper: always route through ``project_infrastructure_events`` + bus DI."""
    return project_infrastructure_events(
        discovery_observations=discovery_observations,
        evidence_packs=evidence_packs,
        recovery_outcomes=recovery_outcomes,
        now=now,
        event_bus=event_bus,
        publish=True,
    )


def diagnostics_to_discovery_observations(
    diagnostics: Mapping[str, Any] | None,
    *,
    observed_at: float | None = None,
) -> list[dict[str, Any]]:
    """Map continuous-worker diagnostics into discovery observation rows."""
    rows: list[dict[str, Any]] = []
    if not isinstance(diagnostics, Mapping):
        return rows
    for adapter_id, payload in diagnostics.items():
        if not isinstance(payload, Mapping):
            continue
        rows.append(
            {
                "adapter_id": adapter_id,
                "device_id": payload.get("device_id") or adapter_id,
                "hostname": payload.get("hostname") or adapter_id,
                "status": payload.get("status") or "Unknown",
                "observed_at": observed_at,
                "monitoring_capability": payload.get("monitoring_capability"),
                "authority": "none",
            }
        )
    return rows
