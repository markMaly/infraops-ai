"""Explicit dependency wiring (no automatic production mutation enrollment)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Mapping

from resolver.architecture.config_startup import StartupConfigReport, validate_startup_configuration
from resolver.architecture.device_catalog import catalog_snapshot
from resolver.architecture.production_freeze import (
    ProductionFreezeSnapshot,
    assert_freeze_intact,
    mutations_admitted,
)
from resolver.architecture.remediation_lifecycle import lifecycle_snapshot
from resolver.bootstrap.network_wiring import network_wiring_status, wire_network_intelligence
from resolver.bootstrap.phase2_wiring import (
    bootstrap_production_event_bus,
    production_runtime_event_bus_tick,
    wire_phase2_runtime_ports,
)
from resolver.domain.policies import default_freeze_policy
from resolver.infrastructure.persistence.recovery_gateway import SqliteReservationGateway
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


@dataclass(frozen=True)
class ApplicationContainer:
    """Typed composition root for hermetic application services."""

    config: StartupConfigReport
    freeze: ProductionFreezeSnapshot
    lifecycle: dict[str, Any]
    devices: dict[str, Any]
    reservation_gateway: SqliteReservationGateway
    authorize_mutation: bool
    production_registries_empty: bool
    runtime_ports: Any = None
    event_bus_stack: dict[str, Any] | None = None
    advisory: Any = None
    network: Any = None
    network_wiring: dict[str, Any] | None = None
    phase9_smarthome: Any = None
    phase9_incidents: Any = None

    def phase9_smarthome_snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        """Runtime read path for Workstream H observe. Never actuates."""
        svc = self.phase9_smarthome
        if svc is None:
            return {
                "ok": False,
                "reason": "phase9_smarthome_unwired",
                "physical_writes": False,
                "authority": "none",
                "smart_home_actuation_blocked": True,
            }
        snap = dict(svc.snapshot(now=now))
        snap["physical_writes"] = False
        snap["authority"] = "none"
        snap["smart_home_actuation_blocked"] = True
        return snap

    def phase9_incident_snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        """Runtime read path for Phase 9 incident intelligence. No Jira writes."""
        svc = self.phase9_incidents
        if svc is None:
            return {
                "ok": False,
                "reason": "phase9_incidents_unwired",
                "physical_writes": False,
                "authority": "none",
                "parallel_correlator": False,
            }
        snap = dict(svc.snapshot(now=now))
        snap["physical_writes"] = False
        snap["authority"] = "none"
        if isinstance(snap.get("jira"), dict):
            snap["jira"] = {**snap["jira"], "lifecycle_writes": False}
        return snap

    @property
    def ok(self) -> bool:
        return (
            self.config.ok
            and self.freeze.freeze_intact
            and self.production_registries_empty
            and not self.authorize_mutation
        )

    @property
    def event_bus(self) -> Any | None:
        stack = self.event_bus_stack if isinstance(self.event_bus_stack, dict) else None
        if not stack or not stack.get("wired"):
            return None
        return stack.get("event_bus")

    def event_bus_tick(self, **kwargs: Any) -> dict[str, Any]:
        """Production-path EDA tick via bootstrap ``wire_event_bus_stack`` (not sandbox)."""
        return production_runtime_event_bus_tick(self.event_bus_stack, **kwargs)


def bootstrap_application(*, environ: Mapping[str, str] | None = None) -> ApplicationContainer:
    """Validate config + freeze before constructing services; fail closed on errors."""
    config = validate_startup_configuration(dict(environ) if environ is not None else None)
    if not config.ok:
        raise RuntimeError("invalid_startup_configuration:" + ",".join(config.errors))
    freeze = assert_freeze_intact(environ=environ)
    policy = default_freeze_policy()
    if not policy.intact():
        raise RuntimeError("domain_freeze_policy_compromised")
    if not mutations_admitted(environ=environ):
        # Expected under freeze — services may still be constructed read-only.
        pass
    registries_empty = PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}
    if not registries_empty:
        raise RuntimeError("production_registries_must_stay_empty")
    runtime_ports = wire_phase2_runtime_ports()
    event_bus_stack = bootstrap_production_event_bus(environ=environ)
    env = dict(environ) if environ is not None else None
    phase9_smarthome, phase9_incidents = _wire_phase9_runtime(env)
    # Network dependencies remain unavailable until explicitly injected.
    event_store = None
    if isinstance(event_bus_stack, dict):
        event_store = event_bus_stack.get("event_store")
    advisory = None
    network_inputs = {}
    settings = os.environ if env is None else env
    if settings.get("INFRAOPS_JARVIS_READ_ONLY") == "1":
        from resolver.bootstrap.jarvis_advisory import build_advisory

        advisory = build_advisory(settings, event_bus_stack)
        network_inputs = dict(twin_graph=advisory.graph, memory_store=advisory.memory)
    network = wire_network_intelligence(
        event_store=event_store, twin_registry=advisory.twin.registry if advisory else None,
        **network_inputs,
    )
    return ApplicationContainer(
        config=config,
        freeze=freeze,
        lifecycle=lifecycle_snapshot(),
        devices=catalog_snapshot(),
        reservation_gateway=SqliteReservationGateway(),
        authorize_mutation=False,
        production_registries_empty=registries_empty,
        runtime_ports=runtime_ports,
        event_bus_stack=event_bus_stack,
        network=network,
        advisory=advisory,
        network_wiring=network_wiring_status(**network_inputs),
        phase9_smarthome=phase9_smarthome,
        phase9_incidents=phase9_incidents,
    )


def _phase9_database(environ: Mapping[str, str] | None) -> str | None:
    src = environ if environ is not None else None
    if src is None:
        import os

        src = os.environ
    for key in ("INFRAOPS_AGENT_DATABASE", "INFRAOPS_AGENT_STOP_DATABASE"):
        raw = str(src.get(key) or "").strip()
        if raw:
            return raw
    return None


def _wire_phase9_runtime(environ: Mapping[str, str] | None):
    """Compose Workstream H RO services into the application container."""
    from resolver.bootstrap.smart_home_incident_wiring import (
        build_phase9_incident_intelligence,
        build_phase9_smarthome_observe,
    )

    database = _phase9_database(environ)
    inbox = None
    if environ is not None:
        inbox = str(environ.get("INFRAOPS_INCIDENTS_INBOX") or "").strip() or None
    else:
        import os

        inbox = str(os.environ.get("INFRAOPS_INCIDENTS_INBOX") or "").strip() or None
    home = build_phase9_smarthome_observe(database=database)
    incidents = build_phase9_incident_intelligence(database=database, inbox=inbox)
    return home, incidents
