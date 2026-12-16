"""Composition root for Integrated E2E scenarios 1–14 (FIX-132).

Wires sole ADR-005 SqliteEventBus + event store + Digital Twin persistence and
presentation dispatch. Application use-cases never import this module's deps
directly — call ``build_integrated_e2e_runtime`` from tests / harness only.
"""
from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from resolver.application.use_cases.digital_twin_platform import DigitalTwinPlatform
from resolver.application.use_cases.event_driven_recovery_sandbox import (
    EventDrivenRecoverySandbox,
)
from resolver.application.use_cases.integrated_e2e_runtime import (
    DEFAULT_ENROLLED_DEPS,
    FleetDiscoveryStub,
    FleetProbesStub,
    IntegratedE2ERuntime,
    LabTopologyStub,
)
from resolver.application.use_cases.network_intelligence import NetworkIntelligenceService
from resolver.application.use_cases.twin_predictive_adapters import (
    wire_twin_predictive_adapter,
)
from resolver.bootstrap.phase2_wiring import event_bus_factory, event_store_factory
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.infrastructure.twin.persistence import SqliteTwinStateStore
from resolver.presentation.api.digital_twin import digital_twin_http_dispatch


def _sandbox_policy() -> BusPolicyContext:
    return BusPolicyContext(
        operating_mode="autonomous",
        emergency_stop=False,
        unified_stop_active=False,
        freeze_intact=True,
        evidence_age_seconds=0.0,
        budget_remaining=1.0,
        in_maintenance_window=True,
        device_authorized=True,
        action_authorized=True,
        blast_radius_ok=True,
        enrollment_ok=True,
        fencing_ok=True,
        source="integrated_e2e",
    )


def build_integrated_e2e_runtime(*, root: Path | None = None) -> IntegratedE2ERuntime:
    """Build combined isolated runtime for scenarios 1–14."""
    owns_tmp = root is None
    tmp = tempfile.TemporaryDirectory(prefix="int-e2e-") if owns_tmp else None
    base = Path(root) if root is not None else Path(tmp.name)
    db = base / "integrated.sqlite3"
    store = event_store_factory(db)
    bus = event_bus_factory(db, event_store=store, policy_context=_sandbox_policy())
    twin_store = SqliteTwinStateStore(str(db))
    twin = DigitalTwinPlatform(
        discovery=FleetDiscoveryStub(),
        probes=FleetProbesStub(),
        events=None,
        topology=LabTopologyStub(),
        store=twin_store,
        enrolled_dependencies=DEFAULT_ENROLLED_DEPS,
        critical_devices=["technitium_dns", "mikrotik_ccr2004"],
    )
    # INT-001 paired fold: Twin body + Memory DI helper (memory optional until store wired).
    predictive = wire_twin_predictive_adapter(twin=twin)
    network = NetworkIntelligenceService()
    sandbox = EventDrivenRecoverySandbox(event_store=store, event_bus=bus)

    def _close() -> None:
        if owns_tmp and tmp is not None:
            tmp.cleanup()

    return IntegratedE2ERuntime(
        event_bus=bus,
        event_store=store,
        twin=twin,
        predictive=predictive,
        network=network,
        sandbox=sandbox,
        twin_http_dispatch=digital_twin_http_dispatch,
        close_hook=_close,
        bus_name=type(bus).__name__,
    )


def build_integrated_e2e_runtime_dict(**kwargs: Any) -> dict[str, Any]:
    """Optional diagnostics wrapper — does not authorize physical execution."""
    rt = build_integrated_e2e_runtime(**kwargs)
    return {
        "ok": True,
        "runtime": rt,
        "bus": type(rt.bus).__name__,
        "physical_writes": False,
        "authority": "none",
    }
