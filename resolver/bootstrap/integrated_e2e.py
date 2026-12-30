"""Composition root for Integrated E2E scenarios 1–14 (FIX-132).

Wires sole ADR-005 SqliteEventBus + event store + Digital Twin persistence,
hermetic fleet stubs, and presentation dispatch. Application use-cases never
import this module's deps directly — call ``build_integrated_e2e_runtime``
from tests / harness only.
"""
from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any, Mapping

from resolver.application.ports.twin_predictive_memory import TwinPredictiveMemoryPort
from resolver.application.use_cases.digital_twin_platform import DigitalTwinPlatform
from resolver.application.use_cases.event_driven_recovery_sandbox import (
    EventDrivenRecoverySandbox,
)
from resolver.application.use_cases.integrated_e2e_runtime import IntegratedE2ERuntime
from resolver.application.use_cases.network_intelligence import NetworkIntelligenceService
from resolver.application.use_cases.twin_predictive_adapters import (
    wire_twin_predictive_adapter,
)
from resolver.bootstrap.phase2_wiring import event_bus_factory, event_store_factory
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.twin import ADAPTER_FLEET
from resolver.infrastructure.twin.persistence import SqliteTwinStateStore
from resolver.presentation.api.digital_twin import digital_twin_http_dispatch


DEFAULT_ENROLLED_DEPS: dict[str, list[str]] = {
    "technitium_dns": ["mikrotik_crs328"],
    "zyxel_nwa210ax": ["mikrotik_crs328"],
    "mikrotik_crs328": ["mikrotik_ccr2004"],
    "plex": ["qnap_ts673a"],
    "qnap_ts673a": ["mikrotik_crs328"],
    "fibaro_hc3": ["mikrotik_crs328"],
}


class FleetDiscoveryStub:
    """Hermetic discovery double for Integrated E2E — bootstrap harness only."""

    def discover(self, *, now: float | None = None) -> list[Mapping[str, Any]]:
        stamp = now or time.time()
        rows: list[Mapping[str, Any]] = []
        for adapter_id in ADAPTER_FLEET:
            rows.append(
                {
                    "id": adapter_id,
                    "adapter_id": adapter_id,
                    "hostname": adapter_id.replace("_", "-"),
                    "device_class": "network",
                    "status": "observed",
                    "confidence_class": "observed",
                    "observed": stamp,
                }
            )
        return rows


class FleetProbesStub:
    """Hermetic probe double for Integrated E2E — bootstrap harness only."""

    def probe_all(self, *, now: float | None = None) -> list[Mapping[str, Any]]:
        stamp = now or time.time()
        return [
            {
                "adapter_id": adapter_id,
                "status": "ok",
                "collector": "integrated_e2e",
                "config_fingerprint": f"fp-{adapter_id}",
                "observed": stamp,
                "authority": "none",
                "automatic_write": False,
            }
            for adapter_id in ADAPTER_FLEET
        ]

    def probe(self, adapter_id: str, *, now: float | None = None) -> Mapping[str, Any]:
        return self.probe_all(now=now)[0]


class LabTopologyStub:
    """Hermetic topology double for Integrated E2E — bootstrap harness only."""

    def snapshot(self, *, now: float | None = None) -> Mapping[str, Any]:
        stamp = now or time.time()
        return {
            "nodes": [
                "mikrotik-ccr2004",
                "mikrotik-crs328",
                "zyxel-ap",
                "technitium-dns",
                "qnap-ts673a",
                "plex",
            ],
            "edges": [
                {
                    "kind": "neighbor",
                    "source": "mikrotik-ccr2004",
                    "target": "mikrotik-crs328",
                    "confidence": "reciprocal",
                    "protocols": ["lldp"],
                    "last_seen": stamp,
                },
                {
                    "kind": "neighbor",
                    "source": "mikrotik-crs328",
                    "target": "zyxel-ap",
                    "confidence": "reciprocal",
                    "protocols": ["lldp"],
                    "last_seen": stamp,
                },
            ],
        }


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


def build_integrated_e2e_runtime(
    *, root: Path | None = None,
    runtime_type: type[IntegratedE2ERuntime] = IntegratedE2ERuntime,
    memory_store: TwinPredictiveMemoryPort | None = None,
    capacity_target: tuple[str, str] | None = None,
) -> IntegratedE2ERuntime:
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
    # Tests must opt into a store and an explicit asset/metric pair.
    predictive = wire_twin_predictive_adapter(twin=twin, store=memory_store)
    network = NetworkIntelligenceService()
    sandbox = EventDrivenRecoverySandbox(event_store=store, event_bus=bus)

    def _close() -> None:
        if owns_tmp and tmp is not None:
            tmp.cleanup()

    return runtime_type(
        event_bus=bus,
        event_store=store,
        twin=twin,
        predictive=predictive,
        capacity_target=capacity_target,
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
