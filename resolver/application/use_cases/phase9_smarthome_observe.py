"""Phase 9 — smart-home observe use case (ports + test doubles only).

Never actuates. Non-Fibaro families stay scaffold/unavailable. Dependency
correlation returns unknown without AP/network evidence.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from resolver.application.ports.smarthome import (
    NetworkObserveStubPort,
    SmartHomeEventPublishPort,
    SmartHomeObservePort,
)
from resolver.domain.contracts.events import (
    project_smarthome_battery,
    project_smarthome_dependency,
    project_smarthome_health,
)
from resolver.domain.contracts.smarthome import (
    SmartHomeDependencySignal,
    SmartHomeDeviceSnapshot,
    SmartHomeFamilyHonesty,
    family_honesty_matrix,
)
from resolver.domain.smarthome.dependency import correlate_or_unknown
from resolver.intelligent_discovery import smart_home_actuation_blocked


class Phase9SmartHomeObserve:
    """Observe-only smart-home service — actuation_blocked always held."""

    def __init__(
        self,
        devices: SmartHomeObservePort,
        network: NetworkObserveStubPort,
        *,
        publisher: SmartHomeEventPublishPort | None = None,
        integrations: Sequence[Mapping[str, Any]] | None = None,
        twin: Mapping[str, Any] | None = None,
    ) -> None:
        self._devices = devices
        self._network = network
        self._publisher = publisher
        self._integrations = list(integrations or ())
        self._twin = dict(twin or {})

    def family_honesty(self) -> Sequence[SmartHomeFamilyHonesty]:
        return family_honesty_matrix()

    def observe_devices(self, *, now: float | None = None) -> Sequence[SmartHomeDeviceSnapshot]:
        rows = list(self._devices.list_devices(now=now))
        for row in rows:
            if not row.actuation_blocked:
                raise RuntimeError("smarthome_actuation_must_remain_blocked")
            if row.physical_writes or row.automatic_write:
                raise RuntimeError("smarthome_physical_writes_forbidden")
            if not smart_home_actuation_blocked(row.family):
                # Catalog family must remain in the blocked set.
                raise RuntimeError("actuation_block_marker_missing")
            if self._publisher is not None:
                health_event = project_smarthome_health(
                    {
                        "device_id": row.device_id,
                        "family": row.family,
                        "status": row.status,
                        "availability": row.availability,
                        "adapter_status": row.adapter_status,
                        "actuation_blocked": True,
                    },
                    now=now,
                )
                if health_event is not None:
                    self._publisher.publish(health_event)
                if row.battery_percent is not None:
                    battery_event = project_smarthome_battery(
                        {
                            "device_id": row.device_id,
                            "family": row.family,
                            "battery_percent": row.battery_percent,
                            "actuation_blocked": True,
                        },
                        now=now,
                    )
                    if battery_event is not None:
                        self._publisher.publish(battery_event)
        return rows

    def correlate_dependencies(
        self,
        enrollment: Sequence[Mapping[str, Any]],
        *,
        now: float | None = None,
    ) -> Sequence[SmartHomeDependencySignal]:
        wifi = self._network.wifi_snapshot(now=now)
        observations = {
            "wifi": wifi,
            "integrations": self._integrations,
            "twin": self._twin,
        }
        signals = correlate_or_unknown(enrollment, observations, now=now)
        if self._publisher is not None:
            for signal in signals:
                event = project_smarthome_dependency(
                    {
                        "signal_id": signal.id,
                        "site": signal.site,
                        "device_id": signal.device_id,
                        "depends_on": signal.depends_on,
                        "cause_kind": signal.cause_kind,
                        "evidence_ids": list(signal.evidence_ids),
                        "automatic_device_restart": False,
                    },
                    now=now,
                )
                if event is not None:
                    self._publisher.publish(event)
        return signals

    def snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        devices = self.observe_devices(now=now)
        honesty = self.family_honesty()
        return {
            "ok": True,
            "devices": [
                {
                    "id": d.id,
                    "family": d.family,
                    "device_id": d.device_id,
                    "status": d.status,
                    "availability": d.availability,
                    "adapter_status": d.adapter_status,
                    "battery_percent": d.battery_percent,
                    "live_adapter": d.live_adapter,
                    "actuation_blocked": d.actuation_blocked,
                }
                for d in devices
            ],
            "families": [
                {
                    "family": h.family,
                    "adapter_status": h.adapter_status,
                    "availability": h.availability,
                    "live_adapter": h.live_adapter,
                    "writes": h.writes,
                    "actuation_blocked": h.actuation_blocked,
                    "locks_cameras_blocked": h.locks_cameras_blocked,
                }
                for h in honesty
            ],
            "smart_home_actuation_blocked": True,
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
        }
