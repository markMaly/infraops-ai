"""In-memory smart-home / network observe doubles — no physical device I/O."""
from __future__ import annotations

from typing import Any, Mapping, MutableMapping, Sequence

from resolver.domain.contracts.smarthome import (
    LIVE_OBSERVE_FAMILIES,
    SCAFFOLD_FAMILIES,
    SmartHomeDeviceSnapshot,
    new_device_snapshot_id,
)


class InMemorySmartHomeObserve:
    """Test double implementing SmartHomeObservePort — actuation always blocked."""

    def __init__(self, devices: Sequence[SmartHomeDeviceSnapshot] | None = None) -> None:
        self._devices: dict[str, SmartHomeDeviceSnapshot] = {
            d.device_id: d for d in (devices or ())
        }

    def seed(self, snapshot: SmartHomeDeviceSnapshot) -> None:
        self._devices[snapshot.device_id] = snapshot

    def list_devices(self, *, now: float | None = None) -> Sequence[SmartHomeDeviceSnapshot]:
        return tuple(self._devices.values())

    def get_device(
        self, device_id: str, *, now: float | None = None
    ) -> SmartHomeDeviceSnapshot | None:
        return self._devices.get(device_id)


class InMemoryNetworkObserve:
    """Phase 5 network observe stub — AP/WAN status for dependency correlation."""

    def __init__(self, wifi: Mapping[str, Any] | None = None) -> None:
        self._wifi: MutableMapping[str, Any] = dict(wifi or {})

    def set_ap(self, ap_id: str, status: str, **extra: Any) -> None:
        row = {"status": status, **extra}
        self._wifi[ap_id] = row

    def wifi_snapshot(self, *, now: float | None = None) -> Mapping[str, Any]:
        return dict(self._wifi)


class RecordingEventPublisher:
    """Captures published InfrastructureEvent dicts for hermetic assertions."""

    def __init__(self) -> None:
        self.events: list[Mapping[str, Any]] = []

    def publish(self, event: Mapping[str, Any]) -> None:
        self.events.append(dict(event))


def fibaro_observe_double(
    device_id: str = "fibaro-hc3",
    *,
    status: str = "online",
    battery_percent: float | None = 87.0,
    now: float | None = None,
) -> SmartHomeDeviceSnapshot:
    """Fibaro RO observe double — live_adapter=True, actuation blocked."""
    return SmartHomeDeviceSnapshot(
        id=new_device_snapshot_id(),
        family="fibaro",
        device_id=device_id,
        status=status,
        availability="enrolled",
        adapter_status="observe_adapter",
        battery_percent=battery_percent,
        observed_at=now,
        evidence_class="hermetic",
        live_adapter=True,
        actuation_blocked=True,
    )


def scaffold_family_double(
    family: str,
    device_id: str,
    *,
    now: float | None = None,
) -> SmartHomeDeviceSnapshot:
    """Non-Fibaro scaffold/unavailable double — never invents online/live."""
    fam = family.lower()
    if fam in LIVE_OBSERVE_FAMILIES:
        raise ValueError("use_fibaro_observe_double")
    if fam not in SCAFFOLD_FAMILIES:
        raise ValueError("unknown_scaffold_family")
    return SmartHomeDeviceSnapshot(
        id=new_device_snapshot_id(),
        family=fam,
        device_id=device_id,
        status="unavailable",
        availability="scaffold",
        adapter_status="scaffold",
        battery_percent=None,
        observed_at=now,
        evidence_class="unavailable",
        live_adapter=False,
        actuation_blocked=True,
    )
