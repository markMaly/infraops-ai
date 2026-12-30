"""Application ports for Phase 9 / Workstream H smart-home observe.

Production: real RO adapters (Fibaro/Zyxel). Tests: in_memory doubles only.
"""
from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence

from resolver.domain.contracts.smarthome import (
    SmartHomeDependencySignal,
    SmartHomeDeviceSnapshot,
    SmartHomeFamilyHonesty,
)


class SmartHomeObservePort(Protocol):
    """Read-only device snapshots — never actuates."""

    def list_devices(self, *, now: float | None = None) -> Sequence[SmartHomeDeviceSnapshot]:
        ...

    def get_device(self, device_id: str, *, now: float | None = None) -> SmartHomeDeviceSnapshot | None:
        ...


class NetworkObserveStubPort(Protocol):
    """Phase 5 network observe stub — AP/WAN evidence for dependency correlation."""

    def wifi_snapshot(self, *, now: float | None = None) -> Mapping[str, Any]:
        ...


class SmartHomeEventPublishPort(Protocol):
    """Optional EDA publish for smarthome.* observe events."""

    def publish(self, event: Mapping[str, Any]) -> None:
        ...


class SmartHomeObserveServicePort(Protocol):
    """Aggregate observe + honesty + dependency correlate-or-unknown."""

    def family_honesty(self) -> Sequence[SmartHomeFamilyHonesty]:
        ...

    def observe_devices(self, *, now: float | None = None) -> Sequence[SmartHomeDeviceSnapshot]:
        ...

    def correlate_dependencies(
        self,
        enrollment: Sequence[Mapping[str, Any]],
        *,
        now: float | None = None,
    ) -> Sequence[SmartHomeDependencySignal]:
        ...
