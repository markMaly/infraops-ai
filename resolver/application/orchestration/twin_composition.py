"""Application-layer composition for Digital Twin platform.

Infrastructure adapters are constructed here (allowed: application may depend
on ports; concrete wiring lives in bootstrap which may import infrastructure).
This module accepts already-built port implementations to stay layer-clean.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from resolver.application.use_cases.digital_twin_platform import DigitalTwinPlatform


def compose_digital_twin_platform(
    *,
    discovery=None,
    probes=None,
    events=None,
    topology=None,
    store=None,
    enrolled_dependencies: Mapping[str, Sequence[str]] | None = None,
    critical_devices: Sequence[str] | None = None,
) -> DigitalTwinPlatform:
    return DigitalTwinPlatform(
        discovery=discovery,
        probes=probes,
        events=events,
        topology=topology,
        store=store,
        enrolled_dependencies=enrolled_dependencies,
        critical_devices=critical_devices,
    )
