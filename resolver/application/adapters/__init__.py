"""Application-layer adapters (compose ports without infrastructure imports where possible)."""
from resolver.application.adapters.self_healing import (
    AttestedHealVerificationPort,
    BlockedHealDeviceAdapter,
    CascadeProtectionHealAdapter,
    HealDeviceAdapterRouter,
    StaticHealAdapterRegistry,
    UnavailableHealIndependentProbePort,
    UnavailableHealOutcomeMemoryPort,
    UnavailableTwinScenarioPort,
)

__all__ = [
    "AttestedHealVerificationPort",
    "BlockedHealDeviceAdapter",
    "CascadeProtectionHealAdapter",
    "HealDeviceAdapterRouter",
    "StaticHealAdapterRegistry",
    "UnavailableHealIndependentProbePort",
    "UnavailableHealOutcomeMemoryPort",
    "UnavailableTwinScenarioPort",
]
