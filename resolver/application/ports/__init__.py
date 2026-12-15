"""Application ports (dependency inversion boundaries).

Union policy (P2-COMPAT / Phase 3 / Phase 4 / Phase 8):
- Always export recovery (P2) + security_center (P8) ports.
- Memory ports (Phase 4 PR #30) are exported only when ``ports.memory`` is present.
- Twin ports (Phase 3 PR #31) are exported only when ``ports.twin`` is present.
  Until those land on main they remain DEPENDENCY_BLOCKED — no fabricated APIs.
  Optional modules load via importlib so static architecture scanning does not
  require them on isolated draft tips.
"""
from __future__ import annotations

import importlib

from .recovery import (
    EmergencyStopPort,
    ExecutionPort,
    FencePort,
    ReservationPort,
    VerificationPort,
)
from .security_center import (
    AuthRegressionPort,
    HybridPolicyPort,
    PhaseDependencyPort,
    PrivilegeIsolationPort,
    SecurityAuditPort,
)

__all__ = [
    "AuthRegressionPort",
    "EmergencyStopPort",
    "ExecutionPort",
    "FencePort",
    "HybridPolicyPort",
    "PhaseDependencyPort",
    "PrivilegeIsolationPort",
    "ReservationPort",
    "SecurityAuditPort",
    "VerificationPort",
]


def _export_optional(module_name: str, names: tuple[str, ...]) -> None:
    """Add sibling-phase ports when their module exists on the integration tip."""
    global __all__
    try:
        mod = importlib.import_module(f"resolver.application.ports.{module_name}")
    except ImportError:
        return
    g = globals()
    for name in names:
        g[name] = getattr(mod, name)
    __all__ = [*__all__, *names]


# Optional Phase 4 memory ports — present on PR #30 tip, absent on main today.
_export_optional(
    "memory",
    (
        "BehaviorBaselinePort",
        "CorrelationMemoryPort",
        "IncidentMemoryPort",
        "LearningFeedbackPort",
        "MemoryStorePort",
        "RCAKnowledgePort",
        "RecommendationPort",
        "RemediationMemoryPort",
    ),
)

# Optional Phase 3 twin ports — present on PR #31 tip, absent on main today.
_export_optional(
    "twin",
    (
        "TwinAdapterProbePort",
        "TwinDiscoveryPort",
        "TwinEventSourcePort",
        "TwinStateStorePort",
        "TwinTopologyPort",
    ),
)
