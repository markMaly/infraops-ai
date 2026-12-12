"""Canonical module map after Clean Architecture migration.

Phase-named production modules were moved into domain/application/infrastructure
packages. Short aliases under ``resolver.*`` remain for convenience.
"""
from __future__ import annotations

CANONICAL_MODULE_MAP: dict[str, str] = {
    "resolver.infrastructure.transports.dns_peer": "resolver.dns_transport",
    "resolver.application.acceptance.software_acceptance": "resolver.runtime_acceptance",
    "resolver.application.orchestration.runtime_integration": "resolver.runtime_integration",
    "resolver.application.workers.continuous_adapters": "resolver.worker_adapters",
    "resolver.technitium_autonomous_recovery": "resolver.technitium_recovery",
}

# Forbidden production module basenames (historical phase/wave naming).
FORBIDDEN_PRODUCTION_BASENAMES = frozenset(
    {
        "phase23_acceptance",
        "phase23_dns_transport",
        "phase24_runtime_integration",
        "phase29_worker_adapters",
    }
)


def canonical_import_path(module: str) -> str:
    return CANONICAL_MODULE_MAP.get(module, module)


def legacy_phase_modules() -> list[str]:
    """Historical names — must not exist as production modules anymore."""
    return sorted(FORBIDDEN_PRODUCTION_BASENAMES)
