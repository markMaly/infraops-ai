"""Canonical module names for phase-/wave-named production surfaces.

Historical phase modules remain importable for backward compatibility.
New code should import the canonical names below.
"""
from __future__ import annotations

# legacy phase module → canonical domain module
CANONICAL_MODULE_MAP: dict[str, str] = {
    "resolver.phase23_dns_transport": "resolver.dns_transport",
    "resolver.phase23_acceptance": "resolver.runtime_acceptance",
    "resolver.phase24_runtime_integration": "resolver.runtime_integration",
    "resolver.phase29_worker_adapters": "resolver.worker_adapters",
    "resolver.technitium_autonomous_recovery": "resolver.technitium_recovery",
}


def canonical_import_path(module: str) -> str:
    return CANONICAL_MODULE_MAP.get(module, module)


def legacy_phase_modules() -> list[str]:
    return sorted(CANONICAL_MODULE_MAP.keys())
