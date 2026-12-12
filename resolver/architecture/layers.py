"""Architecture layer definitions and import-boundary rules."""
from __future__ import annotations

from typing import Iterable

# Logical layers (responsibility-oriented, not package-physical yet).
ARCHITECTURE_LAYERS = (
    "domain",
    "application",
    "infrastructure",
    "api_presentation",
    "device_adapters",
    "persistence",
    "configuration",
    "observability",
    "tests",
)

# Domain / application modules must not import these infrastructure surfaces.
FORBIDDEN_DOMAIN_IMPORTS = frozenset(
    {
        "flask",
        "fastapi",
        "django",
        "requests",
        "httpx",
        "boto3",
        "paramiko",
        "docker",
        "prometheus_client",
    }
)

# Modules treated as domain/application for boundary checks (conservative set).
DOMAIN_APPLICATION_MODULES = frozenset(
    {
        "resolver.architecture.remediation_lifecycle",
        "resolver.architecture.device_catalog",
        "resolver.architecture.ai_providers",
        "resolver.architecture.production_freeze",
        "resolver.domain.contracts.recovery",
        "resolver.domain.policies.freeze",
        "resolver.application.ports.recovery",
        "resolver.incident_correlation",
        "resolver.root_cause",
        "resolver.operating_modes",
    }
)


def assert_import_boundaries(imported_names: Iterable[str], *, module: str) -> list[str]:
    """Return violations when a domain/application module imports forbidden infra."""
    if module not in DOMAIN_APPLICATION_MODULES and not module.startswith(
        "resolver.architecture."
    ):
        return []
    violations = []
    for name in imported_names:
        top = (name or "").split(".", 1)[0]
        if top in FORBIDDEN_DOMAIN_IMPORTS:
            violations.append(f"{module}:forbidden_import:{name}")
    return violations
