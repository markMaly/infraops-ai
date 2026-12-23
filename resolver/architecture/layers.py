"""Architecture layer definitions and import-boundary rules."""
from __future__ import annotations

from typing import Iterable

ARCHITECTURE_LAYERS = (
    "domain",
    "application",
    "infrastructure",
    "presentation",
    "bootstrap",
    "configuration",
    "architecture",
    "legacy",
    "tests",
)

# Domain must never import these third-party surfaces.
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
        "sqlite3",
    }
)

# Forbidden internal edges: (source_layer, target_layer)
FORBIDDEN_LAYER_EDGES = frozenset(
    {
        ("domain", "application"),
        ("domain", "infrastructure"),
        ("domain", "presentation"),
        ("domain", "bootstrap"),
        ("application", "infrastructure"),
        ("application", "presentation"),
        ("application", "bootstrap"),
        ("presentation", "infrastructure"),
        ("presentation", "domain"),
        ("infrastructure", "presentation"),
        ("infrastructure", "bootstrap"),
    }
)

# Temporary documented exceptions: exact "source->target" module edges.
TEMPORARY_LAYER_EXCEPTIONS = frozenset(
    {
        # Application still hosts Mode-1 orchestration that talks to transports until further splits.
        "resolver.application.orchestration.runtime_integration->resolver.infrastructure.transports.dns_peer",
        "resolver.application.orchestration.runtime_integration->resolver.infrastructure.transports",
        "resolver.application.acceptance.software_acceptance->resolver.infrastructure.transports.dns_peer",
        "resolver.application.acceptance.software_acceptance->resolver.infrastructure.transports",
    }
)

# Compatibility facades must use explicit re-exports (wildcards forbidden).
TEMPORARY_WILDCARD_EXCEPTIONS = frozenset()

# Legacy hot-path cycles retained until lazy-import cleanup (documented debt).
TEMPORARY_CYCLE_EXCEPTIONS = frozenset(
    {
        frozenset(
            {
                "resolver.adapter_priority",
                "resolver.production_adapter_runtime",
                "resolver.application.orchestration.runtime_integration",
                "resolver.application.workers.continuous_adapters",
                "resolver.technitium_autonomous_recovery",
                "resolver.technitium_recovery",
            }
        ),
    }
)

# Modules treated as domain/application for third-party import checks.
DOMAIN_APPLICATION_MODULES = frozenset(
    {
        "resolver.architecture.remediation_lifecycle",
        "resolver.architecture.device_catalog",
        "resolver.architecture.ai_providers",
        "resolver.architecture.production_freeze",
        "resolver.domain.contracts.recovery",
        "resolver.domain.contracts.capability",
        "resolver.domain.contracts.catalog",
        "resolver.domain.contracts.twin",
        "resolver.domain.contracts.events",
        "resolver.domain.contracts.event_store",
        "resolver.domain.contracts.event_bus",
        "resolver.domain.contracts.premium_ux",
        "resolver.application.use_cases.phase9_smarthome_observe",
        "resolver.application.use_cases.phase9_incident_intelligence",
        "resolver.application.ports.smarthome",
        "resolver.application.ports.incidents",
        "resolver.domain.contracts.smarthome",
        "resolver.domain.contracts.incident_ops",
        "resolver.domain.policies.freeze",
        "resolver.domain.policies.advisory",
        "resolver.domain.policies.enforcement",
        "resolver.domain.twin.registry",
        "resolver.domain.twin.graph",
        "resolver.domain.twin.blast_radius",
        "resolver.domain.twin.rca",
        "resolver.domain.twin.reconciliation",
        "resolver.domain.twin.scenarios",
        "resolver.domain.twin.fidelity",
        "resolver.domain.twin.defect_registry",
        "resolver.application.ports.recovery",
        "resolver.application.ports.incidents",
        "resolver.application.ports.smarthome",
        "resolver.application.use_cases.phase9_incident_intelligence",
        "resolver.application.use_cases.phase9_smarthome_observe",
        "resolver.bootstrap.phase9_wiring",
        "resolver.application.ports.twin",
        "resolver.application.orchestration.composition",
        "resolver.application.orchestration.twin_composition",
        "resolver.application.orchestration.event_bus_runtime",
        "resolver.application.orchestration.evidence",
        "resolver.application.use_cases.digital_twin_platform",
        "resolver.incident_correlation",
        "resolver.root_cause",
        "resolver.operating_modes",
    }
)


def assert_import_boundaries(imported_names: Iterable[str], *, module: str) -> list[str]:
    """Return violations when a domain/application module imports forbidden infra."""
    if module not in DOMAIN_APPLICATION_MODULES and not module.startswith("resolver.domain."):
        return []
    violations = []
    for name in imported_names:
        top = (name or "").split(".", 1)[0]
        if top in FORBIDDEN_DOMAIN_IMPORTS:
            violations.append(f"{module}:forbidden_import:{name}")
    return violations


def layer_edge_allowed(source: str, target: str) -> bool:
    key = f"{source}->{target}"
    if key in TEMPORARY_LAYER_EXCEPTIONS:
        return True
    src = source.split(".")[1] if source.startswith("resolver.") else "legacy"
    # use classify via prefix
    from .dependency_graph import classify_layer

    s_layer = classify_layer(source)
    t_layer = classify_layer(target)
    if s_layer == "legacy" or t_layer == "legacy":
        return True
    if s_layer == "architecture" or t_layer == "architecture":
        # architecture may observe legacy modules; must not import presentation
        if s_layer == "architecture" and t_layer in {"presentation"}:
            return False
        return True
    if s_layer == "bootstrap":
        return True
    return (s_layer, t_layer) not in FORBIDDEN_LAYER_EDGES
