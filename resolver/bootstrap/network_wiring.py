"""Phase 5 Network Intelligence composition — DI only; mutations stay disabled.

Isolated #35 cannot import Twin/Memory packages. Callers inject a Phase 3
``TwinDependencyGraph`` (and optional registry) and a Phase 4 ``SqliteMemoryStore``.
When those objects are absent or fail the real contract, surfaces stay honest
unavailable. Application code does not import this module.
"""
from __future__ import annotations

from typing import Any, Sequence

from resolver.application.use_cases.network_intelligence import NetworkIntelligenceService
from resolver.infrastructure.adapters.network_integration import (
    UnavailableNetworkCollector,
    memory_adapter_for,
    twin_adapter_for,
)


def wire_network_intelligence(
    *,
    event_store: Any | None = None,
    twin_graph: Any | None = None,
    twin_registry: Any | None = None,
    memory_store: Any | None = None,
    collector: Any | None = None,
    probe_fingerprints: Sequence[str] | None = None,
    probe_correlation_keys: Sequence[str] | None = None,
) -> NetworkIntelligenceService:
    """Compose Network Intelligence with optional Twin graph + Memory store.

    Unwired Twin/Memory → Unavailable adapters (readiness ``unavailable``).
    Never enables Multi-WAN V10 overwrite, full-config restore, or physical writes.
    """
    twin = twin_adapter_for(twin_graph, registry=twin_registry)
    memory = memory_adapter_for(
        memory_store,
        probe_fingerprints=probe_fingerprints,
        probe_correlation_keys=probe_correlation_keys,
    )
    return NetworkIntelligenceService(
        event_store=event_store,
        twin=twin,
        memory=memory,
        collector=collector if collector is not None else UnavailableNetworkCollector(),
    )


def _package_file_present(*parts: str) -> bool:
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    return (root.joinpath(*parts)).is_file()


def network_wiring_status(
    *,
    twin_graph: Any | None = None,
    memory_store: Any | None = None,
) -> dict[str, Any]:
    """Honest wiring snapshot for audits — never claims live Twin/Memory on this branch."""
    from resolver.infrastructure.adapters.network_integration import (
        memory_store_contract_satisfied,
        twin_graph_contract_satisfied,
    )

    twin_pkg = _package_file_present("resolver", "domain", "twin", "graph.py")
    memory_pkg = _package_file_present(
        "resolver", "infrastructure", "persistence", "memory_store.py"
    )
    twin_ok = twin_graph_contract_satisfied(twin_graph)
    memory_ok = memory_store_contract_satisfied(memory_store)
    return {
        "twin_package_present": twin_pkg,
        "memory_package_present": memory_pkg,
        "twin_wired": twin_ok,
        "memory_wired": memory_ok,
        "twin_status": "wired" if twin_ok else "unavailable",
        "memory_status": "wired" if memory_ok else "unavailable",
        "network_mutations": "disabled",
        "physical_writes": False,
        "authority": "none",
        "production_go": False,
    }
