"""P2-D composition root — DI wiring without moving the runtime monolith wholesale.

Preferred entry for new call sites. Legacy ``resolver.runtime`` symbols remain
for backward compatibility; this root assembles domain ports. Infrastructure
adapters are injected by bootstrap (application must not import infrastructure).
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from resolver.domain.policies.enforcement import (
    EnforcementDecision,
    EnforcementRequest,
    evaluate_and_enforce,
)


@dataclass
class RuntimePorts:
    """Injectable ports for orchestration without global state."""

    enforce: Callable[[EnforcementRequest | dict[str, Any]], EnforcementDecision]
    event_store_factory: Callable[[str | Path], Any] | None = None
    event_bus_factory: Callable[[str | Path], Any] | None = None
    disaster_recovery_store_factory: Callable[[str | Path], Any] | None = None
    allow_physical_writes: bool = False
    provider_config: Callable[..., Any] | None = None
    provider_transport: Callable[..., Any] | None = None
    provider_transport_config: Callable[..., Any] | None = None
    provider_transport_error: type[Exception] | None = None


def build_runtime_ports(
    *,
    allow_physical_writes: bool = False,
    event_store_factory: Callable[[str | Path], Any] | None = None,
    event_bus_factory: Callable[[str | Path], Any] | None = None,
    disaster_recovery_store_factory: Callable[[str | Path], Any] | None = None,
    provider_config: Callable[..., Any] | None = None,
    provider_transport: Callable[..., Any] | None = None,
    provider_transport_config: Callable[..., Any] | None = None,
    provider_transport_error: type[Exception] | None = None,
) -> RuntimePorts:
    """Composition root. Physical writes stay denied unless explicitly staged."""
    if allow_physical_writes:
        # Never auto-enable in composition — fail closed for Phase 2.
        raise RuntimeError("physical_writes_forbidden_in_composition_root")
    return RuntimePorts(
        enforce=evaluate_and_enforce,
        event_store_factory=event_store_factory,
        event_bus_factory=event_bus_factory,
        disaster_recovery_store_factory=disaster_recovery_store_factory,
        allow_physical_writes=False,
        provider_config=provider_config,
        provider_transport=provider_transport,
        provider_transport_config=provider_transport_config,
        provider_transport_error=provider_transport_error,
    )


# Seam map — preferred modules for future extracts (runtime.py remains source).
# ARCH-001: New dependencies MUST go through RUNTIME_SEAMS / RuntimePorts —
# do not add fresh globals()/importlib dual-fallback sites in resolver.runtime.
RUNTIME_SEAMS: dict[str, tuple[str, ...]] = {
    "orchestration": ("resolver_tick", "resolver_service_tick", "resolver_move"),
    "eda": (
        "project_infrastructure_events",
        "run_event_bus_tick",
        "producer_project_with_bus",
    ),
    "discovery": (
        "resolver_network_context",
        "resolver_docker_target",
        "resolver_cloudflare_context",
        "resolver_fibaro_context",
        "resolver_nas_context",
        "resolver_wan_context",
    ),
    "incident": ("incidents_list", "incident_worker", "resolver_ingest", "resolver_case"),
    "policy": ("resolver_settings", "resolver_preventive_guard", "os_service_full_auto_enabled"),
    "events": (
        "resolver_multi_event_sequence",
        "resolver_record_multi_audit",
        "resolver_log",
    ),
    "recovery": (
        "resolver_forward_tick",
        "resolver_multi_dispatch_tick",
        "resolver_service_verified",
        "forward_recovery_snapshot",
    ),
    "evidence": (
        "resolver_correlations",
        "resolver_drift_context",
        "resolver_impact_context",
        "resolver_management_path_verified",
    ),
    "persistence": (
        "resolver_init",
        "resolver_settings",
        "ResolverConnection",
        "ResolverDatabase",
    ),
    "integrations": (
        "resolver_jira_client",
        "resolver_jira_publish",
        "resolver_jira_worker",
        "resolver_ai",
    ),
}


def seam_symbols(name: str) -> tuple[str, ...]:
    if name not in RUNTIME_SEAMS:
        raise ValueError(f"unknown_seam:{name}")
    return RUNTIME_SEAMS[name]


def load_seam(name: str) -> dict[str, Any]:
    """Lazy-load symbols from resolver.runtime for a named seam (compat bridge)."""
    import resolver.runtime as runtime

    out: dict[str, Any] = {}
    for symbol in seam_symbols(name):
        if hasattr(runtime, symbol):
            out[symbol] = getattr(runtime, symbol)
    return out
