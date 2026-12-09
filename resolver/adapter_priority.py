"""Phase XXI adapter priority — existing supported APIs only; physical stays blocked.

Order: systemd → Docker → Technitium → Grafana/Prom → Cloudflare tunnel → MikroTik.
No invented endpoints. Recovery vs unsupported physical is explicit per row.
"""
from __future__ import annotations

from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


# Priority order for software recovery candidates that already have supported RPCs/APIs.
ADAPTER_PRIORITY = (
    "systemd",
    "docker",
    "technitium",
    "grafana_prometheus",
    "cloudflare_tunnel",
    "mikrotik",
)


def supported_adapter_inventory() -> list[dict]:
    """Return prioritized adapters with existing recovery surfaces only."""
    rows = [
        {
            "id": "systemd",
            "priority": 1,
            "monitor_api": "systemctl show / local reader",
            "recovery_rpc": "full_auto_service_start",
            "recovery_path": "production_service_write",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "docker",
            "priority": 2,
            "monitor_api": "docker inspect / observe_docker_container",
            "recovery_rpc": "full_auto_docker_start",
            "recovery_path": "production_docker_write",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "technitium",
            "priority": 3,
            "monitor_api": "/api/user/session/get + DNS probes",
            "recovery_rpc": "full_auto_service_start",
            "recovery_path": "service_recovery (technitium kind)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "grafana_prometheus",
            "priority": 4,
            "monitor_api": "local Prometheus/Grafana probes + alloy_up",
            "recovery_rpc": "full_auto_docker_start / full_auto_service_start",
            "recovery_path": "monitoring forward recovery (enrolled)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "cloudflare_tunnel",
            "priority": 5,
            "monitor_api": "api.cloudflare.com /client/v4/user/tokens/verify",
            "recovery_rpc": "full_auto_docker_start",
            "recovery_path": "cloudflare_auto (cloudflared)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "mikrotik",
            "priority": 6,
            "monitor_api": "/rest/system/identity",
            "recovery_rpc": "full_auto_access_enable",
            "recovery_path": "routeros_access_repair stubs",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
    ]
    return rows


def adapter_priority_snapshot() -> dict:
    """Observational snapshot: priority list + production registries remain empty."""
    return {
        "priority": list(ADAPTER_PRIORITY),
        "adapters": supported_adapter_inventory(),
        "production_rollback_adapters_empty": PRODUCTION_ROLLBACK_ADAPTERS == {},
        "production_multi_step_plans_empty": PRODUCTION_MULTI_STEP_PLANS == {},
        "physical_writes_authorized": False,
        "authority": "none",
    }
