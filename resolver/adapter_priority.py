"""Phase XXIII adapter priority — existing supported APIs only; physical stays blocked.

Order: systemd → Docker → Technitium → Grafana/Prom → Cloudflare tunnel → MikroTik,
then remaining monitored assets (QNAP, Plex, Zyxel, Starlink, Teltonika, Homebridge,
RPi, Fibaro, Malachov) using existing probe/helper surfaces only. No invented endpoints.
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
    "qnap",
    "plex",
    "zyxel",
    "starlink",
    "teltonika",
    "homebridge",
    "raspberry_pi",
    "fibaro",
    "malachov",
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
        {
            "id": "qnap",
            "priority": 7,
            "monitor_api": "qnap_session / SID contract",
            "recovery_rpc": "maintenance helper candidate",
            "recovery_path": "qnap helpers (no destructive storage ops)",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "plex",
            "priority": 8,
            "monitor_api": "Plex machine_identifier gate",
            "recovery_rpc": "QPKG start-only helper",
            "recovery_path": "plex helper candidate",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "zyxel",
            "priority": 9,
            "monitor_api": "zyxel_wifi collection / advisory",
            "recovery_rpc": "PoE via MikroTik topology only",
            "recovery_path": "topology-only (no direct AP write)",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "starlink",
            "priority": 10,
            "monitor_api": "wan_health / starlink probes",
            "recovery_rpc": "wan_controller_helper candidate",
            "recovery_path": "observe + helper (no dish mutate)",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "teltonika",
            "priority": 11,
            "monitor_api": "multi-WAN / teltonika probes",
            "recovery_rpc": "wan_controller_helper candidate",
            "recovery_path": "observe + helper",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "homebridge",
            "priority": 12,
            "monitor_api": "homebridge health adapters",
            "recovery_rpc": "restricted noncritical helper",
            "recovery_path": "safety-blocked actions default",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "raspberry_pi",
            "priority": 13,
            "monitor_api": "ubuntu_host_adapter / custom HTTP",
            "recovery_rpc": "host self-heal (lab disabled by default)",
            "recovery_path": "per-API enrollment",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "fibaro",
            "priority": 14,
            "monitor_api": "fibaro_health",
            "recovery_rpc": "fibaro_restart_helper (QA)",
            "recovery_path": "noncritical helper",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "malachov",
            "priority": 15,
            "monitor_api": "HMAC observation ingest",
            "recovery_rpc": "none (writes disabled)",
            "recovery_path": "observe-only anti-replay",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
    ]
    return rows


def adapter_priority_snapshot() -> dict:
    """Observational snapshot: priority list + production registries remain empty."""
    adapters = supported_adapter_inventory()
    return {
        "priority": list(ADAPTER_PRIORITY),
        "adapters": adapters,
        "adapter_count": len(adapters),
        "production_rollback_adapters_empty": PRODUCTION_ROLLBACK_ADAPTERS == {},
        "production_multi_step_plans_empty": PRODUCTION_MULTI_STEP_PLANS == {},
        "physical_writes_authorized": False,
        "authority": "none",
        "phase": 23,
    }
