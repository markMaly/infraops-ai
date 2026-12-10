"""Phase XXIX — production adapters integrated into the continuous recovery worker.

Capability discovery and mutation admission only. PHYSICAL writes remain NO-GO /
blocked until accepted. No invented vendor APIs or PRODUCTION_* registry fills.
"""
from __future__ import annotations

import time
from typing import Any, Callable

from .adapter_priority import (
    ADAPTER_PRIORITY,
    SERVICE_SECONDARY_ORDER,
    adapter_priority_snapshot,
    technitium_redundancy_guard,
    wan_mutation_guard,
)
from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from .production_device_adapters import PHYSICAL_RECOVERY_CONTRACTS, physical_recovery_capabilities
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


# Worker-facing adapter order: topology-preserving secondary preference after P0–P6.
WORKER_ADAPTER_ORDER = (
    "ccr2004",
    "starlink",
    "teltonika",
    "technitium",
    "crs_priority",
    "zyxel",
    "grafana_prometheus",
    "qnap",
    "plex",
    "raspberry_pi",
    "homebridge",
    "cloudflare_tunnel",
    "fibaro",
    "malachov",
    "systemd",
    "docker",
    "mikrotik",
)

_CAPABILITY_STATUSES = frozenset(
    {
        "ok",
        "Unsupported",
        "Not configured",
        "Auth failed",
        "Unreachable",
        "Degraded",
        "Blocked",
    }
)


def _status(value: str) -> str:
    return value if value in _CAPABILITY_STATUSES else "Unsupported"


def discover_adapter_capability(adapter_id: str, config: dict | None = None) -> dict:
    """Distinguish Unsupported / Not configured / Auth failed / … without inventing APIs."""
    cfg = config if isinstance(config, dict) else {}
    if adapter_id not in WORKER_ADAPTER_ORDER and adapter_id not in ADAPTER_PRIORITY:
        return {
            "adapter_id": adapter_id,
            "status": _status("Unsupported"),
            "reason": "adapter_unknown",
            "authority": "none",
            "automatic_write": False,
        }
    if cfg.get("configured") is False:
        return {
            "adapter_id": adapter_id,
            "status": _status("Not configured"),
            "reason": "enrollment_or_config_missing",
            "authority": "none",
            "automatic_write": False,
        }
    if cfg.get("auth_ok") is False:
        return {
            "adapter_id": adapter_id,
            "status": _status("Auth failed"),
            "reason": "credential_or_token_rejected",
            "authority": "none",
            "automatic_write": False,
        }
    if cfg.get("reachable") is False:
        return {
            "adapter_id": adapter_id,
            "status": _status("Unreachable"),
            "reason": "probe_failed",
            "authority": "none",
            "automatic_write": False,
        }
    if cfg.get("blocked") is True or cfg.get("physical_writes_authorized") is True:
        # physical_writes_authorized True is unexpected in software — treat as Blocked.
        return {
            "adapter_id": adapter_id,
            "status": _status("Blocked"),
            "reason": "physical_or_policy_block",
            "authority": "none",
            "automatic_write": False,
        }
    if cfg.get("degraded") is True:
        return {
            "adapter_id": adapter_id,
            "status": _status("Degraded"),
            "reason": "partial_capability",
            "authority": "none",
            "automatic_write": False,
        }
    return {
        "adapter_id": adapter_id,
        "status": _status("ok"),
        "reason": "capability_present",
        "authority": "none",
        "automatic_write": False,
        "monitor_only": cfg.get("monitor_only") is True,
    }


def ccr2004_readonly_diagnostics(evidence: dict | None = None) -> dict:
    """CCR2004 read-only diagnostics + accepted recovery surface (no default reboot)."""
    ev = evidence if isinstance(evidence, dict) else {}
    identity = ev.get("identity") or ev.get("system_identity")
    multi_wan = ev.get("multi_wan") if isinstance(ev.get("multi_wan"), dict) else {}
    # Only access_enable is the accepted MikroTik recovery surface.
    contract = PHYSICAL_RECOVERY_CONTRACTS.get("mikrotik") or {}
    accepted_ops = [contract["operation"]] if contract.get("operation") else []
    reboot = ev.get("request_reboot") is True
    firewall_reset = ev.get("request_firewall_reset") is True
    return {
        "adapter_id": "ccr2004",
        "readonly": True,
        "identity": identity,
        "link_ok": ev.get("link_ok"),
        "routing_ok": ev.get("routing_ok"),
        "multi_wan_preserved": multi_wan.get("preserved") is not False,
        "accepted_recoveries": accepted_ops,
        "default_reboot_forbidden": True,
        "firewall_reset_forbidden": True,
        "reboot_requested": reboot,
        "firewall_reset_requested": firewall_reset,
        "mutation_allowed": False if (reboot or firewall_reset) else None,
        "deny_reason": (
            "ccr_default_reboot_forbidden"
            if reboot
            else "ccr_firewall_reset_forbidden"
            if firewall_reset
            else None
        ),
        "surface": "mikrotik_router_health / full_auto_access_enable",
        "authority": "none",
        "automatic_write": False,
    }


def starlink_wan_monitor(evidence: dict | None = None) -> dict:
    """Starlink primary WAN monitor via MikroTik — never dish APIs / factory reset."""
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "starlink",
        "family": "starlink",
        "path_id": ev.get("path_id") or "starlink",
        "via": "mikrotik_wan_health",
        "status": ev.get("status"),
        "management_ok": ev.get("management_ok"),
        "reachability_ok": ev.get("reachability_ok"),
        "dish_api_forbidden": True,
        "factory_reset_forbidden": True,
        "authority": "none",
        "automatic_write": False,
    }


def teltonika_wan_monitor(evidence: dict | None = None) -> dict:
    """Teltonika 5G backup WAN — discover model/firmware; never last healthy path."""
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "teltonika",
        "family": "teltonika",
        "path_id": ev.get("path_id") or "teltonika",
        "model": ev.get("model"),
        "firmware": ev.get("firmware"),
        "status": ev.get("status"),
        "management_ok": ev.get("management_ok"),
        "reachability_ok": ev.get("reachability_ok"),
        "last_healthy_protected": True,
        "authority": "none",
        "automatic_write": False,
    }


def technitium_peer_diagnostics(evidence: dict | None = None) -> dict:
    """Technitium .36/.23 diagnostics — restart blocked when switch/router is root cause."""
    ev = evidence if isinstance(evidence, dict) else {}
    root = (ev.get("root_cause_layer") or "").lower()
    restart_blocked = root in ("switch", "router", "wan", "p0", "p1")
    return {
        "adapter_id": "technitium",
        "peers": [".36", ".23"],
        "udp_ok": ev.get("udp_ok"),
        "tcp_ok": ev.get("tcp_ok"),
        "peer_healthy": ev.get("peer_healthy"),
        "restart_blocked_for_upstream_root_cause": restart_blocked,
        "zone_wipe_forbidden": True,
        "surface": "full_auto_service_start + independent DNS probes",
        "authority": "none",
        "automatic_write": False,
    }


def crs_priority_diagnostics(evidence: dict | None = None) -> dict:
    """PRIORITY CRS310/328 optical/ethernet predictive diagnostics (observe-only)."""
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "crs_priority",
        "assets": ["CRS310", "CRS328"],
        "optical_ok": ev.get("optical_ok"),
        "ethernet_ok": ev.get("ethernet_ok"),
        "predictive": ev.get("predictive") if isinstance(ev.get("predictive"), dict) else {},
        "surface": "mikrotik_router_health",
        "authority": "none",
        "automatic_write": False,
    }


def zyxel_nwa_diagnostics(evidence: dict | None = None) -> dict:
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "zyxel",
        "asset": "NWA210AX",
        "site_ok": ev.get("site_ok"),
        "surface": "zyxel_wifi collection / advisory",
        "poe_via_mikrotik_only": True,
        "direct_ap_write": False,
        "authority": "none",
        "automatic_write": False,
    }


def grafana_prometheus_diagnostics(evidence: dict | None = None) -> dict:
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "grafana_prometheus",
        "prometheus_up": ev.get("prometheus_up"),
        "grafana_up": ev.get("grafana_up"),
        "collectors": ev.get("collectors") if isinstance(ev.get("collectors"), list) else [],
        "surface": "alloy_up / enrolled monitoring forward recovery",
        "authority": "none",
        "automatic_write": False,
    }


def qnap_diagnostics(evidence: dict | None = None) -> dict:
    ev = evidence if isinstance(evidence, dict) else {}
    destructive = ev.get("request_destructive_storage") is True
    return {
        "adapter_id": "qnap",
        "asset": "TS-673A",
        "session_ok": ev.get("session_ok"),
        "destructive_storage_forbidden": True,
        "deny_reason": "qnap_destructive_storage_forbidden" if destructive else None,
        "surface": "qnap_session / SID + maintenance helper",
        "authority": "none",
        "automatic_write": False,
    }


def plex_diagnostics(evidence: dict | None = None) -> dict:
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "plex",
        "depends_on": "qnap",
        "gpu": ev.get("gpu") or ev.get("nvidia_t1000"),
        "nvidia_t1000_discovered": bool(ev.get("nvidia_t1000") or ev.get("gpu") == "NVIDIA T1000"),
        "db_wipe_forbidden": True,
        "qnap_first": True,
        "deny_reason": "plex_db_wipe_forbidden" if ev.get("request_db_wipe") is True else None,
        "surface": "Plex machine_identifier + QPKG start-only",
        "authority": "none",
        "automatic_write": False,
    }


def raspberry_pi_diagnostics(evidence: dict | None = None) -> dict:
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "raspberry_pi",
        "host_ok": ev.get("host_ok"),
        "surface": "ubuntu_host_adapter / custom HTTP enrollment",
        "authority": "none",
        "automatic_write": False,
    }


def homebridge_diagnostics(evidence: dict | None = None) -> dict:
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "homebridge",
        "service_ok": ev.get("service_ok"),
        "noncritical": True,
        "surface": "homebridge health adapters / restricted helper",
        "authority": "none",
        "automatic_write": False,
    }


def cloudflare_tunnel_diagnostics(evidence: dict | None = None) -> dict:
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "cloudflare_tunnel",
        "tunnel_ok": ev.get("tunnel_ok"),
        "surface": "cloudflare_auto (cloudflared) / tokens verify",
        "authority": "none",
        "automatic_write": False,
    }


def fibaro_diagnostics(evidence: dict | None = None) -> dict:
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "fibaro",
        "controller_ok": ev.get("controller_ok"),
        "noncritical": True,
        "surface": "fibaro_health / fibaro_restart_helper (QA)",
        "authority": "none",
        "automatic_write": False,
    }


def malachov_diagnostics(evidence: dict | None = None) -> dict:
    ev = evidence if isinstance(evidence, dict) else {}
    return {
        "adapter_id": "malachov",
        "observe_only": True,
        "hmac_ok": ev.get("hmac_ok"),
        "writes_disabled": True,
        "surface": "HMAC observation ingest",
        "authority": "none",
        "automatic_write": False,
    }


_DIAGNOSTIC_HANDLERS: dict[str, Callable[[dict | None], dict]] = {
    "ccr2004": ccr2004_readonly_diagnostics,
    "starlink": starlink_wan_monitor,
    "teltonika": teltonika_wan_monitor,
    "technitium": technitium_peer_diagnostics,
    "crs_priority": crs_priority_diagnostics,
    "zyxel": zyxel_nwa_diagnostics,
    "grafana_prometheus": grafana_prometheus_diagnostics,
    "qnap": qnap_diagnostics,
    "plex": plex_diagnostics,
    "raspberry_pi": raspberry_pi_diagnostics,
    "homebridge": homebridge_diagnostics,
    "cloudflare_tunnel": cloudflare_tunnel_diagnostics,
    "fibaro": fibaro_diagnostics,
    "malachov": malachov_diagnostics,
}


def run_adapter_diagnostics(adapter_id: str, evidence: dict | None = None) -> dict:
    handler = _DIAGNOSTIC_HANDLERS.get(adapter_id)
    if handler is None:
        return {
            "adapter_id": adapter_id,
            "status": "Unsupported",
            "authority": "none",
            "automatic_write": False,
        }
    return handler(evidence)


def admit_wan_mutation(
    *,
    paths: list[dict],
    target_path: str,
    contract: dict | None = None,
    redundancy_group: str | None = None,
    now: float | None = None,
) -> dict:
    """Continuous-worker WAN mutation admission (fail-closed)."""
    return wan_mutation_guard(
        paths=paths,
        target_path=target_path,
        contract=contract,
        redundancy_group=redundancy_group,
        now=now,
    )


def admit_technitium_mutation(
    *,
    database: str,
    requested_peer: str,
    action: str,
    dispatch: str,
    fence_token: int,
    independent_peer_probe: Any,
    now: float | None = None,
) -> dict:
    """Continuous-worker Technitium mutation admission with durable lock."""
    return technitium_redundancy_guard(
        database=database,
        requested_peer=requested_peer,
        action=action,
        dispatch=dispatch,
        fence_token=fence_token,
        independent_peer_probe=independent_peer_probe,
        now=now,
    )


def continuous_worker_adapter_tick(
    *,
    cases: list,
    topology_by_device: dict | None = None,
    dependencies: dict | None = None,
    correlations: dict | None = None,
    wan_paths: list[dict] | None = None,
    wan_target: str | None = None,
    wan_contract: dict | None = None,
    technitium: dict | None = None,
    adapter_configs: dict | None = None,
    now: float | None = None,
) -> dict:
    """Mode-1 continuous-worker tick: schedule + adapter capability + guard admission.

    Never authorizes mutation. Returns recommend-only wiring evidence for Mode 1 E2E.
    Schedules via topology priority directly (no circular import with phase24).
    """
    from .adapter_priority import schedule_by_topology_priority

    stamp = time.time() if now is None else float(now)
    ordered = schedule_by_topology_priority(
        cases,
        topology_by_device=topology_by_device,
        correlations=correlations,
        dependencies=dependencies,
    )
    runnable = [
        c
        for c in ordered
        if c.get("unknown_upstream_blocks_mutation") is not True
        and c.get("phase") not in ("resolved",)
    ]
    schedule = {
        "ordered": ordered,
        "next": runnable[0] if runnable else None,
        "blocked_unknown_upstream": [
            c.get("id") for c in ordered if c.get("unknown_upstream_blocks_mutation") is True
        ],
        "authorize_mutation": False,
        "mode1_required": True,
        "production_registries_empty": True,
    }
    configs = adapter_configs if isinstance(adapter_configs, dict) else {}
    capabilities = {
        adapter_id: discover_adapter_capability(adapter_id, configs.get(adapter_id))
        for adapter_id in WORKER_ADAPTER_ORDER
    }
    diagnostics = {
        adapter_id: run_adapter_diagnostics(adapter_id, configs.get(adapter_id))
        for adapter_id in _DIAGNOSTIC_HANDLERS
    }

    wan_admission = None
    if wan_paths is not None and wan_target:
        wan_admission = admit_wan_mutation(
            paths=wan_paths,
            target_path=wan_target,
            contract=wan_contract,
            now=stamp,
        )

    tech_admission = None
    tech = technitium if isinstance(technitium, dict) else None
    if tech is not None:
        tech_admission = admit_technitium_mutation(
            database=tech["database"],
            requested_peer=tech["requested_peer"],
            action=tech.get("action") or "restart",
            dispatch=tech["dispatch"],
            fence_token=tech["fence_token"],
            independent_peer_probe=tech["independent_peer_probe"],
            now=stamp,
        )

    next_case = schedule.get("next")
    next_adapter = None
    if isinstance(next_case, dict):
        next_adapter = next_case.get("adapter") or next_case.get("kind")

    return {
        "schedule": schedule,
        "capabilities": capabilities,
        "diagnostics": diagnostics,
        "wan_admission": wan_admission,
        "technitium_admission": tech_admission,
        "next_adapter": next_adapter,
        "worker_adapter_order": list(WORKER_ADAPTER_ORDER),
        "service_secondary_order": list(SERVICE_SECONDARY_ORDER),
        "physical_capabilities": physical_recovery_capabilities(),
        "authorize_mutation": False,
        "mode1_required": True,
        "production_registries_empty": (
            PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}
        ),
        "authority": "none",
        "automatic_write": False,
        "phase": 29,
        "observed": stamp,
    }


def phase29_adapter_snapshot() -> dict:
    """Observational Phase XXIX snapshot for status / CI evidence."""
    base = adapter_priority_snapshot()
    base["phase"] = 29
    base["worker_adapter_order"] = list(WORKER_ADAPTER_ORDER)
    base["worker_integrated"] = True
    base["wan_guard"] = "wan_mutation_guard"
    base["technitium_guard"] = "technitium_redundancy_guard"
    base["physical_capabilities"] = list(physical_recovery_capabilities().keys())
    return base
