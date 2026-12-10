"""Phase XXVII topology-aware adapter priorities — existing supported APIs only.

Topology levels P0–P6 drive recovery order. Secondary service order inside a
level uses ADAPTER_PRIORITY (Phase XXI/XXIII inventory). Priority markers alone
never change enrollment. Physical writes stay blocked / NO-GO.
"""
from __future__ import annotations

import re
import time
from typing import Any

from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


# Secondary service order inside a topology level (existing RPC/API inventory).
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

# Kickoff secondary preference among application services when levels tie.
SERVICE_SECONDARY_ORDER = (
    "technitium",
    "zyxel",
    "grafana_prometheus",
    "qnap",
    "plex",
    "homebridge",
)

TOPOLOGY_LEVELS = ("P0", "P1", "P2", "P3", "P4", "P5", "P6", "UNKNOWN")
TOPOLOGY_RANK = {level: idx for idx, level in enumerate(TOPOLOGY_LEVELS)}

_NEGATIVE_PRIORITY = re.compile(
    r"(?:^|[^a-z0-9])(?:non[\s_\-]*priority|nonpriority|priority[\s_\-]*backup)(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)
_PRIORITY_MARKER = re.compile(
    r"(?:^|[^a-z0-9])priority(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)
_MAIN_CCR = re.compile(r"ccr2004", re.IGNORECASE)
_WAN_ROLES = frozenset({"wan", "starlink", "teltonika", "failover", "routing"})


def normalize_identity(value: str | None) -> str:
    """Normalize RouterOS / inventory identity for marker matching."""
    if not isinstance(value, str):
        return ""
    collapsed = re.sub(r"[\s_\-./]+", " ", value.strip().lower())
    return collapsed.strip()


def priority_marker_class(identity: str | None) -> str:
    """Classify PRIORITY identity markers. Negatives win over positives."""
    text = normalize_identity(identity)
    if not text:
        return "none"
    if _NEGATIVE_PRIORITY.search(text):
        return "negative"
    if _PRIORITY_MARKER.search(text):
        return "priority"
    return "none"


def classify_topology_level(
    *,
    device_id: str | None = None,
    identity: str | None = None,
    role: str | None = None,
    hosting_level: str | None = None,
    parent_level: str | None = None,
    is_switch: bool = False,
    is_service: bool = False,
    uplink: bool | None = None,
    confidence: float | None = None,
    source: str = "inventory",
    generation: int | None = None,
    observed: float | None = None,
) -> dict:
    """Assign P0–P6 / UNKNOWN. Uncertain evidence never invents a direct attach."""
    stamp = float(observed) if isinstance(observed, (int, float)) else time.time()
    conf = float(confidence) if isinstance(confidence, (int, float)) else 0.0
    role_norm = normalize_identity(role)
    marker = priority_marker_class(identity or device_id)

    level = "UNKNOWN"
    reason = "insufficient_evidence"
    elevated = False

    if _MAIN_CCR.search(device_id or "") or _MAIN_CCR.search(identity or "") or role_norm in _WAN_ROLES:
        level, reason = "P0", "main_ccr_or_wan"
        conf = max(conf, 0.95)
    elif is_switch and marker == "priority":
        level, reason = "P1", "priority_switch_marker"
        conf = max(conf, 0.9)
    elif is_switch and marker == "negative":
        level, reason = "P4", "non_priority_or_backup_switch"
        conf = max(conf, 0.9)
    elif is_switch:
        level, reason = "P4", "non_priority_switch_default"
        conf = max(conf, 0.6 if conf == 0 else conf)
    elif is_service and hosting_level == "P2":
        level, reason = "P3", "service_on_p2_device"
    elif is_service and hosting_level == "P1":
        level, reason = "P2", "device_or_service_on_priority_switch"
    elif parent_level == "P1" and not is_switch:
        level, reason = "P2", "hosted_on_priority_switch"
    elif parent_level == "P2" and is_service:
        level, reason = "P3", "service_on_p2"
    elif parent_level in ("P4", "P5"):
        # Non-priority downstream of P1 stays P4+; never elevated by naming alone.
        level, reason = "P5" if is_service else "P4", "non_priority_downstream"
    elif parent_level == "P0" and not is_switch:
        level, reason = "P2", "downstream_of_core"
    elif uplink is False and conf < 0.5:
        level, reason = "UNKNOWN", "access_vs_uplink_uncertain"
    elif conf < 0.4:
        level, reason = "UNKNOWN", "low_confidence"

    # Upstream dependency elevation is for recovery order only — intrinsic level stays.
    intrinsic = level
    if parent_level in ("P0", "P1") and level in ("P4", "P5", "P6") and conf >= 0.7:
        elevated = True
        reason = f"{reason}+elevated_for_recovery_order"

    if uplink is True and level == "UNKNOWN":
        reason = "uplink_or_trunk_uncertain"

    return {
        "level": level,
        "intrinsic_level": intrinsic,
        "elevated_urgency": elevated,
        "rank": TOPOLOGY_RANK.get(level, TOPOLOGY_RANK["UNKNOWN"]),
        "reason": reason,
        "marker": marker,
        "source": source,
        "confidence": conf,
        "generation": generation,
        "observed": stamp,
        "device_id": device_id,
        "identity": identity,
        "role": role,
        "enrollment_unchanged_by_priority": True,
        "physical_writes": "NO-GO",
        "authority": "none",
    }


def discover_topology_edge(
    *,
    local_device: str,
    peer: str | None,
    protocol: str | None,
    kind: str,
    port_role: str | None = None,
    observed: float | None = None,
    generation: int | None = None,
) -> dict:
    """Record a discovery edge from existing MikroTik/LLDP/CDP/FDB/ARP surfaces.

    FDB alone never proves direct attach. Access vs uplink/trunk is UNKNOWN when
    uncertain.
    """
    stamp = float(observed) if isinstance(observed, (int, float)) else time.time()
    proto = (protocol or "").lower().strip()
    kind_norm = (kind or "").lower().strip()
    confidence = 0.0
    attach = "UNKNOWN"
    if kind_norm == "neighbors" and proto in ("lldp", "cdp") and peer:
        confidence = 0.75
        attach = "neighbor"
    elif kind_norm == "arp" and peer:
        confidence = 0.4
        attach = "UNKNOWN"
    elif kind_norm == "fdb":
        confidence = 0.25
        attach = "UNKNOWN"  # never treat FDB as direct attach
    role = "UNKNOWN"
    if isinstance(port_role, str):
        pr = port_role.lower()
        if "trunk" in pr or "uplink" in pr:
            role = "uplink_or_trunk"
        elif "access" in pr:
            role = "access"
    return {
        "local_device": local_device,
        "peer": peer,
        "protocol": proto or None,
        "kind": kind_norm,
        "attach": attach,
        "port_role": role,
        "confidence": confidence,
        "generation": generation,
        "observed": stamp,
        "source": f"routeros_{kind_norm}" if kind_norm else "inventory",
        "fdb_direct_attach": False,
    }


def secondary_service_rank(adapter_id: str | None) -> int:
    if adapter_id in SERVICE_SECONDARY_ORDER:
        return SERVICE_SECONDARY_ORDER.index(adapter_id)
    if adapter_id in ADAPTER_PRIORITY:
        return 100 + ADAPTER_PRIORITY.index(adapter_id)
    return 10_000


def schedule_by_topology_priority(
    cases: list[dict],
    *,
    topology_by_device: dict[str, dict] | None = None,
    correlations: dict | None = None,
    dependencies: dict | None = None,
) -> list[dict]:
    """Order due work: safety → root-cause → deps → infra priority → severity → fairness.

    Reuses correlation gating; does not suppress verifying/approval phases.
    """
    from .root_cause import prioritize_due_cases

    topo = topology_by_device if isinstance(topology_by_device, dict) else {}
    corr = correlations if isinstance(correlations, dict) else {}
    # First apply existing upstream correlation ordering.
    ordered = prioritize_due_cases(cases, corr)

    def sort_key(case: dict) -> tuple:
        phase = case.get("phase")
        safety = 0 if phase in ("verifying", "awaiting_approval", "verification_review") else 1
        device = case.get("device") or case.get("target") or ""
        level_info = topo.get(device) if isinstance(topo.get(device), dict) else {}
        rank = level_info.get("rank", TOPOLOGY_RANK["UNKNOWN"])
        # Elevated urgency only affects recovery order, not intrinsic enrollment.
        if level_info.get("elevated_urgency") is True:
            rank = min(rank, TOPOLOGY_RANK.get(level_info.get("intrinsic_level"), rank))
        adapter = case.get("adapter_id") or case.get("service")
        severity = {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(
            str(case.get("severity") or "unknown").lower(), 4
        )
        next_at = case.get("next_at") if type(case.get("next_at")) in (int, float) else 0
        return (
            safety,
            int(rank),
            secondary_service_rank(adapter if isinstance(adapter, str) else None),
            severity,
            float(next_at),
            str(case.get("id") or ""),
        )

    # Preserve correlation-safe relative order then stable-sort by topology keys.
    return sorted(ordered, key=sort_key)


def wan_mutation_guard(*, paths: list[dict], target_path: str, action: str) -> dict:
    """Never kill the last healthy WAN path (Starlink/Teltonika/failover)."""
    if not isinstance(paths, list) or not target_path:
        return {"allowed": False, "reason": "invalid_wan_guard_input", "authority": "none"}
    healthy = [
        p
        for p in paths
        if isinstance(p, dict)
        and p.get("id")
        and p.get("status") in ("healthy", "path_ok", "up")
    ]
    targeting_healthy = any(p.get("id") == target_path for p in healthy)
    disruptive = action in ("disable", "failover_away", "kill", "shutdown", "force_down")
    if disruptive and targeting_healthy and len(healthy) <= 1:
        return {
            "allowed": False,
            "reason": "last_healthy_wan_protected",
            "healthy_paths": [p.get("id") for p in healthy],
            "authority": "none",
            "automatic_write": False,
        }
    return {
        "allowed": True,
        "reason": "ok",
        "healthy_paths": [p.get("id") for p in healthy],
        "authority": "none",
        "automatic_write": False,
    }


def technitium_dual_disruptive_guard(*, dns1_action: str | None, dns2_action: str | None) -> dict:
    """Block simultaneous disruptive actions against Technitium .36/.23."""
    disruptive = {"restart", "stop", "reconfigure", "zone_wipe", "force_reload"}
    a1 = (dns1_action or "").lower()
    a2 = (dns2_action or "").lower()
    if a1 in disruptive and a2 in disruptive:
        return {
            "allowed": False,
            "reason": "dual_technitium_disruptive_forbidden",
            "authority": "none",
        }
    return {"allowed": True, "reason": "ok", "authority": "none"}


def supported_adapter_inventory() -> list[dict]:
    """Return prioritized adapters with existing recovery surfaces only."""
    rows = [
        {
            "id": "systemd",
            "priority": 1,
            "topology_default": "P3",
            "monitor_api": "systemctl show / local reader",
            "recovery_rpc": "full_auto_service_start",
            "recovery_path": "production_service_write",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "docker",
            "priority": 2,
            "topology_default": "P3",
            "monitor_api": "docker inspect / observe_docker_container",
            "recovery_rpc": "full_auto_docker_start",
            "recovery_path": "production_docker_write",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "technitium",
            "priority": 3,
            "topology_default": "P3",
            "monitor_api": "/api/user/session/get + DNS probes",
            "recovery_rpc": "full_auto_service_start",
            "recovery_path": "service_recovery (technitium kind)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
            "dual_disruptive": "forbidden",
        },
        {
            "id": "grafana_prometheus",
            "priority": 4,
            "topology_default": "P3",
            "monitor_api": "local Prometheus/Grafana probes + alloy_up",
            "recovery_rpc": "full_auto_docker_start / full_auto_service_start",
            "recovery_path": "monitoring forward recovery (enrolled)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "cloudflare_tunnel",
            "priority": 5,
            "topology_default": "P5",
            "monitor_api": "api.cloudflare.com /client/v4/user/tokens/verify",
            "recovery_rpc": "full_auto_docker_start",
            "recovery_path": "cloudflare_auto (cloudflared)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "mikrotik",
            "priority": 6,
            "topology_default": "P0",
            "monitor_api": "/rest/system/identity",
            "recovery_rpc": "full_auto_access_enable",
            "recovery_path": "routeros_access_repair stubs",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
            "assets": ["CCR2004", "CRS310", "CRS328"],
        },
        {
            "id": "qnap",
            "priority": 7,
            "topology_default": "P3",
            "monitor_api": "qnap_session / SID contract",
            "recovery_rpc": "maintenance helper candidate",
            "recovery_path": "qnap helpers (no destructive storage ops)",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
            "before": "plex",
        },
        {
            "id": "plex",
            "priority": 8,
            "topology_default": "P5",
            "monitor_api": "Plex machine_identifier gate",
            "recovery_rpc": "QPKG start-only helper",
            "recovery_path": "plex helper candidate",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
            "depends_on": "qnap",
        },
        {
            "id": "zyxel",
            "priority": 9,
            "topology_default": "P4",
            "monitor_api": "zyxel_wifi collection / advisory",
            "recovery_rpc": "PoE via MikroTik topology only",
            "recovery_path": "topology-only (no direct AP write)",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
            "asset": "NWA210AX",
        },
        {
            "id": "starlink",
            "priority": 10,
            "topology_default": "P0",
            "monitor_api": "wan_health / starlink probes",
            "recovery_rpc": "wan_controller_helper candidate",
            "recovery_path": "observe + helper (no dish mutate)",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "teltonika",
            "priority": 11,
            "topology_default": "P0",
            "monitor_api": "multi-WAN / teltonika probes",
            "recovery_rpc": "wan_controller_helper candidate",
            "recovery_path": "observe + helper",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "homebridge",
            "priority": 12,
            "topology_default": "P5",
            "monitor_api": "homebridge health adapters",
            "recovery_rpc": "restricted noncritical helper",
            "recovery_path": "safety-blocked actions default",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "raspberry_pi",
            "priority": 13,
            "topology_default": "P5",
            "monitor_api": "ubuntu_host_adapter / custom HTTP",
            "recovery_rpc": "host self-heal (lab disabled by default)",
            "recovery_path": "per-API enrollment",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "fibaro",
            "priority": 14,
            "topology_default": "P6",
            "monitor_api": "fibaro_health",
            "recovery_rpc": "fibaro_restart_helper (QA)",
            "recovery_path": "noncritical helper",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "malachov",
            "priority": 15,
            "topology_default": "P6",
            "monitor_api": "HMAC observation ingest",
            "recovery_rpc": "none (writes disabled)",
            "recovery_path": "observe-only anti-replay",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
    ]
    return rows


def adapter_priority_snapshot() -> dict:
    """Observational snapshot: secondary order + topology levels; registries empty."""
    adapters = supported_adapter_inventory()
    return {
        "priority": list(ADAPTER_PRIORITY),
        "service_secondary_order": list(SERVICE_SECONDARY_ORDER),
        "topology_levels": list(TOPOLOGY_LEVELS),
        "adapters": adapters,
        "adapter_count": len(adapters),
        "production_rollback_adapters_empty": PRODUCTION_ROLLBACK_ADAPTERS == {},
        "production_multi_step_plans_empty": PRODUCTION_MULTI_STEP_PLANS == {},
        "physical_writes_authorized": False,
        "authority": "none",
        "phase": 27,
        "enrollment_unchanged_by_priority": True,
    }


def topology_priority_metrics(devices: list[dict[str, Any]] | None = None) -> dict:
    """Counts per topology level for Prometheus/UI — observation only."""
    counts = {level: 0 for level in TOPOLOGY_LEVELS}
    rows = []
    for device in devices or []:
        if not isinstance(device, dict):
            continue
        info = classify_topology_level(
            device_id=device.get("device_id") or device.get("id"),
            identity=device.get("identity"),
            role=device.get("role"),
            hosting_level=device.get("hosting_level"),
            parent_level=device.get("parent_level"),
            is_switch=device.get("is_switch") is True,
            is_service=device.get("is_service") is True,
            uplink=device.get("uplink"),
            confidence=device.get("confidence"),
            source=str(device.get("source") or "inventory"),
            generation=device.get("generation"),
            observed=device.get("observed"),
        )
        counts[info["level"]] = counts.get(info["level"], 0) + 1
        rows.append(info)
    return {
        "counts": counts,
        "devices": rows,
        "authority": "none",
        "physical_writes_authorized": False,
    }
