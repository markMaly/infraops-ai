"""Phase XXVIII topology-aware priorities — intrinsic vs effective recovery order.

ADAPTER_PRIORITY remains the software-adapter inventory / secondary service order.
Topology levels P0–P6 are assigned from trusted inventory evidence only. Priority
markers alone never change enrollment. Physical writes stay blocked / NO-GO.
"""
from __future__ import annotations

import math
import re
import sqlite3
import time
from contextlib import closing
from typing import Any

from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


# Software-adapter inventory order (Phase XXI/XXIII). Not a topology rank.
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

# Secondary preference among application services when topology effective ranks tie.
# Dependencies override this order (QNAP before Plex).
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
# Trusted main-router roles from inventory — never hostname-only CCR2004 guesses.
_TECHNITIUM_PEERS = ("dns1", "dns2", "technitium-36", "technitium-23", ".36", ".23")


def normalize_identity(value: str | None) -> str:
    """Normalize RouterOS / inventory identity for marker matching."""
    if not isinstance(value, str):
        return ""
    collapsed = re.sub(r"[\s_\-./]+", " ", value.strip().lower())
    return collapsed.strip()


# Compared after normalize_identity (spaces, not underscores).
_TRUSTED_MAIN_ROUTER_ROLES = frozenset(
    normalize_identity(v)
    for v in (
        "main_router",
        "trusted_main_router",
        "trusted_main_ccr",
        "ccr2004_main",
        "core_router",
    )
)
_WAN_ROLES = frozenset(
    normalize_identity(v)
    for v in ("wan", "starlink", "teltonika", "failover", "routing", "multi_wan")
)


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


def _finite_number(value) -> bool:
    return type(value) in (int, float) and math.isfinite(float(value))


def validate_topology_evidence(
    *,
    confidence: float | None,
    observed: float | None,
    generation: int | None,
    source: str | None,
    now: float | None = None,
    max_age_seconds: float = 3600.0,
    attach: str | None = None,
    kind: str | None = None,
) -> tuple[bool, str]:
    """Reject stale/invalid/contradictory topology evidence (AUD topology evidence)."""
    stamp = time.time() if now is None else float(now)
    if not _finite_number(stamp) or stamp <= 0:
        return False, "invalid_clock"
    if confidence is not None and (not _finite_number(confidence) or float(confidence) < 0 or float(confidence) > 1):
        return False, "invalid_confidence"
    if observed is None or not _finite_number(observed) or float(observed) <= 0:
        return False, "invalid_observation"
    observed_f = float(observed)
    if observed_f - stamp > 30:
        return False, "future_observation"
    if stamp - observed_f > max_age_seconds:
        return False, "stale_observation"
    if generation is not None and (type(generation) is not int or generation < 0):
        return False, "invalid_generation"
    if not isinstance(source, str) or not source.strip():
        return False, "missing_source"
    if kind == "fdb" and attach in ("direct", "direct_attach"):
        return False, "fdb_direct_attach_forbidden"
    return True, "ok"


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
    trusted_main_router: bool | None = None,
    inventory_role: str | None = None,
    blocking_dependencies: list | None = None,
    now: float | None = None,
) -> dict:
    """Assign P0–P6 / UNKNOWN with distinct intrinsic vs effective recovery priority.

    AUD-001: P4-hosted device → P5; P5-hosted service → P6.
    AUD-002: trusted main router via inventory/role only; fake CCR2004 hostname ≠ P0;
    switches never P0 via name.
    """
    stamp = float(observed) if _finite_number(observed) else (time.time() if now is None else float(now))
    conf = float(confidence) if _finite_number(confidence) else None
    role_norm = normalize_identity(role or inventory_role)
    marker = priority_marker_class(identity)
    # Never bump confidence solely because a PRIORITY name matched.
    evidence_ok, evidence_reason = validate_topology_evidence(
        confidence=conf,
        observed=stamp if observed is not None or conf is not None else None,
        generation=generation,
        source=source,
        now=now,
    )
    # When no observation was supplied, allow classification from structural edges.
    if observed is None and conf is None and generation is None:
        evidence_ok, evidence_reason = True, "structural"

    level = "UNKNOWN"
    reason = "insufficient_evidence"
    if not evidence_ok and evidence_reason not in ("structural",):
        level, reason = "UNKNOWN", evidence_reason
    else:
        trusted = trusted_main_router is True or role_norm in _TRUSTED_MAIN_ROUTER_ROLES
        # Switches never become P0 via hostname/CCR substring.
        if is_switch and trusted:
            level, reason = "UNKNOWN", "switch_cannot_be_main_router"
        elif trusted and not is_switch:
            level, reason = "P0", "trusted_main_router_inventory"
        elif role_norm in _WAN_ROLES and not is_switch:
            level, reason = "P0", "wan_role_inventory"
        elif is_switch and marker == "priority":
            # Unknown marker evidence must not be treated as verified non-priority,
            # but a positive PRIORITY marker on a switch is P1 without confidence inflation.
            level, reason = "P1", "priority_switch_marker"
        elif is_switch and marker == "negative":
            level, reason = "P4", "non_priority_or_backup_switch"
        elif is_switch:
            # Unknown ≠ verified non-priority: require enough confidence to default P4.
            if conf is not None and conf >= 0.5:
                level, reason = "P4", "non_priority_switch_observed"
            else:
                level, reason = "UNKNOWN", "switch_priority_unverified"
        elif is_service and (hosting_level or parent_level) == "P2":
            level, reason = "P3", "service_on_p2_device"
        elif is_service and (hosting_level or parent_level) == "P1":
            level, reason = "P2", "service_on_priority_switch_host"
        elif parent_level == "P1" and not is_switch:
            level, reason = "P2", "hosted_on_priority_switch"
        elif parent_level == "P2" and is_service:
            level, reason = "P3", "service_on_p2"
        elif parent_level == "P4" and not is_switch:
            # AUD-001: device (or service) under P4 → P5 (not P4).
            level, reason = "P5", "on_non_priority_switch"
        elif parent_level == "P5":
            # AUD-001: service under P5 → P6; device under P5 stays P5.
            if is_service:
                level, reason = "P6", "service_on_p5_device"
            else:
                level, reason = "P5", "device_on_p5"
        elif parent_level == "P6" and is_service:
            level, reason = "P6", "service_on_p6"
        elif parent_level == "P0" and not is_switch:
            level, reason = "P2", "downstream_of_core"
        elif uplink is False and (conf is None or conf < 0.5):
            level, reason = "UNKNOWN", "access_vs_uplink_uncertain"
        elif conf is not None and conf < 0.4:
            level, reason = "UNKNOWN", "low_confidence"
        # Fake CCR2004 hostname alone never yields P0 (explicit non-match path).
        elif re.search(r"ccr2004", device_id or "", re.I) or re.search(r"ccr2004", identity or "", re.I):
            if is_switch:
                level, reason = "UNKNOWN", "switch_ccr_name_ignored"
            else:
                level, reason = "UNKNOWN", "untrusted_ccr_hostname"

    intrinsic = level
    blockers = [b for b in (blocking_dependencies or []) if isinstance(b, str) and b]
    elevated = False
    elevation_reason = None
    effective = intrinsic
    # Elevation only while deps require recovery ordering — not permanent.
    if blockers and intrinsic not in ("P0", "UNKNOWN"):
        elevated = True
        elevation_reason = "blocking_dependencies_require_upstream_first"
        # Effective recovery priority rises toward the most urgent blocker class.
        effective = "P1" if any(True for _ in blockers) else intrinsic
        # Keep intrinsic unchanged; effective_recovery_priority is separate.

    if uplink is True and level == "UNKNOWN":
        reason = "uplink_or_trunk_uncertain"

    return {
        "level": intrinsic,
        "intrinsic_priority": intrinsic,
        "intrinsic_level": intrinsic,
        "effective_recovery_priority": effective,
        "elevation_reason": elevation_reason,
        "elevated_urgency": elevated,
        "blocking_dependencies": blockers,
        "topology_generation": generation,
        "rank": TOPOLOGY_RANK.get(intrinsic, TOPOLOGY_RANK["UNKNOWN"]),
        "effective_rank": TOPOLOGY_RANK.get(effective, TOPOLOGY_RANK["UNKNOWN"]),
        "reason": reason,
        "marker": marker,
        "source": source,
        "confidence": conf,
        "generation": generation,
        "observed": stamp,
        "device_id": device_id,
        "identity": identity,
        "role": role or inventory_role,
        "enrollment_unchanged_by_priority": True,
        "physical_writes": "NO-GO",
        "authority": "none",
    }


def compute_effective_priority(
    *,
    intrinsic_priority: str,
    blocking_dependencies: list | None = None,
    topology_generation: int | None = None,
) -> dict:
    """Dynamic effective recovery priority; elevation clears when blockers clear."""
    blockers = [b for b in (blocking_dependencies or []) if isinstance(b, str) and b]
    intrinsic = intrinsic_priority if intrinsic_priority in TOPOLOGY_RANK else "UNKNOWN"
    if not blockers:
        return {
            "intrinsic_priority": intrinsic,
            "effective_recovery_priority": intrinsic,
            "elevation_reason": None,
            "blocking_dependencies": [],
            "topology_generation": topology_generation,
            "elevated_urgency": False,
        }
    return {
        "intrinsic_priority": intrinsic,
        "effective_recovery_priority": "P1",
        "elevation_reason": "blocking_dependencies_require_upstream_first",
        "blocking_dependencies": blockers,
        "topology_generation": topology_generation,
        "elevated_urgency": True,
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
    now: float | None = None,
) -> dict:
    """Record a discovery edge from existing MikroTik/LLDP/CDP/FDB/ARP surfaces.

    FDB alone never proves direct attach. Access vs uplink/trunk is UNKNOWN when
    uncertain.
    """
    stamp = float(observed) if _finite_number(observed) else (time.time() if now is None else float(now))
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
    ok, reason = validate_topology_evidence(
        confidence=confidence,
        observed=stamp,
        generation=generation,
        source=f"routeros_{kind_norm}" if kind_norm else "inventory",
        now=now,
        attach=attach,
        kind=kind_norm,
    )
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
        "evidence_ok": ok,
        "evidence_reason": reason,
    }


def persist_topology_history(
    database: str,
    *,
    device_id: str,
    classification: dict,
) -> None:
    """Persist topology classification history for move/recalc demos."""
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS topology_priority_history(
                device_id TEXT NOT NULL,
                intrinsic_priority TEXT NOT NULL,
                effective_recovery_priority TEXT NOT NULL,
                elevation_reason TEXT,
                topology_generation INTEGER,
                source TEXT,
                confidence REAL,
                observed REAL NOT NULL,
                recorded REAL NOT NULL
            )
            """
        )
        db.execute(
            """
            INSERT INTO topology_priority_history(
                device_id, intrinsic_priority, effective_recovery_priority,
                elevation_reason, topology_generation, source, confidence, observed, recorded
            ) VALUES (?,?,?,?,?,?,?,?,?)
            """,
            (
                device_id,
                classification.get("intrinsic_priority") or classification.get("level"),
                classification.get("effective_recovery_priority") or classification.get("level"),
                classification.get("elevation_reason"),
                classification.get("topology_generation") or classification.get("generation"),
                classification.get("source"),
                classification.get("confidence"),
                classification.get("observed") or time.time(),
                time.time(),
            ),
        )


def recalc_after_switch_move(
    *,
    device_id: str,
    old_parent_level: str,
    new_parent_level: str,
    is_service: bool = False,
    generation: int,
    observed: float | None = None,
) -> dict:
    """Demonstrate priority recalc when a device moves between switches."""
    before = classify_topology_level(
        device_id=device_id,
        parent_level=old_parent_level,
        is_service=is_service,
        generation=generation,
        observed=observed,
        confidence=0.8,
        source="move_recalc",
    )
    after = classify_topology_level(
        device_id=device_id,
        parent_level=new_parent_level,
        is_service=is_service,
        generation=generation + 1,
        observed=observed,
        confidence=0.8,
        source="move_recalc",
    )
    return {
        "device_id": device_id,
        "before": before,
        "after": after,
        "changed": before.get("intrinsic_priority") != after.get("intrinsic_priority"),
        "topology_generation": generation + 1,
    }


def secondary_service_rank(adapter_id: str | None) -> int:
    if adapter_id in SERVICE_SECONDARY_ORDER:
        return SERVICE_SECONDARY_ORDER.index(adapter_id)
    if adapter_id in ADAPTER_PRIORITY:
        return 100 + ADAPTER_PRIORITY.index(adapter_id)
    return 10_000


def inherit_hosting_tech(host_tech: str | None, resource_adapter: str | None) -> str | None:
    """Systemd/docker inherit from hosting resource — not a topology level."""
    if resource_adapter in ("systemd", "docker"):
        return resource_adapter
    if host_tech in ("systemd", "docker", "ssh", "http", "vendor"):
        return host_tech
    return resource_adapter


def schedule_by_topology_priority(
    cases: list[dict],
    *,
    topology_by_device: dict[str, dict] | None = None,
    correlations: dict | None = None,
    dependencies: dict | None = None,
) -> list[dict]:
    """Order due work via root-cause engine then effective topology priority.

    Order: safety → dependency blockers → root cause → effective priority →
    impact → fairness. Unknown upstream blocks mutation (returned as marker).
    No second sort that undoes correlation ordering (AUD-003/004).
    """
    from .root_cause import prioritize_due_cases, root_cause_candidates

    topo = topology_by_device if isinstance(topology_by_device, dict) else {}
    deps = dependencies if isinstance(dependencies, dict) else {}
    now = time.time()
    # Build correlation map from enrolled dependencies when caller omitted it.
    corr = correlations if isinstance(correlations, dict) else {}
    if not corr and deps:
        try:
            corr = root_cause_candidates(cases, deps, now=now)
        except ValueError:
            # Cycles / invalid enrollment: fail closed — preserve input order for safety phases only.
            corr = {}

    # Single authoritative ordering pass from root-cause engine (topology ranks inside).
    levels_for_engine = {}
    for device, info in topo.items():
        if not isinstance(info, dict):
            continue
        eff = info.get("effective_recovery_priority") or info.get("level")
        rank = info.get("effective_rank")
        if rank is None:
            rank = TOPOLOGY_RANK.get(eff, TOPOLOGY_RANK["UNKNOWN"])
        levels_for_engine[device] = {"level": eff, "rank": rank}

    ordered = prioritize_due_cases(cases, corr, topology_levels=levels_for_engine)

    # Annotate unknown-upstream mutation blocks without reordering.
    annotated = []
    for case in ordered:
        device = case.get("device") or case.get("target") or ""
        info = topo.get(device) if isinstance(topo.get(device), dict) else {}
        parents = deps.get(device) if isinstance(deps.get(device), list) else []
        unknown_upstream = False
        for parent in parents:
            parent_info = topo.get(parent) if isinstance(topo.get(parent), dict) else {}
            if (parent_info.get("intrinsic_priority") or parent_info.get("level")) == "UNKNOWN":
                unknown_upstream = True
                break
        row = dict(case)
        row["unknown_upstream_blocks_mutation"] = unknown_upstream
        if unknown_upstream:
            row["mutation_allowed"] = False
            row["mutation_block_reason"] = "unknown_upstream_dependency"
        annotated.append(row)
    return annotated


def wan_mutation_guard(
    *,
    paths: list[dict],
    target_path: str,
    action: str | None = None,
    contract: dict | None = None,
    now: float | None = None,
) -> dict:
    """Fail-closed WAN guard using fresh dual-path contracts (AUD-006).

    Action name heuristics alone never authorize. Duplicate path ids do not count
    as two healthy paths. Unknown evidence ≠ safe.
    """
    stamp = time.time() if now is None else float(now)
    if not isinstance(paths, list) or not target_path:
        return {
            "allowed": False,
            "reason": "invalid_wan_guard_input",
            "authority": "none",
            "automatic_write": False,
        }
    contract = contract if isinstance(contract, dict) else {}
    # Contract must declare disruptive intent explicitly.
    disruptive = contract.get("disruptive") is True or contract.get("operation") in (
        "disable_path",
        "force_down",
        "failover_away",
        "shutdown_path",
    )
    if not disruptive:
        return {
            "allowed": False,
            "reason": "wan_contract_required",
            "authority": "none",
            "automatic_write": False,
        }

    seen_ids: set[str] = set()
    healthy: list[str] = []
    for path in paths:
        if not isinstance(path, dict):
            return {
                "allowed": False,
                "reason": "invalid_path_evidence",
                "authority": "none",
                "automatic_write": False,
            }
        path_id = path.get("id")
        if not isinstance(path_id, str) or not path_id:
            return {
                "allowed": False,
                "reason": "path_id_required",
                "authority": "none",
                "automatic_write": False,
            }
        if path_id in seen_ids:
            # Duplicate-as-two is forbidden.
            continue
        seen_ids.add(path_id)
        status = path.get("status")
        observed = path.get("observed")
        if status not in ("healthy", "path_ok", "up"):
            if status in (None, "unknown"):
                return {
                    "allowed": False,
                    "reason": "wan_path_unknown_not_safe",
                    "authority": "none",
                    "automatic_write": False,
                    "path": path_id,
                }
            continue
        if not _finite_number(observed) or abs(stamp - float(observed)) > 120:
            return {
                "allowed": False,
                "reason": "wan_path_evidence_stale_or_missing",
                "authority": "none",
                "automatic_write": False,
                "path": path_id,
            }
        healthy.append(path_id)

    # Require Starlink/Teltonika policy: both enrolled path families represented
    # when contract demands dual-path freshness.
    if contract.get("require_dual_path") is True:
        families = {("starlink" if "starlink" in p.lower() else "teltonika" if "teltonika" in p.lower() else "other") for p in healthy}
        if "starlink" not in families or "teltonika" not in families:
            return {
                "allowed": False,
                "reason": "dual_path_fresh_evidence_required",
                "healthy_paths": healthy,
                "authority": "none",
                "automatic_write": False,
            }

    targeting_healthy = target_path in healthy
    if targeting_healthy and len(healthy) <= 1:
        return {
            "allowed": False,
            "reason": "last_healthy_wan_protected",
            "healthy_paths": healthy,
            "authority": "none",
            "automatic_write": False,
        }
    return {
        "allowed": True,
        "reason": "ok",
        "healthy_paths": healthy,
        "authority": "none",
        "automatic_write": False,
        "admission": "wan_contract",
    }


def technitium_redundancy_guard(
    *,
    dns1: dict | None,
    dns2: dict | None,
    requested_peer: str,
    action: str,
    enrollment_ok: bool,
    lock_holder: str | None = None,
    request_id: str | None = None,
) -> dict:
    """Technitium .36/.23 redundancy-group lock + healthy peer (AUD-007)."""
    disruptive = {"restart", "stop", "reconfigure", "zone_wipe", "force_reload"}
    act = (action or "").lower()
    if act not in disruptive:
        return {"allowed": False, "reason": "technitium_action_not_contracted", "authority": "none"}
    if enrollment_ok is not True:
        return {"allowed": False, "reason": "technitium_enrollment_required", "authority": "none"}
    if lock_holder and request_id and lock_holder != request_id:
        return {
            "allowed": False,
            "reason": "technitium_redundancy_lock_held",
            "lock_holder": lock_holder,
            "authority": "none",
        }
    peers = {"dns1": dns1 if isinstance(dns1, dict) else {}, "dns2": dns2 if isinstance(dns2, dict) else {}}
    if requested_peer not in peers:
        return {"allowed": False, "reason": "technitium_peer_invalid", "authority": "none"}
    target = peers[requested_peer]
    other_key = "dns2" if requested_peer == "dns1" else "dns1"
    other = peers[other_key]
    # Fresh UDP+TCP healthy peer required before disruptive action.
    if other.get("udp_ok") is not True or other.get("tcp_ok") is not True or other.get("peer_healthy") is not True:
        return {
            "allowed": False,
            "reason": "technitium_healthy_peer_required",
            "authority": "none",
            "other": other_key,
        }
    if target.get("udp_ok") is True and target.get("tcp_ok") is True and act in disruptive:
        # Revalidation: still require lock semantics for concurrent admission.
        pass
    # Dual disruptive remains forbidden.
    if target.get("disruptive_inflight") is True and other.get("disruptive_inflight") is True:
        return {"allowed": False, "reason": "dual_technitium_disruptive_forbidden", "authority": "none"}
    return {
        "allowed": True,
        "reason": "ok",
        "authority": "none",
        "lock": request_id or "technitium-redundancy",
        "peer": requested_peer,
        "healthy_peer": other_key,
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
    """Return adapter inventory with existing recovery surfaces only (AUD-008)."""
    rows = [
        {
            "id": "systemd",
            "priority": 1,
            "topology_default": None,
            "inherits_host_tech": True,
            "monitor_api": "systemctl show / local reader",
            "recovery_rpc": "full_auto_service_start",
            "recovery_path": "production_service_write",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "docker",
            "priority": 2,
            "topology_default": None,
            "inherits_host_tech": True,
            "monitor_api": "docker inspect / observe_docker_container",
            "recovery_rpc": "full_auto_docker_start",
            "recovery_path": "production_docker_write",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "technitium",
            "priority": 3,
            "topology_default": None,
            "monitor_api": "/api/user/session/get + DNS probes",
            "recovery_rpc": "full_auto_service_start",
            "recovery_path": "service_recovery (technitium kind)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
            "dual_disruptive": "forbidden",
            "peers": [".36", ".23"],
        },
        {
            "id": "grafana_prometheus",
            "priority": 4,
            "topology_default": None,
            "monitor_api": "local Prometheus/Grafana probes + alloy_up",
            "recovery_rpc": "full_auto_docker_start / full_auto_service_start",
            "recovery_path": "monitoring forward recovery (enrolled)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "cloudflare_tunnel",
            "priority": 5,
            "topology_default": None,
            "monitor_api": "api.cloudflare.com /client/v4/user/tokens/verify",
            "recovery_rpc": "full_auto_docker_start",
            "recovery_path": "cloudflare_auto (cloudflared)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "mikrotik",
            "priority": 6,
            "topology_default": None,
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
            "topology_default": None,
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
            "topology_default": None,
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
            "topology_default": None,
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
            "topology_default": None,
            "monitor_api": "wan_health / starlink probes",
            "recovery_rpc": "wan_controller_helper candidate",
            "recovery_path": "observe + helper (no dish mutate)",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "teltonika",
            "priority": 11,
            "topology_default": None,
            "monitor_api": "multi-WAN / teltonika probes",
            "recovery_rpc": "wan_controller_helper candidate",
            "recovery_path": "observe + helper",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "homebridge",
            "priority": 12,
            "topology_default": None,
            "monitor_api": "homebridge health adapters",
            "recovery_rpc": "restricted noncritical helper",
            "recovery_path": "safety-blocked actions default",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "raspberry_pi",
            "priority": 13,
            "topology_default": None,
            "monitor_api": "ubuntu_host_adapter / custom HTTP",
            "recovery_rpc": "host self-heal (lab disabled by default)",
            "recovery_path": "per-API enrollment",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "fibaro",
            "priority": 14,
            "topology_default": None,
            "monitor_api": "fibaro_health",
            "recovery_rpc": "fibaro_restart_helper (QA)",
            "recovery_path": "noncritical helper",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "malachov",
            "priority": 15,
            "topology_default": None,
            "monitor_api": "HMAC observation ingest",
            "recovery_rpc": "none (writes disabled)",
            "recovery_path": "observe-only anti-replay",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
    ]
    return rows


def adapter_priority_snapshot() -> dict:
    """Observational snapshot: adapter inventory separate from topology levels."""
    adapters = supported_adapter_inventory()
    return {
        "priority": list(ADAPTER_PRIORITY),
        "service_secondary_order": list(SERVICE_SECONDARY_ORDER),
        "topology_levels": list(TOPOLOGY_LEVELS),
        "adapters": adapters,
        "adapter_count": len(adapters),
        "adapter_inventory_separate_from_topology": True,
        "production_rollback_adapters_empty": PRODUCTION_ROLLBACK_ADAPTERS == {},
        "production_multi_step_plans_empty": PRODUCTION_MULTI_STEP_PLANS == {},
        "physical_writes_authorized": False,
        "authority": "none",
        "phase": 28,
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
            inventory_role=device.get("inventory_role"),
            hosting_level=device.get("hosting_level"),
            parent_level=device.get("parent_level"),
            is_switch=device.get("is_switch") is True,
            is_service=device.get("is_service") is True,
            uplink=device.get("uplink"),
            confidence=device.get("confidence"),
            source=str(device.get("source") or "inventory"),
            generation=device.get("generation"),
            observed=device.get("observed"),
            trusted_main_router=device.get("trusted_main_router"),
            blocking_dependencies=device.get("blocking_dependencies"),
        )
        counts[info["intrinsic_priority"]] = counts.get(info["intrinsic_priority"], 0) + 1
        rows.append(info)
    return {
        "counts": counts,
        "devices": rows,
        "authority": "none",
        "physical_writes_authorized": False,
    }
