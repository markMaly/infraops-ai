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
    "loki",
    "cloudflare_tunnel",
    "mikrotik",
    "qnap",
    "plex",
    "zyxel",
    "starlink",
    "teltonika",
    "homebridge",
    "ubuntu_nuc",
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


_WAN_DISRUPTIVE_OPS = frozenset(
    {"disable_path", "force_down", "failover_away", "shutdown_path"}
)
_WAN_FAMILIES = frozenset({"starlink", "teltonika"})


def wan_acquire_redundancy_lock(
    database: str,
    *,
    path_id: str,
    dispatch: str,
    fence_token: int,
    now: float | None = None,
    lease_seconds: float = 30.0,
) -> dict:
    """Shared Multi-WAN redundancy-group lock — blocks concurrent dual-path recovery."""
    if not isinstance(path_id, str) or not path_id:
        return {"acquired": False, "reason": "wan_path_required"}
    if not isinstance(dispatch, str) or len(dispatch) < 32:
        return {"acquired": False, "reason": "dispatch_required"}
    if type(fence_token) is not int or fence_token < 1:
        return {"acquired": False, "reason": "fence_required"}
    stamp = time.time() if now is None else float(now)
    expires = stamp + float(lease_seconds)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS wan_redundancy_locks(
                group_id TEXT PRIMARY KEY,
                path_id TEXT NOT NULL,
                dispatch TEXT NOT NULL,
                fence_token INTEGER NOT NULL,
                acquired REAL NOT NULL,
                expires REAL NOT NULL
            )
            """
        )
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT path_id,dispatch,fence_token,expires FROM wan_redundancy_locks WHERE group_id=?",
            ("multi-wan",),
        ).fetchone()
        if row and float(row[3]) > stamp and (row[0], row[1], row[2]) != (path_id, dispatch, fence_token):
            return {
                "acquired": False,
                "reason": "wan_redundancy_lock_held",
                "lock_holder": row[1],
                "path_id": row[0],
            }
        db.execute(
            """
            INSERT INTO wan_redundancy_locks(group_id,path_id,dispatch,fence_token,acquired,expires)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT(group_id) DO UPDATE SET
                path_id=excluded.path_id,
                dispatch=excluded.dispatch,
                fence_token=excluded.fence_token,
                acquired=excluded.acquired,
                expires=excluded.expires
            """,
            ("multi-wan", path_id, dispatch, fence_token, stamp, expires),
        )
    return {
        "acquired": True,
        "reason": "ok",
        "group_id": "multi-wan",
        "path_id": path_id,
        "dispatch": dispatch,
        "fence_token": fence_token,
        "expires": expires,
    }


def enroll_wan_mutation_path(
    database: str,
    *,
    path_id: str,
    family: str,
    device_id: str,
    operation: str,
    release_commit_sha: str,
    now: float | None = None,
    lease_seconds: float = 86400.0,
) -> dict:
    """Authoritative WAN mutation enrollment row (PR31-AUD-001)."""
    if family not in _WAN_FAMILIES:
        return {"enrolled": False, "reason": "wan_family_required"}
    if operation not in _WAN_DISRUPTIVE_OPS:
        return {"enrolled": False, "reason": "wan_contract_operation_required"}
    if not isinstance(path_id, str) or not path_id or not isinstance(device_id, str) or not device_id:
        return {"enrolled": False, "reason": "wan_enrollment_identity_required"}
    if not isinstance(release_commit_sha, str) or len(release_commit_sha) < 40:
        return {"enrolled": False, "reason": "release_commit_required"}
    stamp = time.time() if now is None else float(now)
    expires = stamp + float(lease_seconds)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS wan_mutation_enrollments(
                path_id TEXT NOT NULL,
                family TEXT NOT NULL,
                device_id TEXT NOT NULL,
                operation TEXT NOT NULL,
                release_commit_sha TEXT NOT NULL,
                enrolled REAL NOT NULL,
                expires REAL NOT NULL,
                PRIMARY KEY(path_id, operation, device_id)
            )
            """
        )
        db.execute(
            """
            INSERT INTO wan_mutation_enrollments(path_id,family,device_id,operation,release_commit_sha,enrolled,expires)
            VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(path_id, operation, device_id) DO UPDATE SET
                family=excluded.family,
                release_commit_sha=excluded.release_commit_sha,
                enrolled=excluded.enrolled,
                expires=excluded.expires
            """,
            (path_id, family, device_id, operation, release_commit_sha, stamp, expires),
        )
    return {
        "enrolled": True,
        "path_id": path_id,
        "family": family,
        "device_id": device_id,
        "operation": operation,
        "release_commit_sha": release_commit_sha,
        "expires": expires,
    }


def require_wan_mutation_enrollment(
    database: str,
    *,
    path_id: str,
    family: str,
    device_id: str,
    operation: str,
    release_commit_sha: str,
    now: float | None = None,
) -> dict:
    stamp = time.time() if now is None else float(now)
    try:
        with closing(sqlite3.connect(database)) as db:
            try:
                row = db.execute(
                    """
                    SELECT family,release_commit_sha,expires FROM wan_mutation_enrollments
                    WHERE path_id=? AND operation=? AND device_id=?
                    """,
                    (path_id, operation, device_id),
                ).fetchone()
            except sqlite3.OperationalError as exc:
                # Missing table == no enrollments yet (not a DB outage).
                if "no such table" in str(exc).lower():
                    return {"allowed": False, "reason": "wan_not_enrolled"}
                return {"allowed": False, "reason": "wan_enrollment_db_unavailable"}
    except sqlite3.Error:
        return {"allowed": False, "reason": "wan_enrollment_db_unavailable"}
    if row is None:
        return {"allowed": False, "reason": "wan_not_enrolled"}
    if row[0] != family:
        return {"allowed": False, "reason": "wan_family_mismatch"}
    if row[1] != release_commit_sha:
        return {"allowed": False, "reason": "release_commit_mismatch"}
    if float(row[2]) < stamp:
        return {"allowed": False, "reason": "wan_enrollment_expired"}
    return {"allowed": True, "reason": "ok", "family": family}


def mint_wan_admission_token(*, dispatch: str, fence_token: int, operation: str, target_path: str) -> str:
    import hashlib

    material = f"{dispatch}:{fence_token}:{operation}:{target_path}".encode()
    return hashlib.sha256(material).hexdigest()


def wan_mutation_guard(
    *,
    paths: list[dict],
    target_path: str,
    action: str | None = None,
    contract: dict | None = None,
    now: float | None = None,
    redundancy_group: str | None = None,
    inventory: list[dict] | None = None,
    enrollment_database: str | None = None,
    device_id: str | None = None,
    resource_id: str | None = None,
    release_commit_sha: str | None = None,
    dispatch: str | None = None,
    fence_token: int | None = None,
    claim_id: str | None = None,
    lock_database: str | None = None,
) -> dict:
    """Fail-closed WAN guard — mandatory enrollment + trusted family (PR31).

    A supported operation name alone never authorizes. Caller shortcuts rejected.
    """
    stamp = time.time() if now is None else float(now)
    if not isinstance(paths, list) or not isinstance(target_path, str) or not target_path:
        return {
            "allowed": False,
            "reason": "invalid_wan_guard_input",
            "authority": "none",
            "automatic_write": False,
        }
    contract = contract if isinstance(contract, dict) else {}
    operation = contract.get("operation")
    # Ignore bare caller disruptive flag / action heuristics without enrolled op.
    if operation not in _WAN_DISRUPTIVE_OPS:
        return {
            "allowed": False,
            "reason": "wan_contract_operation_required",
            "authority": "none",
            "automatic_write": False,
        }
    # PR31-AUD-001: enrollment is mandatory for mutation admission.
    if (
        enrollment_database is None
        or not isinstance(enrollment_database, str)
        or not device_id
        or not resource_id
        or not release_commit_sha
    ):
        return {
            "allowed": False,
            "reason": "wan_enrollment_required",
            "authority": "none",
            "automatic_write": False,
        }
    # Trusted inventory is mandatory (caller paths alone insufficient).
    if not isinstance(inventory, list):
        return {
            "allowed": False,
            "reason": "wan_inventory_required",
            "authority": "none",
            "automatic_write": False,
        }
    inv_by_id = {
        row.get("id"): row
        for row in inventory
        if isinstance(row, dict) and isinstance(row.get("id"), str)
    }
    if target_path not in inv_by_id:
        return {
            "allowed": False,
            "reason": "wan_target_not_in_trusted_inventory",
            "authority": "none",
            "automatic_write": False,
        }
    if resource_id != target_path:
        return {"allowed": False, "reason": "wan_enrollment_target_mismatch", "authority": "none", "automatic_write": False}
    inv_family = inv_by_id[target_path].get("family")
    if inv_family not in _WAN_FAMILIES:
        return {
            "allowed": False,
            "reason": "wan_trusted_family_required",
            "authority": "none",
            "automatic_write": False,
        }
    enrolled = require_wan_mutation_enrollment(
        enrollment_database,
        path_id=resource_id,
        family=inv_family,
        device_id=device_id,
        operation=operation,
        release_commit_sha=release_commit_sha,
        now=stamp,
    )
    if enrolled.get("allowed") is not True:
        return {
            "allowed": False,
            "reason": enrolled.get("reason") or "wan_not_enrolled",
            "enrollment": enrolled,
            "authority": "none",
            "automatic_write": False,
        }
    if dispatch is not None or fence_token is not None or claim_id is not None:
        if not isinstance(dispatch, str) or len(dispatch) < 32 or type(fence_token) is not int or fence_token < 1:
            return {
                "allowed": False,
                "reason": "wan_dispatch_fence_required",
                "authority": "none",
                "automatic_write": False,
            }
        if claim_id is not None and (not isinstance(claim_id, str) or not claim_id):
            return {
                "allowed": False,
                "reason": "wan_claim_required",
                "authority": "none",
                "automatic_write": False,
            }
    if contract.get("redundancy_group") and redundancy_group:
        if contract.get("redundancy_group") != redundancy_group:
            return {
                "allowed": False,
                "reason": "wan_redundancy_group_mismatch",
                "authority": "none",
                "automatic_write": False,
            }
    group = contract.get("redundancy_group") or redundancy_group or "multi-wan"

    by_id: dict[str, dict] = {}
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
        if path_id in by_id:
            prior = by_id[path_id]
            if prior != path:
                return {
                    "allowed": False,
                    "reason": "conflicting_path_observations",
                    "authority": "none",
                    "automatic_write": False,
                    "path": path_id,
                }
            # Duplicate identical rows do not count twice.
            continue
        family = path.get("family")
        if family not in _WAN_FAMILIES:
            return {
                "allowed": False,
                "reason": "wan_family_required",
                "authority": "none",
                "automatic_write": False,
                "path": path_id,
            }
        # PR31-AUD-002: family must match trusted inventory — never text-derived.
        if path_id not in inv_by_id:
            return {"allowed": False, "reason": "wan_path_not_in_trusted_inventory", "authority": "none", "automatic_write": False, "path": path_id}
        if inv_by_id[path_id].get("family") != family:
            return {
                "allowed": False,
                "reason": "wan_family_inventory_mismatch",
                "authority": "none",
                "automatic_write": False,
                "path": path_id,
            }
        by_id[path_id] = path
        status = path.get("status")
        observed = path.get("observed")
        if status in (None, "unknown"):
            return {
                "allowed": False,
                "reason": "wan_path_unknown_not_safe",
                "authority": "none",
                "automatic_write": False,
                "path": path_id,
            }
        if status not in ("healthy", "path_ok", "up"):
            continue
        if not _finite_number(observed) or abs(stamp - float(observed)) > 120:
            return {
                "allowed": False,
                "reason": "wan_path_evidence_stale_or_missing",
                "authority": "none",
                "automatic_write": False,
                "path": path_id,
            }
        # PR31-AUD-003: management connectivity must be independent of path reachability.
        if path.get("management_ok") is not True or path.get("reachability_ok") is not True:
            return {
                "allowed": False,
                "reason": "wan_management_or_reachability_unproven",
                "authority": "none",
                "automatic_write": False,
                "path": path_id,
            }
        if path.get("management_source") != "independent_probe":
            return {
                "allowed": False,
                "reason": "wan_management_not_independent",
                "authority": "none",
                "automatic_write": False,
                "path": path_id,
            }
        healthy.append(path_id)

    if target_path not in by_id:
        return {
            "allowed": False,
            "reason": "wan_target_unknown",
            "authority": "none",
            "automatic_write": False,
        }
    if not healthy:
        return {
            "allowed": False,
            "reason": "wan_healthy_inventory_empty",
            "authority": "none",
            "automatic_write": False,
        }

    if contract.get("require_dual_path") is True:
        families = {by_id[p].get("family") for p in healthy}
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
            "redundancy_group": group,
        }
    surviving = [p for p in healthy if p != target_path]
    if not surviving and targeting_healthy:
        return {
            "allowed": False,
            "reason": "last_healthy_wan_protected",
            "healthy_paths": healthy,
            "authority": "none",
            "automatic_write": False,
            "redundancy_group": group,
        }
    if not isinstance(dispatch, str) or len(dispatch) < 32 or type(fence_token) is not int or fence_token < 1:
        return {
            "allowed": False,
            "reason": "wan_dispatch_fence_required",
            "authority": "none",
            "automatic_write": False,
        }
    if not isinstance(lock_database, str) or not lock_database:
        return {"allowed": False, "reason": "wan_lock_database_required", "authority": "none", "automatic_write": False}
    lock = None
    if lock_database:
        lock = wan_acquire_redundancy_lock(
            lock_database,
            path_id=target_path,
            dispatch=dispatch,
            fence_token=fence_token,
            now=stamp,
        )
        if lock.get("acquired") is not True:
            return {
                "allowed": False,
                "reason": lock.get("reason") or "wan_lock_failed",
                "lock": lock,
                "authority": "none",
                "automatic_write": False,
            }
    admission_token = mint_wan_admission_token(
        dispatch=dispatch,
        fence_token=fence_token,
        operation=operation,
        target_path=target_path,
    )
    return {
        "allowed": True,
        "reason": "ok",
        "healthy_paths": healthy,
        "surviving_paths": surviving,
        "authority": "none",
        "automatic_write": False,
        "admission": "wan_contract",
        "admission_token": admission_token,
        "redundancy_group": group,
        "lock": lock,
        "claim_id": claim_id,
        "binds_execution": True,
    }


TECHNITIUM_CONTRACT_TARGET = "technitium-enrolled-start"
TECHNITIUM_CONTRACT_VERSION = "v1"
TECHNITIUM_ENROLL_OPERATION = "start"
TECHNITIUM_LOCK_GROUP = "technitium-36-23"
TECHNITIUM_PEER_ADDRESSES = {"dns1": "192.168.7.36", "dns2": "192.168.7.23"}


def technitium_acquire_redundancy_lock(
    database: str,
    *,
    peer: str,
    dispatch: str,
    fence_token: int,
    now: float | None = None,
    lease_seconds: float = 30.0,
) -> dict:
    """Durable Technitium redundancy-group lock (PR29) — SQLite, not caller tokens."""
    if peer not in ("dns1", "dns2"):
        return {"acquired": False, "reason": "technitium_peer_invalid"}
    if not isinstance(dispatch, str) or not re.fullmatch(r"[a-f0-9]{64}", dispatch):
        return {"acquired": False, "reason": "dispatch_required"}
    if type(fence_token) is not int or fence_token < 1:
        return {"acquired": False, "reason": "fence_required"}
    stamp = time.time() if now is None else float(now)
    expires = stamp + float(lease_seconds)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS technitium_redundancy_locks(
                group_id TEXT PRIMARY KEY,
                peer TEXT NOT NULL,
                dispatch TEXT NOT NULL,
                fence_token INTEGER NOT NULL,
                acquired REAL NOT NULL,
                expires REAL NOT NULL
            )
            """
        )
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT peer,dispatch,fence_token,expires FROM technitium_redundancy_locks WHERE group_id=?",
            (TECHNITIUM_LOCK_GROUP,),
        ).fetchone()
        if row and float(row[3]) > stamp and (row[0], row[1], row[2]) != (peer, dispatch, fence_token):
            return {
                "acquired": False,
                "reason": "technitium_redundancy_lock_held",
                "lock_holder": row[1],
                "peer": row[0],
            }
        db.execute(
            """
            INSERT INTO technitium_redundancy_locks(group_id,peer,dispatch,fence_token,acquired,expires)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT(group_id) DO UPDATE SET
                peer=excluded.peer,
                dispatch=excluded.dispatch,
                fence_token=excluded.fence_token,
                acquired=excluded.acquired,
                expires=excluded.expires
            """,
            (TECHNITIUM_LOCK_GROUP, peer, dispatch, fence_token, stamp, expires),
        )
    return {
        "acquired": True,
        "reason": "ok",
        "group_id": TECHNITIUM_LOCK_GROUP,
        "peer": peer,
        "dispatch": dispatch,
        "fence_token": fence_token,
        "expires": expires,
    }


def technitium_release_redundancy_lock(
    database: str,
    *,
    peer: str,
    dispatch: str,
    fence_token: int,
    now: float | None = None,
    terminal_ok: bool = False,
    ledger_database: str | None = None,
    fence_database: str | None = None,
    both_dns_verified: bool = False,
) -> dict:
    """Release redundancy lock only after durable verified proof (BUG-XXXIV-004)."""
    if terminal_ok is not True:
        return {"released": False, "reason": "technitium_lock_requires_safe_terminal"}
    if peer not in ("dns1", "dns2"):
        return {"released": False, "reason": "technitium_peer_invalid"}
    if not isinstance(dispatch, str) or not re.fullmatch(r"[a-f0-9]{64}", dispatch):
        return {"released": False, "reason": "dispatch_required"}
    if type(fence_token) is not int or fence_token < 1:
        return {"released": False, "reason": "fence_required"}
    # Naked terminal_ok is insufficient — require durable ledger verified + both-DNS.
    if both_dns_verified is not True:
        return {"released": False, "reason": "both_dns_verified_required"}
    if not ledger_database:
        return {"released": False, "reason": "durable_ledger_required"}
    from .recovery_orchestration import require_durable_rollback_ownership

    ownership = require_durable_rollback_ownership(
        ledger_database,
        dispatch=dispatch,
        fence_database=fence_database or database,
        now=now,
        require_phase="verified",
    )
    if ownership.get("allowed") is not True:
        return {
            "released": False,
            "reason": ownership.get("reason") or "durable_verified_required",
            "ownership": ownership,
        }
    stamp = time.time() if now is None else float(now)
    try:
        with closing(sqlite3.connect(database)) as db, db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS technitium_redundancy_locks(
                    group_id TEXT PRIMARY KEY,
                    peer TEXT NOT NULL,
                    dispatch TEXT NOT NULL,
                    fence_token INTEGER NOT NULL,
                    acquired REAL NOT NULL,
                    expires REAL NOT NULL
                )
                """
            )
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT peer,dispatch,fence_token,expires FROM technitium_redundancy_locks WHERE group_id=?",
                (TECHNITIUM_LOCK_GROUP,),
            ).fetchone()
            if row is None:
                return {"released": True, "reason": "already_absent", "observed": stamp}
            if (row[0], row[1], row[2]) != (peer, dispatch, fence_token):
                return {
                    "released": False,
                    "reason": "technitium_lock_owner_mismatch",
                    "lock_holder": row[1],
                    "peer": row[0],
                }
            db.execute(
                "DELETE FROM technitium_redundancy_locks WHERE group_id=? AND peer=? AND dispatch=? AND fence_token=?",
                (TECHNITIUM_LOCK_GROUP, peer, dispatch, fence_token),
            )
    except sqlite3.Error:
        return {"released": False, "reason": "technitium_lock_db_unavailable"}
    return {"released": True, "reason": "ok", "peer": peer, "dispatch": dispatch, "observed": stamp}


def technitium_redundancy_guard(
    *,
    database: str | None = None,
    requested_peer: str,
    action: str,
    dispatch: str | None = None,
    fence_token: int | None = None,
    independent_peer_probe: Any = None,
    enrollment_database: str | None = None,
    device_id: str | None = None,
    resource_id: str | None = None,
    release_commit_sha: str | None = None,
    expected_record: dict | None = None,
    topology_generation: int | None = None,
    emergency_stop_probe: Any = None,
    # Legacy kwargs retained only to reject caller-trust shortcuts (PR29/PR30).
    dns1: dict | None = None,
    dns2: dict | None = None,
    enrollment_ok: bool | None = None,
    lock_holder: str | None = None,
    request_id: str | None = None,
    now: float | None = None,
) -> dict:
    """Technitium .36/.23 guard — enrollment → lock → fresh peer evidence (PR30).

    Caller-supplied enrollment_ok / lock_holder / request_id / peer health dicts
    are never authoritative. Zone wipe is always denied.
    """
    stamp = time.time() if now is None else float(now)
    act = (action or "").lower()
    if act == "zone_wipe":
        return {"allowed": False, "reason": "technitium_zone_wipe_forbidden", "authority": "none"}
    # BUG-XXXIII-006: start-only — restart/stop/reconfigure are not contracted.
    if act in ("stop", "restart", "reconfigure", "force_reload"):
        return {"allowed": False, "reason": "technitium_start_only" if act == "restart" else "technitium_action_not_contracted", "authority": "none"}
    if act != "start":
        return {"allowed": False, "reason": "technitium_action_not_contracted", "authority": "none"}
    if enrollment_ok is not None or lock_holder is not None or request_id is not None:
        # Explicitly reject trusting caller admission fields.
        if database is None or not callable(independent_peer_probe):
            return {
                "allowed": False,
                "reason": "technitium_caller_admission_rejected",
                "authority": "none",
            }
    if requested_peer not in ("dns1", "dns2"):
        return {"allowed": False, "reason": "technitium_peer_invalid", "authority": "none"}
    if enrollment_database is None:
        return {"allowed": False, "reason": "technitium_enrollment_required", "authority": "none"}
    from .enrollment_lifecycle import computed_contract_digest

    digest = computed_contract_digest(TECHNITIUM_CONTRACT_TARGET, TECHNITIUM_CONTRACT_VERSION)
    if not digest:
        return {"allowed": False, "reason": "technitium_contract_not_registered", "authority": "none"}
    if not callable(emergency_stop_probe):
        return {"allowed": False, "reason": "emergency_stop_evidence_required", "authority": "none"}
    # 1–4: trusted identity + accepted op + enrollment + fence/dispatch.
    if enrollment_database is not None:
        if not device_id or not resource_id or not release_commit_sha:
            return {
                "allowed": False,
                "reason": "technitium_enrollment_identity_required",
                "authority": "none",
            }
        from .enrollment_lifecycle import require_execution_enrollment

        enrolled = require_execution_enrollment(
            enrollment_database,
            target=TECHNITIUM_CONTRACT_TARGET,
            version=TECHNITIUM_CONTRACT_VERSION,
            resource_id=resource_id,
            operation=TECHNITIUM_ENROLL_OPERATION,
            contract_sha256=digest,
            device_id=device_id,
            release_commit_sha=release_commit_sha,
            now=stamp,
        )
        if enrolled.get("allowed") is not True:
            return {
                "allowed": False,
                "reason": enrolled.get("reason") or "technitium_not_enrolled",
                "enrollment": enrolled,
                "authority": "none",
            }
    if database is None or not isinstance(database, str):
        return {"allowed": False, "reason": "technitium_lock_database_required", "authority": "none"}
    if not isinstance(dispatch, str) or type(fence_token) is not int:
        return {"allowed": False, "reason": "technitium_fence_dispatch_required", "authority": "none"}
    if not callable(independent_peer_probe):
        return {"allowed": False, "reason": "technitium_independent_probe_required", "authority": "none"}

    # 5: acquire redundancy-group lock BEFORE peer probe (PR30-AUD-003).
    lock = technitium_acquire_redundancy_lock(
        database,
        peer=requested_peer,
        dispatch=dispatch,
        fence_token=fence_token,
        now=stamp,
    )
    if lock.get("acquired") is not True:
        return {
            "allowed": False,
            "reason": lock.get("reason") or "technitium_lock_failed",
            "lock": lock,
            "authority": "none",
        }

    # 6: fresh independent surviving-peer evidence (structured).
    other_key = "dns2" if requested_peer == "dns1" else "dns1"
    from .production_adapter_runtime import collect_technitium_peer

    other = collect_technitium_peer(
        peer=other_key,
        probe=independent_peer_probe,
        expected_record=expected_record,
        topology_generation=topology_generation,
        now=stamp,
    )
    if other.get("status") == "Unreachable":
        return {
            "allowed": False,
            "reason": "technitium_peer_probe_failed",
            "detail": other.get("reason"),
            "authority": "none",
            "other": other_key,
            "peer_evidence": other,
            "lock": lock,
        }
    if other.get("status") == "Unknown" and other.get("reason") == "probe_payload_invalid":
        return {
            "allowed": False,
            "reason": "technitium_peer_probe_invalid",
            "authority": "none",
            "peer_evidence": other,
            "lock": lock,
        }
    if other.get("udp_ok") is not True or other.get("tcp_ok") is not True or other.get("peer_healthy") is not True:
        return {
            "allowed": False,
            "reason": "technitium_healthy_peer_required",
            "authority": "none",
            "other": other_key,
            "peer_evidence": other,
            "lock": lock,
        }

    # 7: Emergency Stop revalidation.
    if callable(emergency_stop_probe):
        try:
            stopped = emergency_stop_probe()
        except Exception:
            stopped = True
        if stopped is not False:
            return {
                "allowed": False,
                "reason": "emergency_stop_active_or_unknown",
                "authority": "none",
                "lock": lock,
            }

    # 8: revalidate enrollment after lock+probe.
    if enrollment_database is not None:
        from .enrollment_lifecycle import require_execution_enrollment

        enrolled2 = require_execution_enrollment(
            enrollment_database,
            target=TECHNITIUM_CONTRACT_TARGET,
            version=TECHNITIUM_CONTRACT_VERSION,
            resource_id=resource_id,
            operation=TECHNITIUM_ENROLL_OPERATION,
            contract_sha256=digest,
            device_id=device_id,
            release_commit_sha=release_commit_sha,
            now=stamp,
        )
        if enrolled2.get("allowed") is not True:
            return {
                "allowed": False,
                "reason": "technitium_enrollment_revalidation_failed",
                "enrollment": enrolled2,
                "authority": "none",
                "lock": lock,
            }

    return {
        "allowed": True,
        "reason": "ok",
        "authority": "none",
        "lock": lock,
        "peer": requested_peer,
        "peer_address": TECHNITIUM_PEER_ADDRESSES.get(requested_peer),
        "healthy_peer": other_key,
        "peer_evidence": other,
        "contract_target": TECHNITIUM_CONTRACT_TARGET,
        "enroll_operation": TECHNITIUM_ENROLL_OPERATION,
        "mutation_pending_engine": True,
        "binds_execution": True,
    }


def technitium_dual_disruptive_guard(*, dns1_action: str | None, dns2_action: str | None) -> dict:
    """Block simultaneous disruptive actions against Technitium .36/.23."""
    # start is disruptive when paired with peer stop/restart/wipe (BUG-006 start-only path).
    disruptive = {"start", "restart", "stop", "reconfigure", "zone_wipe", "force_reload"}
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
            "id": "loki",
            "priority": 5,
            "topology_default": None,
            "monitor_api": "monitoring_direct_health loki /ready",
            "recovery_rpc": "full_auto_docker_start",
            "recovery_path": "monitoring forward recovery (enrolled)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "cloudflare_tunnel",
            "priority": 6,
            "topology_default": None,
            "monitor_api": "api.cloudflare.com /client/v4/user/tokens/verify",
            "recovery_rpc": "full_auto_docker_start",
            "recovery_path": "cloudflare_auto (cloudflared)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
        },
        {
            "id": "mikrotik",
            "priority": 7,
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
            "priority": 8,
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
            "priority": 9,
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
            "priority": 10,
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
            "priority": 11,
            "topology_default": None,
            "monitor_api": "wan_health / starlink probes",
            "recovery_rpc": "wan_controller_helper candidate",
            "recovery_path": "observe + helper (no dish mutate)",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "teltonika",
            "priority": 12,
            "topology_default": None,
            "monitor_api": "multi-WAN / teltonika probes",
            "recovery_rpc": "wan_controller_helper candidate",
            "recovery_path": "observe + helper",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "homebridge",
            "priority": 13,
            "topology_default": None,
            "monitor_api": "homebridge health adapters",
            "recovery_rpc": "restricted noncritical helper",
            "recovery_path": "safety-blocked actions default",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "ubuntu_nuc",
            "priority": 14,
            "topology_default": None,
            "monitor_api": "nuc_control_plane + ubuntu_host_adapter (not raspberry_pi)",
            "recovery_rpc": "ubuntu_self_heal / systemd_docker_start",
            "recovery_path": "host-helper-v1 (production reboot disabled)",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
            "not_raspberry_pi": True,
        },
        {
            "id": "raspberry_pi",
            "priority": 15,
            "topology_default": None,
            "monitor_api": "raspberry_pi_fleet / custom HTTP",
            "recovery_rpc": "host self-heal (lab disabled by default)",
            "recovery_path": "per-API enrollment",
            "physical_writes": "blocked_until_accepted",
            "invented_endpoints": False,
            "not_ubuntu_nuc": True,
        },
        {
            "id": "fibaro",
            "priority": 16,
            "topology_default": None,
            "monitor_api": "fibaro_health",
            "recovery_rpc": "fibaro_restart_helper (QA)",
            "recovery_path": "noncritical helper",
            "physical_writes": "NO-GO",
            "invented_endpoints": False,
        },
        {
            "id": "malachov",
            "priority": 17,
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
