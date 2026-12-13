"""FR-07 — WAN policy briefing from the Multi-WAN policy authority.

Advisory only. Does not overwrite Multi-WAN controllers or invent probe data.

BUG-FR-007: preferred / active / failover WAN are read from enrollment or
multiwan_snapshot — never hard-coded as authoritative production state.
"""
from __future__ import annotations

import logging
from typing import Any

_LOG = logging.getLogger("infraops.wan_policy_brief")

# Documented site defaults used only when no enrollment/snapshot exists.
_DOCUMENTED_DEFAULT_PREFERRED = "starlink"
_DOCUMENTED_DEFAULT_FAILOVER = "teltonika"


def _roles_from_snapshot(snapshot: dict[str, Any] | None) -> tuple[str | None, str | None, str | None]:
    if not isinstance(snapshot, dict):
        return None, None, None
    preferred = snapshot.get("preferred")
    if not isinstance(preferred, str) or not preferred.strip():
        preferred = None
    paths = snapshot.get("paths") if isinstance(snapshot.get("paths"), dict) else {}
    failover = None
    active = None
    for ident, path in paths.items():
        if not isinstance(path, dict):
            continue
        role = path.get("role")
        if role == "backup" and failover is None:
            failover = str(ident)
        elif role == "standby" and failover is None:
            failover = str(ident)
        wan_status = path.get("wan_status")
        if wan_status == "healthy" and active is None:
            active = str(ident)
        if path.get("active") is True:
            active = str(ident)
    if active is None and isinstance(snapshot.get("active"), str):
        active = snapshot["active"]
    return preferred, active, failover


def _roles_from_enrollment(enrollment: list | None) -> tuple[str | None, str | None]:
    if not isinstance(enrollment, list):
        return None, None
    preferred = None
    failover = None
    try:
        from resolver.multiwan_intelligence import multiwan_enrollment

        specs = multiwan_enrollment(enrollment)
    except Exception as exc:  # noqa: BLE001
        _LOG.warning("wan_policy_enrollment_invalid: %s", type(exc).__name__)
        return None, None
    for ident, spec in specs.items():
        if spec.get("role") == "primary":
            preferred = ident
        elif spec.get("role") in ("backup", "standby") and failover is None:
            failover = ident
    return preferred, failover


def resolve_wan_policy(
    *,
    enrollment: list | None = None,
    multiwan_snapshot: dict | None = None,
    preferred: str | None = None,
    failover: str | None = None,
) -> dict[str, Any]:
    """Resolve preferred/active/failover WAN without inventing production state."""
    snap_preferred, snap_active, snap_failover = _roles_from_snapshot(multiwan_snapshot)
    enr_preferred, enr_failover = _roles_from_enrollment(enrollment)

    resolved_preferred = preferred or snap_preferred or enr_preferred
    resolved_failover = failover or snap_failover or enr_failover
    source = "explicit"
    if preferred or failover:
        source = "explicit"
    elif snap_preferred or snap_failover:
        source = "multiwan_snapshot"
    elif enr_preferred or enr_failover:
        source = "enrollment"
    else:
        source = "documented_default"
        resolved_preferred = _DOCUMENTED_DEFAULT_PREFERRED
        resolved_failover = _DOCUMENTED_DEFAULT_FAILOVER

    return {
        "preferred_wan": resolved_preferred,
        "failover_wan": resolved_failover,
        "active_wan": snap_active,
        "policy_source": source,
        "overwrites_multiwan_v10": False,
        "authority": "none" if source == "documented_default" else source,
        "invented_data": source == "documented_default",
    }


def wan_policy_brief(
    *,
    probes: list | dict | None = None,
    preferred: str | None = None,
    failover: str | None = None,
    enrollment: list | None = None,
    multiwan_snapshot: dict | None = None,
) -> dict[str, Any]:
    policy = resolve_wan_policy(
        enrollment=enrollment,
        multiwan_snapshot=multiwan_snapshot,
        preferred=preferred,
        failover=failover,
    )
    preferred_wan = policy["preferred_wan"]
    failover_wan = policy["failover_wan"]
    active_wan = policy["active_wan"]

    claims: list[dict[str, Any]] = []
    claim_kind = "hypothesis" if policy["invented_data"] else "confirmed"
    claims.append(
        {
            "kind": claim_kind,
            "text": (
                f"Preferred WAN: {preferred_wan}; failover: {failover_wan}"
                f" (source={policy['policy_source']})."
            ),
            "source": policy["policy_source"],
        }
    )
    if active_wan:
        claims.append(
            {
                "kind": "confirmed",
                "text": f"Active WAN path (observed): {active_wan}.",
                "source": "multiwan_snapshot",
            }
        )
    else:
        claims.append(
            {
                "kind": "unknown",
                "text": "Active WAN path not reported by policy authority.",
                "source": "multiwan_snapshot",
            }
        )
    claims.append(
        {
            "kind": "confirmed",
            "text": "Autonomous WAN changes require enrollment, reachability checks, rollback, and cooldown.",
            "source": "safety",
        }
    )
    claims.append(
        {
            "kind": "confirmed",
            "text": "Existing Multi-WAN V10 controller is not overwritten by this briefing.",
            "source": "safety",
        }
    )

    rows: list = []
    if isinstance(probes, dict):
        rows = probes.get("probes") if isinstance(probes.get("probes"), list) else []
    elif isinstance(probes, list):
        rows = probes
    elif probes is None and multiwan_snapshot is None:
        claims.append(
            {
                "kind": "unknown",
                "text": "WAN probe evidence unavailable — no path health invented.",
                "source": "wan_health",
            }
        )

    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or row.get("path") or "path")
        ok = row.get("ok")
        if ok is True:
            claims.append({"kind": "confirmed", "text": f"{name}: probe OK.", "source": "wan_health"})
        elif ok is False:
            claims.append({"kind": "confirmed", "text": f"{name}: probe failed.", "source": "wan_health"})
        else:
            claims.append({"kind": "unknown", "text": f"{name}: probe status not reported.", "source": "wan_health"})

        for metric in ("loss", "latency", "jitter"):
            if metric in row and row[metric] is not None:
                claims.append(
                    {
                        "kind": "hypothesis",
                        "text": f"{name} {metric}={row[metric]} — review before path change.",
                        "source": "wan_health",
                    }
                )

    return {
        "ok": True,
        "feature": "JI-06",
        "preferred_wan": preferred_wan,
        "failover_wan": failover_wan,
        "active_wan": active_wan,
        "policy_source": policy["policy_source"],
        "claims": claims,
        "authority": policy["authority"],
        "overwrites_multiwan_v10": False,
        "execution_authorization": False,
        "invented_data": policy["invented_data"],
        "physical_writes": False,
    }
