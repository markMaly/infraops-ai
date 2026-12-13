"""JI-15 — Cascading failure protection precheck.

Coordinates blast-radius, Emergency Stop, DNS peer fencing signals, and
distributed-incident conflict hints before any recovery *recommendation*.
Never authorizes execution; never marks resolved on HTTP 200 alone.
"""
from __future__ import annotations

import time
from typing import Any


def _call(module: str, name: str, *args, **kwargs):
    fn = globals().get(name)
    if not callable(fn):
        try:
            import importlib

            fn = getattr(importlib.import_module(module), name)
        except Exception:
            return None
    try:
        return fn(*args, **kwargs)
    except Exception:
        return None


def cascade_protection_precheck(
    *,
    target: str | None = None,
    dependencies: dict[str, list[str]] | None = None,
    critical: list[str] | None = None,
    management: list[str] | None = None,
    monitoring: list[str] | None = None,
    recovery: list[str] | None = None,
    operation_scope: str = "service",
    emergency_stop: bool = False,
    unified_stop_active: bool = False,
    dns_peer_uncertain: bool = False,
    conflicting_plans: list[dict[str, Any]] | None = None,
    grafana_available: bool | None = None,
    management_verified: bool | None = None,
    http_status_ok: bool | None = None,
    evidence_packs: dict[str, Any] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Fail-closed precheck for cascade-sensitive recovery planning."""
    now = time.time() if now is None else float(now)
    blocks: list[dict[str, Any]] = []
    claims: list[dict[str, Any]] = []
    impact = None

    if emergency_stop or unified_stop_active:
        blocks.append(
            {
                "code": "emergency_stop",
                "detail": "Emergency Stop / unified stop is active — recovery recommendations halt.",
            }
        )
        claims.append(
            {
                "kind": "confirmed",
                "text": "Emergency Stop blocks cascading recovery recommendations.",
                "source": "stop",
            }
        )

    if dns_peer_uncertain:
        blocks.append(
            {
                "code": "dns_peer_uncertain",
                "detail": "DNS peer protection marks surviving peer uncertain — refuse dual-path cascade.",
            }
        )
        claims.append(
            {
                "kind": "confirmed",
                "text": "DNS peer uncertainty blocks cascade-sensitive DNS remediations.",
                "source": "dns_peer_protection",
            }
        )

    conflicts = [c for c in (conflicting_plans or []) if isinstance(c, dict)]
    if conflicts:
        blocks.append(
            {
                "code": "conflicting_plans",
                "detail": f"{len(conflicts)} conflicting plan(s) present — refuse concurrent cascade actions.",
                "plans": [
                    {"id": c.get("id"), "target": c.get("target"), "phase": c.get("phase")}
                    for c in conflicts[:20]
                ],
            }
        )
        claims.append(
            {
                "kind": "confirmed",
                "text": "Conflicting recovery plans detected.",
                "source": "plans",
            }
        )

    if grafana_available is False:
        claims.append(
            {
                "kind": "confirmed",
                "text": "Grafana unavailable — not treated as healthy infrastructure.",
                "source": "grafana",
            }
        )
        # Observability gap raises risk but does not alone authorize anything.
        blocks.append(
            {
                "code": "grafana_unavailable",
                "detail": "Monitoring plane unavailable; cascade decisions require independent probes.",
            }
        )

    if http_status_ok is True:
        claims.append(
            {
                "kind": "confirmed",
                "text": "HTTP 200 alone is never sufficient verification for cascade clearance.",
                "source": "verification",
            }
        )

    if target and isinstance(dependencies, dict):
        try:
            impact = _call(
                "resolver.change_impact",
                "change_impact",
                target,
                dependencies,
                list(critical or []),
                list(management or []),
                operation_scope,
                monitoring=list(monitoring or []),
                recovery=list(recovery or []),
            )
        except Exception as exc:  # noqa: BLE001
            blocks.append(
                {
                    "code": "impact_invalid",
                    "detail": f"Blast-radius enrollment rejected: {type(exc).__name__}",
                }
            )
            impact = None

        if isinstance(impact, dict):
            depth = impact.get("cascading_depth")
            risk = impact.get("risk")
            claims.append(
                {
                    "kind": "confirmed",
                    "text": f"Blast radius risk={risk}, cascading_depth={depth}.",
                    "source": "change_impact",
                }
            )
            if risk in ("critical", "unknown") or (
                type(depth) in (int, float) and depth >= 3
            ):
                blocks.append(
                    {
                        "code": "blast_radius",
                        "detail": "Critical/unknown or deep cascading blast radius — fail closed.",
                        "impact": {
                            "risk": risk,
                            "cascading_depth": depth,
                            "affected": impact.get("affected"),
                            "critical_affected": impact.get("critical_affected"),
                            "recovery_capability_affected": impact.get(
                                "recovery_capability_affected"
                            ),
                        },
                    }
                )
            gate = _call(
                "resolver.change_impact",
                "impact_policy_gate",
                impact,
                management_verified is True,
            )
            if gate is not True:
                blocks.append(
                    {
                        "code": "impact_policy_gate",
                        "detail": "impact_policy_gate refused (management verification / risk).",
                    }
                )
    elif target:
        blocks.append(
            {
                "code": "dependencies_required",
                "detail": "Target supplied without enrolled dependency map — cascade unknown.",
            }
        )
        claims.append(
            {
                "kind": "unknown",
                "text": "Dependency map unavailable for target — cascade risk unknown.",
                "source": "change_impact",
            }
        )

    # Shared UX-19 packs: never treat Grafana resolve as verification.
    if isinstance(evidence_packs, dict):
        for pack in evidence_packs.get("packs") or []:
            if not isinstance(pack, dict):
                continue
            if pack.get("grafana_resolved_is_not_verification"):
                claims.append(
                    {
                        "kind": "confirmed",
                        "text": "Evidence pack asserts Grafana resolve ≠ independent verification.",
                        "source": "incident_evidence_pack",
                    }
                )
                break

    allowed = not blocks
    return {
        "ok": True,
        "feature": "JI-15",
        "allowed": allowed,
        "blocked": not allowed,
        "blocks": blocks,
        "claims": claims,
        "impact": impact,
        "recovery_recommendation": (
            "proceed_with_independent_verification" if allowed else "halt_cascade_sensitive_actions"
        ),
        "http_200_is_not_verification": True,
        "grafana_unavailable_means_healthy": False,
        "execution_authorization": False,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "parallel_db": False,
        "ji_contract": "ux19_ji_shared_v1",
        "observed_at": now,
    }
