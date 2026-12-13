"""FR-08 — digital twin briefing for UI (observed vs desired, blast radius).

Advisory only. Never authorizes mutation. Missing evidence stays unavailable.
BUG-FR-013: load digital_twin_snapshot when database is provided — never invent
Confirmed twin claims from untrusted caller dicts alone.
"""
from __future__ import annotations

from typing import Any


def _load_snapshot(database: str | None) -> dict[str, Any] | None:
    if not database:
        return None
    fn = globals().get("digital_twin_snapshot")
    if not callable(fn):
        # Package-mode only via importlib so staged artifacts stay import-free.
        try:
            import importlib

            fn = importlib.import_module("resolver.digital_twin").digital_twin_snapshot
        except Exception:
            return None
    try:
        snap = fn(database)
    except Exception:
        return None
    return snap if isinstance(snap, dict) else None


def _simulate_blast(target: str | None, scope: str | None) -> dict[str, Any] | None:
    if not target:
        return None
    fn = globals().get("simulate_twin_change")
    if not callable(fn):
        try:
            import importlib

            fn = importlib.import_module("resolver.digital_twin").simulate_twin_change
        except Exception:
            return None
    try:
        result = fn(target, scope or "service")
    except Exception:
        return None
    return result if isinstance(result, dict) else None


def twin_brief(
    *,
    observed: dict[str, Any] | None = None,
    desired: dict[str, Any] | None = None,
    impact: dict[str, Any] | list | None = None,
    database: str | None = None,
    allow_caller_observed: bool = False,
    simulate_target: str | None = None,
    simulate_scope: str | None = None,
) -> dict[str, Any]:
    claims: list[dict[str, Any]] = []
    simulation = None
    engine_snap = _load_snapshot(database)
    if engine_snap is not None:
        observed = engine_snap
        claims.append(
            {
                "kind": "confirmed",
                "text": "Observed twin loaded from digital_twin_snapshot.",
                "source": "digital_twin",
            }
        )
    elif observed is not None and not allow_caller_observed:
        # Refuse Confirmed claims from arbitrary caller payloads (BUG-FR-013).
        claims.append(
            {
                "kind": "hypothesis",
                "text": "Caller-supplied observed twin is untrusted until loaded from digital_twin_snapshot.",
                "source": "observed",
            }
        )
        observed = None

    if observed is None:
        claims.append({"kind": "unknown", "text": "Observed twin state unavailable.", "source": "observed"})
    elif isinstance(observed, dict):
        nodes = observed.get("nodes") or observed.get("devices") or observed.get("resources")
        if isinstance(nodes, list):
            claims.append(
                {
                    "kind": "confirmed" if engine_snap is not None else "hypothesis",
                    "text": f"Observed twin reports {len(nodes)} resource(s).",
                    "source": "observed",
                }
            )
        else:
            claims.append(
                {
                    "kind": "confirmed" if engine_snap is not None else "hypothesis",
                    "text": "Observed twin payload present.",
                    "source": "observed",
                }
            )
    else:
        claims.append({"kind": "unknown", "text": "Observed twin payload invalid.", "source": "observed"})

    if desired is None:
        claims.append({"kind": "unknown", "text": "Desired state not supplied.", "source": "desired"})
    elif isinstance(desired, dict):
        claims.append(
            {
                "kind": "hypothesis",
                "text": "Desired state is tracked separately from observed state.",
                "source": "desired",
            }
        )
        drift = desired.get("drift") or desired.get("noncompliant")
        if isinstance(drift, list) and drift:
            claims.append(
                {
                    "kind": "hypothesis",
                    "text": f"{len(drift)} desired-state deviation(s) require review before change.",
                    "source": "desired",
                }
            )
    else:
        claims.append({"kind": "unknown", "text": "Desired state payload invalid.", "source": "desired"})

    if impact is None and simulate_target:
        simulation = _simulate_blast(simulate_target, simulate_scope)
        if simulation is not None:
            impact = simulation
            claims.append(
                {
                    "kind": "hypothesis",
                    "text": f"Blast-radius simulation for {simulate_target} (simulation_only).",
                    "source": "simulation",
                }
            )

    blast = None
    if isinstance(impact, dict):
        blast = impact.get("blast_radius") or impact.get("affected") or impact.get("dependencies")
    elif isinstance(impact, list):
        blast = impact
    if blast is None and impact is None:
        claims.append(
            {
                "kind": "unknown",
                "text": "Blast-radius / change-impact evidence unavailable.",
                "source": "impact",
            }
        )
    elif isinstance(blast, list):
        claims.append(
            {
                "kind": "hypothesis",
                "text": f"Estimated blast radius covers {len(blast)} dependent resource(s) — simulate before apply.",
                "source": "impact",
            }
        )
    elif blast is not None:
        claims.append(
            {
                "kind": "hypothesis",
                "text": "Change-impact evidence present — review simulation before execution.",
                "source": "impact",
            }
        )

    claims.append(
        {
            "kind": "confirmed",
            "text": "Software twin simulation is advisory-only; continuous full-platform apply stays disabled.",
            "source": "platform",
        }
    )

    return {
        "ok": True,
        "claims": claims,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "requires_simulation_before_apply": True,
        "full_twin_platform": False,
        "simulation": simulation,
        "simulation_only": True,
    }
