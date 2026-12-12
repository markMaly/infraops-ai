"""FR-08 — digital twin briefing for UI (observed vs desired, blast radius).

Advisory only. Never authorizes mutation. Missing evidence stays unavailable.
"""
from __future__ import annotations

from typing import Any


def twin_brief(
    *,
    observed: dict[str, Any] | None = None,
    desired: dict[str, Any] | None = None,
    impact: dict[str, Any] | list | None = None,
) -> dict[str, Any]:
    claims: list[dict[str, Any]] = []
    if observed is None:
        claims.append({"kind": "unknown", "text": "Observed twin state unavailable.", "source": "observed"})
    elif isinstance(observed, dict):
        nodes = observed.get("nodes") or observed.get("devices") or observed.get("resources")
        if isinstance(nodes, list):
            claims.append(
                {
                    "kind": "confirmed",
                    "text": f"Observed twin reports {len(nodes)} resource(s).",
                    "source": "observed",
                }
            )
        else:
            claims.append(
                {
                    "kind": "confirmed",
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
                "kind": "confirmed",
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

    return {
        "ok": True,
        "claims": claims,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "requires_simulation_before_apply": True,
    }
