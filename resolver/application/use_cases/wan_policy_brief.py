"""FR-07 — WAN policy briefing (Starlink preferred, Teltonika failover).

Advisory only. Does not overwrite Multi-WAN controllers or invent probe data.
"""
from __future__ import annotations

from typing import Any


def wan_policy_brief(
    *,
    probes: list | dict | None = None,
    preferred: str = "starlink",
    failover: str = "teltonika",
) -> dict[str, Any]:
    claims: list[dict[str, Any]] = []
    claims.append(
        {
            "kind": "confirmed",
            "text": f"Configured preferred WAN policy: {preferred}; failover: {failover}.",
            "source": "policy",
        }
    )
    claims.append(
        {
            "kind": "confirmed",
            "text": "Autonomous WAN changes require enrollment, reachability checks, rollback, and cooldown.",
            "source": "safety",
        }
    )

    rows: list = []
    if isinstance(probes, dict):
        rows = probes.get("probes") if isinstance(probes.get("probes"), list) else []
    elif isinstance(probes, list):
        rows = probes
    elif probes is None:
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
        "preferred_wan": preferred,
        "failover_wan": failover,
        "claims": claims,
        "authority": "none",
        "overwrites_multiwan_v10": False,
        "invented_data": False,
        "physical_writes": False,
    }
