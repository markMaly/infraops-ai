"""FR-12 — daily infrastructure briefing from existing evidence packs."""
from __future__ import annotations

from typing import Any

from resolver.application.use_cases.control_plane_brief import control_plane_brief
from resolver.application.use_cases.incident_explanations import explain_incidents
from resolver.application.use_cases.wan_policy_brief import wan_policy_brief


def daily_infrastructure_briefing(
    *,
    incidents: list | None = None,
    wan: dict | list | None = None,
    ready: dict | None = None,
    resolver: dict | None = None,
    platform: dict | None = None,
    question: str = "What happened overnight?",
) -> dict[str, Any]:
    incident_block = explain_incidents(incidents)
    wan_block = wan_policy_brief(probes=wan)
    control_block = control_plane_brief(ready=ready, resolver=resolver, platform=platform)
    lines = [
        f"Briefing: {question}",
        "Confirmed / hypothesis / unknown claims below are evidence-bound only.",
    ]
    if incident_block.get("ok"):
        lines.append(f"Incidents explained: {incident_block.get('count', 0)}")
    else:
        lines.append(f"Incidents: {incident_block.get('reason', 'unavailable')}")
    return {
        "ok": True,
        "question": question,
        "answer": "\n".join(lines),
        "incidents": incident_block,
        "wan": wan_block,
        "control_plane": control_block,
        "authority": "none",
        "invented_data": False,
        "requires_safety_validation": True,
    }
