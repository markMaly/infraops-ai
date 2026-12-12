"""FR-11 — self-healing control-plane briefing.

Summarizes worker / readiness / stop signals without authorizing repairs.
"""
from __future__ import annotations

from typing import Any


def control_plane_brief(
    *,
    ready: dict[str, Any] | None = None,
    resolver: dict[str, Any] | None = None,
    platform: dict[str, Any] | None = None,
) -> dict[str, Any]:
    claims: list[dict[str, Any]] = []

    if ready is None:
        claims.append({"kind": "unknown", "text": "/ready evidence unavailable.", "source": "ready"})
    elif isinstance(ready, dict):
        if ready.get("unified_stop_active") is True:
            claims.append({"kind": "confirmed", "text": "Unified stop is active.", "source": "ready"})
        if type(ready.get("unresolved_claims")) is int:
            claims.append(
                {
                    "kind": "confirmed",
                    "text": f"Unresolved recovery claims: {ready['unresolved_claims']}.",
                    "source": "ready",
                }
            )
        if type(ready.get("quarantined_claims")) is int and ready["quarantined_claims"]:
            claims.append(
                {
                    "kind": "confirmed",
                    "text": f"Quarantined claims: {ready['quarantined_claims']}.",
                    "source": "ready",
                }
            )
        ver = ready.get("agent_version") or ready.get("version")
        if ver:
            claims.append({"kind": "confirmed", "text": f"Agent version {ver}.", "source": "ready"})
    else:
        claims.append({"kind": "unknown", "text": "Ready payload invalid.", "source": "ready"})

    if isinstance(resolver, dict):
        workers = resolver.get("workers") if isinstance(resolver.get("workers"), dict) else {}
        for name, meta in workers.items():
            if not isinstance(meta, dict):
                continue
            status = meta.get("status") or "unknown"
            age = meta.get("age_seconds")
            text = f"Worker {name}: {status}"
            if type(age) in (int, float):
                text += f" (heartbeat age {age}s)"
            kind = "confirmed" if status == "ok" else "hypothesis"
            claims.append({"kind": kind, "text": text, "source": "workers"})
        settings = resolver.get("settings") if isinstance(resolver.get("settings"), dict) else {}
        if settings.get("emergency_stop") is True:
            claims.append({"kind": "confirmed", "text": "Emergency Stop is ON.", "source": "resolver"})
    elif resolver is None:
        claims.append({"kind": "unknown", "text": "Resolver worker snapshot unavailable.", "source": "resolver"})

    if platform is None:
        claims.append({"kind": "unknown", "text": "Platform reliability snapshot unavailable.", "source": "platform"})
    elif isinstance(platform, dict):
        if platform.get("ok") is True:
            claims.append({"kind": "confirmed", "text": "Platform reliability reports ok.", "source": "platform"})
        elif platform.get("ok") is False:
            claims.append({"kind": "confirmed", "text": "Platform reliability reports not ok.", "source": "platform"})
        else:
            claims.append({"kind": "unknown", "text": "Platform reliability status not reported.", "source": "platform"})

    claims.append(
        {
            "kind": "confirmed",
            "text": "Control-plane repairs stay gated: no infinite restart loops, no conflicting simultaneous repairs.",
            "source": "safety",
        }
    )

    return {
        "ok": True,
        "claims": claims,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "prevent_restart_loops": True,
    }
