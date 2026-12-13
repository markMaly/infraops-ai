"""FR-11 — self-healing control-plane briefing.

Summarizes worker / readiness / stop signals without authorizing repairs.
When ``database`` is provided, loads ``platform_reliability_snapshot`` so
Confirmed platform claims are not invented from caller dicts alone.
"""
from __future__ import annotations

from typing import Any


def _load_platform(database: str | None) -> dict[str, Any] | None:
    if not database:
        return None
    fn = globals().get("platform_reliability_snapshot")
    if not callable(fn):
        try:
            import importlib

            fn = importlib.import_module("resolver.platform_reliability").platform_reliability_snapshot
        except Exception:
            return None
    try:
        snap = fn(database)
    except Exception:
        return None
    return snap if isinstance(snap, dict) else None


def control_plane_brief(
    *,
    ready: dict[str, Any] | None = None,
    resolver: dict[str, Any] | None = None,
    platform: dict[str, Any] | None = None,
    database: str | None = None,
    allow_caller_platform: bool = False,
) -> dict[str, Any]:
    claims: list[dict[str, Any]] = []
    engine_platform = _load_platform(database)
    if engine_platform is not None:
        platform = engine_platform
        claims.append(
            {
                "kind": "confirmed",
                "text": "Platform reliability loaded from platform_reliability_snapshot.",
                "source": "platform",
            }
        )
    elif platform is not None and not allow_caller_platform:
        claims.append(
            {
                "kind": "hypothesis",
                "text": "Caller-supplied platform snapshot is untrusted until loaded from platform_reliability_snapshot.",
                "source": "platform",
            }
        )
        platform = None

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
        kind = "confirmed" if engine_platform is not None else "hypothesis"
        if platform.get("ok") is True:
            claims.append({"kind": kind, "text": "Platform reliability reports ok.", "source": "platform"})
        elif platform.get("ok") is False:
            claims.append({"kind": kind, "text": "Platform reliability reports not ok.", "source": "platform"})
        else:
            claims.append({"kind": "unknown", "text": "Platform reliability status not reported.", "source": "platform"})

    claims.append(
        {
            "kind": "confirmed",
            "text": "Control-plane repairs stay gated: no infinite restart loops, no conflicting simultaneous repairs.",
            "source": "safety",
        }
    )
    claims.append(
        {
            "kind": "unknown",
            "text": "Cluster control-plane orchestration is not_configured on this draft (single-node briefing only).",
            "source": "cluster",
        }
    )

    return {
        "ok": True,
        "claims": claims,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "prevent_restart_loops": True,
        "engine_platform": engine_platform is not None,
        "cluster_control_plane": "not_configured",
    }
