"""FR-11 software-completable control-plane self-healing planner (audit R2 B).

Plans gated repairs from worker/readiness signals. Never authorizes physical
writes or infinite restart loops. Cluster orchestration remains not_configured.
"""
from __future__ import annotations

from typing import Any


def plan_control_plane_repairs(
    *,
    ready: dict[str, Any] | None = None,
    resolver: dict[str, Any] | None = None,
    emergency_stop: bool | None = None,
) -> dict[str, Any]:
    claims: list[dict[str, Any]] = []
    actions: list[dict[str, Any]] = []
    stop = emergency_stop
    if stop is None and isinstance(resolver, dict):
        settings = resolver.get("settings") if isinstance(resolver.get("settings"), dict) else {}
        stop = settings.get("emergency_stop") is True
    if stop is True:
        claims.append(
            {
                "kind": "confirmed",
                "text": "Emergency Stop blocks autonomous control-plane repairs.",
                "source": "safety",
            }
        )
        return {
            "ok": True,
            "actions": [],
            "claims": claims,
            "authority": "none",
            "physical_writes": False,
            "prevent_restart_loops": True,
            "cluster_control_plane": "not_configured",
            "autonomous_execution": False,
        }

    workers = {}
    if isinstance(resolver, dict) and isinstance(resolver.get("workers"), dict):
        workers = resolver["workers"]
    for name, meta in workers.items():
        if not isinstance(meta, dict):
            continue
        status = str(meta.get("status") or "unknown")
        restarts = meta.get("restart_count")
        if status in ("failed", "stopped", "unhealthy"):
            if type(restarts) in (int, float) and restarts >= 3:
                claims.append(
                    {
                        "kind": "hypothesis",
                        "text": f"Worker {name} unhealthy with restart_count={restarts}; restart suppressed.",
                        "source": "workers",
                    }
                )
                actions.append(
                    {
                        "worker": name,
                        "action": "suppress_restart",
                        "reason": "restart_loop_guard",
                        "authorized": False,
                    }
                )
            else:
                claims.append(
                    {
                        "kind": "hypothesis",
                        "text": f"Worker {name} reports {status}; propose supervised restart.",
                        "source": "workers",
                    }
                )
                actions.append(
                    {
                        "worker": name,
                        "action": "propose_supervised_restart",
                        "reason": status,
                        "authorized": False,
                        "requires_operator": True,
                    }
                )

    if isinstance(ready, dict) and ready.get("unified_stop_active") is True:
        actions = []
        claims.append(
            {
                "kind": "confirmed",
                "text": "Unified stop active — no repair proposals.",
                "source": "ready",
            }
        )

    claims.append(
        {
            "kind": "confirmed",
            "text": "Control-plane healing plans never auto-execute; operator/fencing required.",
            "source": "safety",
        }
    )
    return {
        "ok": True,
        "actions": actions,
        "claims": claims,
        "authority": "none",
        "physical_writes": False,
        "prevent_restart_loops": True,
        "cluster_control_plane": "not_configured",
        "autonomous_execution": False,
        "invented_data": False,
    }
