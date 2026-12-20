"""Real Grafana integration probe adapter — wraps grafana_integration_health.

Never fabricates healthy incident zeros when Grafana is down.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable, Mapping

ProbeFn = Callable[[], Mapping[str, Any]]
HealthFn = Callable[..., Mapping[str, Any]]


class GrafanaIntegrationProbeAdapter:
    """GrafanaProbePort over grafana_integration_health (+ injectable probe)."""

    def __init__(
        self,
        *,
        database: str | Path | None = None,
        inbox: str | Path | None = None,
        probe: ProbeFn | None = None,
        health: HealthFn | None = None,
    ) -> None:
        self._database = database
        self._inbox = inbox
        self._probe = probe
        self._health = health

    def probe(self, *, now: float | None = None) -> Mapping[str, Any]:
        stamp = now if now is not None else time.time()
        if self._health is not None:
            result = self._health(
                database=self._database,
                inbox=self._inbox,
                probe=self._probe,
                now=stamp,
            )
        else:
            from resolver.grafana_incident_health import grafana_integration_health

            result = grafana_integration_health(
                database=self._database,
                inbox=self._inbox,
                probe=self._probe,
                now=stamp,
            )
        if not isinstance(result, Mapping):
            return {
                "available": False,
                "ok": False,
                "probe_ok": False,
                "reachable": False,
                "status": "unavailable",
                "reason": "grafana_health_invalid",
                "authority": "none",
            }

        # Normalize to honesty contract. probe_ok never resurrects stale/down.
        unavailable_status = {
            "down",
            "unavailable",
            "unreachable",
            "stale",
            "degraded",
            "unknown",
            "integration_unavailable",
            "auth_failed",
        }
        status = str(result.get("status") or result.get("health") or "").strip().lower()
        available = result.get("available")
        if available is None:
            available = result.get("ok") is True
        else:
            available = available is True
        if status in unavailable_status:
            available = False
        if result.get("stale") is True:
            available = False
        if result.get("auth_ok") is False:
            available = False
        if result.get("ok") is False and status not in ("", "ok"):
            available = False
        out = dict(result)
        out["available"] = available
        out["ok"] = bool(available and result.get("ok") is not False)
        out.setdefault("probe_ok", result.get("probe_ok", False))
        out.setdefault("reachable", result.get("reachable", result.get("grafana_reachable", available)))
        out.setdefault("authority", "none")
        out.setdefault("physical_writes", False)
        if not available:
            out["ok"] = False
        return out
