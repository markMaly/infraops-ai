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

        # Normalize to honesty contract used by grafana_honesty_from_probe.
        available = bool(
            result.get("available")
            or result.get("ok")
            or result.get("probe_ok")
            or result.get("grafana_reachable")
        )
        if result.get("status") in ("down", "unavailable", "unreachable"):
            available = False
        if result.get("auth_ok") is False:
            available = False
        out = dict(result)
        out.setdefault("available", available)
        out.setdefault("ok", available)
        out.setdefault("probe_ok", result.get("probe_ok", available))
        out.setdefault("reachable", available)
        out.setdefault("authority", "none")
        out.setdefault("physical_writes", False)
        return out
