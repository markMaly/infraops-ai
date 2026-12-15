"""Read-only fleet adapter probes via production_adapter_runtime.

Physical writes DISABLED. Never invents healthy status for missing config.
"""
from __future__ import annotations

import time
from typing import Any, Callable, Mapping

from resolver.domain.contracts.twin import ADAPTER_FLEET, FLEET_ADAPTER_MAP

# Runtime ids that production_adapter_runtime understands.
_RUNTIME_ALIASES: dict[str, str] = {
    "ccr2004": "ccr2004",
    "crs310": "crs_priority",
    "crs328": "crs_priority",
    "zyxel": "zyxel",
    "starlink": "starlink",
    "teltonika": "teltonika",
    "qnap": "qnap",
    "ubuntu_nuc": "raspberry_pi",  # host observe path; NUC uses ubuntu_host when wired
    "technitium": "technitium",
    "cloudflare_tunnel": "cloudflare_tunnel",
    "grafana": "grafana_prometheus",
    "prometheus": "grafana_prometheus",
    "loki": "grafana_prometheus",
    "fibaro": "fibaro",
    "plex": "plex",
    "docker": "docker",
}


class FleetAdapterProbe:
    """Probe all Phase 3 fleet adapters through injectable collector dispatch."""

    def __init__(
        self,
        *,
        collector: Callable[[str, dict | None], Mapping[str, Any]] | None = None,
        context: Mapping[str, Any] | None = None,
        database: str | None = None,
    ) -> None:
        self._collector = collector
        self._context = dict(context or {})
        if database:
            self._context.setdefault("database", database)

    def _dispatch(self) -> Callable[[str, dict | None], Mapping[str, Any]]:
        if self._collector is not None:
            return self._collector

        def _default(adapter_id: str, ctx: dict | None = None) -> Mapping[str, Any]:
            from resolver.production_adapter_runtime import run_real_adapter_collection

            # docker is enrolled software — observe-only stub when no context
            if adapter_id == "docker":
                return {
                    "adapter_id": "docker",
                    "status": "Not configured",
                    "authority": "none",
                    "automatic_write": False,
                    "collector": "docker_recovery_observe",
                    "honesty_class": "PARTIAL",
                    "residual": "enrolled_observe_only_when_unconfigured",
                }
            # ubuntu_nuc uses host-observe alias until live NUC wiring exists
            if adapter_id == "raspberry_pi":
                result = dict(run_real_adapter_collection(adapter_id, ctx) or {})
                result.setdefault("adapter_id", "ubuntu_nuc")
                result["honesty_class"] = "PARTIAL"
                result["residual"] = "live_nuc_observe_pending"
                result.setdefault("status", "Unknown")
                return result
            return run_real_adapter_collection(adapter_id, ctx)

        return _default

    def probe(self, adapter_id: str, *, now: float | None = None) -> Mapping[str, Any]:
        stamp = time.time() if now is None else float(now)
        meta = FLEET_ADAPTER_MAP.get(adapter_id)
        runtime = meta["runtime"] if meta else adapter_id
        runtime_id = _RUNTIME_ALIASES.get(runtime, runtime)
        ctx = {**self._context, "now": stamp, "automatic_write": False}
        # Force observe-only: strip any mutation hooks.
        ctx.pop("mutator", None)
        ctx.pop("write_transport", None)
        try:
            result = dict(self._dispatch()(runtime_id, ctx) or {})
        except Exception as exc:  # noqa: BLE001 — fail closed to unknown
            return {
                "adapter_id": adapter_id,
                "runtime_id": runtime_id,
                "status": "Unknown",
                "reason": type(exc).__name__,
                "confidence": "unknown",
                "authority": "none",
                "automatic_write": False,
                "physical_writes": False,
                "observed": stamp,
                "honesty_class": "PARTIAL" if adapter_id in ("ubuntu_nuc", "docker") else "unknown",
            }
        result.setdefault("adapter_id", adapter_id)
        result["runtime_id"] = runtime_id
        result.setdefault("observed", stamp)
        result["authority"] = "none"
        result["automatic_write"] = False
        result["physical_writes"] = False
        if adapter_id == "ubuntu_nuc":
            result.setdefault("honesty_class", "PARTIAL")
            result.setdefault("residual", "live_nuc_observe_pending")
        elif adapter_id == "docker":
            result.setdefault("honesty_class", "PARTIAL")
            result.setdefault("residual", "enrolled_observe_only_when_unconfigured")
        if "status" not in result:
            result["status"] = "Unknown"
        return result

    def probe_all(self, *, now: float | None = None) -> list[Mapping[str, Any]]:
        stamp = time.time() if now is None else float(now)
        return [self.probe(adapter_id, now=stamp) for adapter_id in ADAPTER_FLEET]
