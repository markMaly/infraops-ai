"""Loki readiness adapter (INT-004) — first-class, not silent Grafana fold."""

from resolver.production_adapter_runtime import collect_loki, run_real_adapter_collection


def collect(context: dict | None = None) -> dict:
    ctx = context if isinstance(context, dict) else {}
    return run_real_adapter_collection("loki", ctx)


__all__ = ["collect", "collect_loki"]
