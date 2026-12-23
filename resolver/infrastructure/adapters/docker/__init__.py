"""Docker read-only observe adapter (INT-004)."""

from resolver.production_adapter_runtime import collect_docker, run_real_adapter_collection


def collect(context: dict | None = None) -> dict:
    ctx = context if isinstance(context, dict) else {}
    return run_real_adapter_collection("docker", ctx)


__all__ = ["collect", "collect_docker"]
