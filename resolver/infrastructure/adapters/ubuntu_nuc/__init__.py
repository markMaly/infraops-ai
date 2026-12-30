"""Ubuntu NUC read-only adapter (INT-004) — distinct from Raspberry Pi."""

from resolver.production_adapter_runtime import collect_ubuntu_nuc, run_real_adapter_collection


def collect(context: dict | None = None) -> dict:
    ctx = context if isinstance(context, dict) else {}
    return run_real_adapter_collection("ubuntu_nuc", ctx)


__all__ = ["collect", "collect_ubuntu_nuc"]
