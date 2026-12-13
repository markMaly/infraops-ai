"""M1 stub: docker tick. Implementation remains resolver.runtime (flatten globals)."""
from __future__ import annotations

SLICE_ID = "docker_tick"
SYMBOLS = ("resolver_docker_tick",)
IMPLEMENTATION = "resolver.runtime"
EXTRACTED = False


def bind() -> dict[str, object]:
    return {
        "slice_id": SLICE_ID,
        "symbols": SYMBOLS,
        "implementation": IMPLEMENTATION,
        "extracted": EXTRACTED,
    }
