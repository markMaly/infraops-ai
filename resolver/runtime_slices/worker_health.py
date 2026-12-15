"""M1 stub: worker health slice. Implementation remains resolver.runtime (flatten globals)."""
from __future__ import annotations

SLICE_ID = "worker_health"
SYMBOLS = (
    "resolver_worker_restarted",
    "resolver_worker_stalled",
    "resolver_worker_heartbeat",
    "resolver_worker_health",
)
IMPLEMENTATION = "resolver.runtime"
EXTRACTED = False


def bind() -> dict[str, object]:
    return {
        "slice_id": SLICE_ID,
        "symbols": SYMBOLS,
        "implementation": IMPLEMENTATION,
        "extracted": EXTRACTED,
    }
