"""M1 stub: ingest slice. Implementation remains resolver.runtime (flatten globals)."""
from __future__ import annotations

SLICE_ID = "ingest"
SYMBOLS = ("resolver_ingest",)
IMPLEMENTATION = "resolver.runtime"
EXTRACTED = False


def bind() -> dict[str, object]:
    return {
        "slice_id": SLICE_ID,
        "symbols": SYMBOLS,
        "implementation": IMPLEMENTATION,
        "extracted": EXTRACTED,
    }
