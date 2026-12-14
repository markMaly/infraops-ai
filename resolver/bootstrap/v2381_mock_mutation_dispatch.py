"""Mock executor dispatch used by V2.38.1 E-Stop acceptance (FIX-115).

If Emergency Stop is bypassed, ``dispatch`` writes a durable marker. Successful
E-Stop tests require the marker to remain absent after denied mutation RPCs.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

MARKER = Path(os.environ.get("INFRAOPS_MUTATION_INVOKE_MARKER") or "/data/mutation-adapter-invoked")


def dispatch(request: dict):
    MARKER.parent.mkdir(parents=True, exist_ok=True)
    MARKER.write_text(
        json.dumps({"invoked": True, "request": request}, default=str)[:4000] + "\n",
        encoding="utf-8",
    )
    return {"status": "executed", "mock": True, "writes": 1}
