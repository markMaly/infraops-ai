"""Worker supervision contracts extracted from the runtime monolith.

The runtime module remains the composition surface for DB-bound worker control;
these helpers own heartbeat age math and stall signaling without HTTP routing.
"""
from __future__ import annotations

from typing import Any


def heartbeat_age_seconds(monotonic_heartbeats: dict[str, float], worker: str, *, now: float | None = None) -> float | None:
    import time

    stamp = monotonic_heartbeats.get(worker)
    if stamp is None:
        return None
    clock = time.monotonic() if now is None else now
    return clock - stamp


def classify_worker_health(
    *,
    rows: dict[str, tuple],
    monotonic_heartbeats: dict[str, float],
    limits: dict[str, int] | None = None,
) -> dict[str, dict[str, Any]]:
    """Pure classification of worker heartbeat rows (no DB I/O)."""
    import math
    import time

    limits = limits or {"incident": 300, "ingestion": 60, "jira": 300}
    result: dict[str, dict[str, Any]] = {}
    now = time.time()
    for worker, limit in limits.items():
        if worker not in rows:
            result[worker] = {"status": "not_observed"}
            continue
        status, stamp, errors = rows[worker]
        age = heartbeat_age_seconds(monotonic_heartbeats, worker)
        if (
            type(age) not in (int, float)
            or not math.isfinite(age)
            or age < 0
            or type(stamp) not in (int, float)
            or not math.isfinite(stamp)
            or stamp > now + 5
            or status not in ("running", "ok", "error")
            or type(errors) is not int
            or errors < 0
        ):
            result[worker] = {"status": "unobservable"}
            continue
        result[worker] = {
            "status": "stale" if age > limit else status,
            "age_seconds": round(age),
            "consecutive_errors": errors,
        }
    return result


def announce_worker_stalled(worker: str) -> None:
    """Side-effecting stall signal — never mutates incident state."""
    print("Worker stalled or unobservable:", worker, flush=True)
