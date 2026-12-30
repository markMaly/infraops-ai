"""Lease-renewal timing for the SQLite event bus.

Persisted ``lease_expires_at`` values remain wall-clock timestamps so a second
process or a restarted worker can compare ownership after recovery. In-process
renewal waits use a monotonic clock so local scheduling is independent of wall
clock adjustments. Monotonic values are never written to SQLite.
"""
from __future__ import annotations

# Minimum lease enforced by SqliteEventBus.
_MIN_LEASE_SECONDS = 0.05
# Floor for Event.wait so renewal never busy-polls.
_MIN_WAIT_SECONDS = 0.01


def renewal_interval_seconds(lease_seconds: float) -> float:
    """Return the nominal wait between successful renewals.

    One third of the configured lease leaves two renewal opportunities before
    expiry under normal scheduling. The interval always tracks ``lease_seconds``.
    """
    lease = max(_MIN_LEASE_SECONDS, float(lease_seconds))
    return max(_MIN_WAIT_SECONDS, lease / 3.0)


def renewal_margin_seconds(lease_seconds: float) -> float:
    """Return the remaining-lease margin kept before expiry.

    The margin covers thread wake-up, SQLite writer latency and one delayed
    scheduling quantum. It scales with the configured lease and never drops
    below 20ms so short test leases still renew before the ownership check.
    """
    lease = max(_MIN_LEASE_SECONDS, float(lease_seconds))
    return max(0.02, lease / 3.0)


def next_renewal_wait_seconds(
    *,
    lease_seconds: float,
    remaining_wall_seconds: float | None,
) -> float:
    """Return the next monotonic wait after a successful renewal.

    ``remaining_wall_seconds`` is derived from the persisted wall deadline and
    the current wall clock. The wait is the lesser of the nominal interval and
    the time left before the safety margin. Callers measure the wait itself
    with ``threading.Event.wait`` (monotonic).
    """
    interval = renewal_interval_seconds(lease_seconds)
    if remaining_wall_seconds is None:
        return interval
    margin = renewal_margin_seconds(lease_seconds)
    budget = float(remaining_wall_seconds) - margin
    if budget <= _MIN_WAIT_SECONDS:
        return _MIN_WAIT_SECONDS
    return max(_MIN_WAIT_SECONDS, min(interval, budget))


def renewal_join_timeout_seconds(lease_seconds: float) -> float:
    """Bound how long delivery waits for a renew worker to exit."""
    # Bound the join so a long configured lease cannot stall shutdown or tests.
    lease = max(_MIN_LEASE_SECONDS, float(lease_seconds))
    return max(1.0, min(lease, 5.0))
