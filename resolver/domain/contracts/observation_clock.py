"""Shared observation clock. Domain code does not read infrastructure."""
import math
import time


def finite_measurement(value):
    return type(value) in (int, float) and math.isfinite(value)


def observation_time(now):
    stamp = time.time() if now is None else now
    if not finite_measurement(stamp) or stamp < 0:
        raise ValueError("Invalid observation time")
    return float(stamp)
