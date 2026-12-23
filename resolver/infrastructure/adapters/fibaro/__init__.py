"""Fibaro adapters — real RO observe (no restart/actuation)."""
from __future__ import annotations

from resolver.infrastructure.adapters.smarthome.fibaro_observe import (
    FibaroHealthObserveAdapter,
    seed_fibaro_health_sqlite,
)

__all__ = [
    "FibaroHealthObserveAdapter",
    "seed_fibaro_health_sqlite",
]
