"""Fibaro adapters — Phase 9 exposes observe doubles only (no restart/actuation)."""
from __future__ import annotations

from resolver.infrastructure.adapters.smarthome.in_memory import fibaro_observe_double

__all__ = ["fibaro_observe_double"]
