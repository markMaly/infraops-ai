"""Domain safety policies — freeze, stop, and mutation authority rules."""
from __future__ import annotations

from .freeze import FreezePolicy, default_freeze_policy

__all__ = ["FreezePolicy", "default_freeze_policy"]
