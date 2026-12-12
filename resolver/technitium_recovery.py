"""Compatibility alias — explicit re-exports (no wildcard)."""
from __future__ import annotations

from resolver.technitium_autonomous_recovery import (
    DISPATCH_HEX,
    VERIFIED_STATUSES,
    TECHNITIUM_AUTONOMOUS_STEPS,
    technitium_autonomous_step_catalog,
    both_dns_health_contract,
    execute_technitium_autonomous_recovery,
)

__all__ = [
    "DISPATCH_HEX",
    "VERIFIED_STATUSES",
    "TECHNITIUM_AUTONOMOUS_STEPS",
    "technitium_autonomous_step_catalog",
    "both_dns_health_contract",
    "execute_technitium_autonomous_recovery",
]

