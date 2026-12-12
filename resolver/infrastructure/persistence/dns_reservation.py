"""Authoritative DNS peer reservation persistence (infrastructure façade).

Canonical implementations live in ``resolver.recovery_orchestration`` so
flattened V2.37 production artifacts (which strip package imports) keep a
single inlined definition. This module re-exports for Clean Architecture
callers without introducing absolute imports into flattened bundles.
"""
from __future__ import annotations

from resolver.recovery_orchestration import (  # noqa: F401
    recovery_reservation_schema,
    reconcile_authoritative_dns_reservations,
    reserve_authoritative_dns_peer,
    settle_authoritative_dns_reservation,
)

__all__ = [
    "recovery_reservation_schema",
    "reconcile_authoritative_dns_reservations",
    "reserve_authoritative_dns_peer",
    "settle_authoritative_dns_reservation",
]
