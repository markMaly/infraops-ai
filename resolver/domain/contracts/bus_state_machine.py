"""Formal outbox / consumer-claim / dispatcher state machines (EDA redesign).

Invalid transitions raise ``InvalidBusTransition`` — callers must fail closed.
"""
from __future__ import annotations

from typing import FrozenSet, Mapping


class InvalidBusTransition(ValueError):
    """Raised when an outbox, claim, or dispatcher transition is illegal."""


OUTBOX_STATES: FrozenSet[str] = frozenset(
    {"pending", "processing", "retry", "done", "dlq", "dlq_resolved"}
)

OUTBOX_TRANSITIONS: Mapping[str, FrozenSet[str]] = {
    "pending": frozenset({"processing"}),
    "processing": frozenset({"done", "retry", "pending", "dlq"}),
    "retry": frozenset({"processing"}),
    # EDA-023: retry requeues; compensated/approved_skip resolve.
    "dlq": frozenset({"dlq_resolved", "pending"}),
    "dlq_resolved": frozenset(),
    "done": frozenset(),
}

# Statuses that block later aggregate sequences (EDA-008/019).
OUTBOX_UNRESOLVED: FrozenSet[str] = frozenset(
    {"pending", "processing", "retry", "dlq"}
)

CLAIM_STATES: FrozenSet[str] = frozenset({"processing", "completed", "released"})

CLAIM_TRANSITIONS: Mapping[str, FrozenSet[str]] = {
    "processing": frozenset({"completed", "released"}),
    "released": frozenset({"processing"}),  # reclaim
    "completed": frozenset(),
}

DISPATCHER_STATES: tuple[str, ...] = (
    "configured",
    "healthy",
    "processing",
    "degraded",
    "stopped",
)

DISPATCHER_TRANSITIONS: Mapping[str, FrozenSet[str]] = {
    "configured": frozenset({"healthy", "stopped"}),
    "healthy": frozenset({"processing", "degraded", "stopped"}),
    "processing": frozenset({"healthy", "processing", "degraded", "stopped"}),
    "degraded": frozenset({"healthy", "processing", "degraded", "stopped"}),
    "stopped": frozenset({"healthy", "configured"}),  # restart
}


def assert_outbox_transition(current: str, nxt: str) -> None:
    cur = str(current or "")
    dest = str(nxt or "")
    allowed = OUTBOX_TRANSITIONS.get(cur)
    if allowed is None or dest not in allowed:
        raise InvalidBusTransition(f"outbox:{cur}->{dest}")


def assert_claim_transition(current: str, nxt: str) -> None:
    cur = str(current or "")
    dest = str(nxt or "")
    allowed = CLAIM_TRANSITIONS.get(cur)
    if allowed is None or dest not in allowed:
        raise InvalidBusTransition(f"claim:{cur}->{dest}")


def assert_dispatcher_transition(current: str, nxt: str) -> None:
    cur = str(current or "")
    dest = str(nxt or "")
    if cur == dest:
        return
    allowed = DISPATCHER_TRANSITIONS.get(cur)
    if allowed is None or dest not in allowed:
        raise InvalidBusTransition(f"dispatcher:{cur}->{dest}")
