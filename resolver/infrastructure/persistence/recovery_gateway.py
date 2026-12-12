"""Infrastructure gateway consolidating recovery persistence operations.

Does not grant business-level recovery authority — only executes durable I/O
behind application ports.
"""
from __future__ import annotations

from resolver.domain.contracts.recovery import RecoveryDispatch
from resolver.infrastructure.persistence.dns_reservation import (
    reconcile_authoritative_dns_reservations,
    reserve_authoritative_dns_peer,
    settle_authoritative_dns_reservation,
)


class SqliteReservationGateway:
    """SQLite-backed DNS/recovery reservation adapter."""

    def claim_dns_peer(
        self,
        *,
        database: str,
        peer: str,
        incident: str,
        generation: int,
        dispatch: RecoveryDispatch,
        now: float | None = None,
    ) -> str:
        return reserve_authoritative_dns_peer(
            database,
            peer=peer,
            incident=incident,
            generation=generation,
            dispatch=dispatch.value,
            now=now,
        )

    def settle_from_ledger(
        self,
        db,
        *,
        incident: str,
        generation: int,
        dispatch: RecoveryDispatch,
        now: float,
        ledger_verified: bool,
    ) -> str:
        return settle_authoritative_dns_reservation(
            db,
            incident=incident,
            generation=generation,
            dispatch=dispatch.value,
            now=now,
            ledger_verified=ledger_verified,
        )

    def reconcile_dns_peers(self, db, *, now: float) -> int:
        """Crash/startup reconciler for authoritative Technitium peer claims."""
        return reconcile_authoritative_dns_reservations(db, now)
