"""Fenced Unit of Work port — protected local effects (EDA-010 / EDA-021).

Domain/application code must not open its own SQLite transactions for protected
writes. Instead it receives a ``ProtectedWritePort`` inside ``run_protected``.
Ownership + fences are validated in the same transaction as business changes
and durable receipt/checkpoint. Post-commit cancel is not a rollback.

ARCH-005: production port does not expose raw SQLite or test fault injection.
EDA-028: outcomes are UoW-ledger evidence bound to consumer/event/txn/op —
not public seal minting / private-attr security.
"""
from __future__ import annotations

from typing import Any, Mapping, Protocol


class ProtectedWritePort(Protocol):
    """Connection-bound write surface for one fenced UoW."""

    @property
    def db(self) -> Any:
        """Raw SQLite is forbidden on the production port (ARCH-005)."""

    def apply_projection(
        self,
        name: str,
        event: Mapping[str, Any],
        *,
        effect_overlay: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any]:
        """Persist a projection item without committing (UoW owns COMMIT).

        EDA-030: ``event`` must match authoritative delivery content (not just
        event_id); projection name must be on the consumer allowlist; evidence
        binds projection name + consumer + event.
        """

    def noop_outcome(self, *, reason: str = "noop") -> Mapping[str, Any]:
        """Explicit authorized no-op evidence (EDA-028 / EDA-031).

        Mutating consumers require ``allow_noop=True`` registration; consumers
        with ``require_durable_ack`` cannot finalize via noop.
        """

    def fail_outcome(self, *, status: str = "business_failed") -> Mapping[str, Any]:
        """Business failure evidence — must not finalize (EDA-028)."""
