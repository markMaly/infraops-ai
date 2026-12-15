"""Fenced Unit of Work port — protected local effects (EDA-010 / EDA-021).

Domain/application code must not open its own SQLite transactions for protected
writes. Instead it receives a ``ProtectedWritePort`` inside ``run_protected``.
Ownership + fences are validated in the same transaction as business changes
and durable receipt/checkpoint. Post-commit cancel is not a rollback.
"""
from __future__ import annotations

from typing import Any, Mapping, Protocol


class ProtectedWritePort(Protocol):
    """Connection-bound write surface for one fenced UoW."""

    @property
    def db(self) -> Any:
        """Underlying DB connection (same txn as ownership checks)."""

    def apply_projection(
        self,
        name: str,
        event: Mapping[str, Any],
        *,
        effect_overlay: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any]:
        """Persist a projection item without committing (UoW owns COMMIT)."""
