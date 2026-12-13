"""Package twin of ``resolver_recurrence`` row projection (FR-01 / R1).

Projects a sqlite ``fetchone`` aggregate into a typed recurrence dict.
Hermetic/unit only — the embed twin remains in ``runtime.py`` (DB access
stays there; this module never opens a database).
"""
from __future__ import annotations

from typing import Any, Sequence

RECURRENCE_KEYS: tuple[str, ...] = (
    "occurrences",
    "first_seen",
    "last_seen",
    "resolved",
    "escalated",
    "mean_recovery_seconds",
)


def project_recurrence_row(row: Sequence[Any] | None) -> dict[str, Any]:
    """Map an episode-aggregate row onto recurrence keys.

    ``row`` is the six-column aggregate from ``resolver_episodes`` (or
    ``None`` when the query returned no row). Missing columns pad as
    ``None`` so callers never invent counts.
    """
    if row is None:
        return {key: None for key in RECURRENCE_KEYS}
    values = list(row)[: len(RECURRENCE_KEYS)]
    while len(values) < len(RECURRENCE_KEYS):
        values.append(None)
    return dict(zip(RECURRENCE_KEYS, values))


# Alias matching the embed twin name for parity callers.
resolver_recurrence_project = project_recurrence_row
