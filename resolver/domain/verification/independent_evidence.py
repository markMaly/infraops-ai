"""Independent recovery evidence validation.

Canonical implementation currently lives in software_rollback_contracts for
flattened-artifact compatibility. This domain module re-exports the contract
surface for Clean Architecture callers.
"""
from __future__ import annotations

from resolver.software_rollback_contracts import (  # noqa: F401
    EVIDENCE_FRESH_SECONDS,
    EVIDENCE_FUTURE_TOLERANCE,
    EVIDENCE_SOURCES,
    _finite_number,
    validate_independent_evidence,
)

__all__ = [
    "EVIDENCE_FRESH_SECONDS",
    "EVIDENCE_FUTURE_TOLERANCE",
    "EVIDENCE_SOURCES",
    "_finite_number",
    "validate_independent_evidence",
]
