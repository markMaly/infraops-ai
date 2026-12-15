"""Sealed persistence outcomes for fenced UoW (EDA-028).

Handlers must not fabricate ``persisted=True``. Only the protected persistence
port (or store apply path) may mint sealed outcomes. Finalize accepts
verified_write / idempotent_duplicate / noop; fail and unsealed are rejected.
"""
from __future__ import annotations

from typing import Any, Literal, Mapping

OutcomeKind = Literal["verified_write", "idempotent_duplicate", "noop", "fail"]

# Unforgeable seal — identity compare only (EDA-028).
_PERSISTENCE_SEAL = object()
_SEAL_KEY = "__persistence_seal__"
_KIND_KEY = "outcome_kind"

_FINALIZE_KINDS = frozenset({"verified_write", "idempotent_duplicate", "noop"})


def seal_persistence_outcome(
    kind: OutcomeKind,
    *,
    detail: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Mint a port-issued outcome. Callers outside the port must not invoke this."""
    k = str(kind)
    if k not in {"verified_write", "idempotent_duplicate", "noop", "fail"}:
        raise ValueError(f"invalid_outcome_kind:{kind}")
    body: dict[str, Any] = {
        "ok": k != "fail",
        "persisted": k in {"verified_write", "idempotent_duplicate"},
        _KIND_KEY: k,
        _SEAL_KEY: _PERSISTENCE_SEAL,
        "status": k,
    }
    if detail:
        for key, value in dict(detail).items():
            if key in {_SEAL_KEY, _KIND_KEY}:
                continue
            body[key] = value
    return body


def is_sealed_persistence_outcome(applied: Any) -> bool:
    return isinstance(applied, Mapping) and applied.get(_SEAL_KEY) is _PERSISTENCE_SEAL


def persistence_outcome_kind(applied: Any) -> str | None:
    if not is_sealed_persistence_outcome(applied):
        return None
    kind = applied.get(_KIND_KEY)
    return str(kind) if kind is not None else None


def effect_outcome_allows_finalize(applied: Any) -> bool:
    """EDA-028: only sealed non-fail outcomes from the persistence port."""
    if not is_sealed_persistence_outcome(applied):
        return False
    kind = persistence_outcome_kind(applied)
    if kind not in _FINALIZE_KINDS:
        return False
    if applied.get("ok") is False:
        return False
    return True


def strip_seal_for_public(applied: Mapping[str, Any]) -> dict[str, Any]:
    """Drop the unforgeable seal object before returning metrics/logs."""
    return {k: v for k, v in dict(applied).items() if k != _SEAL_KEY}
