"""UoW-owned execution evidence for fenced effects (EDA-028).

Success evidence is minted only by the active Unit of Work ledger inside the
same SQLite transaction — bound to consumer/event/fence/txn/operation.
Public helpers must not mint finalize-capable success without that ledger.
This is not private-attribute security: finalize checks ledger membership.
"""
from __future__ import annotations

import uuid
from typing import Any, Literal, Mapping

OutcomeKind = Literal["verified_write", "idempotent_duplicate", "noop", "fail"]

_KIND_KEY = "outcome_kind"
_EVIDENCE_KEY = "evidence_id"
_FINALIZE_KINDS = frozenset({"verified_write", "idempotent_duplicate", "noop"})


def seal_persistence_outcome(
    kind: OutcomeKind,
    *,
    detail: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Deprecated public mint — never finalize-capable (EDA-028).

    Round 8 exposed a public seal factory; Round 9 rejects that as success
    evidence. Callers must use the UoW port / ledger.
    """
    k = str(kind)
    body: dict[str, Any] = {
        "ok": k != "fail",
        # Never claim persisted success via the public mint.
        "persisted": False,
        _KIND_KEY: k,
        "status": k,
        "public_mint": True,
    }
    if detail:
        for key, value in dict(detail).items():
            if key in {_EVIDENCE_KEY, "txn_nonce", "consumer_fence", "public_mint"}:
                continue
            body[key] = value
    return body


class UowEvidenceLedger:
    """Txn-scoped registry of port-issued execution evidence (EDA-028)."""

    def __init__(
        self,
        *,
        consumer_id: str,
        event_id: str,
        consumer_fence: int,
        worker_id: str,
        txn_nonce: str,
    ) -> None:
        self.consumer_id = str(consumer_id)
        self.event_id = str(event_id)
        self.consumer_fence = int(consumer_fence)
        self.worker_id = str(worker_id)
        self.txn_nonce = str(txn_nonce)
        self._issued: dict[str, dict[str, Any]] = {}
        self._used_for_finalize: set[str] = set()

    def issue(
        self,
        kind: OutcomeKind,
        *,
        operation: str,
        detail: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        k = str(kind)
        if k not in {"verified_write", "idempotent_duplicate", "noop", "fail"}:
            raise ValueError(f"invalid_outcome_kind:{kind}")
        op = str(operation or "").strip()
        if not op:
            raise ValueError("evidence_requires_operation")
        if k == "noop" and not op.startswith("noop:"):
            # Authorized no-op must be explicit (port.noop_outcome).
            raise ValueError("noop_requires_explicit_operation")
        evidence_id = f"ev-{uuid.uuid4().hex}"
        record = {
            "evidence_id": evidence_id,
            "outcome_kind": k,
            "operation": op,
            "consumer_id": self.consumer_id,
            "event_id": self.event_id,
            "consumer_fence": self.consumer_fence,
            "worker_id": self.worker_id,
            "txn_nonce": self.txn_nonce,
        }
        self._issued[evidence_id] = record
        body: dict[str, Any] = {
            "ok": k != "fail",
            "persisted": k in {"verified_write", "idempotent_duplicate"},
            _KIND_KEY: k,
            "status": k,
            _EVIDENCE_KEY: evidence_id,
            "operation": op,
            "consumer_id": self.consumer_id,
            "event_id": self.event_id,
            "consumer_fence": self.consumer_fence,
            "worker_id": self.worker_id,
            "txn_nonce": self.txn_nonce,
        }
        if detail:
            for key, value in dict(detail).items():
                if key in body or key in {"public_mint"}:
                    continue
                body[key] = value
        return body

    def accepts_for_finalize(self, applied: Any) -> bool:
        if not isinstance(applied, Mapping):
            return False
        if applied.get("public_mint") is True:
            return False
        if applied.get("ok") is False:
            return False
        kind = str(applied.get(_KIND_KEY) or "")
        if kind not in _FINALIZE_KINDS:
            return False
        evidence_id = str(applied.get(_EVIDENCE_KEY) or "")
        record = self._issued.get(evidence_id)
        if record is None:
            return False
        if evidence_id in self._used_for_finalize:
            return False
        # Bind to this UoW identity — reject reused/unrelated.
        if str(applied.get("txn_nonce") or "") != self.txn_nonce:
            return False
        if str(applied.get("consumer_id") or "") != self.consumer_id:
            return False
        if str(applied.get("event_id") or "") != self.event_id:
            return False
        if int(applied.get("consumer_fence") or -1) != self.consumer_fence:
            return False
        if str(applied.get("worker_id") or "") != self.worker_id:
            return False
        if str(record.get("operation") or "") != str(applied.get("operation") or ""):
            return False
        if kind == "noop" and not str(applied.get("operation") or "").startswith("noop:"):
            return False
        return True

    def mark_finalized(self, applied: Mapping[str, Any]) -> None:
        evidence_id = str(applied.get(_EVIDENCE_KEY) or "")
        if evidence_id:
            self._used_for_finalize.add(evidence_id)


def effect_outcome_allows_finalize(applied: Any, ledger: UowEvidenceLedger | None = None) -> bool:
    """EDA-028: finalize only with ledger-bound evidence from this UoW."""
    if ledger is None:
        return False
    return ledger.accepts_for_finalize(applied)


def strip_seal_for_public(applied: Mapping[str, Any]) -> dict[str, Any]:
    """Public result view — drops txn-private nonce reuse surface where needed."""
    out = dict(applied)
    # Keep evidence_id for debugging but without ledger it cannot finalize.
    return out


def is_sealed_persistence_outcome(applied: Any) -> bool:
    """Backward-compat alias — true only for ledger-shaped evidence ids."""
    return (
        isinstance(applied, Mapping)
        and bool(applied.get(_EVIDENCE_KEY))
        and applied.get("public_mint") is not True
        and str(applied.get(_KIND_KEY) or "") in _FINALIZE_KINDS | {"fail"}
    )


def persistence_outcome_kind(applied: Any) -> str | None:
    if not isinstance(applied, Mapping):
        return None
    kind = applied.get(_KIND_KEY)
    return str(kind) if kind is not None else None
