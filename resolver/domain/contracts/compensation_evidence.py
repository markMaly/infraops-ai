"""Trusted compensation attestation for DLQ resolve (SEC-002).

Evidence must come from a configured verifier, bound to event + operator +
outcome. Fabricated / stale / unrelated attestations are rejected. Missing
verifier → deny.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Any, Mapping, Protocol


@dataclass(frozen=True)
class CompensationAttestation:
    event_id: str
    operator: str
    outcome: str
    ticket: str
    issued_at: float
    verifier_id: str
    token: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "ticket": self.ticket,
            "verified": True,
            "event_id": self.event_id,
            "operator": self.operator,
            "outcome": self.outcome,
            "issued_at": self.issued_at,
            "verifier_id": self.verifier_id,
            "token": self.token,
        }


class CompensationVerifier(Protocol):
    def issue(
        self,
        *,
        event_id: str,
        operator: str,
        outcome: str,
        ticket: str,
    ) -> Mapping[str, Any]:
        """Mint trusted evidence bound to event/operator/outcome."""

    def verify(
        self,
        evidence: Mapping[str, Any] | str | None,
        *,
        event_id: str,
        operator: str,
        outcome: str,
    ) -> CompensationAttestation:
        """Validate and return attestation or raise ValueError."""


class HermeticCompensationVerifier:
    """In-process verifier for hermetic tests / single-node bootstrap.

    SEC-002: ``issue()`` alone is not proof of actual compensation.
    ``accept_as_actual_proof=True`` is a **test-only** opt-in and is hard-gated
    behind ``SqliteEventBus.allow_test_faults`` — it cannot enable production
    compensation. Trusted production compensation verifier is **unavailable**;
    compensated DLQ resolve remains fail-closed on the production path.
    Prefer fail-closed over speculative production verifiers.
    """

    def __init__(
        self,
        *,
        verifier_id: str = "hermetic",
        max_age_seconds: float = 300.0,
        accept_as_actual_proof: bool = False,
    ) -> None:
        self.verifier_id = str(verifier_id)
        self.max_age_seconds = float(max_age_seconds)
        # Default False: mint ≠ actual compensation attestation (SEC-002).
        self.accept_as_actual_proof = bool(accept_as_actual_proof)
        self._tokens: dict[str, CompensationAttestation] = {}

    def issue(
        self,
        *,
        event_id: str,
        operator: str,
        outcome: str,
        ticket: str,
    ) -> dict[str, Any]:
        ticket_s = str(ticket or "").strip()
        if not ticket_s:
            raise ValueError("compensation_ticket_required")
        token = secrets.token_hex(16)
        att = CompensationAttestation(
            event_id=str(event_id),
            operator=str(operator),
            outcome=str(outcome),
            ticket=ticket_s,
            issued_at=time.time(),
            verifier_id=self.verifier_id,
            token=token,
        )
        self._tokens[token] = att
        return att.as_dict()

    def verify(
        self,
        evidence: Mapping[str, Any] | str | None,
        *,
        event_id: str,
        operator: str,
        outcome: str,
    ) -> CompensationAttestation:
        if evidence is None or evidence == "" or evidence == {}:
            raise ValueError("compensated_requires_evidence")
        payload: Any = evidence
        if isinstance(evidence, str):
            import json

            raw = evidence.strip()
            if not raw:
                raise ValueError("compensated_requires_evidence")
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError("compensation_evidence_invalid") from exc
        if not isinstance(payload, Mapping):
            raise ValueError("compensation_evidence_invalid")
        token = str(payload.get("token") or "").strip()
        if not token:
            raise ValueError("compensation_evidence_fabricated")
        att = self._tokens.get(token)
        if att is None:
            raise ValueError("compensation_evidence_fabricated")
        if att.verifier_id != str(payload.get("verifier_id") or ""):
            raise ValueError("compensation_evidence_fabricated")
        if att.event_id != str(event_id):
            raise ValueError("compensation_evidence_unrelated_event")
        if att.operator != str(operator):
            raise ValueError("compensation_evidence_unrelated_operator")
        if att.outcome != str(outcome):
            raise ValueError("compensation_evidence_unrelated_outcome")
        # Payload bindings must match attestation (reject tampering).
        if str(payload.get("event_id") or "") != att.event_id:
            raise ValueError("compensation_evidence_unrelated_event")
        if str(payload.get("operator") or "") != att.operator:
            raise ValueError("compensation_evidence_unrelated_operator")
        if str(payload.get("outcome") or "") != att.outcome:
            raise ValueError("compensation_evidence_unrelated_outcome")
        age = time.time() - float(att.issued_at)
        if age < 0 or age > self.max_age_seconds:
            raise ValueError("compensation_evidence_stale")
        if payload.get("verified") is not True:
            raise ValueError("compensation_evidence_requires_verified")
        ticket = str(payload.get("ticket") or "").strip()
        if not ticket or ticket != att.ticket:
            raise ValueError("compensation_evidence_requires_ticket")
        return att
