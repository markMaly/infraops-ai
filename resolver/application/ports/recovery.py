"""Application ports for recovery — infrastructure implements these contracts."""
from __future__ import annotations

from typing import Protocol

from resolver.domain.contracts.recovery import (
    AdmissionDecision,
    FenceToken,
    IndependentEvidence,
    MutationOutcome,
    RecoveryDispatch,
)


class EmergencyStopPort(Protocol):
    def blocks_mutations(self) -> bool: ...


class FencePort(Protocol):
    def validate(self, token: FenceToken, *, owner: str) -> AdmissionDecision: ...


class ReservationPort(Protocol):
    def claim_dns_peer(
        self,
        *,
        database: str,
        peer: str,
        incident: str,
        generation: int,
        dispatch: RecoveryDispatch,
        now: float | None = None,
    ) -> str: ...


class VerificationPort(Protocol):
    def validate_independent(self, evidence: IndependentEvidence) -> AdmissionDecision: ...


class ExecutionPort(Protocol):
    def execute(self, **kwargs) -> MutationOutcome: ...
