"""Application ports for Phase 8 Security Center + Hybrid AI policy."""
from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence

from resolver.domain.contracts.hybrid_ai_policy import (
    HybridOptimizationGateInput,
    HybridPolicyDecision,
)
from resolver.domain.contracts.security_center import (
    AuthRegressionContract,
    DependencyContractStub,
    PrivilegeIsolationContract,
    SecurityAuditEvent,
)


class SecurityAuditPort(Protocol):
    def append(self, event: SecurityAuditEvent) -> SecurityAuditEvent: ...

    def recent(self, *, limit: int = 50) -> Sequence[SecurityAuditEvent]: ...

    def tip_hash(self) -> str: ...

    def verify_chain(self) -> Mapping[str, Any]: ...


class HybridPolicyPort(Protocol):
    def evaluate(self, inp: HybridOptimizationGateInput, *, now: float | None = None) -> HybridPolicyDecision: ...


class AuthRegressionPort(Protocol):
    def contracts(self, *, now: float | None = None) -> Sequence[AuthRegressionContract]: ...


class PrivilegeIsolationPort(Protocol):
    def evaluate(self, *, agent_uid: int, executor_privileged: bool = True) -> PrivilegeIsolationContract: ...


class PhaseDependencyPort(Protocol):
    """Typed adapters for unfinished Phase 2/4 substrates — no invented grounding."""

    def stubs(self, *, now: float | None = None) -> Sequence[DependencyContractStub]: ...

    def memory_retrieve(self, *, query: Mapping[str, Any]) -> Mapping[str, Any]: ...

    def twin_grounding(self, *, subject: str) -> Mapping[str, Any]: ...
