"""JI Phase 8 — Security Center + Hybrid AI policy façade.

Fail-closed. Advisory≠authority. Reuses sole EDA bus externally; this module
does not introduce a competing event bus or second Hybrid budget ledger.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from resolver.domain.contracts.hybrid_ai_policy import (
    HybridOptimizationGateInput,
    HybridPolicyDecision,
    evaluate_hybrid_policy,
    hybrid_policy_snapshot,
    redact_prompt_secrets,
)
from resolver.domain.contracts.security_center import (
    AuthRegressionContract,
    DependencyContractStub,
    PrivilegeIsolationContract,
    SecurityAuditEvent,
    auth_regression_contracts,
    new_audit_event,
    phase_dependency_stubs,
)


@dataclass
class SecurityCenterSnapshot:
    ok: bool
    feature: str
    auth_contracts: tuple[AuthRegressionContract, ...]
    privilege: PrivilegeIsolationContract
    dependencies: tuple[DependencyContractStub, ...]
    hybrid: Mapping[str, Any]
    audit_tip: str
    recent_audit: tuple[SecurityAuditEvent, ...]
    authority: str
    live_cf_enroll_verified: bool
    nuc_auth_verified: bool
    dual_budget_fork: bool
    physical_writes: bool
    observed_at: float


class InMemoryAuditLog:
    """Hermetic audit log for unit tests / default wiring."""

    def __init__(self) -> None:
        self._rows: list[SecurityAuditEvent] = []
        self._tip = "0" * 64

    def append(self, event: SecurityAuditEvent) -> SecurityAuditEvent:
        if event.prev_hash != self._tip:
            # Re-link to current tip when caller omitted chain.
            event = new_audit_event(
                category=event.category,
                event=event.event,
                fields=dict(event.fields),
                prev_hash=self._tip,
                evidence_class=event.evidence_class,
                now=event.observed_at,
            )
        self._rows.append(event)
        self._tip = event.entry_hash
        return event

    def recent(self, *, limit: int = 50) -> Sequence[SecurityAuditEvent]:
        n = max(1, min(int(limit), 500))
        return tuple(self._rows[-n:])

    def tip_hash(self) -> str:
        return self._tip


class PhaseDependencyAdapter:
    """Contracts for unfinished Phase 2/4 deps — fail closed, no invented data."""

    def stubs(self, *, now: float | None = None) -> Sequence[DependencyContractStub]:
        return phase_dependency_stubs(now=now)

    def memory_retrieve(self, *, query: Mapping[str, Any]) -> Mapping[str, Any]:
        _ = query
        return {
            "ok": False,
            "available": False,
            "status": "blocked",
            "reason": "phase4_memory_exit_pass_required",
            "authority": "none",
            "invented_data": False,
            "secret_free": True,
            "records": (),
        }

    def twin_grounding(self, *, subject: str) -> Mapping[str, Any]:
        return {
            "ok": False,
            "available": False,
            "status": "blocked",
            "subject": str(subject or ""),
            "reason": "phase3_twin_exit_pass_required",
            "authority": "none",
            "invented_data": False,
            "blast_radius": None,
        }


class SecurityCenterService:
    """Coordinates security-center contracts, Hybrid policy gates, and audit trails."""

    def __init__(
        self,
        *,
        audit: Any | None = None,
        dependencies: PhaseDependencyAdapter | None = None,
    ) -> None:
        self._audit = audit or InMemoryAuditLog()
        self._deps = dependencies or PhaseDependencyAdapter()

    def evaluate_hybrid(
        self,
        inp: HybridOptimizationGateInput,
        *,
        now: float | None = None,
        audit: bool = True,
    ) -> HybridPolicyDecision:
        decision = evaluate_hybrid_policy(inp, now=now)
        if audit and decision.verdict in ("deny", "unavailable"):
            self._audit.append(
                new_audit_event(
                    category="hybrid_policy_denied",
                    event=f"hybrid_{decision.verdict}",
                    fields={
                        "reason": decision.reason,
                        "path": decision.path,
                        "production_path": decision.production_path,
                    },
                    prev_hash=self._audit.tip_hash(),
                    evidence_class="policy",
                    now=decision.observed_at,
                )
            )
        if audit and inp.prompt is not None:
            redacted = redact_prompt_secrets(inp.prompt)
            if redacted != inp.prompt:
                self._audit.append(
                    new_audit_event(
                        category="secret_redacted",
                        event="prompt_secret_redacted",
                        fields={"path": decision.path, "redacted": True},
                        prev_hash=self._audit.tip_hash(),
                        evidence_class="policy",
                        now=decision.observed_at,
                    )
                )
        return decision

    def privilege_isolation(
        self,
        *,
        agent_uid: int = 10001,
        executor_privileged: bool = True,
        now: float | None = None,
    ) -> PrivilegeIsolationContract:
        contract = PrivilegeIsolationContract(
            agent_uid=agent_uid,
            executor_privileged=executor_privileged,
            observed_at=time.time() if now is None else float(now),
        )
        self._audit.append(
            new_audit_event(
                category="privilege_isolation",
                event="privilege_isolation_checked",
                fields={
                    "agent_uid": agent_uid,
                    "ok": contract.ok,
                    "reason": contract.reason,
                },
                prev_hash=self._audit.tip_hash(),
                now=contract.observed_at,
            )
        )
        return contract

    def snapshot(
        self,
        *,
        agent_uid: int = 10001,
        executor_privileged: bool = True,
        hybrid_input: HybridOptimizationGateInput | None = None,
        now: float | None = None,
    ) -> SecurityCenterSnapshot:
        stamp = time.time() if now is None else float(now)
        auth = auth_regression_contracts(now=stamp)
        privilege = self.privilege_isolation(
            agent_uid=agent_uid,
            executor_privileged=executor_privileged,
            now=stamp,
        )
        deps = tuple(self._deps.stubs(now=stamp))
        gate_in = hybrid_input or HybridOptimizationGateInput(
            cloud_available=False,
            local_available=False,
            production_path=True,
            provider_is_stub=False,
        )
        decision = self.evaluate_hybrid(gate_in, now=stamp, audit=True)
        hybrid = hybrid_policy_snapshot(decision)
        # Grounding adapters — blocked until Phase 3/4 exit PASS.
        hybrid = dict(hybrid)
        hybrid["memory_retrieve"] = self._deps.memory_retrieve(query={"scope": "hybrid_grounding"})
        hybrid["twin_grounding"] = self._deps.twin_grounding(subject="blast_radius")
        return SecurityCenterSnapshot(
            ok=privilege.ok and decision.verdict != "deny",
            feature="JI-12",
            auth_contracts=tuple(auth),
            privilege=privilege,
            dependencies=deps,
            hybrid=hybrid,
            audit_tip=self._audit.tip_hash(),
            recent_audit=tuple(self._audit.recent(limit=20)),
            authority="none",
            live_cf_enroll_verified=False,
            nuc_auth_verified=False,
            dual_budget_fork=False,
            physical_writes=False,
            observed_at=stamp,
        )


def security_center_feature_honesty() -> Mapping[str, str]:
    """Honest status vocabulary for matrix / UI stamps — not live-verified."""
    return {
        "phase": "8",
        "feature": "JI-12",
        "overall": "PARTIAL",
        "security_center": "IMPLEMENTED BUT NOT VERIFIED",
        "hybrid_policy_gates": "IMPLEMENTED BUT NOT VERIFIED",
        "audit_trail": "IMPLEMENTED BUT NOT VERIFIED",
        "single_budget": "IMPLEMENTED BUT NOT VERIFIED",
        "live_cf_enroll": "NOT IMPLEMENTED",
        "nuc_auth": "NOT IMPLEMENTED",
        "production": "NO-GO",
        "authority": "none",
    }
