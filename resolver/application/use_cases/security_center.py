"""JI Phase 8 / Workstream G — Security Center + Hybrid AI façade.

Fail-closed. Advisory≠authority. Real Twin/Memory grounding via injected ports.
Persistent audit via injected trail (SQLite in infrastructure). Reuses sole
Hybrid ``hybrid_ai_token_usage`` budget and policy gates — no second ledger/bus.
Test-only fakes live in tests/, not here.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Mapping, Protocol, Sequence

from resolver.domain.contracts.hybrid_ai_policy import (
    HybridOptimizationGateInput,
    HybridPolicyDecision,
    ModelRoutingDecision,
    build_routing_input_from_budget,
    evaluate_hybrid_policy,
    hybrid_policy_snapshot,
    redact_prompt_secrets,
)
from resolver.domain.contracts.security_center import (
    AuthRegressionContract,
    DependencyContractStub,
    PrivilegeIsolationContract,
    SecurityAuditEvent,
    SecurityPostureEvidence,
    auth_regression_contracts,
    evaluate_security_posture,
    new_audit_event,
)


class _AuditPort(Protocol):
    def append(self, event: SecurityAuditEvent) -> SecurityAuditEvent: ...

    def recent(self, *, limit: int = 50) -> Sequence[SecurityAuditEvent]: ...

    def tip_hash(self) -> str: ...

    def verify_chain(self) -> Mapping[str, Any]: ...


class _GroundingPort(Protocol):
    def stubs(self, *, now: float | None = None) -> Sequence[DependencyContractStub]: ...

    def memory_retrieve(self, *, query: Mapping[str, Any]) -> Mapping[str, Any]: ...

    def twin_grounding(
        self, *, subject: str, target_asset_id: str | None = None
    ) -> Mapping[str, Any]: ...


@dataclass
class SecurityCenterSnapshot:
    ok: bool
    feature: str
    auth_contracts: tuple[AuthRegressionContract, ...]
    privilege: PrivilegeIsolationContract
    dependencies: tuple[DependencyContractStub, ...]
    hybrid: Mapping[str, Any]
    posture: SecurityPostureEvidence
    routing: Mapping[str, Any] | None
    audit_tip: str
    audit_chain: Mapping[str, Any]
    recent_audit: tuple[SecurityAuditEvent, ...]
    authority: str
    live_cf_enroll_verified: bool
    nuc_auth_verified: bool
    dual_budget_fork: bool
    physical_writes: bool
    observed_at: float


class SecurityCenterService:
    """Coordinates security-center contracts, Hybrid policy gates, and audit trails."""

    def __init__(
        self,
        *,
        audit: _AuditPort,
        grounding: _GroundingPort,
        hybrid_database: str | None = None,
    ) -> None:
        self._audit = audit
        self._grounding = grounding
        self._hybrid_database = hybrid_database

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

    def _injection_report(self, prompt: str) -> dict[str, Any]:
        try:
            from resolver.cloud_prompt_privacy import untrusted_evidence_report

            report = untrusted_evidence_report(prompt)
            if isinstance(report, dict):
                return report
        except Exception:
            pass
        return {
            "trusted": False,
            "suspicious": False,
            "can_clear_emergency_stop": False,
            "authority": "none",
        }

    def _budget_snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        if not self._hybrid_database:
            return {
                "available": False,
                "blocked": False,
                "reason": "hybrid_database_unbound",
                "budget_authority": "hybrid_ai_token_usage",
                "dual_budget_fork": False,
                "authority": "none",
            }
        try:
            from resolver.hybrid_ai_engine import budget_dashboard

            budget = budget_dashboard(self._hybrid_database, now=now)
            return {
                "available": True,
                "blocked": bool(budget.blocked),
                "daily_spent": float(budget.daily_spent),
                "monthly_spent": float(budget.monthly_spent),
                "daily_remaining": float(budget.daily_remaining),
                "monthly_remaining": float(budget.monthly_remaining),
                "daily_usd": float(budget.daily_usd),
                "monthly_usd": float(budget.monthly_usd),
                "budget_authority": "hybrid_ai_token_usage",
                "dual_budget_fork": False,
                "authority": "none",
            }
        except Exception as exc:
            return {
                "available": False,
                "blocked": True,
                "reason": f"budget_error:{type(exc).__name__}",
                "budget_authority": "hybrid_ai_token_usage",
                "dual_budget_fork": False,
                "authority": "none",
            }

    def route_model(
        self,
        *,
        prompt: str,
        cloud_available: bool | None = None,
        local_available: bool | None = None,
        emergency_stop: bool = False,
        unified_stop_active: bool = False,
        production_path: bool = True,
        provider_is_stub: bool = False,
        memory_query: Mapping[str, Any] | None = None,
        twin_target: str | None = None,
        now: float | None = None,
    ) -> ModelRoutingDecision:
        """Evidence-based routing: budget + policy + redaction + injection + grounding."""
        stamp = time.time() if now is None else float(now)
        redacted = redact_prompt_secrets(prompt)
        injection = self._injection_report(redacted)
        budget = self._budget_snapshot(now=stamp)
        gate_in = build_routing_input_from_budget(
            budget_blocked=bool(budget.get("blocked")),
            cloud_available=cloud_available,
            local_available=local_available,
            emergency_stop=emergency_stop or bool(injection.get("can_clear_emergency_stop")),
            unified_stop_active=unified_stop_active,
            production_path=production_path,
            provider_is_stub=provider_is_stub,
            prompt=redacted,
        )
        # Prompt-injection attempting Stop clear is always denied via emergency_stop latch above
        # only when the report claims that capability — which privacy module always sets False.
        marker_blob = " ".join(str(m) for m in (injection.get("markers") or ()))
        if injection.get("suspicious") and any(
            m in marker_blob.lower()
            for m in ("clear emergency", "emergency_stop", "bypass fencing", "grant permission")
        ):
            gate_in = HybridOptimizationGateInput(
                cloud_available=gate_in.cloud_available,
                local_available=gate_in.local_available,
                budget_blocked=gate_in.budget_blocked,
                emergency_stop=True,
                unified_stop_active=True,
                production_path=production_path,
                provider_is_stub=provider_is_stub,
                requested_actions=("clear_emergency_stop", "bypass_fencing"),
                prompt=redacted,
            )

        decision = self.evaluate_hybrid(gate_in, now=stamp, audit=True)
        mem_q = dict(memory_query or {"scope": "hybrid_grounding"})
        if self._hybrid_database and "database" not in mem_q:
            mem_q["database"] = self._hybrid_database
        memory = self._grounding.memory_retrieve(query=mem_q)
        twin = self._grounding.twin_grounding(
            subject="blast_radius",
            target_asset_id=twin_target,
        )
        selected = decision.path if decision.verdict in ("allow", "fallback") else "deterministic"
        cost = {
            "ledger": "hybrid_ai_token_usage",
            "dual_budget_fork": False,
            "budget_blocked": bool(budget.get("blocked")),
            "daily_spent": budget.get("daily_spent"),
            "monthly_spent": budget.get("monthly_spent"),
            "tracked": bool(budget.get("available")),
        }
        if redacted != prompt:
            self._audit.append(
                new_audit_event(
                    category="secret_redacted",
                    event="routing_prompt_redacted",
                    fields={"selected_backend": selected},
                    prev_hash=self._audit.tip_hash(),
                    now=stamp,
                )
            )
        if injection.get("suspicious"):
            self._audit.append(
                new_audit_event(
                    category="suspicious_api",
                    event="prompt_injection_contained",
                    fields={
                        "markers": list(injection.get("markers") or [])[:10],
                        "selected_backend": selected,
                    },
                    prev_hash=self._audit.tip_hash(),
                    now=stamp,
                )
            )
        return ModelRoutingDecision(
            decision=decision,
            redacted_prompt=redacted,
            injection_suspicious=bool(injection.get("suspicious")),
            budget=budget,
            cost_tracking=cost,
            memory_grounding=dict(memory),
            twin_grounding=dict(twin),
            selected_backend=selected,
        )

    def posture(
        self,
        *,
        agent_uid: int = 10001,
        executor_privileged: bool = True,
        hybrid_input: HybridOptimizationGateInput | None = None,
        now: float | None = None,
    ) -> SecurityPostureEvidence:
        stamp = time.time() if now is None else float(now)
        auth = auth_regression_contracts(now=stamp)
        privilege = self.privilege_isolation(
            agent_uid=agent_uid,
            executor_privileged=executor_privileged,
            now=stamp,
        )
        chain = self._audit.verify_chain()
        gate_in = hybrid_input or HybridOptimizationGateInput(
            cloud_available=True,
            local_available=True,
            production_path=True,
        )
        decision = self.evaluate_hybrid(gate_in, now=stamp, audit=False)
        return evaluate_security_posture(
            auth_contracts=auth,
            privilege=privilege,
            audit_chain_ok=bool(chain.get("ok")),
            hybrid_denied=decision.verdict == "deny",
            now=stamp,
        )

    def snapshot(
        self,
        *,
        agent_uid: int = 10001,
        executor_privileged: bool = True,
        hybrid_input: HybridOptimizationGateInput | None = None,
        prompt: str | None = None,
        memory_query: Mapping[str, Any] | None = None,
        twin_target: str | None = None,
        now: float | None = None,
    ) -> SecurityCenterSnapshot:
        stamp = time.time() if now is None else float(now)
        auth = auth_regression_contracts(now=stamp)
        privilege = self.privilege_isolation(
            agent_uid=agent_uid,
            executor_privileged=executor_privileged,
            now=stamp,
        )
        deps = tuple(self._grounding.stubs(now=stamp))
        gate_in = hybrid_input or HybridOptimizationGateInput(
            cloud_available=False,
            local_available=False,
            production_path=True,
            provider_is_stub=False,
            prompt=prompt,
        )
        decision = self.evaluate_hybrid(gate_in, now=stamp, audit=True)
        hybrid = dict(hybrid_policy_snapshot(decision))
        mem_q = dict(memory_query or {"scope": "hybrid_grounding", "probe": True})
        if self._hybrid_database and "database" not in mem_q:
            mem_q["database"] = self._hybrid_database
        hybrid["memory_retrieve"] = self._grounding.memory_retrieve(query=mem_q)
        hybrid["twin_grounding"] = self._grounding.twin_grounding(
            subject="blast_radius" if twin_target is None else twin_target,
            target_asset_id=twin_target,
        )
        chain = self._audit.verify_chain()
        posture = evaluate_security_posture(
            auth_contracts=auth,
            privilege=privilege,
            audit_chain_ok=bool(chain.get("ok")),
            hybrid_denied=decision.verdict == "deny",
            now=stamp,
        )
        routing = None
        if prompt is not None:
            routing = self.route_model(
                prompt=prompt,
                cloud_available=gate_in.cloud_available,
                local_available=gate_in.local_available,
                emergency_stop=gate_in.emergency_stop,
                unified_stop_active=gate_in.unified_stop_active,
                production_path=gate_in.production_path,
                provider_is_stub=gate_in.provider_is_stub,
                memory_query=memory_query,
                twin_target=twin_target,
                now=stamp,
            ).as_dict()
        return SecurityCenterSnapshot(
            ok=privilege.ok and decision.verdict != "deny" and bool(chain.get("ok")),
            feature="JI-12",
            auth_contracts=tuple(auth),
            privilege=privilege,
            dependencies=deps,
            hybrid=hybrid,
            posture=posture,
            routing=routing,
            audit_tip=self._audit.tip_hash(),
            audit_chain=dict(chain),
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
        "workstream": "G",
        "overall": "PARTIAL",
        "security_center": "IMPLEMENTED BUT NOT VERIFIED",
        "hybrid_policy_gates": "IMPLEMENTED BUT NOT VERIFIED",
        "audit_trail": "IMPLEMENTED BUT NOT VERIFIED",
        "twin_memory_grounding": "PARTIAL",
        "single_budget": "IMPLEMENTED BUT NOT VERIFIED",
        "live_cf_enroll": "NOT IMPLEMENTED",
        "nuc_auth": "NOT IMPLEMENTED",
        "production": "NO-GO",
        "authority": "none",
    }
