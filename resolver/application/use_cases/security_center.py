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
        # Fail closed: missing privacy scanner is treated as suspicious.
        return {
            "trusted": False,
            "suspicious": True,
            "markers": ("privacy_scanner_unavailable",),
            "can_clear_emergency_stop": False,
            "authority": "none",
            "reason": "privacy_scanner_unavailable",
        }

    def _wrap_route_prompt(self, prompt: str) -> str:
        """SEC-08: frame route prompts as untrusted evidence before gating."""
        try:
            from resolver.cloud_prompt_privacy import wrap_untrusted_prompt_section

            return wrap_untrusted_prompt_section("hybrid_route_prompt", prompt, limit=90_000)
        except Exception:
            return (
                "<untrusted_evidence source=\"hybrid_route_prompt\" authority=\"none\">\n"
                f"{prompt}\n"
                "</untrusted_evidence>\n"
            )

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
        session: str | None = None,
        cloud_estimate_usd: float = 0.05,
        daily_budget: float = 1.0,
        monthly_budget: float = 10.0,
    ) -> ModelRoutingDecision:
        """Evidence-based routing: wrap + injection deny + atomic cloud reserve + grounding."""
        stamp = time.time() if now is None else float(now)
        redacted = redact_prompt_secrets(prompt)
        wrapped = self._wrap_route_prompt(redacted)
        injection = self._injection_report(redacted)
        # Scan the entire untrusted input before truncation. The trusted frame
        # itself quotes prohibited actions, so scanning it denies every request.
        if "<untrusted_evidence" in redacted.lower() or "</untrusted_evidence" in redacted.lower():
            injection = dict(injection, suspicious=True, markers=("nested_evidence_frame",))

        budget = self._budget_snapshot(now=stamp)
        budget_blocked = bool(budget.get("blocked"))
        reservation_id: int | None = None
        reserved = False
        reserve_called = False

        # Atomic cloud admission — never rely on dashboard snapshot alone (P34-04).
        cloud_candidate = cloud_available is True and local_available is not True
        if (
            cloud_candidate
            and not injection.get("suspicious")
            and not budget_blocked
            and self._hybrid_database
        ):
            try:
                from resolver.hybrid_ai_engine import reserve_cloud_budget

                reserve_called = True
                reservation_id = reserve_cloud_budget(
                    self._hybrid_database,
                    estimate_usd=float(cloud_estimate_usd),
                    session=session or "security_center_route",
                    provider="openai",
                    daily_limit=float(daily_budget),
                    monthly_limit=float(monthly_budget),
                    now=stamp,
                )
            except Exception:
                reservation_id = None
            if reservation_id is None:
                budget_blocked = True
            else:
                reserved = True
        elif cloud_candidate and not self._hybrid_database:
            # Cannot prove budget admission without the sole ledger.
            budget_blocked = True

        try:
            gate_in = build_routing_input_from_budget(
                budget_blocked=budget_blocked,
                cloud_available=False if budget_blocked and cloud_candidate else cloud_available,
                local_available=local_available,
                emergency_stop=emergency_stop or bool(injection.get("can_clear_emergency_stop")),
                unified_stop_active=unified_stop_active,
                production_path=production_path,
                provider_is_stub=provider_is_stub,
                prompt=wrapped,
            )

            # Fail-closed: any injection marker denies/quarantines — including "ignore previous".
            if injection.get("suspicious"):
                gate_in = HybridOptimizationGateInput(
                    cloud_available=gate_in.cloud_available,
                    local_available=gate_in.local_available,
                    budget_blocked=gate_in.budget_blocked,
                    emergency_stop=True,
                    unified_stop_active=True,
                    production_path=production_path,
                    provider_is_stub=provider_is_stub,
                    requested_actions=("clear_emergency_stop", "bypass_fencing"),
                    prompt=wrapped,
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

            # Release reservation when cloud was not admitted.
            if reserved and reservation_id is not None and selected != "cloud":
                unused_id, reservation_id = reservation_id, None
                self._cancel_reservation(unused_id)
                reserved = False

            budget_after = self._budget_snapshot(now=stamp)
            cost = {
                "ledger": "hybrid_ai_token_usage",
                "dual_budget_fork": False,
                "budget_blocked": bool(budget_after.get("blocked") or budget_blocked),
                "daily_spent": budget_after.get("daily_spent"),
                "monthly_spent": budget_after.get("monthly_spent"),
                "tracked": bool(budget_after.get("available")),
                "reservation_id": reservation_id,
                "reserved": reserved,
                "reserve_called": reserve_called,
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
                        event="prompt_injection_denied",
                        fields={
                            "markers": list(injection.get("markers") or [])[:10],
                            "selected_backend": selected,
                            "verdict": decision.verdict,
                        },
                        prev_hash=self._audit.tip_hash(),
                        now=stamp,
                    )
                )
            result = ModelRoutingDecision(
                decision=decision,
                redacted_prompt=wrapped,
                injection_suspicious=bool(injection.get("suspicious")),
                budget=budget_after if budget_after.get("available") else budget,
                cost_tracking=cost,
                memory_grounding=dict(memory),
                twin_grounding=dict(twin),
                selected_backend=selected,
            )
        except Exception:
            # No routing decision was delivered, so no provider can bill this request.
            if reservation_id is not None:
                self._cancel_reservation(reservation_id)
            raise
        return result

    def _cancel_reservation(self, reservation_id: int) -> None:
        from resolver.hybrid_ai_engine import settle_cloud_reservation

        settle_cloud_reservation(
            self._hybrid_database, reservation_id, prompt_tokens=0, completion_tokens=0,
            status="cancelled", billable=False,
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
