"""Phase 6 READY — centralized self-heal policy gate (fail-closed).

Always routes through ``evaluate_and_enforce``. Never authorizes physical writes.
Unsupported adapters escalate; E-Stop / shadow halt recommend+execute intents.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from resolver.application.ports.self_healing import (
    HealAdapterRegistryPort,
    HealBudgetPort,
)
from resolver.domain.contracts.self_healing import HealBudgetState, HealSignal
from resolver.domain.policies.enforcement import EnforcementDecision, evaluate_and_enforce


@dataclass(frozen=True)
class SelfHealPolicyVerdict:
    allow: bool
    halt_reason: str
    disposition: str
    intent: str
    allow_physical: bool = False
    execution_authorization: bool = False
    authority: str = "none"
    escalate: bool = False
    detail: str | None = None
    enforcement: Mapping[str, Any] | None = None
    budget: HealBudgetState | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "allow": self.allow,
            "halt_reason": self.halt_reason,
            "disposition": self.disposition,
            "intent": self.intent,
            "allow_physical": False,
            "execution_authorization": False,
            "authority": "none",
            "escalate": self.escalate,
            "detail": self.detail,
            "enforcement": dict(self.enforcement or {}),
            "budget": None
            if self.budget is None
            else {
                "subject": self.budget.subject,
                "budget_remaining": self.budget.budget_remaining,
                "cooldown_ok": self.budget.cooldown_ok,
                "exhausted": self.budget.exhausted,
            },
        }


class SelfHealPolicyGate:
    """Policy façade for heal recommend / simulate / (never physical) execute intents."""

    def __init__(
        self,
        *,
        adapters: HealAdapterRegistryPort | None = None,
        budgets: HealBudgetPort | None = None,
    ):
        self._adapters = adapters
        self._budgets = budgets

    def evaluate(
        self,
        *,
        signal: HealSignal,
        intent: str = "recommend_recovery",
        emergency_stop: bool | None = False,
        unified_stop_active: bool | None = False,
        operating_mode: str | int | None = "1",
        freeze_intact: bool | None = True,
        physical_writes_requested: bool = False,
        shadow: bool = False,
        detail: Mapping[str, Any] | None = None,
    ) -> SelfHealPolicyVerdict:
        # Shadow mode: halt recommend/execute healers (P6-A3).
        if shadow and intent in {"recommend_recovery", "recover", "mutate", "adapter_exec"}:
            return SelfHealPolicyVerdict(
                allow=False,
                halt_reason="shadow_blocks_mutation",
                disposition="halt",
                intent=intent,
                detail="shadow_mode_halts_heal_recommend",
            )

        # Unsupported adapter → escalate, no silent write (P6-A6).
        if self._adapters is not None:
            if not self._adapters.production_maps_empty():
                return SelfHealPolicyVerdict(
                    allow=False,
                    halt_reason="fail_closed",
                    disposition="escalate",
                    intent=intent,
                    escalate=True,
                    detail="production_adapter_maps_must_remain_empty",
                )
            if signal.adapter_id and not self._adapters.is_supported(signal.adapter_id):
                return SelfHealPolicyVerdict(
                    allow=False,
                    halt_reason="action_unauthorized",
                    disposition="escalate",
                    intent=intent,
                    escalate=True,
                    detail=f"unsupported_adapter:{signal.adapter_id}",
                )

        budget_state: HealBudgetState | None = None
        if self._budgets is not None:
            budget_state = self._budgets.budget_for(signal.subject)
            if budget_state.exhausted and intent in {
                "recommend_recovery",
                "recover",
                "mutate",
                "adapter_exec",
                "retry",
            }:
                return SelfHealPolicyVerdict(
                    allow=False,
                    halt_reason="budget_exhausted",
                    disposition="halt",
                    intent=intent,
                    detail="heal_budget_or_cooldown_exhausted",
                    budget=budget_state,
                )

        decision: EnforcementDecision = evaluate_and_enforce(
            {
                "intent": intent,
                "operating_mode": operating_mode,
                "emergency_stop": emergency_stop,
                "unified_stop_active": unified_stop_active,
                "freeze_intact": freeze_intact,
                "physical_writes_requested": bool(physical_writes_requested),
                "path_kind": "recovery",
                "action_authorized": True,
                "device_authorized": True,
                "blast_radius_ok": True,
                "enrollment_ok": True,
                "fencing_ok": True,
                "budget_remaining": None
                if budget_state is None
                else float(budget_state.budget_remaining),
                "detail": dict(detail or {"signal_id": signal.id, "kind": signal.kind}),
            }
        )
        # Hard clamp — Phase 6 never grants physical from policy.
        allow = bool(decision.allow) and not physical_writes_requested
        disposition = "plan" if allow else "halt"
        if decision.halt_reason in {"emergency_stop", "shadow_blocks_mutation"}:
            disposition = "halt"
        return SelfHealPolicyVerdict(
            allow=allow,
            halt_reason=str(decision.halt_reason),
            disposition=disposition,
            intent=intent,
            allow_physical=False,
            execution_authorization=False,
            authority="none",
            detail=decision.detail,
            enforcement=decision.as_dict(),
            budget=budget_state,
        )
