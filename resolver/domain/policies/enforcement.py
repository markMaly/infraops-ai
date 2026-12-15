"""JARVIS 3.0 P2-B — single authoritative evaluate + enforce gate.

Every path that can modify infrastructure must pass ``evaluate_and_enforce``.
This module never performs physical writes and never replaces
``execution_admission`` CAS. Mutation attempts that pass policy still require
Resolver admission as the sole mutation path.

Unknown / invalid inputs → fail closed.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping

from resolver.domain.policies.advisory import (
    DecisionContext,
    PolicyDecision,
    evaluate_advisory,
)

Intent = Literal[
    "observe",
    "advise",
    "recommend_recovery",
    "request_approval",
    "mutate",
    "retry",
    "recover",
    "adapter_exec",
    "worker_tick",
    "legacy_endpoint",
]

HaltCode = Literal[
    "ok",
    "unknown_intent",
    "invalid_request",
    "emergency_stop",
    "freeze_compromised",
    "shadow_blocks_mutation",
    "advisory_only",
    "approval_required",
    "approval_expired",
    "stale_evidence",
    "budget_exhausted",
    "maintenance_window_closed",
    "device_unauthorized",
    "action_unauthorized",
    "blast_radius_exceeded",
    "physical_writes_forbidden",
    "enrollment_denied",
    "fencing_denied",
    "bypass_blocked",
    "fail_closed",
]


@dataclass(frozen=True)
class EnforcementRequest:
    """Caller-supplied evidence for a single policy evaluation.

    Missing mutation-sensitive flags fail closed (treat as denied / unknown).
    """

    intent: str
    operating_mode: str | int | None = None
    emergency_stop: bool | None = None
    unified_stop_active: bool | None = None
    freeze_intact: bool | None = None
    physical_writes_requested: bool = False
    autonomous: bool = False
    approval_required: bool = False
    approval_present: bool | None = None
    approval_expired: bool | None = None
    evidence_age_seconds: float | None = None
    max_evidence_age_seconds: float = 300.0
    budget_remaining: float | None = None
    in_maintenance_window: bool | None = None
    device_authorized: bool | None = None
    action_authorized: bool | None = None
    blast_radius_ok: bool | None = None
    enrollment_ok: bool | None = None
    fencing_ok: bool | None = None
    path_kind: str = "primary"  # primary|legacy|worker|adapter|retry|recovery
    now: float | None = None
    detail: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EnforcementDecision:
    allow: bool
    halt_reason: str
    intent: str
    requires_admission: bool
    allow_physical: bool
    authority: str = "none"
    evaluated_at: float = field(default_factory=time.time)
    advisory: PolicyDecision | None = None
    detail: str | None = None
    gates: Mapping[str, bool] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "allow": self.allow,
            "halt_reason": self.halt_reason,
            "intent": self.intent,
            "requires_admission": self.requires_admission,
            "allow_physical": self.allow_physical,
            "authority": self.authority,
            "execution_authorization": False,
            "evaluated_at": self.evaluated_at,
            "detail": self.detail,
            "gates": dict(self.gates),
            "advisory": self.advisory.as_dict() if self.advisory else None,
        }


_MUTATING_INTENTS = frozenset({"mutate", "retry", "recover", "adapter_exec"})
_BYPASS_PATHS = frozenset({"legacy", "worker", "adapter", "retry", "recovery"})


def _fail(
    request: EnforcementRequest,
    reason: HaltCode,
    *,
    detail: str,
    gates: Mapping[str, bool] | None = None,
    advisory: PolicyDecision | None = None,
) -> EnforcementDecision:
    return EnforcementDecision(
        allow=False,
        halt_reason=reason,
        intent=str(request.intent or "unknown"),
        requires_admission=False,
        allow_physical=False,
        evaluated_at=time.time() if request.now is None else float(request.now),
        advisory=advisory,
        detail=detail,
        gates=dict(gates or {}),
    )


def evaluate_and_enforce(
    request: EnforcementRequest | Mapping[str, Any] | None = None,
) -> EnforcementDecision:
    """Authoritative policy evaluate+enforce. Fail closed on unknown/invalid."""
    if request is None:
        return _fail(
            EnforcementRequest(intent="unknown"),
            "invalid_request",
            detail="enforcement_request_required",
        )
    if isinstance(request, Mapping):
        request = EnforcementRequest(
            intent=str(request.get("intent") or ""),
            operating_mode=request.get("operating_mode"),
            emergency_stop=request.get("emergency_stop"),
            unified_stop_active=request.get("unified_stop_active"),
            freeze_intact=request.get("freeze_intact"),
            physical_writes_requested=bool(request.get("physical_writes_requested")),
            autonomous=bool(request.get("autonomous")),
            approval_required=bool(request.get("approval_required")),
            approval_present=request.get("approval_present"),
            approval_expired=request.get("approval_expired"),
            evidence_age_seconds=request.get("evidence_age_seconds"),
            max_evidence_age_seconds=float(request.get("max_evidence_age_seconds") or 300.0),
            budget_remaining=request.get("budget_remaining"),
            in_maintenance_window=request.get("in_maintenance_window"),
            device_authorized=request.get("device_authorized"),
            action_authorized=request.get("action_authorized"),
            blast_radius_ok=request.get("blast_radius_ok"),
            enrollment_ok=request.get("enrollment_ok"),
            fencing_ok=request.get("fencing_ok"),
            path_kind=str(request.get("path_kind") or "primary"),
            now=request.get("now"),
            detail=request.get("detail") if isinstance(request.get("detail"), Mapping) else {},
        )

    intent = str(request.intent or "").strip()
    if intent not in {
        "observe",
        "advise",
        "recommend_recovery",
        "request_approval",
        "mutate",
        "retry",
        "recover",
        "adapter_exec",
        "worker_tick",
        "legacy_endpoint",
    }:
        return _fail(request, "unknown_intent", detail=f"unknown_intent:{intent or 'empty'}")

    gates: dict[str, bool] = {}

    # Stop / freeze — unknown treated as active / compromised for mutating intents.
    stop = request.emergency_stop
    unified = request.unified_stop_active
    if intent in _MUTATING_INTENTS:
        if stop is not False or unified is not False:
            gates["emergency_stop"] = False
            return _fail(
                request,
                "emergency_stop",
                detail="E-Stop unknown or active — fail closed for mutation.",
                gates=gates,
            )
        gates["emergency_stop"] = True
        if request.freeze_intact is not True:
            gates["freeze"] = False
            return _fail(
                request,
                "freeze_compromised",
                detail="Freeze unknown or compromised — fail closed for mutation.",
                gates=gates,
            )
        gates["freeze"] = True
    else:
        if stop is True or unified is True:
            gates["emergency_stop"] = False
            # Advisory recoveries also halt on stop via advisory façade.
        else:
            gates["emergency_stop"] = stop is False and unified is False

    # Physical writes never authorized here.
    if request.physical_writes_requested:
        gates["physical_writes"] = False
        return _fail(
            request,
            "physical_writes_forbidden",
            detail="Physical writes require Resolver admission; enforcement denies here.",
            gates=gates,
        )
    gates["physical_writes"] = True

    # Bypass paths cannot mutate without going through primary+admission.
    if request.path_kind in _BYPASS_PATHS and intent in _MUTATING_INTENTS:
        gates["bypass"] = False
        return _fail(
            request,
            "bypass_blocked",
            detail=f"path_kind={request.path_kind} cannot mutate outside admission.",
            gates=gates,
        )
    gates["bypass"] = True

    # Approval gates.
    if request.approval_required:
        if request.approval_present is not True:
            gates["approval"] = False
            return _fail(
                request,
                "approval_required",
                detail="Operator approval required but missing.",
                gates=gates,
            )
        if request.approval_expired is True:
            gates["approval"] = False
            return _fail(
                request,
                "approval_expired",
                detail="Operator approval expired.",
                gates=gates,
            )
        gates["approval"] = True
    else:
        gates["approval"] = True

    # Stale evidence.
    if request.evidence_age_seconds is not None:
        if float(request.evidence_age_seconds) > float(request.max_evidence_age_seconds):
            gates["evidence_fresh"] = False
            return _fail(
                request,
                "stale_evidence",
                detail="Evidence older than max_evidence_age_seconds.",
                gates=gates,
            )
        gates["evidence_fresh"] = True
    elif intent in _MUTATING_INTENTS:
        gates["evidence_fresh"] = False
        return _fail(
            request,
            "stale_evidence",
            detail="Mutating intent requires evidence_age_seconds.",
            gates=gates,
        )
    else:
        gates["evidence_fresh"] = True

    # Budgets.
    if intent in _MUTATING_INTENTS or request.autonomous:
        if request.budget_remaining is None or float(request.budget_remaining) <= 0:
            gates["budget"] = False
            return _fail(
                request,
                "budget_exhausted",
                detail="Budget unknown or exhausted — fail closed.",
                gates=gates,
            )
        gates["budget"] = True
    else:
        gates["budget"] = True

    # Maintenance window (mutating only).
    if intent in _MUTATING_INTENTS:
        if request.in_maintenance_window is False:
            gates["maintenance"] = False
            return _fail(
                request,
                "maintenance_window_closed",
                detail="Outside maintenance window.",
                gates=gates,
            )
        if request.in_maintenance_window is None:
            gates["maintenance"] = False
            return _fail(
                request,
                "fail_closed",
                detail="Maintenance window unknown.",
                gates=gates,
            )
        gates["maintenance"] = True
    else:
        gates["maintenance"] = True

    # Device / action authorization.
    if intent in _MUTATING_INTENTS:
        if request.device_authorized is not True:
            gates["device"] = False
            return _fail(
                request,
                "device_unauthorized",
                detail="Device not authorized or unknown.",
                gates=gates,
            )
        if request.action_authorized is not True:
            gates["action"] = False
            return _fail(
                request,
                "action_unauthorized",
                detail="Action not authorized or unknown.",
                gates=gates,
            )
        if request.blast_radius_ok is not True:
            gates["blast_radius"] = False
            return _fail(
                request,
                "blast_radius_exceeded",
                detail="Blast radius not cleared or unknown.",
                gates=gates,
            )
        if request.enrollment_ok is not True:
            gates["enrollment"] = False
            return _fail(
                request,
                "enrollment_denied",
                detail="Enrollment denied or unknown.",
                gates=gates,
            )
        if request.fencing_ok is not True:
            gates["fencing"] = False
            return _fail(
                request,
                "fencing_denied",
                detail="Fencing denied or unknown.",
                gates=gates,
            )
        gates.update(
            {
                "device": True,
                "action": True,
                "blast_radius": True,
                "enrollment": True,
                "fencing": True,
            }
        )

    # Compose advisory façade for recommend/observe paths.
    advisory = evaluate_advisory(
        DecisionContext(
            operating_mode=request.operating_mode,
            emergency_stop=bool(request.emergency_stop),
            unified_stop_active=bool(request.unified_stop_active),
            enrollment_ok=request.enrollment_ok,
            fencing_ok=request.fencing_ok,
            physical_writes_requested=request.physical_writes_requested,
            recommend_recovery=intent == "recommend_recovery",
        )
    )
    if intent == "recommend_recovery" and not advisory.allow_recommendation:
        gates["advisory"] = False
        return _fail(
            request,
            advisory.halt_reason or "fail_closed",  # type: ignore[arg-type]
            detail=advisory.detail or "advisory_halt",
            gates=gates,
            advisory=advisory,
        )
    gates["advisory"] = True

    # Shadow / monitoring: never allow mutating intents through this gate.
    if intent in _MUTATING_INTENTS and advisory.mode_mutations is not True:
        gates["mode"] = False
        return _fail(
            request,
            "shadow_blocks_mutation",
            detail="Operating mode does not permit mutations.",
            gates=gates,
            advisory=advisory,
        )
    gates["mode"] = True

    mutating = intent in _MUTATING_INTENTS
    return EnforcementDecision(
        allow=True,
        halt_reason="ok",
        intent=intent,
        requires_admission=mutating,
        allow_physical=False,  # always — admission is sole physical path
        evaluated_at=time.time() if request.now is None else float(request.now),
        advisory=advisory,
        detail=(
            "Policy gates passed; mutation still requires execution_admission."
            if mutating
            else "Non-mutating intent permitted."
        ),
        gates=gates,
    )


# Alias for call sites / architecture docs.
enforce = evaluate_and_enforce
