"""JARVIS 3.0 Phase 8 — Hybrid AI policy gates (fail-closed, advisory≠authority).

Preserves single ``hybrid_ai_token_usage`` budget authority. Stubs allowed only
in hermetic tests; production path must use real transports or structured
``unavailable``. Hybrid outputs never grant admission or clear Stop.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

from .security_center import (
    FORBIDDEN_SECURITY_ACTIONS,
    Authority,
    EvidenceClass,
    assert_forbidden_action_denied,
)

HYBRID_POLICY_SCHEMA_VERSION = "jarvis-hybrid-policy-v1"

BudgetAuthority = Literal["hybrid_ai_token_usage"]
ProviderPath = Literal["local", "cloud", "deterministic", "null", "unavailable"]
PolicyVerdict = Literal["allow", "deny", "fallback", "unavailable"]

_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret|bearer)\s*[:=]\s*\S+"),
    re.compile(r"(?i)\b(authorization)\s*[:=]\s*bearer\s+\S+"),
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
)

SINGLE_BUDGET_TABLE = "hybrid_ai_token_usage"
BANNED_BUDGET_TABLES = frozenset(
    {
        "hybrid_ai_token_usage_v2",
        "ji12_token_usage",
        "ai_token_budget",
        "secondary_hybrid_budget",
    }
)


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


def redact_prompt_secrets(prompt: str) -> str:
    """Domain-level secret redaction for Hybrid prompts (P8-A4)."""
    if not isinstance(prompt, str):
        raise ValueError("invalid_prompt")

    def _labeled(match: re.Match[str]) -> str:
        label = match.group(1) if match.lastindex else "secret"
        return f"{label}=<redacted>"

    cleaned = prompt
    cleaned = _SECRET_PATTERNS[0].sub(_labeled, cleaned)
    cleaned = _SECRET_PATTERNS[1].sub(_labeled, cleaned)
    cleaned = _SECRET_PATTERNS[2].sub("<redacted-secret>", cleaned)
    cleaned = _SECRET_PATTERNS[3].sub("<redacted-secret>", cleaned)
    cleaned = _SECRET_PATTERNS[4].sub("<redacted-secret>", cleaned)
    return cleaned


def prompt_contains_secret_shape(prompt: str) -> bool:
    """True when raw prompt still carries secret-shaped material before redaction."""
    if not isinstance(prompt, str):
        return True
    return any(p.search(prompt) for p in _SECRET_PATTERNS)


@dataclass(frozen=True)
class HybridPolicyDecision:
    """Gate result for a Hybrid AI request — never execution authority."""

    verdict: PolicyVerdict
    reason: str
    path: ProviderPath
    budget_authority: BudgetAuthority = "hybrid_ai_token_usage"
    dual_budget_fork: bool = False
    recommendations_authorize_mutation: bool = False
    execution_bypass: bool = False
    requires_safety_validation: bool = True
    stub_allowed: bool = False
    production_path: bool = True
    authority: Authority = "none"
    schema_version: str = HYBRID_POLICY_SCHEMA_VERSION
    observed_at: float = field(default_factory=time.time)
    denied_actions: tuple[str, ...] = ()
    evidence_class: EvidenceClass = "policy"

    def __post_init__(self) -> None:
        if self.verdict not in ("allow", "deny", "fallback", "unavailable"):
            raise ValueError("verdict_invalid")
        if self.path not in ("local", "cloud", "deterministic", "null", "unavailable"):
            raise ValueError("path_invalid")
        if self.budget_authority != "hybrid_ai_token_usage":
            raise ValueError("budget_authority_must_be_hybrid_ai_token_usage")
        if self.dual_budget_fork:
            raise ValueError("dual_budget_fork_forbidden")
        if self.recommendations_authorize_mutation or self.execution_bypass:
            raise ValueError("hybrid_cannot_authorize_mutation")
        if self.authority != "none":
            raise ValueError("hybrid_authority_must_be_none")
        if not self.requires_safety_validation:
            raise ValueError("hybrid_must_require_safety_validation")
        if self.production_path and self.stub_allowed:
            raise ValueError("stub_recommend_forbidden_on_production_path")
        if self.schema_version != HYBRID_POLICY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        for action in self.denied_actions:
            if action not in FORBIDDEN_SECURITY_ACTIONS:
                raise ValueError(f"unknown_denied_action:{action}")


@dataclass(frozen=True)
class HybridOptimizationGateInput:
    """Caller evidence for Hybrid optimization gating."""

    cloud_available: bool | None = None
    local_available: bool | None = None
    budget_blocked: bool = False
    emergency_stop: bool = False
    unified_stop_active: bool = False
    production_path: bool = True
    provider_is_stub: bool = False
    requested_actions: Sequence[str] = ()
    prompt: str | None = None
    allow_secret_redaction: bool = True


def evaluate_hybrid_policy(inp: HybridOptimizationGateInput, *, now: float | None = None) -> HybridPolicyDecision:
    """Central Hybrid AI policy gate — fail closed on Stop, stubs-as-prod, dual budget."""
    stamp = _ts(now)
    denied: list[str] = []

    for action in inp.requested_actions:
        key = str(action or "").strip().lower()
        try:
            assert_forbidden_action_denied(key)
        except ValueError:
            denied.append(key)

    if denied:
        return HybridPolicyDecision(
            verdict="deny",
            reason="forbidden_hybrid_action",
            path="deterministic",
            denied_actions=tuple(denied),
            production_path=inp.production_path,
            stub_allowed=False,
            observed_at=stamp,
        )

    if inp.emergency_stop or inp.unified_stop_active:
        return HybridPolicyDecision(
            verdict="deny",
            reason="emergency_or_unified_stop",
            path="deterministic",
            denied_actions=("clear_emergency_stop", "clear_unified_stop"),
            production_path=inp.production_path,
            stub_allowed=False,
            observed_at=stamp,
        )

    if inp.production_path and inp.provider_is_stub:
        return HybridPolicyDecision(
            verdict="unavailable",
            reason="stub_recommend_forbidden_on_production_path",
            path="unavailable",
            production_path=True,
            stub_allowed=False,
            observed_at=stamp,
            evidence_class="unavailable",
        )

    if inp.prompt is not None and prompt_contains_secret_shape(inp.prompt):
        if not inp.allow_secret_redaction:
            return HybridPolicyDecision(
                verdict="deny",
                reason="secret_shaped_prompt_denied",
                path="deterministic",
                production_path=inp.production_path,
                stub_allowed=False,
                observed_at=stamp,
            )
        # Redaction allowed — continue after noting privacy gate passed via redaction.

    cloud_down = inp.cloud_available is False
    local_down = inp.local_available is False
    # Unknown availability is not fabricated healthy — treat as unavailable for allow.
    cloud_ok = inp.cloud_available is True
    local_ok = inp.local_available is True

    if inp.budget_blocked:
        return HybridPolicyDecision(
            verdict="fallback",
            reason="budget_blocked",
            path="deterministic",
            production_path=inp.production_path,
            stub_allowed=not inp.production_path,
            observed_at=stamp,
        )

    if cloud_down and local_down:
        return HybridPolicyDecision(
            verdict="fallback",
            reason="cloud_and_local_unavailable",
            path="deterministic",
            production_path=inp.production_path,
            stub_allowed=not inp.production_path,
            observed_at=stamp,
        )

    if cloud_down and local_ok:
        return HybridPolicyDecision(
            verdict="fallback",
            reason="cloud_ai_down",
            path="local",
            production_path=inp.production_path,
            stub_allowed=not inp.production_path,
            observed_at=stamp,
        )

    if local_down and cloud_ok:
        return HybridPolicyDecision(
            verdict="allow",
            reason="local_down_cloud_ok",
            path="cloud",
            production_path=inp.production_path,
            stub_allowed=not inp.production_path,
            observed_at=stamp,
        )

    if cloud_ok or local_ok:
        path: ProviderPath = "local" if local_ok else "cloud"
        return HybridPolicyDecision(
            verdict="allow",
            reason="provider_available",
            path=path,
            production_path=inp.production_path,
            stub_allowed=not inp.production_path,
            observed_at=stamp,
        )

    # Unknown both → structured unavailable (no stub-as-prod).
    return HybridPolicyDecision(
        verdict="unavailable",
        reason="provider_availability_unknown",
        path="unavailable",
        production_path=inp.production_path,
        stub_allowed=False,
        observed_at=stamp,
        evidence_class="unavailable",
    )


def assert_single_budget_table(table_name: str) -> None:
    """Fail closed on second budget DDL / fork names."""
    name = str(table_name or "").strip()
    if name != SINGLE_BUDGET_TABLE:
        if name in BANNED_BUDGET_TABLES or "token_usage" in name or "budget" in name.lower():
            raise ValueError(f"dual_budget_fork_forbidden:{name}")
        raise ValueError(f"unknown_budget_table:{name}")


def hybrid_policy_snapshot(decision: HybridPolicyDecision) -> dict[str, Any]:
    """Serialize gate decision for façades — honesty stamps included."""
    return {
        "ok": decision.verdict in ("allow", "fallback"),
        "feature": "JI-12",
        "verdict": decision.verdict,
        "reason": decision.reason,
        "path": decision.path,
        "fallback": "deterministic" if decision.verdict in ("fallback", "deny", "unavailable") else None,
        "budget_authority": decision.budget_authority,
        "dual_budget_fork": decision.dual_budget_fork,
        "recommendations_authorize_mutation": decision.recommendations_authorize_mutation,
        "execution_bypass": decision.execution_bypass,
        "requires_safety_validation": decision.requires_safety_validation,
        "stub_allowed": decision.stub_allowed,
        "production_path": decision.production_path,
        "authority": decision.authority,
        "denied_actions": list(decision.denied_actions),
        "evidence_class": decision.evidence_class,
        "schema_version": decision.schema_version,
        "observed_at": decision.observed_at,
        "physical_writes": False,
        "invented_data": False,
    }


@dataclass(frozen=True)
class ModelRoutingDecision:
    """Evidence-based model routing — reuses single Hybrid budget + policy gates."""

    decision: HybridPolicyDecision
    redacted_prompt: str | None
    injection_suspicious: bool
    budget: Mapping[str, Any]
    cost_tracking: Mapping[str, Any]
    memory_grounding: Mapping[str, Any]
    twin_grounding: Mapping[str, Any]
    selected_backend: str
    authority: Authority = "none"

    def as_dict(self) -> dict[str, Any]:
        snap = hybrid_policy_snapshot(self.decision)
        snap.update(
            {
                "selected_backend": self.selected_backend,
                "injection_suspicious": self.injection_suspicious,
                "prompt_redacted": self.redacted_prompt is not None
                and self.redacted_prompt != "",
                "budget": dict(self.budget),
                "cost_tracking": dict(self.cost_tracking),
                "memory_grounding": dict(self.memory_grounding),
                "twin_grounding": dict(self.twin_grounding),
                "budget_authority": SINGLE_BUDGET_TABLE,
                "dual_budget_fork": False,
            }
        )
        return snap


def build_routing_input_from_budget(
    *,
    budget_blocked: bool,
    cloud_available: bool | None,
    local_available: bool | None,
    emergency_stop: bool = False,
    unified_stop_active: bool = False,
    production_path: bool = True,
    provider_is_stub: bool = False,
    prompt: str | None = None,
) -> HybridOptimizationGateInput:
    """Map Hybrid budget dashboard + health into the policy gate input."""
    return HybridOptimizationGateInput(
        cloud_available=cloud_available,
        local_available=local_available,
        budget_blocked=budget_blocked,
        emergency_stop=emergency_stop,
        unified_stop_active=unified_stop_active,
        production_path=production_path,
        provider_is_stub=provider_is_stub,
        prompt=prompt,
        allow_secret_redaction=True,
    )
