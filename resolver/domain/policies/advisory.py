"""Advisory policy façade — delegates Mode/Stop/freeze/enrollment/fencing evidence.

JARVIS 3.0 Phase 2 (P2-B): pure decisions for recommendation paths.
Never authorizes mutation. Never bypasses ``execution_admission``.
Physical writes always denied here; Resolver admission remains the sole mutation gate.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Mapping

from resolver.domain.policies.freeze import FreezePolicy, default_freeze_policy

HaltReason = Literal[
    "emergency_stop",
    "freeze_compromised",
    "shadow_blocks_physical",
    "enrollment_denied",
    "fencing_denied",
    "physical_writes_forbidden",
    "ok",
]


@dataclass(frozen=True)
class DecisionContext:
    """Caller-supplied evidence. Unknown/None fails closed for mutation-sensitive flags."""

    operating_mode: str | int | None = None
    emergency_stop: bool = False
    unified_stop_active: bool = False
    freeze_policy: FreezePolicy | None = None
    enrollment_ok: bool | None = None
    fencing_ok: bool | None = None
    physical_writes_requested: bool = False
    recommend_recovery: bool = False


@dataclass(frozen=True)
class PolicyDecision:
    allow_recommendation: bool
    allow_physical: bool
    halt_reason: str | None
    mode_name: str | None
    mode_mutations: bool
    freeze_intact: bool
    authority: str = "none"
    detail: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "allow_recommendation": self.allow_recommendation,
            "allow_physical": self.allow_physical,
            "halt_reason": self.halt_reason,
            "mode_name": self.mode_name,
            "mode_mutations": self.mode_mutations,
            "freeze_intact": self.freeze_intact,
            "authority": self.authority,
            "detail": self.detail,
            "execution_authorization": False,
        }


def _resolve_mode(mode: str | int | None) -> dict[str, Any]:
    """Delegate to operating_modes when available; fail soft to Monitoring Only."""
    try:
        from resolver.operating_modes import resolve_operating_mode

        row = resolve_operating_mode(mode=mode)
        if isinstance(row, dict):
            return row
    except Exception:
        pass
    # Fail closed toward observation-only when mode resolution unavailable.
    return {
        "id": "mode3",
        "name": "Monitoring Only",
        "activation": "shadow",
        "rollback_on_failure": False,
        "mutations": False,
    }


def evaluate_advisory(context: DecisionContext | Mapping[str, Any] | None = None) -> PolicyDecision:
    """Evaluate whether an advisory recommendation may proceed.

    Does **not** call ``execution_admission``. ``allow_physical`` is always False
    from this façade — physical mutation requires the Resolver admission path.
    """
    if isinstance(context, Mapping):
        context = DecisionContext(
            operating_mode=context.get("operating_mode"),
            emergency_stop=bool(context.get("emergency_stop")),
            unified_stop_active=bool(context.get("unified_stop_active")),
            freeze_policy=context.get("freeze_policy"),
            enrollment_ok=context.get("enrollment_ok"),
            fencing_ok=context.get("fencing_ok"),
            physical_writes_requested=bool(context.get("physical_writes_requested")),
            recommend_recovery=bool(context.get("recommend_recovery")),
        )
    ctx = context or DecisionContext()

    freeze = ctx.freeze_policy if isinstance(ctx.freeze_policy, FreezePolicy) else default_freeze_policy()
    freeze_intact = freeze.intact()
    mode = _resolve_mode(ctx.operating_mode)
    mode_name = str(mode.get("name") or "") or None
    mode_mutations = mode.get("mutations") is True

    if ctx.emergency_stop or ctx.unified_stop_active:
        return PolicyDecision(
            allow_recommendation=False,
            allow_physical=False,
            halt_reason="emergency_stop",
            mode_name=mode_name,
            mode_mutations=mode_mutations,
            freeze_intact=freeze_intact,
            detail="Emergency Stop / unified stop active — advisory recovery recommendations halt.",
        )

    if not freeze_intact:
        return PolicyDecision(
            allow_recommendation=False,
            allow_physical=False,
            halt_reason="freeze_compromised",
            mode_name=mode_name,
            mode_mutations=mode_mutations,
            freeze_intact=False,
            detail="Domain freeze policy compromised — refuse recommendations.",
        )

    if ctx.physical_writes_requested:
        return PolicyDecision(
            allow_recommendation=False,
            allow_physical=False,
            halt_reason="physical_writes_forbidden",
            mode_name=mode_name,
            mode_mutations=mode_mutations,
            freeze_intact=freeze_intact,
            detail="Advisory policy never authorizes physical writes; use execution_admission.",
        )

    if not mode_mutations and ctx.recommend_recovery:
        # Shadow / Monitoring Only: advisory diagnose OK, but recovery *recommendation* halts.
        return PolicyDecision(
            allow_recommendation=False,
            allow_physical=False,
            halt_reason="shadow_blocks_physical",
            mode_name=mode_name,
            mode_mutations=False,
            freeze_intact=freeze_intact,
            detail="Shadow / Monitoring Only mode refuses recovery recommendations.",
        )

    if ctx.enrollment_ok is False:
        return PolicyDecision(
            allow_recommendation=False,
            allow_physical=False,
            halt_reason="enrollment_denied",
            mode_name=mode_name,
            mode_mutations=mode_mutations,
            freeze_intact=freeze_intact,
            detail="Enrollment evidence denied.",
        )

    if ctx.fencing_ok is False:
        return PolicyDecision(
            allow_recommendation=False,
            allow_physical=False,
            halt_reason="fencing_denied",
            mode_name=mode_name,
            mode_mutations=mode_mutations,
            freeze_intact=freeze_intact,
            detail="Fencing evidence denied.",
        )

    return PolicyDecision(
        allow_recommendation=True,
        allow_physical=False,
        halt_reason=None,
        mode_name=mode_name,
        mode_mutations=mode_mutations,
        freeze_intact=freeze_intact,
        detail="Advisory recommendation permitted; execution_authorization remains false.",
    )


# Alias matching phase2-entry naming.
evaluate = evaluate_advisory
