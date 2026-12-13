"""Bridge Hybrid AI Engine + Infrastructure Assistant into runtime paths.

Keeps advisory-only semantics: never authorizes mutations, never bypasses
Emergency Stop / enrollment / fencing. Falls back cleanly when modules are
unavailable (flattened upgrade runtime may already expose globals).

BUG-FR-003: provider wrappers must forward the sanitized prompt argument.
BUG-FR-004: failures are typed / observable; silent swallow is not allowed.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable

_LOG = logging.getLogger("infraops.jarvis_ai_bridge")


@dataclass
class HybridAdvisoryOutcome:
    ok: bool
    report: str | None = None
    reason: str | None = None
    error_type: str | None = None
    backend: str | None = None
    provider: str | None = None
    sanitized_prompt: str | None = None
    provider_failures: list[dict[str, Any]] = field(default_factory=list)
    invented_data: bool = False
    authority: str = "none"
    requires_safety_validation: bool = True


def _load_run_hybrid_ai() -> Callable[..., Any] | None:
    fn = globals().get("run_hybrid_ai")
    if callable(fn):
        return fn
    try:
        from resolver.hybrid_ai_engine import run_hybrid_ai
    except ImportError:
        return None
    return run_hybrid_ai


def _load_ground_answer() -> Callable[..., Any] | None:
    fn = globals().get("ground_answer")
    if callable(fn):
        return fn
    try:
        from resolver.infrastructure_assistant import ground_answer
    except ImportError:
        return None
    return ground_answer


def _wrap_provider_call(call: Callable[..., str] | None) -> Callable[[str], str] | None:
    """Ensure providers receive the engine's sanitized prompt (BUG-FR-003/021).

    Typed providers must accept the sanitized prompt string. TypeError is never
    retried with a zero-arg call — that path skipped privacy projection and could
    double-bill when a failing transport was re-entered.
    """
    if call is None:
        return None

    def wrapped(prompt: str) -> str:
        if not isinstance(prompt, str):
            raise TypeError("provider_requires_sanitized_prompt_str")
        try:
            return call(prompt)
        except TypeError as exc:
            raise TypeError("provider_call_rejects_sanitized_prompt") from exc

    return wrapped


def hybrid_advisory_execute(
    *,
    prompt: str,
    stage: str,
    mode: str,
    incident: dict[str, Any] | None,
    database: str | None,
    local_call: Callable[..., str] | None,
    cloud_call: Callable[..., str] | None,
    local_configured: bool,
    cloud_configured: bool,
    session: str | None = None,
    cloud_usage_accounted_externally: bool = False,
    daily_budget: float | None = None,
    monthly_budget: float | None = None,
) -> HybridAdvisoryOutcome:
    """Run Hybrid AI Engine once with typed failure diagnostics."""
    run = _load_run_hybrid_ai()
    if run is None:
        outcome = HybridAdvisoryOutcome(
            ok=False,
            reason="hybrid_engine_unavailable",
            error_type="EngineUnavailable",
        )
        _LOG.warning("hybrid_advisory_execute: %s", outcome.reason)
        return outcome

    # local_only must never receive a cloud callable path.
    if mode == "local_only":
        cloud_call = None
        cloud_configured = False
    if mode == "offline":
        local_call = None
        cloud_call = None
        local_configured = False
        cloud_configured = False

    local_wrapped = _wrap_provider_call(local_call)
    cloud_wrapped = _wrap_provider_call(cloud_call)
    try:
        run_kwargs: dict[str, Any] = {
            "prompt": prompt,
            "stage": stage,
            "mode": mode,
            "incident": incident or {},
            "database": database,
            "local_call": local_wrapped,
            "cloud_call": cloud_wrapped,
            "local_configured": local_configured,
            "cloud_configured": cloud_configured,
            "session": session,
            "use_cache": True,
            "cloud_usage_accounted_externally": cloud_usage_accounted_externally,
        }
        if daily_budget is not None:
            run_kwargs["daily_budget"] = daily_budget
        if monthly_budget is not None:
            run_kwargs["monthly_budget"] = monthly_budget
        result = run(**run_kwargs)
    except Exception as exc:  # noqa: BLE001 — convert to typed outcome
        _LOG.exception("hybrid_advisory_execute_failed")
        return HybridAdvisoryOutcome(
            ok=False,
            reason="hybrid_engine_exception",
            error_type=type(exc).__name__,
            provider_failures=[{"error_type": type(exc).__name__, "reason": str(exc)[:200]}],
        )

    report = getattr(result, "report", None)
    ok = bool(getattr(result, "ok", False)) and isinstance(report, str) and bool(report.strip())
    outcome = HybridAdvisoryOutcome(
        ok=ok,
        report=report if ok else None,
        reason=None if ok else (getattr(result, "reason", None) or "hybrid_report_invalid"),
        error_type=None if ok else "HybridEngineRejected",
        backend=getattr(result, "backend", None),
        provider=getattr(result, "provider", None),
        sanitized_prompt=getattr(result, "sanitized_prompt", None),
        provider_failures=list(getattr(result, "provider_failures", None) or []),
        invented_data=bool(getattr(result, "invented_data", False)),
        authority=str(getattr(result, "authority", "none") or "none"),
        requires_safety_validation=bool(getattr(result, "requires_safety_validation", True)),
    )
    if not outcome.ok:
        _LOG.warning(
            "hybrid_advisory_rejected reason=%s failures=%s",
            outcome.reason,
            len(outcome.provider_failures),
        )
    return outcome


def hybrid_advisory_report(
    *,
    prompt: str,
    stage: str,
    mode: str,
    incident: dict[str, Any] | None,
    database: str | None,
    local_call: Callable[..., str] | None,
    cloud_call: Callable[..., str] | None,
    local_configured: bool,
    cloud_configured: bool,
    session: str | None = None,
    cloud_usage_accounted_externally: bool = False,
    daily_budget: float | None = None,
    monthly_budget: float | None = None,
) -> str | None:
    """Compatibility wrapper: report text or None for legacy fallback paths."""
    outcome = hybrid_advisory_execute(
        prompt=prompt,
        stage=stage,
        mode=mode,
        incident=incident,
        database=database,
        local_call=local_call,
        cloud_call=cloud_call,
        local_configured=local_configured,
        cloud_configured=cloud_configured,
        session=session,
        cloud_usage_accounted_externally=cloud_usage_accounted_externally,
        daily_budget=daily_budget,
        monthly_budget=monthly_budget,
    )
    return outcome.report if outcome.ok else None


def grounded_assistant_answer(
    question: str,
    *,
    inventory: dict | None = None,
    incidents: list | None = None,
    telemetry: dict | None = None,
    evidence_packs: dict | None = None,
    nl_enrollment: list | None = None,
    hybrid_report: str | None = None,
) -> dict[str, Any] | None:
    """Grounded Confirmed/Hypothesis/Unknown answer, or None if assistant unavailable."""
    ground = _load_ground_answer()
    if ground is None:
        _LOG.warning("grounded_assistant_answer: assistant_unavailable")
        return {
            "ok": False,
            "reason": "assistant_unavailable",
            "error_type": "AssistantUnavailable",
            "authority": "none",
            "invented_data": False,
        }
    try:
        return ground(
            question,
            inventory=inventory,
            incidents=incidents,
            telemetry=telemetry,
            evidence_packs=evidence_packs,
            nl_enrollment=nl_enrollment,
            hybrid_report=hybrid_report,
        )
    except Exception as exc:  # noqa: BLE001 — typed failure payload
        _LOG.exception("grounded_assistant_answer_failed")
        return {
            "ok": False,
            "reason": "assistant_exception",
            "error_type": type(exc).__name__,
            "authority": "none",
            "invented_data": False,
        }


def hybrid_runtime_policy() -> dict[str, Any]:
    """Operator-facing Hybrid AI runtime policy for FR-13 acceptance surfaces.

    Documents how `resolver_ai` prefers the Hybrid Engine when
    `hybrid_advisory_report` is injected into globals (upgrade flatten / tests).
    Runtime itself never imports `resolver.*` (artifact provenance).
    """
    return {
        "ok": True,
        "engine": "hybrid_ai_engine",
        "bridge": "jarvis_ai_bridge.hybrid_advisory_report",
        "runtime_hook": "globals().get('hybrid_advisory_report')",
        "package_import_in_runtime": False,
        "modes": ("local_only", "local_first", "cloud_first", "cloud_only", "hybrid", "offline"),
        "cloud_only_without_gpu_supported": True,
        "gpu_optional": True,
        "execution_bypass": False,
        "recommendations_authorize_mutation": False,
        "requires_safety_validation": True,
        "legacy_transport_fallback": False,
        "legacy_fallback_blocked_on": (
            "budget_exceeded",
            "local_only_cloud_forbidden",
            "offline_backends_forbidden",
        ),
        "provider_recommend_stubs_remain": True,
        "typed_prompt_providers_required": True,
        "typeerror_zero_arg_retry": False,
        "sanitized_prompt_forwarded": True,
        "local_only_blocks_cloud": True,
        "typed_provider_failures": True,
        "runtime_prefers_hybrid_advisory_execute": True,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
    }
