"""Bridge Hybrid AI Engine + Infrastructure Assistant into runtime paths.

Keeps advisory-only semantics: never authorizes mutations, never bypasses
Emergency Stop / enrollment / fencing. Falls back cleanly when modules are
unavailable (flattened upgrade runtime may already expose globals).
"""
from __future__ import annotations

from typing import Any, Callable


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


def hybrid_advisory_report(
    *,
    prompt: str,
    stage: str,
    mode: str,
    incident: dict[str, Any] | None,
    database: str | None,
    local_call: Callable[[], str] | None,
    cloud_call: Callable[[], str] | None,
    local_configured: bool,
    cloud_configured: bool,
    session: str | None = None,
) -> str | None:
    """Run Hybrid AI Engine once. Return report text or None to fall back."""
    run = _load_run_hybrid_ai()
    if run is None:
        return None
    local_wrapped = (lambda _prompt: local_call()) if callable(local_call) else None
    cloud_wrapped = (lambda _prompt: cloud_call()) if callable(cloud_call) else None
    try:
        result = run(
            prompt=prompt,
            stage=stage,
            mode=mode,
            incident=incident or {},
            database=database,
            local_call=local_wrapped,
            cloud_call=cloud_wrapped,
            local_configured=local_configured,
            cloud_configured=cloud_configured,
            session=session,
            use_cache=True,
        )
    except Exception:
        return None
    if not getattr(result, "ok", False):
        return None
    report = getattr(result, "report", None)
    if not isinstance(report, str) or not report.strip():
        return None
    return report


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
        return None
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
    except Exception:
        return None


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
        "legacy_transport_fallback": True,
        "provider_recommend_stubs_remain": True,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
    }
