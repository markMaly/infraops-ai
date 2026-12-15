"""JI-12 — Hybrid AI optimization façade.

Extends the single hybrid budget/engine authority. Cloud AI down → deterministic
Mode-1 fallback. Never authorizes mutation or forks dual budget ledgers.
"""
from __future__ import annotations

import time
from typing import Any


def _call(module: str, name: str, *args, **kwargs):
    fn = globals().get(name)
    if not callable(fn):
        try:
            import importlib

            fn = getattr(importlib.import_module(module), name)
        except Exception:
            return None
    try:
        return fn(*args, **kwargs)
    except Exception:
        return None


def _feature_run(feature_id: str, *, ran: bool, detail: str | None = None) -> dict[str, Any]:
    row = _call(
        "resolver.domain.contracts.capability",
        "feature_run_record",
        feature_id,
        ran=ran,
        unavailable=not ran,
        authority="none",
        evidence_class="observed" if ran else "unavailable",
        detail=detail,
    )
    if isinstance(row, dict):
        return row
    return {
        "id": feature_id,
        "ran": bool(ran),
        "unavailable": not bool(ran),
        "authority": "none",
        "evidence_class": "observed" if ran else "unavailable",
        **({"detail": detail} if detail else {}),
    }


def _apply_stamp(payload: dict[str, Any], runs: list[dict[str, Any]]) -> dict[str, Any]:
    stamped = _call(
        "resolver.domain.contracts.capability",
        "apply_capability_stamp",
        payload,
        runs,
    )
    if isinstance(stamped, dict):
        return stamped
    payload["features_extended"] = [r["id"] for r in runs if r.get("ran") is True]
    payload["feature_runs"] = runs
    return payload


def _provider_down(health: dict[str, Any] | None, backend: str) -> bool:
    """True only on explicit down/unavailable — unknown is not fabricated healthy or down."""
    if not isinstance(health, dict):
        return False
    # Nested engine snapshot: {"backends": {"cloud": {"status": ...}}}
    backends = health.get("backends") if isinstance(health.get("backends"), dict) else None
    row = None
    if isinstance(backends, dict) and backend in backends:
        row = backends.get(backend)
    elif backend in health:
        row = health.get(backend)
    else:
        return False
    if row is False:
        return True
    if isinstance(row, dict):
        if row.get("available") is False or row.get("ok") is False:
            return True
        return row.get("status") in ("down", "unavailable", "error")
    return False


def hybrid_ai_optimization(
    *,
    database: str | None = None,
    mode: str | None = None,
    health_probes: dict[str, Any] | None = None,
    gpu_observation: dict[str, Any] | None = None,
    ai_config: dict[str, Any] | None = None,
    cloud_configured: bool | None = None,
    local_configured: bool | None = None,
    emergency_stop: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Operator/API optimization snapshot with deterministic fallback policy."""
    now = time.time() if now is None else float(now)
    claims: list[dict[str, Any]] = []

    # P2-B: domain advisory policy — Stop / freeze halt; never grants physical writes.
    policy_raw = _call(
        "resolver.domain.policies.advisory",
        "evaluate_advisory",
        {
            "emergency_stop": bool(emergency_stop),
            "operating_mode": mode,
            "recommend_recovery": False,
            "physical_writes_requested": False,
        },
    )
    if hasattr(policy_raw, "as_dict") and callable(policy_raw.as_dict):
        policy = policy_raw.as_dict()
    elif isinstance(policy_raw, dict):
        policy = policy_raw
    else:
        policy = None
    if emergency_stop or (
        isinstance(policy, dict) and policy.get("halt_reason") == "emergency_stop"
    ):
        return {
            "ok": False,
            "feature": "JI-12",
            "reason": "emergency_stop",
            "fallback": "deterministic",
            "execution_bypass": False,
            "recommendations_authorize_mutation": False,
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "budget_authority": "hybrid_ai_token_usage",
            "dual_budget_fork": False,
            "policy": policy if isinstance(policy, dict) else None,
            "observed_at": now,
        }

    snapshot = _call(
        "resolver.hybrid_ai_engine",
        "hybrid_ai_engine_snapshot",
        mode=mode,
        gpu_observation=gpu_observation,
        health_probes=health_probes,
        database=database,
        ai_config=ai_config,
    )
    if not isinstance(snapshot, dict):
        claims.append(
            {
                "kind": "unknown",
                "text": "Hybrid AI engine snapshot unavailable — deterministic fallback only.",
                "source": "hybrid_ai",
            }
        )
        return {
            "ok": True,
            "feature": "JI-12",
            "engine_available": False,
            "fallback": "deterministic",
            "fallback_reason": "hybrid_engine_unavailable",
            "selection": {"mode": mode or "offline", "backends": ("deterministic",)},
            "claims": claims,
            "execution_bypass": False,
            "recommendations_authorize_mutation": False,
            "requires_safety_validation": True,
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "budget_authority": "hybrid_ai_token_usage",
            "dual_budget_fork": False,
            "observed_at": now,
        }

    health = snapshot.get("health") if isinstance(snapshot.get("health"), dict) else {}
    if health_probes and isinstance(health_probes, dict):
        # Explicit probes win for optimization decisions.
        merged = dict(health)
        merged.update(health_probes)
        health = merged

    cloud_down = _provider_down(health, "cloud") or cloud_configured is False
    local_down = _provider_down(health, "local") or local_configured is False

    selection = snapshot.get("selection") if isinstance(snapshot.get("selection"), dict) else {}
    budget = snapshot.get("budget") if isinstance(snapshot.get("budget"), dict) else None
    budget_blocked = bool(budget and budget.get("blocked"))

    fallback = None
    fallback_reason = None
    optimized_backends: list[str] = []

    if cloud_down and local_down:
        fallback = "deterministic"
        fallback_reason = "cloud_and_local_unavailable"
        optimized_backends = ["deterministic"]
        claims.append(
            {
                "kind": "confirmed",
                "text": "Cloud and local AI unavailable — deterministic Mode-1 path only.",
                "source": "hybrid_ai_optimization",
            }
        )
    elif cloud_down:
        fallback = "local_or_deterministic"
        fallback_reason = "cloud_ai_down"
        optimized_backends = ["local", "deterministic"] if not local_down else ["deterministic"]
        claims.append(
            {
                "kind": "confirmed",
                "text": "Cloud AI down — prefer local then deterministic fallback.",
                "source": "hybrid_ai_optimization",
            }
        )
    elif budget_blocked:
        fallback = "deterministic"
        fallback_reason = "budget_blocked"
        optimized_backends = ["deterministic"]
        claims.append(
            {
                "kind": "confirmed",
                "text": "Hybrid budget blocked — no cloud spend; deterministic fallback.",
                "source": "hybrid_ai_optimization",
            }
        )
    else:
        backends = selection.get("backends")
        if isinstance(backends, (list, tuple)) and backends:
            optimized_backends = [str(b) for b in backends]
        else:
            optimized_backends = ["local", "cloud"] if not local_down else ["cloud"]
        claims.append(
            {
                "kind": "confirmed",
                "text": "Hybrid selection retained; optimization does not open a second budget ledger.",
                "source": "hybrid_ai_optimization",
            }
        )

    policy = _call("resolver.application.use_cases.jarvis_ai_bridge", "hybrid_runtime_policy")
    if not isinstance(policy, dict):
        policy = {
            "cloud_only_without_gpu_supported": True,
            "recommendations_authorize_mutation": False,
            "authority": "none",
        }

    # JI-03 honesty: static policy flags on JI-12 ≠ learning loop execution.
    learning_policy = {
        "feature": "JI-03",
        "status": "unavailable",
        "ran": False,
        "unavailable": True,
        "automatic_retraining": False,
        "expands_permissions": False,
        "secrets_in_memory": False,
        "note": "Policy flags only; continuous_learning.feedback_* not invoked here.",
        "authority": "none",
    }
    claims.append(
        {
            "kind": "hypothesis",
            "text": "Learning never expands permissions; outcome recording not run on JI-12.",
            "source": "continuous_learning",
        }
    )

    payload = {
        "ok": True,
        "feature": "JI-12",
        "engine_available": True,
        "snapshot": {
            "selection": selection,
            "budget": budget,
            "health": health,
            "safety": snapshot.get("safety"),
            "matrix": snapshot.get("matrix"),
        },
        "optimized_backends": optimized_backends,
        "fallback": fallback,
        "fallback_reason": fallback_reason,
        "cloud_down": cloud_down,
        "local_down": local_down,
        "budget_blocked": budget_blocked,
        "learning_policy": learning_policy,
        "claims": claims,
        "runtime_policy": policy,
        "execution_bypass": False,
        "recommendations_authorize_mutation": False,
        "requires_safety_validation": True,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "budget_authority": "hybrid_ai_token_usage",
        "dual_budget_fork": False,
        "parallel_authorities": False,
        "observed_at": now,
    }
    return _apply_stamp(
        payload,
        [
            _feature_run(
                "JI-03",
                ran=False,
                detail="continuous_learning.feedback_* not invoked on JI-12",
            )
        ],
    )
