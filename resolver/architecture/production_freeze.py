"""Production freeze enforcement with independently verified runtime evidence.

Application-level freeze cannot assert GitHub merge protection — that remains
``UNKNOWN`` until verified outside the process. Mutation paths must fail closed.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping

from resolver.domain.policies.freeze import FreezePolicy, SafetyState, default_freeze_policy


@dataclass(frozen=True)
class ProductionFreezeSnapshot:
    merge_to_main: SafetyState
    nuc_deploy: SafetyState
    physical_device_writes: SafetyState
    production_registries_filled: bool
    synthetic_evidence_as_production: SafetyState
    new_recovery_engine: SafetyState
    github_merge_protection: SafetyState
    freeze_intact: bool
    blockers: tuple[str, ...]
    evidence: tuple[str, ...]


def _env_flag(env: Mapping[str, str], name: str) -> bool:
    return (env.get(name) or "").strip() == "1"


def _deployment_is_production(env: Mapping[str, str]) -> bool:
    markers = frozenset(("production", "prod"))
    return any((env.get(name) or "").strip().lower() in markers for name in ("INFRAOPS_DEPLOYMENT", "INFRAOPS_ENV"))


def _physical_write_state(env: Mapping[str, str], policy: FreezePolicy) -> SafetyState:
    if policy.allow_physical_writes:
        return SafetyState.ALLOWED
    armed = any(
        _env_flag(env, name)
        for name in (
            "INFRAOPS_ALLOW_PHYSICAL_WRITES",
            "INFRAOPS_AUTHORIZE_MUTATION",
        )
    )
    # Unfenced writes in production are always blocked; in lab they may be explicitly allowed.
    if _deployment_is_production(env) and _env_flag(env, "INFRAOPS_ALLOW_UNFENCED_WRITES"):
        return SafetyState.ALLOWED  # treated as freeze violation by intact check
    if armed:
        return SafetyState.ALLOWED
    if _env_flag(env, "INFRAOPS_REQUIRE_DEVICE_FENCING") or not _env_flag(env, "INFRAOPS_ALLOW_UNFENCED_WRITES"):
        return SafetyState.BLOCKED
    # Lab without fencing requirement and without explicit allow → still blocked for writes.
    return SafetyState.BLOCKED


def _nuc_state(env: Mapping[str, str], policy: FreezePolicy) -> SafetyState:
    if policy.allow_nuc_deploy or _env_flag(env, "INFRAOPS_ALLOW_NUC_DEPLOY"):
        return SafetyState.ALLOWED
    return SafetyState.BLOCKED


def _synthetic_state(env: Mapping[str, str], policy: FreezePolicy) -> SafetyState:
    if policy.allow_synthetic_as_production or _env_flag(env, "INFRAOPS_TREAT_SYNTHETIC_AS_PRODUCTION"):
        return SafetyState.ALLOWED
    return SafetyState.BLOCKED


def _new_engine_state(policy: FreezePolicy) -> tuple[SafetyState, tuple[str, ...]]:
    evidence: list[str] = []
    if policy.allow_new_recovery_engine:
        return SafetyState.ALLOWED, ("policy_allows_new_engine",)
    # Verified absence of a second production engine registry fill.
    from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
    from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

    if PRODUCTION_ROLLBACK_ADAPTERS or PRODUCTION_MULTI_STEP_PLANS:
        evidence.append("production_registries_nonempty")
        return SafetyState.ALLOWED, tuple(evidence)
    evidence.append("production_registries_empty")
    return SafetyState.BLOCKED, tuple(evidence)


def production_freeze_snapshot(
    environ: Mapping[str, str] | None = None,
    *,
    policy: FreezePolicy | None = None,
    github_merge_protection: SafetyState = SafetyState.UNKNOWN,
) -> ProductionFreezeSnapshot:
    env = dict(os.environ if environ is None else environ)
    policy = policy or default_freeze_policy()
    from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
    from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

    registries_filled = bool(PRODUCTION_ROLLBACK_ADAPTERS) or bool(PRODUCTION_MULTI_STEP_PLANS)
    blockers: list[str] = []
    evidence: list[str] = [
        f"deployment={env.get('INFRAOPS_DEPLOYMENT') or 'unset'}",
        f"registries_filled={registries_filled}",
        f"github_merge_protection={github_merge_protection.value}",
    ]

    merge = SafetyState.ALLOWED if policy.allow_merge_to_main else SafetyState.BLOCKED
    # Merge-to-main is an organizational control; app freeze blocks local arming only.
    if _env_flag(env, "INFRAOPS_ALLOW_MERGE_TO_MAIN"):
        merge = SafetyState.ALLOWED
        blockers.append("merge_to_main_armed_in_env")

    nuc = _nuc_state(env, policy)
    if nuc is SafetyState.ALLOWED:
        blockers.append("nuc_deploy_armed")

    physical = _physical_write_state(env, policy)
    if physical is SafetyState.ALLOWED:
        blockers.append("physical_writes_armed")

    synthetic = _synthetic_state(env, policy)
    if synthetic is SafetyState.ALLOWED:
        blockers.append("synthetic_evidence_armed")

    new_engine, engine_evidence = _new_engine_state(policy)
    evidence.extend(engine_evidence)
    if new_engine is SafetyState.ALLOWED:
        blockers.append("new_recovery_engine_or_registry_fill")

    if registries_filled or policy.allow_production_registry_fill:
        blockers.append("production_registries_must_stay_empty")
    if _env_flag(env, "INFRAOPS_ALLOW_PRODUCTION_REGISTRY_FILL"):
        blockers.append("registry_fill_armed_in_env")

    if github_merge_protection is SafetyState.UNKNOWN:
        evidence.append("github_merge_protection_requires_independent_verification")

    intact = (
        policy.intact()
        and merge is SafetyState.BLOCKED
        and nuc is SafetyState.BLOCKED
        and physical is SafetyState.BLOCKED
        and not registries_filled
        and synthetic is SafetyState.BLOCKED
        and new_engine is SafetyState.BLOCKED
        and not blockers
    )
    return ProductionFreezeSnapshot(
        merge_to_main=merge,
        nuc_deploy=nuc,
        physical_device_writes=physical,
        production_registries_filled=registries_filled,
        synthetic_evidence_as_production=synthetic,
        new_recovery_engine=new_engine,
        github_merge_protection=github_merge_protection,
        freeze_intact=intact,
        blockers=tuple(blockers),
        evidence=tuple(evidence),
    )


def assert_freeze_intact(**kwargs) -> ProductionFreezeSnapshot:
    snap = production_freeze_snapshot(**kwargs)
    if not snap.freeze_intact:
        raise RuntimeError("production_freeze_violated:" + ",".join(snap.blockers or ("unknown",)))
    return snap


def mutations_admitted(*, environ: Mapping[str, str] | None = None) -> bool:
    """Fail-closed gate for mutation boundaries under freeze."""
    snap = production_freeze_snapshot(environ)
    return (
        snap.freeze_intact
        and snap.physical_device_writes is SafetyState.BLOCKED
        and not snap.production_registries_filled
    )
