"""Shared trusted BusPolicyContext fixtures for EDA rounds (ARCH-006)."""
from __future__ import annotations

from resolver.domain.contracts.bus_policy import AuthIdentity, BusPolicyContext


def trusted_policy(
    *,
    caller: str = "tester",
    operators: list[str] | None = None,
    revoked: list[str] | None = None,
    source: str = "hermetic_test",
    policy_generation: int = 0,
    **overrides,
) -> BusPolicyContext:
    """Fresh request-scoped auth identity on every call."""
    ops = list(operators or [caller])
    if caller not in ops:
        ops.append(caller)
    detail = {
        "authorized_operators": ops,
        "authenticated_caller": caller,
        "revoked_operators": list(revoked or []),
    }
    if "detail" in overrides:
        detail.update(dict(overrides.pop("detail") or {}))
        caller = str(detail.get("authenticated_caller") or caller)
    base = dict(
        operating_mode="autonomous",
        emergency_stop=False,
        unified_stop_active=False,
        freeze_intact=True,
        evidence_age_seconds=0.0,
        budget_remaining=1.0,
        in_maintenance_window=True,
        device_authorized=True,
        action_authorized=True,
        blast_radius_ok=True,
        enrollment_ok=True,
        fencing_ok=True,
        physical_writes_authorized=False,
        source=source,
        detail=detail,
        policy_generation=int(policy_generation),
        auth_identity=AuthIdentity.issue(
            caller, policy_generation=int(policy_generation)
        ),
    )
    base.update(overrides)
    return BusPolicyContext(**base)
