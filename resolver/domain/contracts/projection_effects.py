"""Shared projection effect overlays — incremental ≡ rebuild (EDA-018 / EDA-032).

Overlays are deterministically derived from authoritative event content.
Handler-supplied overlays must match the authorized schema exactly; unauthorized
fields / filter-bypass overlays are rejected at the UoW port / store boundary.
"""
from __future__ import annotations

from typing import Any, Mapping

# EDA-032: closed schemas per projection (exact key sets).
_POLICY_OBSERVE_KEYS = frozenset(
    {
        "kind",
        "event_id",
        "type",
        "subject",
        "observed_at",
        "physical_writes_requested",
        "authority",
    }
)
_EXECUTION_PROJECT_KEYS = frozenset(
    {
        "kind",
        "event_id",
        "type",
        "matched",
        "physical_writes_requested",
        "authority",
    }
)
_EXECUTION_FILTER_KEYS = frozenset({"kind", "event_id", "type", "matched"})


def policy_observe_effect(event: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministic policy overlay — no wall-clock fallback (EDA-032)."""
    return {
        "kind": "policy.observe",
        "event_id": event.get("event_id"),
        "type": event.get("type"),
        "subject": event.get("subject"),
        "observed_at": event.get("observed_at"),
        "physical_writes_requested": False,
        "authority": "none",
    }


def execution_project_effect(event: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministic execution overlay (EDA-032)."""
    etype = str(event.get("type") or "")
    matched = etype.startswith("recovery.") or etype.startswith("execution.")
    if matched:
        return {
            "kind": "execution.project",
            "event_id": event.get("event_id"),
            "type": etype,
            "matched": True,
            "physical_writes_requested": False,
            "authority": "none",
        }
    return {
        "kind": "execution.filter",
        "event_id": event.get("event_id"),
        "type": etype,
        "matched": False,
    }


def authorized_effect_for_projection(
    name: str, event: Mapping[str, Any]
) -> dict[str, Any] | None:
    """Return the only authorized overlay for a projection, or None if overlays forbidden."""
    proj = str(name or "")
    if proj == "policy":
        return policy_observe_effect(event)
    if proj == "execution":
        return execution_project_effect(event)
    return None


def overlay_matches_authorized(
    supplied: Mapping[str, Any] | None, authorized: Mapping[str, Any]
) -> bool:
    """True when supplied equals authorized exactly (no extra/missing keys)."""
    if not isinstance(supplied, Mapping):
        return False
    if set(supplied.keys()) != set(authorized.keys()):
        return False
    for key, value in authorized.items():
        if supplied.get(key) != value:
            return False
    return True


def validate_effect_overlay(
    name: str,
    event: Mapping[str, Any],
    effect_overlay: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    """EDA-032: normalize/reject overlays; return authorized overlay to persist.

    Raises ValueError on unauthorized fields, schema drift, or overlays on
    projections that do not allow them.
    """
    authorized = authorized_effect_for_projection(name, event)
    if effect_overlay is None:
        return authorized
    if authorized is None:
        raise ValueError("effect_overlay_not_permitted")
    if not overlay_matches_authorized(effect_overlay, authorized):
        raise ValueError("effect_overlay_unauthorized")
    # Always persist the deterministic authorized form.
    return authorized
