"""P2-G / EDA-007 — durable domain consumers (no placeholder acks).

Handlers persist real projection / policy-observe effects via an injected
``apply_projection`` callable (composition/bootstrap supplies the store method).
Placeholder ``{ok: True}`` responses without durable writes are forbidden.
"""
from __future__ import annotations

import time
from typing import Any, Callable, Mapping

ConsumerHandler = Callable[[Mapping[str, Any]], Mapping[str, Any] | None]
ApplyProjection = Callable[..., Mapping[str, Any]]


def make_infrastructure_projection_consumer(
    apply_projection: ApplyProjection | None,
) -> ConsumerHandler:
    """Persist infrastructure/incident projection advances for discovery / evidence events."""

    def handler(event: Mapping[str, Any]) -> dict[str, Any]:
        if apply_projection is None:
            raise RuntimeError("domain_consumer_requires_apply_projection")
        etype = str(event.get("type") or "")
        projection = "incident" if etype.startswith("incident.") else "infrastructure"
        applied = apply_projection(projection, event)
        if not isinstance(applied, Mapping) or not applied.get("persisted"):
            raise RuntimeError("projection_persist_failed")
        return {
            "ok": True,
            "persisted": True,
            "placeholder": False,
            "projection": projection,
            "event_id": event.get("event_id"),
            "sequence": event.get("sequence"),
            "last_sequence": applied.get("last_sequence"),
            "projection_version": applied.get("projection_version"),
            "physical_writes": False,
        }

    return handler


def make_policy_observe_consumer(apply_projection: ApplyProjection | None) -> ConsumerHandler:
    """Durable policy-observe effect — records observe-only decisions, never mutates infra."""

    def handler(event: Mapping[str, Any]) -> dict[str, Any]:
        if apply_projection is None:
            raise RuntimeError("domain_consumer_requires_apply_projection")
        payload = event.get("payload") if isinstance(event.get("payload"), Mapping) else {}
        effect = {
            "kind": "policy.observe",
            "event_id": event.get("event_id"),
            "type": event.get("type"),
            "subject": event.get("subject"),
            "observed_at": event.get("observed_at") or time.time(),
            "operating_mode": payload.get("operating_mode"),
            "physical_writes_requested": False,
            "authority": "none",
        }
        applied = apply_projection("policy", event, effect_overlay=effect)
        if not isinstance(applied, Mapping) or not applied.get("persisted"):
            raise RuntimeError("policy_observe_persist_failed")
        return {
            "ok": True,
            "persisted": True,
            "placeholder": False,
            "projection": "policy",
            "effect": effect,
            "event_id": event.get("event_id"),
            "sequence": event.get("sequence"),
            "last_sequence": applied.get("last_sequence"),
            "projection_version": applied.get("projection_version"),
            "physical_writes": False,
            "execution_authorization": False,
        }

    return handler


def is_placeholder_ack(result: Mapping[str, Any] | None) -> bool:
    """True when a consumer ack looks like a non-durable placeholder."""
    if not isinstance(result, Mapping):
        return True
    if result.get("placeholder") is True:
        return True
    if result.get("persisted") is True:
        return False
    keys = {k for k in result.keys() if k not in {"ok", "status"}}
    return result.get("ok") is True and not keys
