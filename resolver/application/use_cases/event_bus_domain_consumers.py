"""P2-G / EDA-007/012 — durable domain consumers (no placeholder acks).

Handlers persist real projection effects via an injected ``apply_projection``
callable (bootstrap supplies the store method). ARCH-003: application does not
import infrastructure.
"""
from __future__ import annotations

import time
from typing import Any, Callable, Mapping

ConsumerHandler = Callable[[Mapping[str, Any]], Mapping[str, Any] | None]
ApplyProjection = Callable[..., Mapping[str, Any]]


def make_infrastructure_projection_consumer(
    apply_projection: ApplyProjection | None,
) -> ConsumerHandler:
    """Persist infrastructure/incident projection advances (observational)."""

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
    """Durable policy-observe effect — simulation kind; never mutates infra physically."""

    def handler(event: Mapping[str, Any]) -> dict[str, Any]:
        if apply_projection is None:
            raise RuntimeError("domain_consumer_requires_apply_projection")
        effect = {
            "kind": "policy.observe",
            "event_id": event.get("event_id"),
            "type": event.get("type"),
            "subject": event.get("subject"),
            "observed_at": event.get("observed_at") or time.time(),
            # SEC-001: do not copy operating_mode / fencing from event payload.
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


def make_execution_projection_consumer(apply_projection: ApplyProjection | None) -> ConsumerHandler:
    """EDA-012: durable execution/recovery projection consumer (simulation; no physical)."""

    def handler(event: Mapping[str, Any]) -> dict[str, Any]:
        if apply_projection is None:
            raise RuntimeError("domain_consumer_requires_apply_projection")
        etype = str(event.get("type") or "")
        if not (etype.startswith("recovery.") or etype.startswith("execution.")):
            # Still persist a filtered marker so ack is durable and non-placeholder.
            effect = {
                "kind": "execution.filter",
                "event_id": event.get("event_id"),
                "type": etype,
                "matched": False,
            }
            applied = apply_projection("execution", event, effect_overlay=effect)
        else:
            effect = {
                "kind": "execution.project",
                "event_id": event.get("event_id"),
                "type": etype,
                "matched": True,
                "physical_writes_requested": False,
                "authority": "none",
            }
            applied = apply_projection("execution", event, effect_overlay=effect)
        if not isinstance(applied, Mapping) or not applied.get("persisted"):
            raise RuntimeError("execution_projection_persist_failed")
        return {
            "ok": True,
            "persisted": True,
            "placeholder": False,
            "projection": "execution",
            "effect": effect,
            "event_id": event.get("event_id"),
            "sequence": event.get("sequence"),
            "last_sequence": applied.get("last_sequence"),
            "projection_version": applied.get("projection_version"),
            "physical_writes": False,
            "execution_authorization": False,
        }

    return handler
