"""P2-G / EDA-007/012 — durable domain consumers (no placeholder acks).

Handlers persist real projection effects via an injected ``apply_projection``
callable (bootstrap supplies the store method). ARCH-003: application does not
import infrastructure.

EDA-010: when ``event["__delivery__"]`` is a ``DeliveryContext``, business
effects run under ``run_effect`` so lease cancel stops commits, not only acks.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from resolver.domain.contracts.delivery_fence import DeliveryContext
from resolver.domain.contracts.projection_effects import (
    execution_project_effect,
    policy_observe_effect,
)

ConsumerHandler = Callable[[Mapping[str, Any]], Mapping[str, Any] | None]
ApplyProjection = Callable[..., Mapping[str, Any]]

# Re-export for tests / callers that imported overlays from this module.
__all__ = (
    "make_infrastructure_projection_consumer",
    "make_policy_observe_consumer",
    "make_execution_projection_consumer",
    "policy_observe_effect",
    "execution_project_effect",
)


def _delivery_ctx(event: Mapping[str, Any]) -> DeliveryContext | None:
    ctx = event.get("__delivery__")
    return ctx if isinstance(ctx, DeliveryContext) else None


def _fenced_apply(
    event: Mapping[str, Any],
    fn: Callable[[], Mapping[str, Any]],
) -> Mapping[str, Any]:
    ctx = _delivery_ctx(event)
    if ctx is None:
        return fn()
    return ctx.run_effect(fn)


def make_infrastructure_projection_consumer(
    apply_projection: ApplyProjection | None,
) -> ConsumerHandler:
    """Persist infrastructure/incident projection advances (observational)."""

    def handler(event: Mapping[str, Any]) -> dict[str, Any]:
        if apply_projection is None:
            raise RuntimeError("domain_consumer_requires_apply_projection")
        etype = str(event.get("type") or "")
        projection = "incident" if etype.startswith("incident.") else "infrastructure"

        def _apply() -> Mapping[str, Any]:
            return apply_projection(projection, event)

        applied = _fenced_apply(event, _apply)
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
        effect = policy_observe_effect(event)

        def _apply() -> Mapping[str, Any]:
            return apply_projection("policy", event, effect_overlay=effect)

        applied = _fenced_apply(event, _apply)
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
        effect = execution_project_effect(event)

        def _apply() -> Mapping[str, Any]:
            return apply_projection("execution", event, effect_overlay=effect)

        applied = _fenced_apply(event, _apply)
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

