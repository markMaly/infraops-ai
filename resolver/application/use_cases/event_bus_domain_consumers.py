"""P2-G / EDA-007/012 — durable domain consumers (no placeholder acks).

Handlers persist real projection effects via an injected ``apply_projection``
callable (bootstrap supplies the store method). ARCH-003: application does not
import infrastructure.

EDA-010/025: protected projection writes require a fenced Unit of Work via
``event["__delivery__"].run_protected``. Unfenced production fallback removed —
maintenance/rebuild uses the store's authorized apply/rebuild contracts.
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


def _delivery_ctx(event: Mapping[str, Any]) -> DeliveryContext:
    ctx = event.get("__delivery__")
    if not isinstance(ctx, DeliveryContext):
        # EDA-025: no unfenced production fallback for protected effects.
        raise RuntimeError("unfenced_protected_effect_forbidden")
    return ctx


def make_infrastructure_projection_consumer(
    apply_projection: ApplyProjection | None,
) -> ConsumerHandler:
    """Persist infrastructure/incident projection advances (observational)."""

    def handler(event: Mapping[str, Any]) -> dict[str, Any]:
        if apply_projection is None:
            raise RuntimeError("domain_consumer_requires_apply_projection")
        etype = str(event.get("type") or "")
        projection = "incident" if etype.startswith("incident.") else "infrastructure"
        ctx = _delivery_ctx(event)

        def _apply(port: Any) -> Mapping[str, Any]:
            return port.apply_projection(projection, event)

        applied = ctx.run_protected(_apply)
        if not isinstance(applied, Mapping) or not applied.get("persisted"):
            raise RuntimeError("projection_persist_failed")
        return {
            "ok": True,
            "persisted": True,
            "placeholder": False,
            "uow_finalized": bool(applied.get("uow_finalized", True)),
            "projection": projection,
            "event_id": event.get("event_id"),
            "sequence": event.get("sequence"),
            "last_sequence": applied.get("last_sequence")
            or (applied.get("applied") or {}).get("last_sequence"),
            "projection_version": applied.get("projection_version")
            or (applied.get("applied") or {}).get("projection_version"),
            "physical_writes": False,
        }

    return handler


def make_policy_observe_consumer(apply_projection: ApplyProjection | None) -> ConsumerHandler:
    """Durable policy-observe effect — simulation kind; never mutates infra physically."""

    def handler(event: Mapping[str, Any]) -> dict[str, Any]:
        if apply_projection is None:
            raise RuntimeError("domain_consumer_requires_apply_projection")
        effect = policy_observe_effect(event)
        ctx = _delivery_ctx(event)

        def _apply(port: Any) -> Mapping[str, Any]:
            return port.apply_projection("policy", event, effect_overlay=effect)

        applied = ctx.run_protected(_apply)
        if not isinstance(applied, Mapping) or not applied.get("persisted"):
            raise RuntimeError("policy_observe_persist_failed")
        return {
            "ok": True,
            "persisted": True,
            "placeholder": False,
            "uow_finalized": bool(applied.get("uow_finalized", True)),
            "projection": "policy",
            "effect": effect,
            "event_id": event.get("event_id"),
            "sequence": event.get("sequence"),
            "last_sequence": applied.get("last_sequence")
            or (applied.get("applied") or {}).get("last_sequence"),
            "projection_version": applied.get("projection_version")
            or (applied.get("applied") or {}).get("projection_version"),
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
        ctx = _delivery_ctx(event)

        def _apply(port: Any) -> Mapping[str, Any]:
            return port.apply_projection("execution", event, effect_overlay=effect)

        applied = ctx.run_protected(_apply)
        if not isinstance(applied, Mapping) or not applied.get("persisted"):
            raise RuntimeError("execution_projection_persist_failed")
        return {
            "ok": True,
            "persisted": True,
            "placeholder": False,
            "uow_finalized": bool(applied.get("uow_finalized", True)),
            "projection": "execution",
            "effect": effect,
            "event_id": event.get("event_id"),
            "sequence": event.get("sequence"),
            "last_sequence": applied.get("last_sequence")
            or (applied.get("applied") or {}).get("last_sequence"),
            "projection_version": applied.get("projection_version")
            or (applied.get("applied") or {}).get("projection_version"),
            "physical_writes": False,
            "execution_authorization": False,
        }

    return handler
