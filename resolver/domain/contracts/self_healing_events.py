"""Phase 6 durable self-heal event contracts — reuse P2-C InfrastructureEvent.

Does not create a competing bus. Events are builders over ``infrastructure_event``.
Authority stays ``none``; payload always records ``physical_writes=false``.
"""
from __future__ import annotations

from typing import Any, Mapping

from resolver.domain.contracts.events import InfrastructureEvent, infrastructure_event

# Stable event type catalog for recovery.* self-heal lifecycle (EDA consumers).
HEAL_EVENT_TYPES = (
    "recovery.heal.detected",
    "recovery.heal.diagnosed",
    "recovery.plan.proposed",
    "recovery.attempt.simulated",
    "recovery.verify.result",
    "recovery.heal.halted",
    "recovery.heal.escalated",
)

HEAL_EVENT_SOURCE = "phase6_self_healing"


def _base_payload(extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    # Note: avoid payload keys matching secret redaction (e.g. *authorization*).
    payload = {
        "physical_writes": False,
        "execution_authorized": False,
        "admission_auto_granted": False,
        "http_200_is_not_verification": True,
        "schema": "jarvis-self-heal-v1",
    }
    if extra:
        payload.update(dict(extra))
    # Hard clamps — never allow callers to flip safety bits via extra.
    payload["physical_writes"] = False
    payload["execution_authorized"] = False
    payload["admission_auto_granted"] = False
    return payload


def heal_detected_event(
    *,
    subject: str,
    signal_id: str,
    kind: str,
    correlation_id: str | None = None,
    idempotency_key: str | None = None,
    payload: Mapping[str, Any] | None = None,
    observed_at: float | None = None,
) -> InfrastructureEvent:
    return infrastructure_event(
        type="recovery.heal.detected",
        source=HEAL_EVENT_SOURCE,
        subject=subject,
        observed_at=observed_at,
        evidence_class="observed",
        authority="none",
        correlation_id=correlation_id or signal_id,
        causation_id=signal_id,
        idempotency_key=idempotency_key or f"heal-detected:{signal_id}",
        payload=_base_payload({"signal_id": signal_id, "kind": kind, **dict(payload or {})}),
    )


def heal_diagnosed_event(
    *,
    subject: str,
    diagnosis_id: str,
    signal_id: str,
    hypothesis: str,
    correlation_id: str | None = None,
    idempotency_key: str | None = None,
    observed_at: float | None = None,
) -> InfrastructureEvent:
    return infrastructure_event(
        type="recovery.heal.diagnosed",
        source=HEAL_EVENT_SOURCE,
        subject=subject,
        observed_at=observed_at,
        evidence_class="hermetic",
        authority="none",
        correlation_id=correlation_id or signal_id,
        causation_id=signal_id,
        idempotency_key=idempotency_key or f"heal-diagnosed:{diagnosis_id}",
        payload=_base_payload(
            {
                "diagnosis_id": diagnosis_id,
                "signal_id": signal_id,
                "hypothesis": hypothesis,
            }
        ),
    )


def recovery_plan_proposed_event(
    *,
    subject: str,
    plan_id: str,
    signal_id: str,
    objective: str,
    cascade_completed: bool,
    correlation_id: str | None = None,
    idempotency_key: str | None = None,
    payload: Mapping[str, Any] | None = None,
    observed_at: float | None = None,
) -> InfrastructureEvent:
    return infrastructure_event(
        type="recovery.plan.proposed",
        source=HEAL_EVENT_SOURCE,
        subject=subject,
        observed_at=observed_at,
        evidence_class="hermetic",
        authority="none",
        correlation_id=correlation_id or signal_id,
        causation_id=signal_id,
        idempotency_key=idempotency_key or f"heal-plan:{plan_id}",
        payload=_base_payload(
            {
                "plan_id": plan_id,
                "signal_id": signal_id,
                "objective": objective,
                "cascade_precheck_completed": bool(cascade_completed),
                "dry_run": True,
                **dict(payload or {}),
            }
        ),
    )


def recovery_attempt_simulated_event(
    *,
    subject: str,
    attempt_id: str,
    plan_id: str,
    status: str,
    correlation_id: str | None = None,
    idempotency_key: str | None = None,
    observed_at: float | None = None,
) -> InfrastructureEvent:
    return infrastructure_event(
        type="recovery.attempt.simulated",
        source=HEAL_EVENT_SOURCE,
        subject=subject,
        observed_at=observed_at,
        evidence_class="synthetic",
        authority="none",
        correlation_id=correlation_id or plan_id,
        causation_id=plan_id,
        idempotency_key=idempotency_key or f"heal-attempt:{attempt_id}",
        payload=_base_payload(
            {
                "attempt_id": attempt_id,
                "plan_id": plan_id,
                "status": status,
                "simulated": True,
            }
        ),
    )


def recovery_verify_result_event(
    *,
    subject: str,
    verify_id: str,
    plan_id: str,
    verified: bool,
    reason: str,
    correlation_id: str | None = None,
    idempotency_key: str | None = None,
    observed_at: float | None = None,
) -> InfrastructureEvent:
    return infrastructure_event(
        type="recovery.verify.result",
        source=HEAL_EVENT_SOURCE,
        subject=subject,
        observed_at=observed_at,
        evidence_class="observed" if verified else "unavailable",
        authority="none",
        correlation_id=correlation_id or plan_id,
        causation_id=plan_id,
        idempotency_key=idempotency_key or f"heal-verify:{verify_id}",
        payload=_base_payload(
            {
                "verify_id": verify_id,
                "plan_id": plan_id,
                "verified": bool(verified),
                "reason": reason,
            }
        ),
    )


def heal_halted_event(
    *,
    subject: str,
    reason: str,
    signal_id: str | None = None,
    correlation_id: str | None = None,
    idempotency_key: str | None = None,
    observed_at: float | None = None,
) -> InfrastructureEvent:
    key = idempotency_key or f"heal-halted:{signal_id or subject}:{reason}"
    return infrastructure_event(
        type="recovery.heal.halted",
        source=HEAL_EVENT_SOURCE,
        subject=subject,
        observed_at=observed_at,
        evidence_class="policy",
        authority="none",
        correlation_id=correlation_id or signal_id,
        causation_id=signal_id,
        idempotency_key=key,
        payload=_base_payload({"reason": reason, "signal_id": signal_id}),
    )


def heal_escalated_event(
    *,
    subject: str,
    reason: str,
    signal_id: str | None = None,
    adapter_id: str | None = None,
    correlation_id: str | None = None,
    idempotency_key: str | None = None,
    observed_at: float | None = None,
) -> InfrastructureEvent:
    key = idempotency_key or f"heal-escalated:{signal_id or subject}:{reason}"
    return infrastructure_event(
        type="recovery.heal.escalated",
        source=HEAL_EVENT_SOURCE,
        subject=subject,
        observed_at=observed_at,
        evidence_class="policy",
        authority="none",
        correlation_id=correlation_id or signal_id,
        causation_id=signal_id,
        idempotency_key=key,
        payload=_base_payload(
            {"reason": reason, "signal_id": signal_id, "adapter_id": adapter_id}
        ),
    )
