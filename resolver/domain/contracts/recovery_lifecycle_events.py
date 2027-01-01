"""Recovery and dependency lifecycle events on the existing infrastructure contract.

These builders reuse ``infrastructure_event``. They do not create a bus, and
they never authorize a physical change.
"""
from __future__ import annotations

from typing import Any, Mapping

from resolver.domain.contracts.events import InfrastructureEvent, infrastructure_event

RECOVERY_LIFECYCLE_EVENT_TYPES = (
    "incident.received",
    "dependency.discovered",
    "dependency.changed",
    "dependency.confirmed",
    "dependency.rejected",
    "dependency.health_changed",
    "recovery.decision_created",
    "recovery.suppressed",
    "recovery.started",
    "recovery.completed",
    "recovery.failed",
    "recovery.verification_completed",
    "recovery.stability_verified",
    "recovery.relapsed",
    "recovery.learning_updated",
    "recovery.feedback_received",
    "recovery.reevaluation_requested",
)

RECOVERY_LIFECYCLE_SOURCE = "adaptive_recovery"


def _payload(extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    payload = {
        "physical_writes": False,
        "execution_authorized": False,
        "authority": "none",
    }
    if extra:
        payload.update(dict(extra))
    payload["physical_writes"] = False
    payload["execution_authorized"] = False
    payload["authority"] = "none"
    return payload


def recovery_lifecycle_event(
    *,
    event_type: str,
    subject: str,
    idempotency_key: str,
    observed_at: float | None = None,
    correlation_id: str | None = None,
    causation_id: str | None = None,
    evidence_class: str = "observed",
    payload: Mapping[str, Any] | None = None,
) -> InfrastructureEvent:
    if event_type not in RECOVERY_LIFECYCLE_EVENT_TYPES:
        raise ValueError("unsupported_recovery_lifecycle_event")
    body = _payload(payload)
    return infrastructure_event(
        type=event_type,
        source=RECOVERY_LIFECYCLE_SOURCE,
        subject=str(subject or "unknown"),
        observed_at=observed_at,
        evidence_class=evidence_class if evidence_class in (
            "synthetic", "hermetic", "observed", "enrolled", "unavailable", "policy", "unknown",
        ) else "unknown",
        authority="none",
        correlation_id=correlation_id,
        causation_id=causation_id,
        idempotency_key=idempotency_key,
        payload=body,
    )


def dependency_health_changed_event(
    *,
    asset: str,
    site: str,
    status: str,
    sample_time: float | None,
    source: str,
    graph_revision: str | None = None,
    observed_at: float | None = None,
) -> InfrastructureEvent:
    stamp = "" if sample_time is None else str(sample_time)
    return recovery_lifecycle_event(
        event_type="dependency.health_changed",
        subject=asset,
        observed_at=observed_at if observed_at is not None else sample_time,
        correlation_id="%s:%s" % (site or "legacy", asset),
        idempotency_key="dependency.health_changed:%s:%s:%s:%s" % (site or "legacy", asset, status, stamp),
        evidence_class="unavailable" if status in ("UNKNOWN", "STALE") else "observed",
        payload={
            "asset": asset,
            "site": site or "legacy",
            "status": status,
            "sample_time": sample_time,
            "health_source": source,
            "graph_revision": graph_revision,
            "target": asset,
        },
    )


def dependency_decision_event(
    *,
    event_type: str,
    edge_id: str,
    action: str,
    site: str | None = None,
    source_asset: str | None = None,
    target_asset: str | None = None,
    observed_at: float | None = None,
) -> InfrastructureEvent:
    return recovery_lifecycle_event(
        event_type=event_type,
        subject=edge_id,
        observed_at=observed_at,
        correlation_id=edge_id,
        idempotency_key="%s:%s:%s" % (event_type, edge_id, action),
        evidence_class="policy",
        payload={
            "edge_id": edge_id,
            "action": action,
            "site": site,
            "source_asset": source_asset,
            "target_asset": target_asset,
        },
    )


def recovery_decision_event(
    *,
    incident: str,
    generation: int,
    decision: str,
    reason: str | None,
    site: str | None,
    target: str | None,
    observed_at: float | None = None,
    causation_id: str | None = None,
) -> InfrastructureEvent:
    suppressed = decision in (
        "SUPPRESS_REPEATED_REPAIR",
        "INVESTIGATE_UPSTREAM",
        "WAIT_FOR_EVIDENCE",
        "ESCALATE_TO_OPERATOR",
        "OBSERVE_RECOVERY",
    )
    event_type = "recovery.suppressed" if suppressed else "recovery.decision_created"
    return recovery_lifecycle_event(
        event_type=event_type,
        subject=str(incident),
        observed_at=observed_at,
        correlation_id=str(incident),
        causation_id=causation_id,
        idempotency_key="%s:%s:%s:%s" % (event_type, incident, generation, decision),
        evidence_class="policy",
        payload={
            "incident_id": incident,
            "generation": int(generation),
            "decision": decision,
            "reason": reason,
            "site": site,
            "target": target,
        },
    )


def recovery_learning_event(
    *,
    event_type: str,
    incident: str,
    generation: int,
    outcome: str,
    observed_at: float | None = None,
) -> InfrastructureEvent:
    return recovery_lifecycle_event(
        event_type=event_type,
        subject=str(incident),
        observed_at=observed_at,
        correlation_id=str(incident),
        idempotency_key="%s:%s:%s:%s" % (event_type, incident, generation, outcome),
        payload={
            "incident_id": incident,
            "generation": int(generation),
            "outcome": outcome,
        },
    )
