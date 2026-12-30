"""Infrastructure event contract — typed projection over existing ledgers.

JARVIS 3.0 Phase 2 (P2-C): read-only shape. Does not create a bus, second
incident DB, or upgrade authority. Projection never promotes authority beyond
``none`` unless the source already carries an admission decision (still not
execution).
"""
from __future__ import annotations

import re
from typing import Any, Literal, Mapping, MutableMapping, NotRequired, TypedDict

EventAuthority = Literal["none", "admission"]
EvidenceClass = Literal[
    "synthetic",
    "hermetic",
    "observed",
    "enrolled",
    "unavailable",
    "policy",
    "unknown",
]

_SECRET_KEY = re.compile(
    r"(password|secret|token|api[_-]?key|authorization|passwd|credential|private[_-]?key)",
    re.I,
)
_SECRET_VALUE = re.compile(
    r"(?i)(bearer\s+[a-z0-9\-._~+/]+=*|sk-[a-z0-9]{8,}|ghp_[a-z0-9]{20,})",
)


EVENT_SCHEMA_VERSION = "infra-event-v2"


class InfrastructureEvent(TypedDict):
    type: str
    source: str
    subject: str
    observed_at: float | None
    evidence_class: EvidenceClass
    authority: EventAuthority
    # event_id is immutable identity; idempotency_key groups retries of one logical event.
    # observed_at is occurrence time (None means unknown), never append/retry time.
    # P2-C durable identity / causality (optional for backward-compatible projections)
    event_id: NotRequired[str]
    causation_id: NotRequired[str]
    correlation_id: NotRequired[str]
    idempotency_key: NotRequired[str]
    schema_version: NotRequired[str]
    provenance: NotRequired[Mapping[str, Any]]
    payload: NotRequired[Mapping[str, Any]]
    redacted: NotRequired[bool]
    sequence: NotRequired[int]


def _redact_mapping(data: Mapping[str, Any] | None) -> tuple[dict[str, Any], bool]:
    redacted = False
    out: dict[str, Any] = {}
    for key, value in (data or {}).items():
        k = str(key)
        if _SECRET_KEY.search(k):
            out[k] = "[redacted]"
            redacted = True
            continue
        if isinstance(value, Mapping):
            nested, nested_redacted = _redact_mapping(value)
            out[k] = nested
            redacted = redacted or nested_redacted
        elif isinstance(value, str) and _SECRET_VALUE.search(value):
            out[k] = "[redacted]"
            redacted = True
        else:
            out[k] = value
    return out, redacted


def infrastructure_event(
    *,
    type: str,
    source: str,
    subject: str,
    observed_at: float | None = None,
    evidence_class: EvidenceClass = "unknown",
    authority: EventAuthority = "none",
    correlation_id: str | None = None,
    causation_id: str | None = None,
    event_id: str | None = None,
    idempotency_key: str | None = None,
    provenance: Mapping[str, Any] | None = None,
    payload: Mapping[str, Any] | None = None,
    schema_version: str = EVENT_SCHEMA_VERSION,
) -> InfrastructureEvent:
    """Build an event with immutable identity and observation-time semantics.

    Rebuild retries with the same idempotency_key; use a new event_id/key for a
    distinct observation. observed_at describes when it occurred, not when appended.
    Authority never upgrades above admission.
    """
    import uuid

    auth: EventAuthority = "admission" if authority == "admission" else "none"
    clean_payload, was_redacted = _redact_mapping(payload)
    clean_prov, prov_redacted = _redact_mapping(provenance)
    event: InfrastructureEvent = {
        "type": str(type or "unknown").strip() or "unknown",
        "source": str(source or "unknown").strip() or "unknown",
        "subject": str(subject or "unknown").strip() or "unknown",
        "observed_at": None if observed_at is None else float(observed_at),
        "evidence_class": evidence_class,
        "authority": auth,
        "event_id": str(event_id or uuid.uuid4().hex),
        "schema_version": str(schema_version or EVENT_SCHEMA_VERSION),
    }
    if correlation_id:
        event["correlation_id"] = str(correlation_id)
    if causation_id:
        event["causation_id"] = str(causation_id)
    if idempotency_key:
        event["idempotency_key"] = str(idempotency_key)
    if clean_prov:
        event["provenance"] = clean_prov
    if clean_payload:
        event["payload"] = clean_payload
    if was_redacted or prov_redacted:
        event["redacted"] = True
    return event


def project_grafana_pack(
    pack: Mapping[str, Any] | None,
    *,
    now: float | None = None,
) -> InfrastructureEvent | None:
    """Project a UX-19 / incident evidence pack into InfrastructureEvent (read-only)."""
    if not isinstance(pack, Mapping):
        return None
    subject = str(
        pack.get("incident_id")
        or pack.get("id")
        or pack.get("alertname")
        or pack.get("fingerprint")
        or "unknown"
    )
    observed = pack.get("observed_at") or pack.get("updated_at") or pack.get("created_at")
    return infrastructure_event(
        type="incident.evidence_pack",
        source="incident_evidence_pack",
        subject=subject,
        observed_at=float(observed) if type(observed) in (int, float) else now,
        evidence_class="observed",
        authority="none",
        correlation_id=str(pack.get("correlation_id") or pack.get("fingerprint") or "") or None,
        payload={
            "contract": pack.get("contract") or pack.get("ji_contract"),
            "grafana_resolved_is_not_verification": pack.get(
                "grafana_resolved_is_not_verification"
            ),
            "alertname": pack.get("alertname"),
            "status": pack.get("status"),
        },
    )


def project_recovery_outcome(
    outcome: Mapping[str, Any] | None,
    *,
    now: float | None = None,
) -> InfrastructureEvent | None:
    """Project recovery verification / outcome dict (read-only)."""
    if not isinstance(outcome, Mapping):
        return None
    subject = str(outcome.get("plan_id") or outcome.get("target") or outcome.get("id") or "unknown")
    verified = outcome.get("verified")
    return infrastructure_event(
        type="recovery.outcome",
        source="recovery_verification",
        subject=subject,
        observed_at=now,
        evidence_class="observed" if verified is True else "unavailable",
        authority="none",
        correlation_id=str(outcome.get("correlation_id") or outcome.get("plan_id") or "") or None,
        payload={
            "verified": verified,
            "reason": outcome.get("reason"),
            "http_200_is_not_verification": True,
            "execution_authorization": False,
        },
    )


def project_discovery_observation(
    row: Mapping[str, Any] | None,
    *,
    now: float | None = None,
) -> InfrastructureEvent | None:
    """Project a discovery/inventory observation (read-only, invent-refuse safe)."""
    if not isinstance(row, Mapping):
        return None
    subject = str(
        row.get("identity")
        or row.get("device_id")
        or row.get("hostname")
        or row.get("id")
        or "unknown"
    )
    status = str(row.get("status") or row.get("availability") or "").lower()
    evidence: EvidenceClass
    if status in {"unavailable", "missing", "unknown"}:
        evidence = "unavailable"
    elif row.get("enrolled") is True:
        evidence = "enrolled"
    else:
        evidence = "observed"
    observed = row.get("observed_at") or row.get("last_seen")
    return infrastructure_event(
        type="discovery.observation",
        source="intelligent_discovery",
        subject=subject,
        observed_at=float(observed) if type(observed) in (int, float) else now,
        evidence_class=evidence,
        authority="none",
        correlation_id=str(row.get("correlation_id") or "") or None,
        payload={
            "family": row.get("family") or row.get("kind"),
            "status": row.get("status"),
            "invented_data": False,
            "site": row.get("site"),
        },
    )


def project_incident_correlated(
    cluster: Mapping[str, Any] | None,
    *,
    now: float | None = None,
) -> InfrastructureEvent | None:
    """Project a correlation cluster into a durable incident.correlated event."""
    if not isinstance(cluster, Mapping):
        return None
    subject = str(
        cluster.get("root_incident_id")
        or cluster.get("fingerprint")
        or cluster.get("cluster_id")
        or "unknown"
    )
    return infrastructure_event(
        type="incident.correlated",
        source="phase9_incident_intelligence",
        subject=subject,
        observed_at=now,
        evidence_class="hermetic",
        authority="none",
        correlation_id=str(cluster.get("fingerprint") or cluster.get("cluster_id") or "") or None,
        payload={
            "cluster_id": cluster.get("cluster_id"),
            "fingerprint": cluster.get("fingerprint"),
            "root_incident_id": cluster.get("root_incident_id"),
            "member_ids": cluster.get("member_ids"),
            "classification": cluster.get("classification"),
            "correlation_owner": cluster.get("correlation_owner"),
            "parallel_correlator": False,
            "physical_writes": False,
        },
    )


def project_incident_rca_assessed(
    rca: Mapping[str, Any] | None,
    *,
    now: float | None = None,
) -> InfrastructureEvent | None:
    """Project a causal RCA read into incident.rca_assessed (not stamp-only)."""
    if not isinstance(rca, Mapping):
        return None
    cause = rca.get("cause")
    layer = rca.get("layer")
    if not cause or not layer:
        return None
    subject = str(rca.get("incident_id") or rca.get("rca_id") or "unknown")
    return infrastructure_event(
        type="incident.rca_assessed",
        source="phase9_incident_intelligence",
        subject=subject,
        observed_at=now,
        evidence_class="hermetic",
        authority="none",
        correlation_id=str(rca.get("incident_id") or "") or None,
        payload={
            "rca_id": rca.get("rca_id"),
            "incident_id": rca.get("incident_id"),
            "cause": cause,
            "layer": layer,
            "claim_kind": rca.get("claim_kind"),
            "evidence_ids": rca.get("evidence_ids"),
            "confirmed": bool(rca.get("confirmed")),
            "physical_writes": False,
        },
    )


def project_smarthome_health(
    row: Mapping[str, Any] | None,
    *,
    now: float | None = None,
) -> InfrastructureEvent | None:
    """Observe-only smarthome.health_observed — never a mutation consumer signal."""
    if not isinstance(row, Mapping):
        return None
    subject = str(row.get("device_id") or row.get("family") or "unknown")
    return infrastructure_event(
        type="smarthome.health_observed",
        source="phase9_smarthome_observe",
        subject=subject,
        observed_at=now,
        evidence_class="hermetic",
        authority="none",
        payload={
            "device_id": row.get("device_id"),
            "family": row.get("family"),
            "status": row.get("status"),
            "availability": row.get("availability"),
            "adapter_status": row.get("adapter_status"),
            "actuation_blocked": True,
            "physical_writes": False,
        },
    )


def project_smarthome_battery(
    row: Mapping[str, Any] | None,
    *,
    now: float | None = None,
) -> InfrastructureEvent | None:
    """Observe-only smarthome.battery_observed."""
    if not isinstance(row, Mapping):
        return None
    subject = str(row.get("device_id") or row.get("family") or "unknown")
    return infrastructure_event(
        type="smarthome.battery_observed",
        source="phase9_smarthome_observe",
        subject=subject,
        observed_at=now,
        evidence_class="hermetic",
        authority="none",
        payload={
            "device_id": row.get("device_id"),
            "family": row.get("family"),
            "battery_percent": row.get("battery_percent"),
            "actuation_blocked": True,
            "physical_writes": False,
        },
    )


def project_smarthome_dependency(
    row: Mapping[str, Any] | None,
    *,
    now: float | None = None,
) -> InfrastructureEvent | None:
    """Observe-only smarthome.dependency_signal — correlate or unknown."""
    if not isinstance(row, Mapping):
        return None
    subject = str(row.get("device_id") or row.get("signal_id") or "unknown")
    return infrastructure_event(
        type="smarthome.dependency_signal",
        source="phase9_smarthome_observe",
        subject=subject,
        observed_at=now,
        evidence_class="hermetic",
        authority="none",
        payload={
            "signal_id": row.get("signal_id"),
            "site": row.get("site"),
            "device_id": row.get("device_id"),
            "depends_on": row.get("depends_on"),
            "cause_kind": row.get("cause_kind"),
            "evidence_ids": row.get("evidence_ids"),
            "automatic_device_restart": False,
            "physical_writes": False,
        },
    )


def clamp_event_authority(event: MutableMapping[str, Any]) -> MutableMapping[str, Any]:
    """Projection never invents execute authority — only none|admission."""
    if event.get("authority") not in ("none", "admission"):
        event["authority"] = "none"
    return event


def project_many(
    items: list[Mapping[str, Any]] | None,
    projector,
    *,
    now: float | None = None,
) -> list[InfrastructureEvent]:
    """Apply a projector to many rows; skip Nones."""
    out: list[InfrastructureEvent] = []
    for item in items or []:
        event = projector(item, now=now)
        if isinstance(event, dict):
            clamp_event_authority(event)
            out.append(event)  # type: ignore[arg-type]
    return out
