"""Phase 4 ↔ Phase 2 catalog adapters (fail-closed, advisory-only).

Maps memory contracts onto merged P2-A catalog types without inventing
confidence, predictions, or write authority. Twin topology is not used here.
"""
from __future__ import annotations

from dataclasses import asdict
from typing import Any, Mapping

from resolver.domain.contracts.catalog import (
    SCHEMA_VERSION,
    IncidentRecord,
    KnowledgeRecord,
    RCAResult,
)
from resolver.domain.contracts.events import InfrastructureEvent, infrastructure_event
from resolver.domain.contracts.memory import (
    IncidentMemoryRecord,
    RCAKnowledgeEntry,
    RemediationOutcomeMemory,
)


def incident_memory_to_catalog(record: IncidentMemoryRecord) -> IncidentRecord:
    """Project Phase 4 incident memory into P2 IncidentRecord."""
    correlation = record.correlation_ids[0] if record.correlation_ids else None
    return IncidentRecord(
        id=record.incident_id,
        fingerprint=record.fingerprint,
        status=record.status,
        severity=record.severity,
        lifecycle=record.lifecycle,
        opened_at=record.opened_at,
        updated_at=record.updated_at,
        correlation_id=correlation,
        schema_version=SCHEMA_VERSION,
    )


def rca_memory_to_catalog(entry: RCAKnowledgeEntry) -> RCAResult:
    """Project RCA knowledge into P2 RCAResult — confidence required by catalog."""
    if entry.confidence is None:
        raise ValueError("catalog_rca_requires_explicit_confidence")
    return RCAResult(
        id=entry.id,
        incident_id=entry.incident_id,
        hypothesis=entry.hypothesis,
        confidence=float(entry.confidence),
        lifecycle=entry.lifecycle,
        observed_at=entry.observed_at,
        evidence_ids=entry.evidence_ids,
        schema_version=SCHEMA_VERSION,
    )


def remediation_to_knowledge_record(record: RemediationOutcomeMemory) -> KnowledgeRecord:
    """Advisory knowledge projection of remediation outcome memory."""
    body = (
        f"outcome={record.outcome}; strategy={record.strategy_id}; "
        f"runbook={record.runbook or ''}; failure_kind={record.failure_kind or ''}; "
        f"evidence={','.join(record.evidence_ids)}"
    )
    return KnowledgeRecord(
        id=record.id,
        topic=f"remediation:{record.fingerprint}",
        body=body[:4000],
        version=1,
        lifecycle=record.lifecycle,
        created_at=record.observed_at,
        schema_version=SCHEMA_VERSION,
    )


def project_memory_fact_event(
    *,
    kind: str,
    subject: str,
    observed_at: float,
    payload: Mapping[str, Any],
    evidence_class: str = "observed",
    correlation_id: str | None = None,
) -> InfrastructureEvent:
    """Build an InfrastructureEvent for EDA dual-write. Authority always none."""
    return infrastructure_event(
        type=f"memory.{kind}",
        source="phase4.memory",
        subject=subject,
        observed_at=observed_at,
        evidence_class=evidence_class,  # type: ignore[arg-type]
        authority="none",
        correlation_id=correlation_id,
        payload=dict(payload),
        provenance={"schema": "jarvis-memory-v1", "physical_writes": False},
    )


def incident_memory_event(record: IncidentMemoryRecord) -> InfrastructureEvent:
    return project_memory_fact_event(
        kind="incident_remembered",
        subject=record.incident_id,
        observed_at=record.updated_at,
        payload={
            "memory_id": record.id,
            "fingerprint": record.fingerprint,
            "status": record.status,
            "severity": record.severity,
            "evidence_ids": list(record.evidence_ids),
            "authority": "none",
            "authorizes_physical_execution": False,
        },
        evidence_class=record.evidence_class,
        correlation_id=record.correlation_ids[0] if record.correlation_ids else None,
    )


def rca_memory_event(entry: RCAKnowledgeEntry) -> InfrastructureEvent:
    payload = asdict(entry)
    payload["authority"] = "none"
    payload["authorizes_physical_execution"] = False
    payload.pop("failure", None)
    return project_memory_fact_event(
        kind="rca_recorded",
        subject=entry.incident_id,
        observed_at=entry.observed_at,
        payload=payload,
        evidence_class="hermetic",
    )
