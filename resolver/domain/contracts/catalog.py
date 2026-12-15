"""JARVIS 3.0 P2-A — typed domain contracts (HTTP/SQLite/AI/adapter independent).

Each entity carries: stable id, schema_version, lifecycle, timestamps, and
validated failure semantics. Construction fails closed on invalid input.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping

SCHEMA_VERSION = "jarvis-domain-v1"

Lifecycle = Literal[
    "draft",
    "observed",
    "validated",
    "active",
    "stale",
    "superseded",
    "failed",
    "closed",
    "rejected",
]

Authority = Literal["none", "admission"]
EvidenceClass = Literal[
    "synthetic",
    "hermetic",
    "observed",
    "enrolled",
    "unavailable",
    "policy",
    "unknown",
]


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _require_nonempty(name: str, value: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    if len(text) > 256:
        raise ValueError(f"{name}_too_long")
    return text


def _require_lifecycle(value: str) -> Lifecycle:
    if value not in (
        "draft",
        "observed",
        "validated",
        "active",
        "stale",
        "superseded",
        "failed",
        "closed",
        "rejected",
    ):
        raise ValueError("lifecycle_invalid")
    return value  # type: ignore[return-value]


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:  # NaN / negative
        raise ValueError("timestamp_invalid")
    return stamp


@dataclass(frozen=True)
class DomainFailure:
    """Typed failure — never silent empty success."""

    code: str
    message: str
    retryable: bool = False
    detail: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if not str(self.code or "").strip():
            raise ValueError("failure_code_required")


@dataclass(frozen=True)
class Asset:
    id: str
    kind: str
    name: str
    site_id: str | None = None
    lifecycle: Lifecycle = "observed"
    observed_at: float = field(default_factory=time.time)
    schema_version: str = SCHEMA_VERSION
    attributes: Mapping[str, Any] = field(default_factory=dict)
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "kind", _require_nonempty("kind", self.kind))
        object.__setattr__(self, "name", _require_nonempty("name", self.name))
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.schema_version != SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class DependencyEdge:
    id: str
    source_asset_id: str
    target_asset_id: str
    relation: str
    lifecycle: Lifecycle = "observed"
    observed_at: float = field(default_factory=time.time)
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "source_asset_id", _require_nonempty("source_asset_id", self.source_asset_id))
        object.__setattr__(self, "target_asset_id", _require_nonempty("target_asset_id", self.target_asset_id))
        object.__setattr__(self, "relation", _require_nonempty("relation", self.relation))
        if self.source_asset_id == self.target_asset_id:
            raise ValueError("dependency_self_loop")
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class TelemetryObservation:
    id: str
    asset_id: str
    metric: str
    value: float | None
    unit: str | None = None
    lifecycle: Lifecycle = "observed"
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "observed"
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "asset_id", _require_nonempty("asset_id", self.asset_id))
        object.__setattr__(self, "metric", _require_nonempty("metric", self.metric))
        if self.value is not None and self.value != self.value:
            raise ValueError("telemetry_value_nan")
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class IncidentRecord:
    id: str
    fingerprint: str
    status: str
    severity: str = "unknown"
    lifecycle: Lifecycle = "observed"
    opened_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    correlation_id: str | None = None
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "fingerprint", _require_nonempty("fingerprint", self.fingerprint))
        object.__setattr__(self, "status", _require_nonempty("status", self.status))
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "opened_at", _ts(self.opened_at))
        object.__setattr__(self, "updated_at", _ts(self.updated_at))


@dataclass(frozen=True)
class RCAResult:
    id: str
    incident_id: str
    hypothesis: str
    confidence: float
    lifecycle: Lifecycle = "validated"
    observed_at: float = field(default_factory=time.time)
    evidence_ids: tuple[str, ...] = ()
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "incident_id", _require_nonempty("incident_id", self.incident_id))
        object.__setattr__(self, "hypothesis", _require_nonempty("hypothesis", self.hypothesis))
        if not (0.0 <= float(self.confidence) <= 1.0):
            raise ValueError("rca_confidence_out_of_range")
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class PredictionRecord:
    id: str
    asset_id: str
    metric: str
    forecast: float | None
    horizon_seconds: int
    confidence: float
    lifecycle: Lifecycle = "observed"
    observed_at: float = field(default_factory=time.time)
    invented_data: bool = False
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "asset_id", _require_nonempty("asset_id", self.asset_id))
        object.__setattr__(self, "metric", _require_nonempty("metric", self.metric))
        if self.horizon_seconds < 0:
            raise ValueError("prediction_horizon_invalid")
        if not (0.0 <= float(self.confidence) <= 1.0):
            raise ValueError("prediction_confidence_out_of_range")
        if self.invented_data:
            raise ValueError("invented_predictions_forbidden")
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class RecoveryPlan:
    id: str
    incident_id: str
    objective: str
    lifecycle: Lifecycle = "draft"
    created_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    action_ids: tuple[str, ...] = ()
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "incident_id", _require_nonempty("incident_id", self.incident_id))
        object.__setattr__(self, "objective", _require_nonempty("objective", self.objective))
        if self.authority not in ("none", "admission"):
            raise ValueError("authority_invalid")
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "created_at", _ts(self.created_at))


@dataclass(frozen=True)
class RecoveryAction:
    id: str
    plan_id: str
    kind: str
    target: str
    lifecycle: Lifecycle = "draft"
    created_at: float = field(default_factory=time.time)
    physical_write: bool = False
    authority: Authority = "none"
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "plan_id", _require_nonempty("plan_id", self.plan_id))
        object.__setattr__(self, "kind", _require_nonempty("kind", self.kind))
        object.__setattr__(self, "target", _require_nonempty("target", self.target))
        if self.physical_write and self.authority != "admission":
            raise ValueError("physical_write_requires_admission_authority")
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "created_at", _ts(self.created_at))


@dataclass(frozen=True)
class PolicyDecisionRecord:
    id: str
    decision: str
    allow: bool
    halt_reason: str | None
    lifecycle: Lifecycle = "validated"
    decided_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    context_digest: str | None = None
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "decision", _require_nonempty("decision", self.decision))
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "decided_at", _ts(self.decided_at))
        if self.allow and self.halt_reason:
            raise ValueError("allow_with_halt_reason")


@dataclass(frozen=True)
class OperatorApproval:
    id: str
    subject_id: str
    operator_id: str
    scope: str
    lifecycle: Lifecycle = "active"
    approved_at: float = field(default_factory=time.time)
    expires_at: float | None = None
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "subject_id", _require_nonempty("subject_id", self.subject_id))
        object.__setattr__(self, "operator_id", _require_nonempty("operator_id", self.operator_id))
        object.__setattr__(self, "scope", _require_nonempty("scope", self.scope))
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "approved_at", _ts(self.approved_at))
        if self.expires_at is not None:
            object.__setattr__(self, "expires_at", _ts(self.expires_at))
            if self.expires_at <= self.approved_at:
                raise ValueError("approval_expiry_invalid")

    def expired(self, *, now: float | None = None) -> bool:
        if self.expires_at is None:
            return False
        return _ts(now) >= self.expires_at


@dataclass(frozen=True)
class ExecutionResult:
    id: str
    action_id: str
    status: str
    verified: bool
    lifecycle: Lifecycle = "closed"
    completed_at: float = field(default_factory=time.time)
    authority: Authority = "admission"
    writes: int = 0
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "action_id", _require_nonempty("action_id", self.action_id))
        object.__setattr__(self, "status", _require_nonempty("status", self.status))
        if self.writes < 0:
            raise ValueError("writes_negative")
        if self.authority not in ("none", "admission"):
            raise ValueError("authority_invalid")
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "completed_at", _ts(self.completed_at))


@dataclass(frozen=True)
class VerificationEvidenceRecord:
    id: str
    subject_id: str
    source: str
    ok: bool
    lifecycle: Lifecycle = "validated"
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "hermetic"
    schema_version: str = SCHEMA_VERSION
    observed_state: Mapping[str, Any] = field(default_factory=dict)
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "subject_id", _require_nonempty("subject_id", self.subject_id))
        object.__setattr__(self, "source", _require_nonempty("source", self.source))
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class KnowledgeRecord:
    id: str
    topic: str
    body: str
    lifecycle: Lifecycle = "active"
    version: int = 1
    created_at: float = field(default_factory=time.time)
    schema_version: str = SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "topic", _require_nonempty("topic", self.topic))
        object.__setattr__(self, "body", _require_nonempty("body", self.body))
        if self.version < 1:
            raise ValueError("knowledge_version_invalid")
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "created_at", _ts(self.created_at))


def new_asset(**kwargs: Any) -> Asset:
    kwargs.setdefault("id", _new_id("asset"))
    return Asset(**kwargs)


def new_incident(**kwargs: Any) -> IncidentRecord:
    kwargs.setdefault("id", _new_id("inc"))
    return IncidentRecord(**kwargs)
