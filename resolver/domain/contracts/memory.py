"""JARVIS 3.0 Phase 4 — AI Memory domain contracts (fail-closed, advisory-only).

Independent of Phase 2 catalog/EDA and Phase 3 twin topology. Physical execution
is never authorized from these types. Confidence may only be recorded when an
explicit evidence-backed score is supplied; invented predictions are forbidden.
"""
from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

MEMORY_SCHEMA_VERSION = "jarvis-memory-v1"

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

Authority = Literal["none"]
EvidenceClass = Literal[
    "synthetic",
    "hermetic",
    "observed",
    "enrolled",
    "unavailable",
    "policy",
    "unknown",
]
RemediationOutcome = Literal["success", "failure", "ambiguous", "blocked"]
FeedbackVerdict = Literal["approved", "rejected", "unclear", "stale"]
PredictiveReadiness = Literal["ready", "partial", "blocked", "unavailable"]

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_LIFECYCLES = frozenset(
    (
        "draft",
        "observed",
        "validated",
        "active",
        "stale",
        "superseded",
        "failed",
        "closed",
        "rejected",
    )
)
_EVIDENCE = frozenset(
    ("synthetic", "hermetic", "observed", "enrolled", "unavailable", "policy", "unknown")
)
_OUTCOMES = frozenset(("success", "failure", "ambiguous", "blocked"))
_VERDICTS = frozenset(("approved", "rejected", "unclear", "stale"))
_PREDICTIVE = frozenset(("ready", "partial", "blocked", "unavailable"))

# Twin-dependent predictive surfaces — INT-001 evidence-gated (not unconditional BLOCKED).
# Catalog default is unavailable until Twin+Memory deps are wired and evidence present.
TWIN_DEPENDENT_PREDICTIVE_SURFACES: Mapping[str, PredictiveReadiness] = {
    "topology_cascade_forecast": "unavailable",
    "live_twin_recurrence_prediction": "unavailable",
    "capacity_impact_via_twin_graph": "unavailable",
    "cross_site_blast_radius_forecast": "unavailable",
    "historical_incident_correlation": "unavailable",
}
TWIN_DEPENDENCY_REASON = (
    "unavailable: twin/memory evidence evaluated per invoke (INT-001); "
    "no fabricated forecasts; authority=none."
)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _require_id(name: str, value: str) -> str:
    text = str(value or "").strip()
    if not text or not _ID.fullmatch(text):
        raise ValueError(f"{name}_invalid")
    return text


def _require_nonempty(name: str, value: str, *, max_len: int = 512) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    if len(text) > max_len:
        raise ValueError(f"{name}_too_long")
    return text


def _require_lifecycle(value: str) -> Lifecycle:
    if value not in _LIFECYCLES:
        raise ValueError("lifecycle_invalid")
    return value  # type: ignore[return-value]


def _require_evidence_class(value: str) -> EvidenceClass:
    if value not in _EVIDENCE:
        raise ValueError("evidence_class_invalid")
    return value  # type: ignore[return-value]


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


def _optional_confidence(value: float | None) -> float | None:
    """Accept only explicit finite scores in [0, 1]; never invent a default."""
    if value is None:
        return None
    score = float(value)
    if score != score or not (0.0 <= score <= 1.0):
        raise ValueError("confidence_invalid")
    return score


def _tuple_ids(values: Sequence[str] | None) -> tuple[str, ...]:
    if values is None:
        return ()
    out: list[str] = []
    for item in values:
        out.append(_require_id("evidence_id", item))
        if len(out) > 64:
            raise ValueError("evidence_ids_too_many")
    return tuple(out)


@dataclass(frozen=True)
class MemoryFailure:
    """Typed failure — never silent empty success."""

    code: str
    message: str
    retryable: bool = False
    detail: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "code", _require_nonempty("code", self.code, max_len=128))
        object.__setattr__(self, "message", _require_nonempty("message", self.message, max_len=1024))


@dataclass(frozen=True)
class IncidentMemoryRecord:
    """Persistent incident memory identity — advisory only."""

    id: str
    incident_id: str
    fingerprint: str
    status: str
    severity: str = "unknown"
    summary: str = ""
    lifecycle: Lifecycle = "observed"
    opened_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    correlation_ids: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    evidence_class: EvidenceClass = "observed"
    authority: Authority = "none"
    schema_version: str = MEMORY_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    failure: MemoryFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "incident_id", _require_id("incident_id", self.incident_id))
        object.__setattr__(self, "fingerprint", _require_nonempty("fingerprint", self.fingerprint, max_len=256))
        object.__setattr__(self, "status", _require_nonempty("status", self.status, max_len=64))
        object.__setattr__(self, "severity", _require_nonempty("severity", self.severity, max_len=32))
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "opened_at", _ts(self.opened_at))
        object.__setattr__(self, "updated_at", _ts(self.updated_at))
        object.__setattr__(self, "correlation_ids", _tuple_ids(self.correlation_ids))
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        if self.schema_version != MEMORY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class HistoricalCorrelationFact:
    """Durable historical correlation between incidents/entities — not execution priority."""

    id: str
    left_key: str
    right_key: str
    relation: str
    support_count: int
    first_seen_at: float
    last_seen_at: float
    evidence_ids: tuple[str, ...] = ()
    confidence: float | None = None
    lifecycle: Lifecycle = "observed"
    evidence_class: EvidenceClass = "observed"
    authority: Authority = "none"
    schema_version: str = MEMORY_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    failure: MemoryFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "left_key", _require_nonempty("left_key", self.left_key, max_len=256))
        object.__setattr__(self, "right_key", _require_nonempty("right_key", self.right_key, max_len=256))
        object.__setattr__(self, "relation", _require_nonempty("relation", self.relation, max_len=64))
        if self.left_key == self.right_key:
            raise ValueError("correlation_self_loop")
        if type(self.support_count) is not int or self.support_count < 1:
            raise ValueError("support_count_invalid")
        object.__setattr__(self, "first_seen_at", _ts(self.first_seen_at))
        object.__setattr__(self, "last_seen_at", _ts(self.last_seen_at))
        if self.last_seen_at < self.first_seen_at:
            raise ValueError("correlation_time_order_invalid")
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        object.__setattr__(self, "confidence", _optional_confidence(self.confidence))
        if self.confidence is not None and not self.evidence_ids:
            raise ValueError("confidence_requires_evidence")
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        if self.schema_version != MEMORY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class RCAKnowledgeEntry:
    """RCA knowledge-base structure — hypothesis with required evidence anchors."""

    id: str
    incident_id: str
    hypothesis: str
    evidence_ids: tuple[str, ...]
    confidence: float | None = None
    source: str = "operator"
    lifecycle: Lifecycle = "validated"
    observed_at: float = field(default_factory=time.time)
    confirmed: bool = False
    authority: Authority = "none"
    schema_version: str = MEMORY_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    failure: MemoryFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "incident_id", _require_id("incident_id", self.incident_id))
        object.__setattr__(self, "hypothesis", _require_nonempty("hypothesis", self.hypothesis, max_len=1024))
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        if not self.evidence_ids:
            raise ValueError("rca_evidence_required")
        object.__setattr__(self, "confidence", _optional_confidence(self.confidence))
        object.__setattr__(self, "source", _require_nonempty("source", self.source, max_len=64))
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.confirmed and self.confidence is None:
            raise ValueError("confirmed_rca_requires_confidence")
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        if self.schema_version != MEMORY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class RemediationOutcomeMemory:
    """Successful / failed remediation memory — never grants write authority."""

    id: str
    fingerprint: str
    strategy_id: str
    outcome: RemediationOutcome
    evidence_ids: tuple[str, ...]
    failure_kind: str | None = None
    runbook: str | None = None
    duration_seconds: float | None = None
    lifecycle: Lifecycle = "observed"
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    schema_version: str = MEMORY_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    automatic_write: bool = False
    failure: MemoryFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "fingerprint", _require_nonempty("fingerprint", self.fingerprint, max_len=256))
        object.__setattr__(self, "strategy_id", _require_id("strategy_id", self.strategy_id))
        if self.outcome not in _OUTCOMES:
            raise ValueError("remediation_outcome_invalid")
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        if not self.evidence_ids:
            raise ValueError("remediation_evidence_required")
        if self.outcome == "failure":
            if not self.failure_kind or not str(self.failure_kind).strip():
                raise ValueError("failure_kind_required")
        if self.duration_seconds is not None:
            dur = float(self.duration_seconds)
            if dur != dur or dur < 0:
                raise ValueError("duration_invalid")
            object.__setattr__(self, "duration_seconds", dur)
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution or self.automatic_write:
            raise ValueError("memory_physical_execution_forbidden")
        if self.schema_version != MEMORY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class BehaviorBaseline:
    """Captured behavior baseline for a metric series — capture only, no twin topology."""

    id: str
    asset_id: str
    metric: str
    window_seconds: int
    sample_count: int
    median: float
    p95: float | None = None
    unit: str | None = None
    lifecycle: Lifecycle = "observed"
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "observed"
    authority: Authority = "none"
    schema_version: str = MEMORY_SCHEMA_VERSION
    invented_data: bool = False
    authorizes_physical_execution: bool = False
    failure: MemoryFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "asset_id", _require_id("asset_id", self.asset_id))
        object.__setattr__(self, "metric", _require_nonempty("metric", self.metric, max_len=128))
        if type(self.window_seconds) is not int or self.window_seconds < 1:
            raise ValueError("window_seconds_invalid")
        if type(self.sample_count) is not int or self.sample_count < 1:
            raise ValueError("sample_count_invalid")
        med = float(self.median)
        if med != med:
            raise ValueError("median_nan")
        object.__setattr__(self, "median", med)
        if self.p95 is not None:
            p95 = float(self.p95)
            if p95 != p95:
                raise ValueError("p95_nan")
            object.__setattr__(self, "p95", p95)
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.invented_data:
            raise ValueError("invented_baselines_forbidden")
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        if self.schema_version != MEMORY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class EvidenceRecommendation:
    """Evidence-based recommendation interface — requires evidence; never invents scores."""

    id: str
    fingerprint: str
    recommendation: str
    evidence_ids: tuple[str, ...]
    rank: int = 1
    score: float | None = None
    rationale: str = ""
    lifecycle: Lifecycle = "draft"
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    schema_version: str = MEMORY_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    automatic_write: bool = False
    failure: MemoryFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "fingerprint", _require_nonempty("fingerprint", self.fingerprint, max_len=256))
        object.__setattr__(
            self,
            "recommendation",
            _require_nonempty("recommendation", self.recommendation, max_len=1024),
        )
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        if not self.evidence_ids:
            raise ValueError("recommendation_evidence_required")
        if type(self.rank) is not int or self.rank < 1:
            raise ValueError("rank_invalid")
        object.__setattr__(self, "score", _optional_confidence(self.score))
        if self.score is not None and not self.evidence_ids:
            raise ValueError("score_requires_evidence")
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution or self.automatic_write:
            raise ValueError("memory_physical_execution_forbidden")
        if self.schema_version != MEMORY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class LearningFeedback:
    """Operator / system feedback hook for memory learning — not execution approval."""

    id: str
    subject_id: str
    subject_kind: str
    verdict: FeedbackVerdict
    note: str = ""
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    schema_version: str = MEMORY_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    failure: MemoryFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "subject_id", _require_id("subject_id", self.subject_id))
        object.__setattr__(self, "subject_kind", _require_nonempty("subject_kind", self.subject_kind, max_len=64))
        if self.verdict not in _VERDICTS:
            raise ValueError("feedback_verdict_invalid")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        if self.schema_version != MEMORY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class PredictiveSurfaceStatus:
    """Honest readiness for predictive surfaces that may depend on twin contracts."""

    surface: str
    readiness: PredictiveReadiness
    reason: str
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    schema_version: str = MEMORY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "surface", _require_nonempty("surface", self.surface, max_len=128))
        if self.readiness not in _PREDICTIVE:
            raise ValueError("predictive_readiness_invalid")
        object.__setattr__(self, "reason", _require_nonempty("reason", self.reason, max_len=1024))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.schema_version != MEMORY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class CapacityForecastRecord:
    """Sample-based capacity forecast memory — never invents series or twin impact."""

    id: str
    asset_id: str
    metric: str
    threshold: float
    status: str
    sample_count: int
    evidence_ids: tuple[str, ...]
    current: float | None = None
    slope_percent_per_hour: float | None = None
    eta_hours: float | None = None
    fit_r2: float | None = None
    lifecycle: Lifecycle = "observed"
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    schema_version: str = MEMORY_SCHEMA_VERSION
    invented_data: bool = False
    authorizes_physical_execution: bool = False
    failure: MemoryFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "asset_id", _require_id("asset_id", self.asset_id))
        object.__setattr__(self, "metric", _require_nonempty("metric", self.metric, max_len=128))
        thr = float(self.threshold)
        if thr != thr or not (50.0 <= thr <= 100.0):
            raise ValueError("capacity_threshold_invalid")
        object.__setattr__(self, "threshold", thr)
        object.__setattr__(self, "status", _require_nonempty("status", self.status, max_len=64))
        if type(self.sample_count) is not int or self.sample_count < 0:
            raise ValueError("sample_count_invalid")
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        if not self.evidence_ids:
            raise ValueError("capacity_evidence_required")
        for field_name in ("current", "slope_percent_per_hour", "eta_hours", "fit_r2"):
            value = getattr(self, field_name)
            if value is not None:
                num = float(value)
                if num != num:
                    raise ValueError(f"{field_name}_nan")
                if field_name == "fit_r2" and not (0.0 <= num <= 1.0):
                    raise ValueError("fit_r2_out_of_range")
                object.__setattr__(self, field_name, num)
        object.__setattr__(self, "lifecycle", _require_lifecycle(self.lifecycle))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.invented_data:
            raise ValueError("invented_capacity_forecasts_forbidden")
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        if self.schema_version != MEMORY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class FingerprintRecurrenceObservation:
    """Historical fingerprint recurrence from incident memory — not twin topology."""

    fingerprint: str
    occurrence_count: int
    evidence_ids: tuple[str, ...]
    interval_seconds: tuple[float, ...] = ()
    median_interval_seconds: float | None = None
    status: str = "observed"
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    invented_probability: bool = False
    authorizes_physical_execution: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "fingerprint",
            _require_nonempty("fingerprint", self.fingerprint, max_len=256),
        )
        if type(self.occurrence_count) is not int or self.occurrence_count < 0:
            raise ValueError("occurrence_count_invalid")
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        intervals = tuple(float(x) for x in self.interval_seconds)
        if any(x != x or x < 0 for x in intervals):
            raise ValueError("interval_seconds_invalid")
        object.__setattr__(self, "interval_seconds", intervals)
        if self.median_interval_seconds is not None:
            med = float(self.median_interval_seconds)
            if med != med or med < 0:
                raise ValueError("median_interval_invalid")
            object.__setattr__(self, "median_interval_seconds", med)
        object.__setattr__(self, "status", _require_nonempty("status", self.status, max_len=64))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.invented_probability:
            raise ValueError("invented_recurrence_probability_forbidden")
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")


@dataclass(frozen=True)
class ConfidenceUncertaintyReport:
    """Evidence-gated confidence/uncertainty — unavailable when score cannot be justified."""

    subject_id: str
    subject_kind: str
    status: str
    evidence_ids: tuple[str, ...]
    confidence: float | None = None
    uncertainty: float | None = None
    reason: str = ""
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    invented_data: bool = False
    authorizes_physical_execution: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "subject_id", _require_id("subject_id", self.subject_id))
        object.__setattr__(
            self,
            "subject_kind",
            _require_nonempty("subject_kind", self.subject_kind, max_len=64),
        )
        if self.status not in ("available", "unavailable"):
            raise ValueError("confidence_status_invalid")
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        object.__setattr__(self, "confidence", _optional_confidence(self.confidence))
        if self.uncertainty is not None:
            unc = float(self.uncertainty)
            if unc != unc or not (0.0 <= unc <= 1.0):
                raise ValueError("uncertainty_invalid")
            object.__setattr__(self, "uncertainty", unc)
        if self.status == "available":
            if self.confidence is None or not self.evidence_ids:
                raise ValueError("available_confidence_requires_evidence_and_score")
            if self.uncertainty is None:
                object.__setattr__(self, "uncertainty", round(1.0 - float(self.confidence), 6))
        else:
            if self.confidence is not None or self.uncertainty is not None:
                raise ValueError("unavailable_must_omit_scores")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.invented_data:
            raise ValueError("invented_confidence_forbidden")
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")


def new_incident_memory(
    *,
    incident_id: str,
    fingerprint: str,
    status: str,
    severity: str = "unknown",
    summary: str = "",
    evidence_ids: Sequence[str] | None = None,
    correlation_ids: Sequence[str] | None = None,
    now: float | None = None,
) -> IncidentMemoryRecord:
    stamp = _ts(now)
    return IncidentMemoryRecord(
        id=_new_id("imem"),
        incident_id=incident_id,
        fingerprint=fingerprint,
        status=status,
        severity=severity,
        summary=summary,
        opened_at=stamp,
        updated_at=stamp,
        evidence_ids=tuple(evidence_ids or ()),
        correlation_ids=tuple(correlation_ids or ()),
    )


def twin_dependent_predictive_statuses(now: float | None = None) -> tuple[PredictiveSurfaceStatus, ...]:
    """Return evidence-gated readiness markers for twin/memory predictive surfaces."""
    stamp = _ts(now)
    rows: list[PredictiveSurfaceStatus] = []
    for surface, readiness in TWIN_DEPENDENT_PREDICTIVE_SURFACES.items():
        rows.append(
            PredictiveSurfaceStatus(
                surface=surface,
                readiness=readiness,
                reason=TWIN_DEPENDENCY_REASON,
                observed_at=stamp,
            )
        )
    return tuple(rows)
