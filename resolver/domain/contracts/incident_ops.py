"""JARVIS 3.0 Phase 9 — incident ops contracts (advisory, one correlator owner).

Causal RCA reads and correlation results are typed here. Physical execution is
never authorized. Confidence requires evidence ids; stamp-only RCA is rejected.
"""
from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

INCIDENT_OPS_SCHEMA_VERSION = "jarvis-incident-ops-v1"

IncidentOpsAuthority = Literal["none"]
EvidenceClass = Literal[
    "synthetic",
    "hermetic",
    "observed",
    "enrolled",
    "unavailable",
    "policy",
    "unknown",
]
ClaimKind = Literal["confirmed", "hypothesis", "unknown"]
GrafanaHealth = Literal["healthy", "degraded", "down", "unavailable", "unknown"]

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_EVIDENCE = frozenset(
    ("synthetic", "hermetic", "observed", "enrolled", "unavailable", "policy", "unknown")
)
_CLAIMS = frozenset(("confirmed", "hypothesis", "unknown"))
_GRAFANA = frozenset(("healthy", "degraded", "down", "unavailable", "unknown"))

# Documented single owner — do not invent a parallel correlator module.
CORRELATION_OWNER = (
    "resolver.application.use_cases.incident_correlation_facade.correlate_open_incidents"
)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _require_id(name: str, value: str) -> str:
    text = str(value or "").strip()
    if not text or not _ID.fullmatch(text):
        raise ValueError(f"{name}_invalid")
    return text


def _incident_ops_require_nonempty(name: str, value: str, *, max_len: int = 512) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    if len(text) > max_len:
        raise ValueError(f"{name}_too_long")
    return text


def _require_evidence_class(value: str) -> EvidenceClass:
    if value not in _EVIDENCE:
        raise ValueError("evidence_class_invalid")
    return value  # type: ignore[return-value]


def _require_claim_kind(value: str) -> ClaimKind:
    if value not in _CLAIMS:
        raise ValueError("claim_kind_invalid")
    return value  # type: ignore[return-value]


def _require_grafana_health(value: str) -> GrafanaHealth:
    if value not in _GRAFANA:
        raise ValueError("grafana_health_invalid")
    return value  # type: ignore[return-value]


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


def _tuple_ids(values: Sequence[str] | None) -> tuple[str, ...]:
    if values is None:
        return ()
    out: list[str] = []
    for item in values:
        out.append(_require_id("id", item))
        if len(out) > 64:
            raise ValueError("ids_too_many")
    return tuple(out)


def _optional_confidence(value: float | None) -> float | None:
    if value is None:
        return None
    score = float(value)
    if score != score or not (0.0 <= score <= 1.0):
        raise ValueError("confidence_invalid")
    return score


@dataclass(frozen=True)
class IncidentOpsFailure:
    """Typed failure — never silent empty success."""

    code: str
    message: str
    retryable: bool = False
    detail: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "code", _incident_ops_require_nonempty("code", self.code, max_len=128))
        object.__setattr__(
            self, "message", _incident_ops_require_nonempty("message", self.message, max_len=1024)
        )


@dataclass(frozen=True)
class CorrelationClusterView:
    """Advisory cluster view — one owner, no parallel correlator."""

    id: str
    fingerprint: str
    root_incident_id: str | None
    member_ids: tuple[str, ...]
    classification: str
    source: str
    cross_fingerprint: bool = False
    authority: IncidentOpsAuthority = "none"
    physical_writes: bool = False
    parallel_correlator: bool = False
    schema_version: str = INCIDENT_OPS_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(
            self, "fingerprint", _incident_ops_require_nonempty("fingerprint", self.fingerprint, max_len=256)
        )
        if self.root_incident_id is not None:
            object.__setattr__(
                self, "root_incident_id", _require_id("root_incident_id", self.root_incident_id)
            )
        object.__setattr__(self, "member_ids", _tuple_ids(self.member_ids))
        object.__setattr__(
            self,
            "classification",
            _incident_ops_require_nonempty("classification", self.classification, max_len=64),
        )
        object.__setattr__(self, "source", _incident_ops_require_nonempty("source", self.source, max_len=128))
        if self.authority != "none":
            raise ValueError("incident_ops_authority_must_be_none")
        if self.physical_writes:
            raise ValueError("incident_ops_physical_writes_forbidden")
        if self.parallel_correlator:
            raise ValueError("parallel_correlator_forbidden")
        if self.schema_version != INCIDENT_OPS_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class CausalRCARead:
    """Causal RCA surface — cause/layer fields required; not stamp-only."""

    id: str
    incident_id: str
    cause: str
    layer: str
    hypothesis: str
    claim_kind: ClaimKind
    evidence_ids: tuple[str, ...] = ()
    confidence: float | None = None
    confirmed: bool = False
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "observed"
    authority: IncidentOpsAuthority = "none"
    invented_data: bool = False
    physical_writes: bool = False
    schema_version: str = INCIDENT_OPS_SCHEMA_VERSION
    failure: IncidentOpsFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "incident_id", _require_id("incident_id", self.incident_id))
        object.__setattr__(self, "cause", _incident_ops_require_nonempty("cause", self.cause, max_len=256))
        object.__setattr__(self, "layer", _incident_ops_require_nonempty("layer", self.layer, max_len=64))
        object.__setattr__(
            self, "hypothesis", _incident_ops_require_nonempty("hypothesis", self.hypothesis, max_len=512)
        )
        object.__setattr__(self, "claim_kind", _require_claim_kind(self.claim_kind))
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        object.__setattr__(self, "confidence", _optional_confidence(self.confidence))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.authority != "none":
            raise ValueError("incident_ops_authority_must_be_none")
        if self.physical_writes:
            raise ValueError("incident_ops_physical_writes_forbidden")
        if self.invented_data:
            raise ValueError("invented_data_forbidden")
        if self.confirmed and not self.evidence_ids:
            raise ValueError("confirmed_requires_evidence")
        if self.confidence is not None and not self.evidence_ids:
            raise ValueError("confidence_requires_evidence")
        if self.claim_kind == "confirmed" and not self.evidence_ids:
            raise ValueError("confirmed_claim_requires_evidence")
        if self.schema_version != INCIDENT_OPS_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class GrafanaIncidentHonesty:
    """Grafana availability honesty — down ≠ healthy zero incidents."""

    id: str
    health: GrafanaHealth
    available: bool
    incident_count: int | None
    reason: str
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "unavailable"
    authority: IncidentOpsAuthority = "none"
    invented_data: bool = False
    healthy_zeros_fabricated: bool = False
    schema_version: str = INCIDENT_OPS_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "health", _require_grafana_health(self.health))
        object.__setattr__(self, "reason", _incident_ops_require_nonempty("reason", self.reason, max_len=256))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.authority != "none":
            raise ValueError("incident_ops_authority_must_be_none")
        if self.invented_data:
            raise ValueError("invented_data_forbidden")
        if self.healthy_zeros_fabricated:
            raise ValueError("healthy_zeros_fabricated_forbidden")
        if not self.available and self.health == "healthy":
            raise ValueError("grafana_down_cannot_be_healthy")
        if not self.available and self.incident_count == 0 and self.health not in (
            "down",
            "unavailable",
            "unknown",
            "degraded",
        ):
            raise ValueError("grafana_unavailable_zeros_dishonest")
        if self.incident_count is not None and self.incident_count < 0:
            raise ValueError("incident_count_invalid")
        if self.schema_version != INCIDENT_OPS_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


def new_correlation_cluster_id() -> str:
    return _new_id("icl")


def new_causal_rca_id() -> str:
    return _new_id("rca")


def new_grafana_honesty_id() -> str:
    return _new_id("gih")
