"""INT-001 — Twin ↔ Memory predictive contracts (advisory only).

Twin topology contracts live on PR #31. Memory persistence ports are injected
by Phase 4. Surfaces return evidence-backed forecasts or honest unavailable —
never fabricated confidence or physical authorization.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

try:
    from resolver.domain.contracts.twin import TwinAuthority, TwinConfidence
except ImportError:  # Phase 4 draft before #31 twin contracts land on main
    TwinAuthority = Literal["none"]  # type: ignore[misc,assignment]
    TwinConfidence = Literal["observed", "inferred", "stale", "unknown"]  # type: ignore[misc,assignment]

TWIN_PREDICTIVE_SCHEMA = "jarvis-twin-predictive-v1"

PredictiveSurfaceStatusLiteral = Literal[
    "available",
    "unavailable",
    "DEPENDENCY_BLOCKED",
]
EvidenceClassLiteral = Literal[
    "synthetic",
    "hermetic",
    "observed",
    "enrolled",
    "unavailable",
    "policy",
    "unknown",
]

# Surfaces shared with Phase 4 TwinPredictiveAdapter + INT-001 mandate.
TWIN_PREDICTIVE_SURFACES: tuple[str, ...] = (
    "topology_cascade_forecast",
    "live_twin_recurrence_prediction",
    "capacity_impact_via_twin_graph",
    "cross_site_blast_radius_forecast",
    "historical_incident_correlation",
)

UNAVAILABLE_TWIN = "unavailable: twin graph/registry evidence missing"
UNAVAILABLE_MEMORY = "unavailable: AI Memory evidence missing"
UNAVAILABLE_BOTH = "unavailable: twin and memory evidence missing"
UNAVAILABLE_SITE = "unavailable: cross-site tags (site_id) missing on twin assets"


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


def _optional_confidence(value: float | None) -> float | None:
    if value is None:
        return None
    score = float(value)
    if score != score or not (0.0 <= score <= 1.0):
        raise ValueError("confidence_invalid")
    return score


@dataclass(frozen=True)
class TwinPredictiveResult:
    """Structured predictive outcome — forecast only when evidence exists."""

    surface: str
    status: PredictiveSurfaceStatusLiteral
    reason: str
    observed_at: float = field(default_factory=time.time)
    authority: TwinAuthority = "none"
    authorizes_physical_execution: bool = False
    invented_data: bool = False
    forecast: Mapping[str, Any] | None = None
    confidence: float | None = None
    evidence_ids: tuple[str, ...] = ()
    evidence_class: EvidenceClassLiteral = "unavailable"
    twin_confidence: TwinConfidence | None = None
    schema_version: str = TWIN_PREDICTIVE_SCHEMA

    def __post_init__(self) -> None:
        if self.surface not in TWIN_PREDICTIVE_SURFACES:
            raise ValueError(f"unknown_twin_predictive_surface:{self.surface}")
        if self.status not in ("available", "unavailable", "DEPENDENCY_BLOCKED"):
            raise ValueError("predictive_status_invalid")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "confidence", _optional_confidence(self.confidence))
        if self.authority != "none":
            raise ValueError("twin_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("twin_physical_execution_forbidden")
        if self.invented_data:
            raise ValueError("invented_twin_forecast_forbidden")
        if self.schema_version != TWIN_PREDICTIVE_SCHEMA:
            raise ValueError("twin_predictive_schema_mismatch")
        if self.status == "available":
            if self.forecast is None:
                raise ValueError("available_requires_forecast")
            if not self.evidence_ids:
                raise ValueError("available_requires_evidence")
            if self.confidence is None:
                raise ValueError("available_requires_confidence")
            if self.evidence_class == "unavailable":
                raise ValueError("available_evidence_class_invalid")
        else:
            if self.forecast is not None or self.confidence is not None:
                raise ValueError("unavailable_must_omit_forecast_and_confidence")
            if self.evidence_ids:
                # Partial evidence may be listed for honesty, but status stays unavailable.
                pass

    def as_dict(self) -> dict[str, Any]:
        return {
            "surface": self.surface,
            "status": self.status,
            "reason": self.reason,
            "observed_at": self.observed_at,
            "authority": self.authority,
            "authorizes_physical_execution": self.authorizes_physical_execution,
            "invented_data": self.invented_data,
            "forecast": dict(self.forecast) if self.forecast is not None else None,
            "confidence": self.confidence,
            "evidence_ids": list(self.evidence_ids),
            "evidence_class": self.evidence_class,
            "twin_confidence": self.twin_confidence,
            "schema_version": self.schema_version,
        }


def unavailable_result(
    surface: str,
    reason: str,
    *,
    now: float | None = None,
    evidence_ids: Sequence[str] = (),
    evidence_class: EvidenceClassLiteral = "unavailable",
) -> TwinPredictiveResult:
    return TwinPredictiveResult(
        surface=surface,
        status="unavailable",
        reason=reason,
        observed_at=_ts(now),
        evidence_ids=tuple(str(x) for x in evidence_ids if str(x).strip()),
        evidence_class=evidence_class,
    )


def available_result(
    surface: str,
    *,
    forecast: Mapping[str, Any],
    confidence: float,
    evidence_ids: Sequence[str],
    evidence_class: EvidenceClassLiteral,
    reason: str,
    now: float | None = None,
    twin_confidence: TwinConfidence | None = None,
) -> TwinPredictiveResult:
    return TwinPredictiveResult(
        surface=surface,
        status="available",
        reason=reason,
        observed_at=_ts(now),
        forecast=dict(forecast),
        confidence=float(confidence),
        evidence_ids=tuple(str(x) for x in evidence_ids),
        evidence_class=evidence_class,
        twin_confidence=twin_confidence,
    )
