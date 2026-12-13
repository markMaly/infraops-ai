"""Typed contracts for JARVIS Next Generation HTTP/integration boundaries.

Presentation and transport layers should serialize these shapes rather than
embedding business decisions. Values are documentation + runtime helpers;
callers remain responsible for auth and safety gates.
"""
from __future__ import annotations

import time
from typing import Any, Literal, Mapping, MutableMapping, NotRequired, TypedDict


ClaimKind = Literal["confirmed", "hypothesis", "unknown"]
PredictionStatus = Literal[
    "projected_threshold",
    "observed",
    "stale",
    "unavailable",
    "insufficient_evidence",
    "threshold_exceeded",
    "stable_or_uncertain",
]
EvidenceAvailability = Literal["available", "missing", "stale", "unknown"]
InfrastructureHealth = Literal["healthy", "degraded", "unhealthy", "unknown"]


class HybridAISnapshot(TypedDict):
    selection: Mapping[str, Any]
    providers: Mapping[str, Any]
    gpu: Mapping[str, Any]
    safety: Mapping[str, Any]


class CapacityForecast(TypedDict):
    title: str
    resource: NotRequired[str]
    kind: NotRequired[str]
    metric_type: NotRequired[str]
    observed_at: NotRequired[float]
    source: NotRequired[str]
    freshness_seconds: NotRequired[float]
    freshness: NotRequired[str]
    forecast: Mapping[str, Any]
    forecast_status: NotRequired[str]
    confidence: NotRequired[float]
    evidence: NotRequired[str]


class CapacityPredictionsResponse(TypedDict):
    forecasts: list[CapacityForecast]


class StatusSeparation(TypedDict):
    api_success: bool
    evidence_availability: EvidenceAvailability
    infrastructure_health: InfrastructureHealth
    invented_data: bool


class AssistantCapabilityDoc(TypedDict):
    claim_kinds: list[ClaimKind]
    never: list[str]


def capacity_predictions_payload(
    rows: list[Mapping[str, Any]] | None,
    *,
    now: float | None = None,
) -> CapacityPredictionsResponse:
    """Normalize capacity rows for UI consumption. Never invents forecasts.

    BUG-FR-005: preserve metric type, observation timestamp, source, freshness,
    forecast status and confidence. Stale telemetry is never reported as current.
    """
    now = time.time() if now is None else now
    out: list[CapacityForecast] = []
    for row in rows or []:
        title = str(row.get("title") or row.get("name") or row.get("resource") or row.get("id") or "").strip()
        if not title:
            continue
        forecast_raw = row.get("forecast") if isinstance(row.get("forecast"), Mapping) else {}
        observed_at = row.get("observed_at", row.get("observed"))
        freshness_seconds = None
        freshness = "unknown"
        if type(observed_at) in (int, float):
            freshness_seconds = float(now) - float(observed_at)
            if freshness_seconds > 1800 or freshness_seconds < -5:
                freshness = "stale"
            else:
                freshness = "fresh"
        status = None
        if isinstance(forecast_raw, Mapping):
            status = forecast_raw.get("status")
        if freshness == "stale":
            # Never present stale capacity as a current projection.
            forecast = {"status": "stale", "authority": "none", "prior_status": status}
            status = "stale"
        else:
            forecast = dict(forecast_raw) if forecast_raw else {"status": row.get("status") or "observed"}
            status = forecast.get("status") or row.get("status") or "observed"

        kind = row.get("kind") or row.get("metric_type")
        item: CapacityForecast = {
            "title": title,
            "forecast": forecast,
            "forecast_status": str(status),
        }
        if row.get("resource") or row.get("id"):
            item["resource"] = str(row.get("resource") or row.get("id"))
        if kind:
            item["kind"] = str(kind)
            item["metric_type"] = str(kind)
        if type(observed_at) in (int, float):
            item["observed_at"] = float(observed_at)
        source = row.get("source") or row.get("evidence")
        if source:
            item["source"] = str(source)
        if freshness_seconds is not None:
            item["freshness_seconds"] = float(freshness_seconds)
        item["freshness"] = freshness
        conf = row.get("confidence")
        if conf is None and isinstance(forecast_raw, Mapping):
            conf = forecast_raw.get("confidence")
        if conf is not None:
            try:
                item["confidence"] = float(conf)
            except (TypeError, ValueError):
                pass
        if row.get("evidence"):
            item["evidence"] = str(row["evidence"])
        out.append(item)
    return {"forecasts": out}


def separate_status_layers(
    *,
    api_success: bool,
    evidence_present: bool | None,
    health_value: str | None = None,
) -> StatusSeparation:
    """BUG-FR-006: never conflate API success with infrastructure health."""
    if evidence_present is False or evidence_present is None:
        evidence: EvidenceAvailability = "missing" if evidence_present is False else "unknown"
        return {
            "api_success": bool(api_success),
            "evidence_availability": evidence,
            "infrastructure_health": "unknown",
            "invented_data": False,
        }
    normalized = str(health_value or "unknown").strip().lower()
    if normalized in ("ok", "healthy", "up"):
        infra: InfrastructureHealth = "healthy"
    elif normalized in ("degraded", "warn", "warning"):
        infra = "degraded"
    elif normalized in ("unhealthy", "down", "critical", "failed"):
        infra = "unhealthy"
    else:
        infra = "unknown"
    return {
        "api_success": bool(api_success),
        "evidence_availability": "available",
        "infrastructure_health": infra,
        "invented_data": False,
    }


def hybrid_ai_safety_guard(snapshot: MutableMapping[str, Any]) -> MutableMapping[str, Any]:
    """Ensure hybrid snapshots never advertise execution bypass."""
    safety = dict(snapshot.get("safety") or {})
    safety["execution_bypass"] = False
    snapshot["safety"] = safety
    return snapshot
