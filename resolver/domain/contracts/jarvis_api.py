"""Typed contracts for JARVIS Next Generation HTTP/integration boundaries.

Presentation and transport layers should serialize these shapes rather than
embedding business decisions. Values are documentation + runtime helpers;
callers remain responsible for auth and safety gates.
"""
from __future__ import annotations

from typing import Any, Literal, Mapping, MutableMapping, NotRequired, TypedDict


ClaimKind = Literal["confirmed", "hypothesis", "unknown"]
PredictionStatus = Literal[
    "projected_threshold",
    "observed",
    "stale",
    "unavailable",
]


class HybridAISnapshot(TypedDict):
    selection: Mapping[str, Any]
    providers: Mapping[str, Any]
    gpu: Mapping[str, Any]
    safety: Mapping[str, Any]


class CapacityForecast(TypedDict):
    title: str
    resource: NotRequired[str]
    forecast: Mapping[str, Any]
    confidence: NotRequired[float]
    evidence: NotRequired[str]


class CapacityPredictionsResponse(TypedDict):
    forecasts: list[CapacityForecast]


class AssistantCapabilityDoc(TypedDict):
    claim_kinds: list[ClaimKind]
    never: list[str]


def capacity_predictions_payload(rows: list[Mapping[str, Any]] | None) -> CapacityPredictionsResponse:
    """Normalize capacity rows for UI consumption. Never invents forecasts."""
    out: list[CapacityForecast] = []
    for row in rows or []:
        title = str(row.get("title") or row.get("name") or row.get("resource") or "").strip()
        if not title:
            continue
        forecast = row.get("forecast") if isinstance(row.get("forecast"), Mapping) else {"status": row.get("status") or "observed"}
        item: CapacityForecast = {"title": title, "forecast": dict(forecast)}
        if row.get("resource"):
            item["resource"] = str(row["resource"])
        if row.get("confidence") is not None:
            try:
                item["confidence"] = float(row["confidence"])
            except (TypeError, ValueError):
                pass
        if row.get("evidence"):
            item["evidence"] = str(row["evidence"])
        out.append(item)
    return {"forecasts": out}


def hybrid_ai_safety_guard(snapshot: MutableMapping[str, Any]) -> MutableMapping[str, Any]:
    """Ensure hybrid snapshots never advertise execution bypass."""
    safety = dict(snapshot.get("safety") or {})
    safety["execution_bypass"] = False
    snapshot["safety"] = safety
    return snapshot
