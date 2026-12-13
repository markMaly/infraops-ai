"""FR-05 — capacity predictions for UI / API boundaries.

Wraps enrolled capacity_snapshot rows through typed contracts. Never invents
forecasts when telemetry or enrollment is unavailable.

BUG-FR-004: snapshot failures are typed, not silently emptied without reason.
BUG-FR-005: preserve metric type, observation timestamp, source, freshness,
forecast status and confidence through the API boundary.
"""
from __future__ import annotations

import logging
import os
from typing import Any

from resolver.domain.contracts.jarvis_api import capacity_predictions_payload

_LOG = logging.getLogger("infraops.capacity_predictions")


def _load_capacity_snapshot():
    try:
        from resolver.capacity_prediction import capacity_snapshot
    except ImportError:
        return None
    return capacity_snapshot


def capacity_predictions_report(
    database: str | None,
    *,
    enabled: bool | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Return `{forecasts: [...]}` suitable for `/capacity-predictions`.

    When disabled or database missing, returns empty forecasts — never fabricated.
    Stale telemetry is labeled stale and never presented as current.
    """
    if enabled is None:
        enabled = os.environ.get("INFRAOPS_CAPACITY_ENABLED") == "1"
    if not enabled or not database:
        payload = capacity_predictions_payload([], now=now)
        payload["authority"] = "none"
        payload["telemetry_gated"] = True
        payload["enabled"] = False
        payload["api_success"] = True
        payload["evidence_availability"] = "missing"
        return payload
    snapshot = _load_capacity_snapshot()
    if snapshot is None:
        payload = capacity_predictions_payload([], now=now)
        payload["authority"] = "none"
        payload["telemetry_gated"] = True
        payload["enabled"] = True
        payload["reason"] = "capacity_module_unavailable"
        payload["error_type"] = "ModuleUnavailable"
        payload["api_success"] = False
        payload["evidence_availability"] = "missing"
        _LOG.warning("capacity_predictions: module unavailable")
        return payload
    try:
        rows = snapshot(database, now=now) if now is not None else snapshot(database)
    except Exception as exc:  # noqa: BLE001 — typed failure surface
        _LOG.exception("capacity_snapshot_failed")
        payload = capacity_predictions_payload([], now=now)
        payload["authority"] = "none"
        payload["telemetry_gated"] = True
        payload["enabled"] = True
        payload["reason"] = "capacity_snapshot_failed"
        payload["error_type"] = type(exc).__name__
        payload["api_success"] = False
        payload["evidence_availability"] = "missing"
        return payload
    if not isinstance(rows, list):
        rows = []
    normalized: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        forecast = row.get("forecast") if isinstance(row.get("forecast"), dict) else {}
        normalized.append(
            {
                "title": row.get("title") or row.get("name") or row.get("resource") or row.get("id"),
                "resource": row.get("resource") or row.get("id"),
                "kind": row.get("kind") or row.get("metric_type"),
                "metric_type": row.get("kind") or row.get("metric_type"),
                "observed": row.get("observed") or row.get("observed_at"),
                "observed_at": row.get("observed_at") or row.get("observed"),
                "source": row.get("source") or "capacity_forecasts",
                "forecast": forecast or {"status": row.get("status") or "observed"},
                "confidence": row.get("confidence")
                if row.get("confidence") is not None
                else forecast.get("fit_r2"),
                "evidence": row.get("evidence") or row.get("source") or "capacity_forecasts",
            }
        )
    payload = capacity_predictions_payload(normalized, now=now)
    payload["authority"] = "none"
    payload["telemetry_gated"] = True
    payload["enabled"] = True
    payload["api_success"] = True
    payload["evidence_availability"] = "available" if payload["forecasts"] else "missing"
    # Surface stale markers explicitly for UI honesty.
    payload["stale_count"] = sum(
        1 for f in payload["forecasts"] if f.get("freshness") == "stale" or f.get("forecast_status") == "stale"
    )
    return payload
