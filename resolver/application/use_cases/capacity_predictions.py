"""FR-05 — capacity predictions for UI / API boundaries.

Wraps enrolled capacity_snapshot rows through typed contracts. Never invents
forecasts when telemetry or enrollment is unavailable.
"""
from __future__ import annotations

import os
from typing import Any

from resolver.domain.contracts.jarvis_api import capacity_predictions_payload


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
    """
    if enabled is None:
        enabled = os.environ.get("INFRAOPS_CAPACITY_ENABLED") == "1"
    if not enabled or not database:
        payload = capacity_predictions_payload([])
        payload["authority"] = "none"
        payload["telemetry_gated"] = True
        payload["enabled"] = False
        return payload
    snapshot = _load_capacity_snapshot()
    if snapshot is None:
        payload = capacity_predictions_payload([])
        payload["authority"] = "none"
        payload["telemetry_gated"] = True
        payload["enabled"] = True
        payload["reason"] = "capacity_module_unavailable"
        return payload
    try:
        rows = snapshot(database, now=now) if now is not None else snapshot(database)
    except Exception:
        payload = capacity_predictions_payload([])
        payload["authority"] = "none"
        payload["telemetry_gated"] = True
        payload["enabled"] = True
        payload["reason"] = "capacity_snapshot_failed"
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
                "forecast": forecast or {"status": row.get("status") or "observed"},
                "confidence": row.get("confidence"),
                "evidence": row.get("evidence") or row.get("source"),
            }
        )
    payload = capacity_predictions_payload(normalized)
    payload["authority"] = "none"
    payload["telemetry_gated"] = True
    payload["enabled"] = True
    return payload
