"""Shared incident label / openness helpers (FR-01 / FR-04).

Extracted from the correlation façade so API surfaces share one normalization
path. Pure helpers — safe for package imports; not embedded into staged agents.
"""
from __future__ import annotations

from typing import Any


def labels_for_incident(row: dict[str, Any]) -> dict[str, str]:
    """Normalize Prometheus-style labels from an incident row."""
    labels: dict[str, Any] = {}
    event = row.get("event")
    if isinstance(event, dict) and isinstance(event.get("labels"), dict):
        labels = event["labels"]
    elif isinstance(row.get("labels"), dict):
        labels = row["labels"]
    return {str(k): str(v) for k, v in labels.items()}


def is_open_incident(row: dict[str, Any]) -> bool:
    """True when the row is not resolved/closed/test."""
    if not isinstance(row, dict):
        return False
    state = str(row.get("state") or row.get("status") or "").lower()
    return state not in ("resolved", "closed", "test")


def open_incidents(rows: list[Any] | None) -> list[dict[str, Any]]:
    if not isinstance(rows, list):
        return []
    return [row for row in rows if is_open_incident(row)]


_CORRELATION_LABEL_KEYS = frozenset(("service", "instance", "job"))


def safe_correlation_labels(labels: Any) -> dict[str, str]:
    """Bounded label subset for correlation — no free-form alert content."""
    if not isinstance(labels, dict):
        return {}
    safe: dict[str, str] = {}
    for key, value in labels.items():
        if key in _CORRELATION_LABEL_KEYS and isinstance(value, str) and len(value) <= 128:
            safe[str(key)] = value
    return safe
