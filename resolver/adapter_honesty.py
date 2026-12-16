"""INT-004 collector honesty classes — never invent observed success.

Mandate vocabulary: unavailable / stale / inferred / observed.
Authority remains none; honesty never elevates write capability.
"""
from __future__ import annotations

from typing import Any, Literal, Mapping

HonestyClass = Literal["unavailable", "stale", "inferred", "observed"]

HONESTY_CLASSES: frozenset[str] = frozenset(
    {"unavailable", "stale", "inferred", "observed"}
)

_UNAVAILABLE_STATUSES = frozenset(
    {
        "Not configured",
        "Unsupported",
        "unavailable",
        "not_configured",
        "observe_stub",
    }
)
_STALE_STATUSES = frozenset({"stale", "Stale"})
_OBSERVED_STATUSES = frozenset({"ok", "healthy", "observed", "warning"})
_INFERRED_STATUSES = frozenset(
    {
        "Unknown",
        "Degraded",
        "Unreachable",
        "Auth failed",
        "Blocked",
        "unknown",
        "unhealthy",
        "repair_candidate",
    }
)


def classify_honesty(
    *,
    status: Any = None,
    reason: Any = None,
    freshness: Any = None,
    observed_at: Any = None,
    now: float | None = None,
    evidence_present: bool | None = None,
    max_age_seconds: float = 1200.0,
) -> HonestyClass:
    """Classify collector output without fabricating observed success."""
    status_s = status if isinstance(status, str) else ""
    reason_s = reason if isinstance(reason, str) else ""
    freshness_s = freshness if isinstance(freshness, str) else ""

    if (
        status_s in _UNAVAILABLE_STATUSES
        or reason_s
        in (
            "live_collector_not_configured",
            "configuration_absent",
            "collector_transport_required",
            "routeros_transport_required",
            "wan_database_or_enrollment_missing",
            "missing_independent_probes",
        )
        or evidence_present is False
    ):
        return "unavailable"

    if status_s in _STALE_STATUSES or freshness_s == "stale":
        return "stale"

    if (
        type(observed_at) in (int, float)
        and now is not None
        and type(now) in (int, float)
        and max_age_seconds > 0
    ):
        age = float(now) - float(observed_at)
        if age > max_age_seconds or age < -5:
            return "stale"

    if status_s in _OBSERVED_STATUSES and evidence_present is not False:
        return "observed"

    if status_s in _INFERRED_STATUSES:
        return "inferred"

    if evidence_present is True:
        return "inferred"

    return "unavailable"


def annotate_honesty(payload: Mapping[str, Any] | None, *, now: float | None = None) -> dict:
    """Return a copy of payload stamped with honesty_class + authority=none."""
    out = dict(payload or {})
    status = out.get("status")
    observed_at = out.get("observed")
    if type(observed_at) not in (int, float):
        observed_at = out.get("sample_time")
    evidence_keys = (
        "parsed",
        "paths",
        "devices",
        "containers",
        "units",
        "snapshot",
        "observation",
        "probes",
        "diagnosis",
        "control_plane",
        "host_network",
        "prometheus_up",
        "grafana_up",
        "loki_up",
        "machine_identifier",
        "independent_probes_present",
    )
    evidence_present = any(
        out.get(key) not in (None, [], {}, False) for key in evidence_keys
    )
    if out.get("live_adapter") is False and out.get("adapter_status") == "observe_stub":
        evidence_present = False
    honesty = classify_honesty(
        status=status,
        reason=out.get("reason"),
        freshness=out.get("freshness"),
        observed_at=observed_at,
        now=now,
        evidence_present=evidence_present if evidence_present else None,
    )
    # Explicit status unavailable always wins even if residual keys exist.
    if status in _UNAVAILABLE_STATUSES and status != "warning":
        honesty = "unavailable"
    out["honesty_class"] = honesty
    out["authority"] = "none"
    out.setdefault("automatic_write", False)
    out.setdefault("physical_writes", False)
    return out
