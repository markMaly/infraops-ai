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

INJECTED_PROVENANCE: frozenset[str] = frozenset(
    {
        "injected",
        "fixture",
        "caller",
        "synthetic_test_inject",
        "observation_inject",
    }
)

# Observed is allowed only on the private collector stamp path after a real
# collector ran. Public annotate_honesty never stamps observed (F-HONESTY-5f).
TRUSTED_LIVE_PROVENANCE: frozenset[str] = frozenset(
    {
        "bound",
        "database",
        "runner",
    }
)

# Unforgeable by casual public callers; only dispatch/collectors should import it.
_COLLECTOR_SEAL = object()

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

_EVIDENCE_KEYS = (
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
    "probe",
)


def _is_observe_stub(payload: Mapping[str, Any]) -> bool:
    if payload.get("adapter_status") == "observe_stub":
        return True
    # F-HONESTY-1b: live_adapter=False alone must not stamp observed.
    if payload.get("live_adapter") is False:
        return True
    return False


def _provenance_value(payload: Mapping[str, Any]) -> str | None:
    for key in ("provenance", "_provenance", "evidence_provenance"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _injected_provenance(
    payload: Mapping[str, Any], *, collector_established: str | None = None
) -> bool:
    """True unless collector-established provenance matches the payload.

    F-HONESTY-5d: payload provenance labels alone never authorize observed.
    F-HONESTY-5e: a public collector_established kwarg cannot override injected
    or mismatched payload provenance.
    """
    if payload.get("injected") is True:
        return True
    payload_prov = _provenance_value(payload)
    if payload_prov in INJECTED_PROVENANCE:
        return True
    established = collector_established if isinstance(collector_established, str) else None
    if (
        established in TRUSTED_LIVE_PROVENANCE
        and payload_prov == established
        and payload_prov in TRUSTED_LIVE_PROVENANCE
    ):
        return False
    return True


def classify_honesty(
    *,
    status: Any = None,
    reason: Any = None,
    freshness: Any = None,
    observed_at: Any = None,
    now: float | None = None,
    evidence_present: bool | None = None,
    max_age_seconds: float = 1200.0,
    observe_stub: bool = False,
    injected: bool = False,
) -> HonestyClass:
    """Classify collector output without fabricating observed success."""
    status_s = status if isinstance(status, str) else ""
    reason_s = reason if isinstance(reason, str) else ""
    freshness_s = freshness if isinstance(freshness, str) else ""

    if (
        observe_stub
        or status_s in _UNAVAILABLE_STATUSES
        or reason_s
        in (
            "live_collector_not_configured",
            "configuration_absent",
            "collector_transport_required",
            "routeros_transport_required",
            "wan_database_or_enrollment_missing",
            "missing_independent_probes",
            "invalid_host_probes",
            "host_probes_without_independent_control_plane",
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
        # Injected / fixture payloads may look healthy but are not live observed.
        if injected:
            return "inferred"
        return "observed"

    if status_s in _INFERRED_STATUSES:
        return "inferred"

    if evidence_present is True:
        return "inferred"

    return "unavailable"


def _stamp_honesty(
    payload: Mapping[str, Any] | None,
    *,
    now: float | None = None,
    collector_established: str | None = None,
    collector_seal: object | None = None,
) -> dict:
    out = dict(payload or {})
    status = out.get("status")
    observed_at = out.get("observed")
    if type(observed_at) not in (int, float):
        observed_at = out.get("sample_time")

    observe_stub = _is_observe_stub(out)
    evidence_present = any(out.get(key) not in (None, [], {}, False) for key in _EVIDENCE_KEYS)
    if observe_stub:
        evidence_present = False

    # Preserve explicit False so classify_honesty can refuse observed.
    evidence_arg: bool | None
    if evidence_present:
        evidence_arg = True
    elif observe_stub or out.get("live_adapter") is False:
        evidence_arg = False
    else:
        evidence_arg = None

    sealed = collector_seal is _COLLECTOR_SEAL
    honesty = classify_honesty(
        status=status,
        reason=out.get("reason"),
        freshness=out.get("freshness"),
        observed_at=observed_at,
        now=now,
        evidence_present=evidence_arg,
        observe_stub=observe_stub,
        injected=_injected_provenance(
            out,
            collector_established=collector_established if sealed else None,
        ),
    )
    # Explicit unavailable statuses always win even if residual keys exist.
    if status in _UNAVAILABLE_STATUSES:
        honesty = "unavailable"
    if observe_stub:
        honesty = "unavailable"
    # F-HONESTY-5f: public helper cannot stamp observed, even with matching labels.
    if honesty == "observed" and not sealed:
        honesty = "inferred"

    out["honesty_class"] = honesty
    out["authority"] = "none"
    # F-HONESTY-2: never leave pre-set write flags True on RO annotation.
    out["automatic_write"] = False
    out["physical_writes"] = False
    out["production_go"] = False
    return out


def annotate_honesty(
    payload: Mapping[str, Any] | None,
    *,
    now: float | None = None,
    collector_established: str | None = None,
) -> dict:
    """Public honesty stamp. Never authorizes observed without a real collector.

    Matching payload provenance plus collector_established is not sufficient
    (F-HONESTY-5f). Dispatch uses ``stamp_collector_honesty`` after a collector ran.
    """
    del collector_established  # public kwarg cannot authorize observed
    return _stamp_honesty(payload, now=now, collector_established=None, collector_seal=None)


def stamp_collector_honesty(
    payload: Mapping[str, Any] | None,
    *,
    now: float | None = None,
    collector_established: str | None = None,
) -> dict:
    """Dispatch-only stamp after a collector established live provenance."""
    return _stamp_honesty(
        payload,
        now=now,
        collector_established=collector_established,
        collector_seal=_COLLECTOR_SEAL,
    )
