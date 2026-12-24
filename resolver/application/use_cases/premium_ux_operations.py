"""JARVIS 3.0 Phase 10 — Premium UX operational compose (Workstream I).

Aggregates Digital Twin, incidents, predictions, remediation simulation,
network health, backup status, and security posture for Command Center screens.

Honesty:
- Never invents healthy inventory or successful remediations.
- Unavailable / unknown when evidence or providers are missing.
- physical_writes always false.
- Sensitive payloads — presentation layer must require admin auth.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping, Sequence

from resolver.domain.contracts.premium_ux import (
    OPERATIONAL_SCREEN_IDS,
    OperationalScreen,
    PanelState,
    operational_screen_to_dict,
)

Provider = Callable[[], Mapping[str, Any] | None]

_SCREEN_SPECS: tuple[tuple[str, str, str], ...] = (
    ("digital_twin", "Digital Twin", "/digital-twin-brief"),
    ("incidents", "Incidents", "/incident-center"),
    ("predictions", "Capacity predictions", "/capacity-predictions"),
    ("remediation_simulation", "Remediation simulation", "/infrastructure-simulation"),
    ("network_health", "Network health", "/wan-health"),
    ("backup_status", "Backup / recovery status", "/recovery-readiness"),
    ("security_posture", "Security posture", "/hybrid-ai"),
)


def _as_mapping(value: Any) -> dict[str, Any] | None:
    if isinstance(value, Mapping):
        return dict(value)
    return None


def _classify_payload(payload: Mapping[str, Any] | None) -> tuple[PanelState, str, str | None]:
    """Map a feature payload to honesty state + summary + optional error_id."""
    if payload is None:
        return "unavailable", "Feature service did not respond.", "feature_service_unavailable"
    if payload.get("ok") is False:
        err = str(payload.get("error") or payload.get("error_id") or "feature_unavailable")
        return "unavailable", f"Feature reported failure: {err}", err
    # Explicit disabled / missing evidence — not healthy-empty invention.
    if payload.get("enabled") is False:
        return "unknown", "Feature disabled — no forecasts or inventory invented.", "feature_disabled"
    evidence = str(payload.get("evidence_availability") or "").lower()
    if evidence in ("missing", "unavailable"):
        return "unknown", "Evidence unavailable — not presented as healthy.", "evidence_unavailable"
    status = str(payload.get("status") or "").lower()
    if status in ("unavailable", "missing", "disabled"):
        return "unavailable", f"Status {status} — not healthy-empty.", f"status_{status}"
    # Twin / incident honesty markers.
    if payload.get("invented_data") is True:
        return "unavailable", "Invented data refused.", "invented_data_refused"
    claims = payload.get("claims")
    if isinstance(claims, list) and claims:
        observed_confirmed = any(
            isinstance(c, dict)
            and str(c.get("kind") or "") == "confirmed"
            and str(c.get("source") or "") in ("digital_twin", "observed", "wan_health")
            for c in claims
        )
        kinds = {str(c.get("kind") or "") for c in claims if isinstance(c, dict)}
        if observed_confirmed:
            return "live", "Observed claims present from runtime service.", None
        if "confirmed" in kinds:
            return "unknown", "Confirmed claim without observed twin/WAN evidence.", "confirmed_unobserved"
        if kinds & {"hypothesis", "unknown"}:
            return "unknown", "Only hypothesis/unknown claims — not confirmed live.", None
    items = payload.get("active_incidents") or payload.get("forecasts") or payload.get("items")
    if isinstance(items, list):
        if items:
            unavailable = {"unknown", "unavailable", "stale", "stale_observation", "missing"}
            for row in items:
                if not isinstance(row, Mapping) or not row:
                    return "unknown", "Evidence row is invalid.", "invalid_evidence_row"
                assessment = row.get("assessment")
                fields = [row.get(k) for k in ("status", "freshness", "forecast_status")]
                if isinstance(assessment, Mapping):
                    fields.append(assessment.get("status"))
                if row.get("invented_data") or any(str(v).lower() in unavailable for v in fields):
                    return "unknown", "Evidence includes stale or unconfirmed rows.", "unconfirmed_rows"
            return "live", f"{len(items)} evidence row(s) from runtime service.", None
        return "unknown", "Service reachable; no enrolled evidence rows.", "no_enrolled_evidence"
    # Hybrid / security: live only on observed health, never on ok/truthy alone.
    health = payload.get("health") if isinstance(payload.get("health"), dict) else None
    if health is not None:
        status = str(health.get("status") or payload.get("status") or "").lower()
        if status in ("ok", "healthy", "available"):
            return "live", "Observed security/hybrid health.", None
        return "unknown", "Hybrid snapshot present; health not observed as ok.", "health_unobserved"
    if payload.get("selection") and not health:
        return "unknown", "Hybrid mode advisory only — health unobserved.", "health_unobserved"
    if payload.get("ok") is True or payload.get("api_success") is True:
        return "unknown", "Service responded without classified live evidence.", "payload_unclassified"
    # Generic non-empty advisory dict.
    if payload:
        return "unknown", "Payload present but not classified as live evidence.", "payload_unclassified"
    return "unavailable", "Empty payload — not healthy-empty.", "empty_payload"


def _safe_provider(provider: Provider | None, *, screen_id: str) -> tuple[dict[str, Any] | None, str | None]:
    if provider is None:
        return None, f"{screen_id}_provider_missing"
    try:
        raw = provider()
    except Exception as exc:  # noqa: BLE001 — typed surface
        return None, f"{screen_id}_provider_failed:{type(exc).__name__}"
    mapped = _as_mapping(raw)
    if mapped is None and raw is not None:
        # List-shaped endpoints (e.g. wan-health / recovery-readiness rows).
        if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
            rows = [dict(r) for r in raw if isinstance(r, Mapping)]
            return {
                "ok": True,
                "items": rows,
                "authority": "none",
                "invented_data": False,
                "physical_writes": False,
            }, None
        return None, f"{screen_id}_provider_invalid_payload"
    return mapped, None


def build_operational_screens(
    *,
    providers: Mapping[str, Provider] | None = None,
) -> list[OperationalScreen]:
    """Build operational screen records from injectable runtime providers."""
    prov = dict(providers or {})
    rows: list[OperationalScreen] = []
    for screen_id, title, source_path in _SCREEN_SPECS:
        payload, provider_error = _safe_provider(prov.get(screen_id), screen_id=screen_id)
        if provider_error and payload is None:
            rows.append(
                OperationalScreen(
                    screen_id=screen_id,  # type: ignore[arg-type]
                    title=title,
                    state="unavailable",
                    summary="Runtime provider unavailable — screen not fabricated.",
                    source_path=source_path,
                    error_id=provider_error,
                    detail={"provider_error": provider_error},
                )
            )
            continue
        state, summary, error_id = _classify_payload(payload)
        detail: dict[str, Any] = {
            "authority": "none",
            "physical_writes": False,
            "invented_data": False,
        }
        if payload:
            # Keep only non-sensitive summary fields for the compose surface.
            for key in (
                "ok",
                "enabled",
                "evidence_availability",
                "status",
                "stale_count",
                "counts_trusted",
                "full_twin_platform",
                "selection",
                "mode",
            ):
                if key in payload:
                    detail[key] = payload[key]
            items = payload.get("active_incidents") or payload.get("forecasts") or payload.get("items")
            if isinstance(items, list):
                detail["evidence_count"] = len(items)
            claims = payload.get("claims")
            if isinstance(claims, list):
                detail["claim_count"] = len(claims)
                detail["claim_kinds"] = sorted(
                    {str(c.get("kind") or "") for c in claims if isinstance(c, dict)}
                )
        rows.append(
            OperationalScreen(
                screen_id=screen_id,  # type: ignore[arg-type]
                title=title,
                state=state,
                summary=summary,
                source_path=source_path,
                error_id=error_id,
                detail=detail,
            )
        )
    # Stable order matching OPERATIONAL_SCREEN_IDS.
    order = {sid: idx for idx, sid in enumerate(OPERATIONAL_SCREEN_IDS)}
    rows.sort(key=lambda r: order.get(r.screen_id, 99))
    return rows


def _resolve_callable(name: str, module: str):
    """Prefer flattened generated-agent globals; fall back to package import."""
    fn = globals().get(name)
    if callable(fn):
        return fn
    try:
        import importlib

        return getattr(importlib.import_module(module), name)
    except Exception:
        return None


def default_runtime_providers(
    *,
    database: str | None = None,
    twin_observed: Mapping[str, Any] | None = None,
) -> dict[str, Provider]:
    """Best-effort providers that call existing use cases when importable.

    Missing modules / DB → provider returns None (unavailable). Never fabricates.
    """

    def _twin() -> Mapping[str, Any] | None:
        twin_brief = _resolve_callable(
            "twin_brief", "resolver.application.use_cases.digital_twin_brief"
        )
        if not callable(twin_brief):
            return None
        try:
            return twin_brief(
                database=database,
                observed=dict(twin_observed) if twin_observed else None,
                allow_caller_observed=False,
            )
        except Exception:
            return None

    def _incidents() -> Mapping[str, Any] | None:
        snap = _resolve_callable(
            "incident_center_snapshot",
            "resolver.application.use_cases.grafana_incident_center",
        )
        if not callable(snap):
            return None
        try:
            return snap(None, database=database)
        except Exception:
            return None

    def _predictions() -> Mapping[str, Any] | None:
        report = _resolve_callable(
            "capacity_predictions_report",
            "resolver.application.use_cases.capacity_predictions",
        )
        if not callable(report):
            return None
        try:
            return report(database)
        except Exception:
            return None

    def _simulation() -> Mapping[str, Any] | None:
        snap = _resolve_callable(
            "infrastructure_simulation_snapshot",
            "resolver.infrastructure_simulation",
        )
        if callable(snap) and database:
            try:
                payload = snap(database)
                if isinstance(payload, Mapping):
                    out = dict(payload)
                    out.setdefault("authority", "none")
                    out.setdefault("invented_data", False)
                    out.setdefault("physical_writes", False)
                    out.setdefault("automatic_write", False)
                    return out
            except Exception:
                return None
        return {
            "ok": True,
            "status": "unavailable",
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "automatic_write": False,
            "error_id": "simulation_lab_not_bound",
        }

    def _network() -> Mapping[str, Any] | None:
        snap = _resolve_callable("wan_snapshot", "resolver.wan_health")
        if not callable(snap) or not database:
            return {
                "ok": True,
                "items": [],
                "evidence_availability": "missing",
                "authority": "none",
                "invented_data": False,
            }
        try:
            rows = snap(database)
        except Exception:
            return None
        items = list(rows) if isinstance(rows, list) else []
        return {
            "ok": True,
            "items": items,
            "evidence_availability": "available" if items else "missing",
            "authority": "none",
            "invented_data": False,
        }

    def _backup() -> Mapping[str, Any] | None:
        snap = _resolve_callable("recovery_snapshot", "resolver.recovery_readiness")
        if not callable(snap) or not database:
            return {
                "ok": True,
                "items": [],
                "evidence_availability": "missing",
                "authority": "none",
                "invented_data": False,
                "restore_verified": False,
            }
        try:
            rows = snap(database)
        except Exception:
            return None
        items = list(rows) if isinstance(rows, list) else []
        return {
            "ok": True,
            "items": items,
            "evidence_availability": "available" if items else "missing",
            "authority": "none",
            "invented_data": False,
            "restore_verified": False,
        }

    def _security() -> Mapping[str, Any] | None:
        snap = _resolve_callable("hybrid_ai_engine_snapshot", "resolver.hybrid_ai_engine")
        if not callable(snap):
            return {
                "ok": True,
                "status": "unavailable",
                "authority": "none",
                "invented_data": False,
                "error_id": "hybrid_ai_snapshot_unavailable",
            }
        try:
            payload = snap()
            if isinstance(payload, Mapping):
                out = dict(payload)
                out.setdefault("authority", "none")
                out.setdefault("invented_data", False)
                # Do not invent ok=True — classifier requires observed health.
                return out
        except Exception:
            return None
        return None

    return {
        "digital_twin": _twin,
        "incidents": _incidents,
        "predictions": _predictions,
        "remediation_simulation": _simulation,
        "network_health": _network,
        "backup_status": _backup,
        "security_posture": _security,
    }


def premium_ux_operations_pack(
    *,
    providers: Mapping[str, Provider] | None = None,
    database: str | None = None,
    use_default_providers: bool = False,
) -> dict[str, Any]:
    """Compose operational screens pack for auth-gated presentation.

    Does not perform auth itself — callers must gate. Never sets production_go.
    """
    resolved = dict(providers or {})
    if use_default_providers:
        for key, fn in default_runtime_providers(database=database).items():
            resolved.setdefault(key, fn)
    screens = build_operational_screens(providers=resolved)
    return {
        "ok": True,
        "phase": 10,
        "pack": "premium_ux_operations",
        "authority": "none",
        "physical_writes": False,
        "production_go": False,
        "final_acceptance": False,
        "sensitive": True,
        "screens": [operational_screen_to_dict(s) for s in screens],
        "screen_ids": list(OPERATIONAL_SCREEN_IDS),
        "live_count": sum(1 for s in screens if s.state == "live"),
        "unavailable_count": sum(1 for s in screens if s.state == "unavailable"),
        "unknown_count": sum(1 for s in screens if s.state == "unknown"),
    }
