"""UX-19 Incident Center façade — enrich existing incidents; no parallel executor.

Flatten-safe: prefer globals() (staged embed), else importlib (package tests).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable


def _call(module: str, name: str, *args, **kwargs):
    fn = globals().get(name)
    if not callable(fn):
        try:
            import importlib

            fn = getattr(importlib.import_module(module), name)
        except Exception:
            return None
    try:
        return fn(*args, **kwargs)
    except Exception:
        return None


# Grafana statuses where zero local firing rows must NOT read as "healthy / all clear".
_GRAFANA_VISIBILITY_DEGRADED = frozenset(
    {
        "integration_unavailable",
        "unavailable",
        "auth_failed",
        "stale",
        "unknown",
        "degraded",
        "parse_error",
        "never_synced",
    }
)


def _alert_visibility(health: dict[str, Any] | None) -> dict[str, Any]:
    """Classify whether alert counts may be treated as complete."""
    if not isinstance(health, dict):
        return {
            "status": "unavailable",
            "counts_trusted": False,
            "zero_alerts_means_healthy": False,
            "note_sk": "Nedostupný Grafana ≠ zdravá infraštruktúra.",
        }
    status = str(health.get("status") or "unknown").strip() or "unknown"
    trusted = status == "ok"
    return {
        "status": status,
        "counts_trusted": trusted,
        "zero_alerts_means_healthy": False,
        "infra_implication": health.get("infra_implication") or "unknown_not_healthy",
        "note_sk": health.get("note_sk")
        or (
            "Nedostupný Grafana ≠ zdravá infraštruktúra."
            if status in _GRAFANA_VISIBILITY_DEGRADED or not trusted
            else "Viditeľnosť alertov OK — nie je to dôkaz zdravia zariadení."
        ),
    }


def incident_center_snapshot(
    rows: list[dict[str, Any]] | None,
    *,
    database: str | Path | None = None,
    inbox: str | Path | None = None,
    probe: Callable[[], dict[str, Any]] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Unified Incident Center payload for UI + homepage."""
    summary = _call(
        "resolver.grafana_incident_visibility",
        "summarize_incident_center",
        rows,
        now=now,
    )
    if not isinstance(summary, dict):
        summary = {
            "ok": False,
            "active": None,
            "in_resolution": None,
            "resolved_today": None,
            "items": [],
            "authority": "none",
            "invented_data": False,
        }
    analytics = _call(
        "resolver.grafana_incident_analytics",
        "compute_incident_analytics",
        summary.get("items") if summary.get("ok") else rows,
        now=now,
    )
    if not isinstance(analytics, dict):
        analytics = {
            "status": "insufficient_evidence",
            "mttr_seconds": None,
            "mttd_seconds": None,
            "invented_data": False,
            "authority": "none",
        }
    health = _call(
        "resolver.grafana_incident_health",
        "grafana_integration_health",
        database=database,
        inbox=inbox,
        probe=probe,
        now=now,
    )
    if not isinstance(health, dict):
        health = {
            "status": "unavailable",
            "authority": "none",
            "invented_data": False,
            "infra_implication": "unknown_not_healthy",
        }
    # FIX-05: only status "ok" means alert visibility is trustworthy enough to
    # present zero active as an all-clear. Everything else must not look healthy.
    visibility = _alert_visibility(health)
    items = summary.get("items") or []
    active_items = []
    resolved_items = []
    for i in items:
        if not isinstance(i, dict):
            continue
        state = str(i.get("state") or "").lower()
        # AUD-RC-06/07: pending_unknown is not firing — only explicit firing (or
        # in-flight remediation that is not yet repaired) counts as active.
        alert = i.get("alert_state")
        rem = i.get("remediation_state")
        if alert == "pending_unknown":
            if rem in ("in_resolution", "admission_blocked", "failed_remediation", "no_remediation_adapter"):
                active_items.append(i)
            continue
        if alert == "firing" or (
            rem not in ("repaired",)
            and alert != "resolved"
            and state not in ("resolved", "closed", "test")
        ):
            active_items.append(i)
        if i.get("remediation_state") == "repaired" or i.get("alert_state") == "resolved":
            resolved_items.append(i)
    # Shared evidence packs for JI-* / briefing / RCA (same AutoResolver rows).
    evidence = _call(
        "resolver.incident_evidence_pack",
        "build_incident_evidence_packs",
        summary.get("items") if summary.get("ok") else rows,
        now=now,
    )
    if not isinstance(evidence, dict):
        evidence = {
            "ok": False,
            "packs": [],
            "authority": "none",
            "invented_data": False,
            "parallel_db": False,
            "contract": "ux19_ji_shared_v1",
        }

    active_count = summary.get("active")
    in_resolution = summary.get("in_resolution")
    resolved_today = summary.get("resolved_today")
    # When Grafana visibility is degraded, never advertise authoritative zeros.
    if not visibility["counts_trusted"]:
        if active_count == 0:
            active_count = None
        if in_resolution == 0:
            in_resolution = None
        if resolved_today == 0:
            resolved_today = None

    return {
        "ok": bool(summary.get("ok")),
        "summary": {
            "active": active_count,
            "in_resolution": in_resolution,
            "resolved_today": resolved_today,
            "labels_sk": summary.get("labels_sk"),
            "counts_trusted": visibility["counts_trusted"],
            "alert_visibility": visibility["status"],
        },
        "active_incidents": active_items,
        "recently_resolved": resolved_items[:20],
        "analytics": analytics,
        "grafana_health": health,
        "alert_visibility": visibility,
        "zero_alerts_assumed": False,
        "grafana_unavailable_means_healthy": False,
        "evidence_packs": evidence,
        "authority": "none",
        "invented_data": False,
        "parallel_db": False,
        "parallel_executor": False,
        "ji_contract": "ux19_ji_shared_v1",
    }


def run_grafana_reconciliation(
    *,
    database: str | Path,
    inbox: str | Path | None = None,
    fetch_runtime: Callable[[], dict[str, Any]] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Reconcile via hooks → inbox → existing ingest. Safe no-op on API outage."""
    fetch = fetch_runtime
    if fetch is None:
        fetch = globals().get("default_grafana_runtime_fetcher")
        if not callable(fetch):
            try:
                import importlib

                fetch = importlib.import_module(
                    "resolver.grafana_alert_reconciliation"
                ).default_grafana_runtime_fetcher
            except Exception:
                def fetch():
                    raise RuntimeError("grafana_fetcher_unavailable")
    result = _call(
        "resolver.grafana_alert_reconciliation",
        "reconcile_grafana_alerts",
        database=database,
        fetch_runtime=fetch,
        inbox=inbox,
        now=now,
        write_batches=True,
    )
    if isinstance(result, dict):
        return result
    return {
        "ok": False,
        "status": "unavailable",
        "authority": "none",
        "invented_data": False,
        "zero_alerts_assumed": False,
        "preserved_local_cases": True,
    }


def homepage_incident_brief(
    rows: list[dict[str, Any]] | None,
    *,
    database: str | Path | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Homepage health banner + briefing ties (locked concept) — evidence only."""
    center = incident_center_snapshot(rows, database=database, now=now)
    summary = center.get("summary") or {}
    active = summary.get("active")
    health = center.get("grafana_health") or {}
    verified = [
        i
        for i in (center.get("recently_resolved") or [])
        if isinstance(i, dict) and i.get("independently_verified") is True
    ]
    critical_active = [
        i
        for i in (center.get("active_incidents") or [])
        if isinstance(i, dict) and i.get("severity") == "critical"
    ]

    visibility = center.get("alert_visibility") or _alert_visibility(health)
    counts_trusted = visibility.get("counts_trusted") is True

    if active is None and not counts_trusted:
        banner = {
            "tone": "warn",
            "headline_sk": "Grafana viditeľnosť degradovaná",
            "detail_sk": visibility.get("note_sk")
            or "Nula lokálnych alertov pri nedostupnom Grafana nie je zdravá infra.",
        }
    elif active is None:
        banner = {
            "tone": "unknown",
            "headline_sk": "Stav incidentov nedostupný",
            "detail_sk": "Incident feed nie je overený — neprehlasujem zdravú infra.",
        }
    elif not counts_trusted:
        # FIX-05: never "Všetko pod kontrolou" / healthy zeros when Grafana is down.
        banner = {
            "tone": "warn",
            "headline_sk": "Grafana viditeľnosť degradovaná",
            "detail_sk": visibility.get("note_sk")
            or health.get("note_sk")
            or "Nedostupný Grafana ≠ zdravá infraštruktúra. Nula ≠ all-clear.",
        }
    elif critical_active:
        banner = {
            "tone": "critical",
            "headline_sk": "Kritický incident aktívny",
            "detail_sk": f"{len(critical_active)} kritických · {active} aktívnych celkovo.",
        }
    elif active and active > 0:
        banner = {
            "tone": "warn",
            "headline_sk": "Aktívne incidenty vyžadujú pozornosť",
            "detail_sk": f"Aktívne: {active} · V riešení: {summary.get('in_resolution')}",
        }
    else:
        # AUD-RC-11: Grafana connectivity + zero alerts ≠ infrastructure all-clear.
        infra_class = health.get("infra_health_class") or "Partial"
        banner = {
            "tone": "partial",
            "headline_sk": "Žiadny otvorený Grafana alert v evidencii",
            "detail_sk": (
                "Viditeľnosť alertov OK — nie je to dôkaz zdravia služieb/telemetrie "
                f"(infra_class={infra_class})."
            ),
        }

    if not counts_trusted:
        briefing = {
            "headline_sk": "Briefing bez dôveryhodnej Grafana viditeľnosti.",
            "detail_sk": "Neinterpretujem prázdny feed ako zdravú noc — čakám na sync/dôkazy.",
            "evidence": "grafana_visibility_degraded",
        }
    elif verified:
        title = verified[0].get("title") or "Incident"
        briefing = {
            "headline_sk": "Počas sledovaného obdobia bola overená obnova.",
            "detail_sk": (
                f"{title}: automatická obnova nezávisle overená. "
                "Grafana resolve samotný nie je overením."
            ),
            "evidence": "independently_verified",
        }
    elif summary.get("resolved_today"):
        briefing = {
            "headline_sk": f"Dnes vyriešené: {summary.get('resolved_today')}",
            "detail_sk": "Uzavretia podľa evidencie — bez vymysleného MTTD/MTTR.",
            "evidence": "resolved_today_count",
        }
    elif active:
        titles = [
            i.get("title")
            for i in (center.get("active_incidents") or [])[:3]
            if isinstance(i, dict) and i.get("title")
        ]
        briefing = {
            "headline_sk": "Aktívne incidenty v Incident Center.",
            "detail_sk": " · ".join(titles) if titles else "Pozri Incident Center pre dôkazy.",
            "evidence": "active_incidents",
        }
    else:
        briefing = {
            "headline_sk": "Žiadny otvorený incident v evidencii.",
            "detail_sk": "Briefing nevymýšľa nočné opravy bez dôkazov.",
            "evidence": "empty",
        }

    return {
        "banner": banner,
        "briefing": briefing,
        "summary": summary,
        "grafana_health": {
            "status": health.get("status"),
            "note_sk": health.get("note_sk") or visibility.get("note_sk"),
            "infra_implication": health.get("infra_implication")
            or visibility.get("infra_implication"),
        },
        "alert_visibility": visibility,
        "zero_alerts_assumed": False,
        "grafana_unavailable_means_healthy": False,
        "evidence_packs": center.get("evidence_packs"),
        "ji_contract": "ux19_ji_shared_v1",
        "authority": "none",
        "invented_data": False,
    }
