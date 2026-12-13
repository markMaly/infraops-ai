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
    items = summary.get("items") or []
    active_items = []
    resolved_items = []
    for i in items:
        if not isinstance(i, dict):
            continue
        state = str(i.get("state") or "").lower()
        if i.get("alert_state") == "firing" or (
            i.get("remediation_state") not in ("repaired",)
            and i.get("alert_state") != "resolved"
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

    return {
        "ok": bool(summary.get("ok")),
        "summary": {
            "active": summary.get("active"),
            "in_resolution": summary.get("in_resolution"),
            "resolved_today": summary.get("resolved_today"),
            "labels_sk": summary.get("labels_sk"),
        },
        "active_incidents": active_items,
        "recently_resolved": resolved_items[:20],
        "analytics": analytics,
        "grafana_health": health,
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

    if active is None:
        banner = {
            "tone": "unknown",
            "headline_sk": "Stav incidentov nedostupný",
            "detail_sk": "Incident feed nie je overený — neprehlasujem zdravú infra.",
        }
    elif health.get("status") in ("integration_unavailable", "auth_failed"):
        banner = {
            "tone": "warn",
            "headline_sk": "Grafana viditeľnosť degradovaná",
            "detail_sk": health.get("note_sk") or "Nedostupný Grafana ≠ zdravá infraštruktúra.",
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
        banner = {
            "tone": "healthy",
            "headline_sk": "Všetko pod kontrolou",
            "detail_sk": "Žiadny kritický incident v evidencii.",
        }

    if verified:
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
            "note_sk": health.get("note_sk"),
            "infra_implication": health.get("infra_implication"),
        },
        "evidence_packs": center.get("evidence_packs"),
        "ji_contract": "ux19_ji_shared_v1",
        "authority": "none",
        "invented_data": False,
    }
