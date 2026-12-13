"""UX-19 — Grafana integration health panel (availability ≠ healthy infra)."""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Callable

from .grafana_alert_reconciliation import load_sync_health
from .grafana_incident_hooks import incidents_inbox_path


def _inbox_stats(inbox: Path) -> dict[str, Any]:
    if not inbox.exists():
        return {"path": str(inbox), "exists": False, "pending_batches": 0, "bad_batches": 0}
    pending = list(inbox.glob("*.json"))
    bad = list(inbox.glob("*.bad"))
    newest = None
    for p in pending:
        try:
            m = p.stat().st_mtime
            newest = m if newest is None else max(newest, m)
        except OSError:
            continue
    return {
        "path": str(inbox),
        "exists": True,
        "pending_batches": len(pending),
        "bad_batches": len(bad),
        "newest_pending_mtime": newest,
    }


def grafana_integration_health(
    *,
    database: str | Path | None = None,
    inbox: str | Path | None = None,
    probe: Callable[[], dict[str, Any]] | None = None,
    last_webhook_at: float | None = None,
    now: float | None = None,
    stale_after_seconds: float = 900,
) -> dict[str, Any]:
    """Authoritative health for Grafana alert ingestion — never equates unreachable with healthy infra."""
    now = time.time() if now is None else float(now)
    inbox_path = incidents_inbox_path(inbox)
    inbox_stats = _inbox_stats(inbox_path)

    sync = (
        load_sync_health(database)
        if database is not None
        else {"status": "unknown", "observed": None, "detail": {}, "authority": "none"}
    )

    probe_result: dict[str, Any] | None = None
    probe_ok = None
    auth_ok = None
    if probe is not None:
        try:
            probe_result = probe()
            probe_ok = True
            auth_ok = True
        except Exception as exc:
            msg = str(exc).lower()
            probe_ok = False
            auth_ok = False if ("401" in msg or "403" in msg or "auth" in msg) else None
            probe_result = {"error": type(exc).__name__, "message": str(exc)[:300]}

    sync_status = str(sync.get("status") or "unknown")
    sync_observed = sync.get("observed")
    sync_age = (now - float(sync_observed)) if type(sync_observed) in (int, float) else None

    webhook_age = (now - float(last_webhook_at)) if type(last_webhook_at) in (int, float) else None

    discrepancies = 0
    detail = sync.get("detail") if isinstance(sync.get("detail"), dict) else {}
    for key in ("missing", "stale"):
        if type(detail.get(key)) is int:
            discrepancies += int(detail[key])

    stale = False
    if sync_age is not None and sync_age > stale_after_seconds:
        stale = True
    if webhook_age is not None and webhook_age > stale_after_seconds and inbox_stats["pending_batches"] == 0:
        # Stale webhooks alone are soft signal; sync age is stronger.
        pass

    # Overall status — unreachable Grafana is NOT healthy infrastructure.
    if probe_ok is False or sync_status in ("unavailable", "parse_error"):
        overall = "integration_unavailable"
        infra_implication = "unknown_not_healthy"
    elif auth_ok is False:
        overall = "auth_failed"
        infra_implication = "unknown_not_healthy"
    elif stale or sync_status == "never_synced":
        overall = "stale"
        infra_implication = "unknown_not_healthy"
    elif discrepancies > 0 or inbox_stats["bad_batches"] > 0:
        overall = "degraded"
        infra_implication = "degraded_visibility"
    elif sync_status == "synced" and (probe_ok is True or probe is None):
        overall = "ok"
        infra_implication = "visibility_ok_not_infra_proof"
    else:
        overall = "unknown"
        infra_implication = "unknown_not_healthy"

    configured = bool(
        os.environ.get("INFRAOPS_GRAFANA_URL")
        or os.environ.get("GRAFANA_URL")
        or Path(os.environ.get("INFRAOPS_GRAFANA_TOKEN_FILE") or "/data/grafana-secrets/token").exists()
    )

    return {
        "ok": overall == "ok",
        "status": overall,
        "infra_implication": infra_implication,
        "grafana_reachable": probe_ok,
        "auth_ok": auth_ok,
        "configured": configured,
        "last_sync": sync_observed,
        "last_sync_age_seconds": sync_age,
        "last_sync_status": sync_status,
        "last_webhook_at": last_webhook_at,
        "last_webhook_age_seconds": webhook_age,
        "inbox": inbox_stats,
        "pending_batches": inbox_stats["pending_batches"],
        "bad_batches": inbox_stats["bad_batches"],
        "discrepancies": discrepancies,
        "sync_detail": detail,
        "probe": probe_result,
        "stale": stale,
        "authority": "none",
        "invented_data": False,
        "note_sk": (
            "Nedostupný Grafana ≠ zdravá infraštruktúra."
            if overall in ("integration_unavailable", "auth_failed", "stale", "unknown")
            else "Viditeľnosť alertov OK — nie je to dôkaz zdravia zariadení."
        ),
    }
