"""UX-19 — Grafana integration health panel (availability ≠ healthy infra)."""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Callable

from .grafana_alert_reconciliation import load_sync_health
from .grafana_incident_hooks import incidents_inbox_path


def _inbox_stats(inbox: Path, *, now: float) -> dict[str, Any]:
    """AUD-RC-10/17 backlog visibility for the durable inbox."""
    if not inbox.exists():
        return {
            "path": str(inbox),
            "exists": False,
            "pending_batches": 0,
            "bad_batches": 0,
            "rejected_batches": 0,
            "oldest_pending_age_seconds": None,
            "newest_pending_mtime": None,
        }
    pending = list(inbox.glob("*.json"))
    bad = [p for p in inbox.glob("*.bad") if not p.name.startswith("rejected-")]
    rejected = list(inbox.glob("rejected-*.bad"))
    oldest = None
    newest = None
    for p in pending:
        try:
            m = p.stat().st_mtime
            oldest = m if oldest is None else min(oldest, m)
            newest = m if newest is None else max(newest, m)
        except OSError:
            continue
    oldest_age = (now - float(oldest)) if oldest is not None else None
    return {
        "path": str(inbox),
        "exists": True,
        "pending_batches": len(pending),
        "bad_batches": len(bad),
        "rejected_batches": len(rejected),
        "oldest_pending_age_seconds": oldest_age,
        "newest_pending_mtime": newest,
    }


def validate_grafana_probe_result(probe_result: Any) -> dict[str, Any]:
    """AUD-RC-15: returning without exception ≠ available/auth OK.

    Accepted contracts (any one):
    - ``{"ok": True/False, ...}``
    - ``{"status": <int http>, ...}`` with 2xx ⇒ ok, 401/403 ⇒ auth_failed
    - ``{"authenticated": True/False, "reachable": True/False}``
    """
    if not isinstance(probe_result, dict):
        return {
            "probe_ok": False,
            "auth_ok": None,
            "contract": "invalid",
            "reason": "probe_result_not_object",
        }
    if "ok" in probe_result and type(probe_result.get("ok")) is bool:
        ok = probe_result["ok"] is True
        auth = probe_result.get("authenticated")
        if type(auth) is not bool:
            auth = ok
        return {
            "probe_ok": ok,
            "auth_ok": auth if ok else (False if auth is False else None),
            "contract": "ok_bool",
            "reason": None if ok else "probe_ok_false",
        }
    status = probe_result.get("status")
    if type(status) is int:
        if status in (401, 403):
            return {
                "probe_ok": False,
                "auth_ok": False,
                "contract": "http_status",
                "reason": f"http_{status}",
            }
        if 200 <= status < 300:
            return {
                "probe_ok": True,
                "auth_ok": True,
                "contract": "http_status",
                "reason": None,
            }
        return {
            "probe_ok": False,
            "auth_ok": None,
            "contract": "http_status",
            "reason": f"http_{status}",
        }
    if "reachable" in probe_result or "authenticated" in probe_result:
        reachable = probe_result.get("reachable")
        authenticated = probe_result.get("authenticated")
        if reachable is False:
            return {
                "probe_ok": False,
                "auth_ok": False if authenticated is False else None,
                "contract": "reachable_flags",
                "reason": "unreachable",
            }
        if authenticated is False:
            return {
                "probe_ok": False,
                "auth_ok": False,
                "contract": "reachable_flags",
                "reason": "auth_failed",
            }
        if reachable is True and authenticated is True:
            return {
                "probe_ok": True,
                "auth_ok": True,
                "contract": "reachable_flags",
                "reason": None,
            }
        return {
            "probe_ok": False,
            "auth_ok": None,
            "contract": "reachable_flags",
            "reason": "incomplete_flags",
        }
    return {
        "probe_ok": False,
        "auth_ok": None,
        "contract": "unrecognized",
        "reason": "probe_contract_unrecognized",
    }


def grafana_integration_health(
    *,
    database: str | Path | None = None,
    inbox: str | Path | None = None,
    probe: Callable[[], dict[str, Any]] | None = None,
    last_webhook_at: float | None = None,
    last_worker_heartbeat_at: float | None = None,
    last_successful_processing_at: float | None = None,
    processing_latency_seconds: float | None = None,
    retry_exhausted: bool = False,
    now: float | None = None,
    stale_after_seconds: float = 900,
) -> dict[str, Any]:
    """Authoritative health for Grafana alert ingestion — never equates unreachable with healthy infra."""
    now = time.time() if now is None else float(now)
    inbox_path = incidents_inbox_path(inbox)
    inbox_stats = _inbox_stats(inbox_path, now=now)

    sync = (
        load_sync_health(database)
        if database is not None
        else {"status": "unknown", "observed": None, "detail": {}, "authority": "none"}
    )

    probe_result: dict[str, Any] | None = None
    probe_ok = None
    auth_ok = None
    probe_contract: dict[str, Any] | None = None
    if probe is not None:
        try:
            probe_result = probe()
            probe_contract = validate_grafana_probe_result(probe_result)
            probe_ok = probe_contract["probe_ok"]
            auth_ok = probe_contract["auth_ok"]
        except Exception as exc:
            msg = str(exc).lower()
            probe_ok = False
            auth_ok = False if ("401" in msg or "403" in msg or "auth" in msg) else None
            probe_result = {"error": type(exc).__name__, "message": str(exc)[:300]}
            probe_contract = {
                "probe_ok": False,
                "auth_ok": auth_ok,
                "contract": "exception",
                "reason": type(exc).__name__,
            }

    sync_status = str(sync.get("status") or "unknown")
    sync_observed = sync.get("observed")
    sync_age = (now - float(sync_observed)) if type(sync_observed) in (int, float) else None

    webhook_age = (now - float(last_webhook_at)) if type(last_webhook_at) in (int, float) else None
    heartbeat_age = (
        (now - float(last_worker_heartbeat_at))
        if type(last_worker_heartbeat_at) in (int, float)
        else None
    )
    last_success = last_successful_processing_at
    if last_success is None and sync_status == "synced" and type(sync_observed) in (int, float):
        last_success = float(sync_observed)
    last_success_age = (now - float(last_success)) if type(last_success) in (int, float) else None

    discrepancies = 0
    detail = sync.get("detail") if isinstance(sync.get("detail"), dict) else {}
    for key in ("missing", "stale"):
        if type(detail.get(key)) is int:
            discrepancies += int(detail[key])

    stale = False
    if sync_age is not None and sync_age > stale_after_seconds:
        stale = True

    stalled_worker = False
    if heartbeat_age is not None and heartbeat_age > stale_after_seconds:
        stalled_worker = True
    if (
        inbox_stats["pending_batches"] > 0
        and inbox_stats.get("oldest_pending_age_seconds") is not None
        and inbox_stats["oldest_pending_age_seconds"] > stale_after_seconds
    ):
        stalled_worker = True
    if retry_exhausted:
        stalled_worker = True

    # AUD-RC-16: auth_failed stays distinct — classify before generic unavailable.
    if auth_ok is False:
        overall = "auth_failed"
        infra_implication = "unknown_not_healthy"
    elif probe_ok is False or sync_status in ("unavailable", "parse_error"):
        overall = "integration_unavailable"
        infra_implication = "unknown_not_healthy"
    elif stale or sync_status == "never_synced":
        overall = "stale"
        infra_implication = "unknown_not_healthy"
    elif stalled_worker or discrepancies > 0 or inbox_stats["bad_batches"] > 0 or inbox_stats["rejected_batches"] > 0:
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

    # AUD-RC-11: Grafana connectivity + zero alerts never authorizes all-clear alone.
    infra_health_class = {
        "auth_failed": "Unknown",
        "integration_unavailable": "Unknown",
        "stale": "Stale",
        "degraded": "Partial",
        "ok": "Partial",  # visibility OK ≠ Healthy infrastructure
        "unknown": "Unknown",
    }.get(overall, "Unknown")

    backlog = {
        "oldest_pending_age_seconds": inbox_stats.get("oldest_pending_age_seconds"),
        "pending_event_batches": inbox_stats["pending_batches"],
        "failed_batches": inbox_stats["bad_batches"],
        "rejected_batches": inbox_stats["rejected_batches"],
        "last_successful_processing_at": last_success,
        "last_successful_processing_age_seconds": last_success_age,
        "processing_latency_seconds": processing_latency_seconds,
        "worker_heartbeat_at": last_worker_heartbeat_at,
        "worker_heartbeat_age_seconds": heartbeat_age,
        "retry_exhausted": bool(retry_exhausted),
        "stalled_worker": stalled_worker,
    }

    return {
        "ok": overall == "ok",
        "status": overall,
        "infra_implication": infra_implication,
        "infra_health_class": infra_health_class,
        "grafana_zero_alerts_means_healthy": False,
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
        "backlog": backlog,
        "discrepancies": discrepancies,
        "sync_detail": detail,
        "probe": probe_result,
        "probe_contract": probe_contract,
        "stale": stale,
        "stalled_worker": stalled_worker,
        "authority": "none",
        "invented_data": False,
        "note_sk": (
            "Nedostupný Grafana ≠ zdravá infraštruktúra."
            if overall in ("integration_unavailable", "auth_failed", "stale", "unknown")
            else "Viditeľnosť alertov OK — nie je to dôkaz zdravia zariadení."
        ),
    }
