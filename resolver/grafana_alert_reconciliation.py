"""UX-19 — read-only Grafana alert reconciliation into the AutoResolver inbox.

Uses ``grafana_incident_hooks.write_inbox_batch`` → existing ``resolver_ingest``.
Never opens a parallel incident DB. Never treats Grafana API outage as zero alerts.
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any, Callable

from .grafana_annotation_sanitize import sanitize_mapping, sanitize_text
from .grafana_incident_hooks import validate_normalized_event, write_inbox_batch

FetchRuntime = Callable[[], dict[str, Any]]
FetchSilences = Callable[[], list[dict[str, Any]] | None]

# BUG-FR-017: busy_timeout on every writer/reader — avoid lock storms under reconcile.
_BUSY_TIMEOUT_MS = 30_000


def _grafana_sync_connect(database: str | Path) -> sqlite3.Connection:
    db = sqlite3.connect(str(database), timeout=_BUSY_TIMEOUT_MS / 1000.0)
    try:
        db.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
    except sqlite3.Error:
        db.close()
        raise
    return db


def ensure_grafana_sync_schema(database: str | Path | sqlite3.Connection) -> dict[str, Any]:
    """Sync/health metadata in the same agent DB — not a second incident store."""
    own = False
    if isinstance(database, (str, Path)):
        db = _grafana_sync_connect(database)
        own = True
    else:
        db = database
    try:
        db.execute(
            "CREATE TABLE IF NOT EXISTS grafana_sync_health ("
            "id TEXT PRIMARY KEY, observed REAL NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS grafana_sync_fingerprints ("
            "fingerprint TEXT PRIMARY KEY, last_seen REAL NOT NULL, last_status TEXT NOT NULL, "
            "source TEXT NOT NULL, labels TEXT NOT NULL)"
        )
        db.commit()
        return {"ok": True, "authority": "none"}
    finally:
        if own:
            db.close()


def record_sync_health(
    database: str | Path,
    *,
    status: str,
    detail: dict[str, Any],
    now: float | None = None,
) -> None:
    now = time.time() if now is None else float(now)
    ensure_grafana_sync_schema(database)
    with closing(_grafana_sync_connect(database)) as db, db:
        db.execute(
            "INSERT OR REPLACE INTO grafana_sync_health VALUES (?,?,?,?)",
            ("primary", now, status, json.dumps(detail, separators=(",", ":"), default=str)),
        )


def load_sync_health(database: str | Path) -> dict[str, Any]:
    ensure_grafana_sync_schema(database)
    with closing(_grafana_sync_connect(database)) as db, db:
        row = db.execute(
            "SELECT observed,status,detail FROM grafana_sync_health WHERE id='primary'"
        ).fetchone()
    if not row:
        return {
            "status": "never_synced",
            "observed": None,
            "detail": {},
            "authority": "none",
            "invented_data": False,
        }
    try:
        detail = json.loads(row[2]) if row[2] else {}
    except json.JSONDecodeError:
        detail = {"raw": str(row[2])[:500]}
    return {
        "status": row[1],
        "observed": row[0],
        "detail": detail if isinstance(detail, dict) else {},
        "authority": "none",
        "invented_data": False,
    }


def extract_runtime_alert_instances(runtime: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Flatten Grafana Prometheus rules API payload into alert instances."""
    if not isinstance(runtime, dict):
        raise ValueError("runtime_unavailable")
    if runtime.get("status") not in (None, "success") and "data" not in runtime:
        # Allow already-flattened test payloads with "alerts" key.
        if isinstance(runtime.get("alerts"), list):
            return [a for a in runtime["alerts"] if isinstance(a, dict)]
        raise ValueError("runtime_status_not_success")
    data = runtime.get("data") if isinstance(runtime.get("data"), dict) else runtime
    groups = data.get("groups") if isinstance(data, dict) else None
    if not isinstance(groups, list):
        if isinstance(runtime.get("alerts"), list):
            return [a for a in runtime["alerts"] if isinstance(a, dict)]
        raise ValueError("runtime_groups_unavailable")
    out: list[dict[str, Any]] = []
    for group in groups:
        if not isinstance(group, dict):
            continue
        for rule in group.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            rule_name = str(rule.get("name") or "")
            alerts = rule.get("alerts")
            if not isinstance(alerts, list):
                continue
            for alert in alerts:
                if not isinstance(alert, dict):
                    continue
                labels = alert.get("labels") if isinstance(alert.get("labels"), dict) else {}
                annotations = alert.get("annotations") if isinstance(alert.get("annotations"), dict) else {}
                state = str(alert.get("state") or rule.get("state") or "").lower()
                # Grafana uses firing / pending / inactive.
                # AUD-RC-06/07: pending/unknown are NOT firing — never coerce into firing set.
                if state in ("firing", "alerting"):
                    status = "firing"
                elif state in ("resolved", "inactive", "normal"):
                    # inactive on an alert instance usually means not firing; skip for firing set
                    continue
                elif state in ("pending", "unknown", ""):
                    # Surface as pending_unknown attention elsewhere; do not enqueue as firing.
                    continue
                else:
                    # Unsupported/future states: never silently drop (RC-11). Keep in firing
                    # set with markers so reconcile + health panels can surface them.
                    # AUD-RC-06/07 still exclude pending/unknown above — no coerce of those.
                    status = "firing"
                    labels = dict(labels)
                    labels["infraops_runtime_state"] = state or "unknown"
                    labels["infraops_unsupported"] = "1"
                clean_labels = sanitize_mapping(labels, max_len=4096)
                if rule_name and "alertname" not in clean_labels:
                    clean_labels["alertname"] = sanitize_text(rule_name, max_len=200)
                am_fp = str(alert.get("fingerprint") or clean_labels.get("fingerprint") or "").strip()
                if am_fp:
                    fingerprint = am_fp
                else:
                    # AUD-RC-05: same source-aware SHA-256 canonicalization as webhook hooks.
                    labels_for_fp = dict(clean_labels)
                    if rule_name and "alertname" not in labels_for_fp:
                        labels_for_fp["alertname"] = sanitize_text(rule_name, max_len=200)
                    try:
                        from .grafana_incident_hooks import canonical_incident_fingerprint
                    except Exception:  # pragma: no cover - flatten
                        canonical_incident_fingerprint = None  # type: ignore[assignment]
                    fingerprint = ""
                    if canonical_incident_fingerprint is not None:
                        fingerprint = canonical_incident_fingerprint(labels_for_fp) or ""
                    if not fingerprint:
                        fingerprint = f"unsupported-{uuid.uuid4().hex[:12]}"
                        clean_labels["infraops_unsupported"] = "missing_fingerprint"
                if not fingerprint:
                    fingerprint = f"unsupported-{uuid.uuid4().hex[:12]}"
                    clean_labels["infraops_unsupported"] = "missing_fingerprint"
                out.append(
                    {
                        "status": status,
                        "fingerprint": fingerprint[:256],
                        "labels": clean_labels,
                        "annotations": sanitize_mapping(annotations),
                        "value": alert.get("value"),
                        "activeAt": alert.get("activeAt"),
                        "rule": rule_name,
                        "group": group.get("name"),
                        "raw_state": state or "unknown",
                    }
                )
    return out


def runtime_instances_to_inbox_events(
    instances: list[dict[str, Any]],
    *,
    received: float | None = None,
    source: str = "grafana_reconciliation",
) -> list[dict[str, Any]]:
    """Convert flattened runtime instances to AutoResolver inbox events."""
    now = time.time() if received is None else float(received)
    events: list[dict[str, Any]] = []
    for inst in instances:
        if not isinstance(inst, dict):
            continue
        status = inst.get("status")
        if status not in ("firing", "resolved"):
            continue
        labels = inst.get("labels") if isinstance(inst.get("labels"), dict) else {}
        fingerprint = str(inst.get("fingerprint") or "").strip()
        if not fingerprint:
            continue
        active_at = inst.get("activeAt")
        try:
            from .grafana_incident_hooks import _occurrence_identity
        except Exception:  # pragma: no cover
            _occurrence_identity = lambda raw: None  # type: ignore[assignment,misc]
        occurrence = _occurrence_identity({"activeAt": active_at, "startsAt": active_at})
        ident = str(occurrence or inst.get("id") or f"recon-{fingerprint[:40]}")[:256]
        event = {
            "id": ident,
            "fingerprint": fingerprint[:256],
            "status": status,
            "received": now,
            "labels": {str(k): str(v) for k, v in labels.items()},
            "annotations": inst.get("annotations") if isinstance(inst.get("annotations"), dict) else {},
            "source": source,
            "alert_identity": fingerprint[:256],
            "occurrence_identity": occurrence or ident,
            "event_identity": f"recon-evt-{fingerprint[:32]}-{ident[:32]}",
            "active_at": str(active_at)[:128] if active_at is not None else None,
            "received_at": now,
            "processing_started_at": now,
            "invented_data": False,
            "authority": "none",
            "reconciliation": True,
        }
        events.append(validate_normalized_event(event))
    return events


def local_firing_fingerprints(database: str | Path) -> set[str]:
    """Fingerprints currently marked grafana=firing in AutoResolver cases."""
    with closing(_grafana_sync_connect(database)) as db, db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_cases'"
        ).fetchone():
            return set()
        rows = db.execute(
            "SELECT fingerprint FROM resolver_cases WHERE grafana='firing'"
        ).fetchall()
    return {r[0] for r in rows if isinstance(r[0], str) and r[0]}


def reconcile_grafana_alerts(
    *,
    database: str | Path,
    fetch_runtime: FetchRuntime,
    inbox: str | Path | None = None,
    fetch_silences: FetchSilences | None = None,
    now: float | None = None,
    write_batches: bool = True,
) -> dict[str, Any]:
    """Pull Grafana runtime alerts and enqueue inbox diffs for AutoResolver.

    On API failure: records unhealthy sync and returns without clearing local cases.
    """
    now = time.time() if now is None else float(now)
    ensure_grafana_sync_schema(database)
    result: dict[str, Any] = {
        "ok": False,
        "authority": "none",
        "invented_data": False,
        "grafana_available": False,
        "wrote_batches": [],
        "missing_local": [],
        "stale_local": [],
        "unsupported": [],
        "silences": None,
        "parallel_db": False,
        "parallel_executor": False,
    }
    try:
        runtime = fetch_runtime()
    except Exception as exc:
        detail = {
            "error": type(exc).__name__,
            "message": str(exc)[:500],
            "zero_alerts_assumed": False,
            "note": "Grafana API unavailable must not be interpreted as zero alerts",
        }
        record_sync_health(database, status="unavailable", detail=detail, now=now)
        result["status"] = "unavailable"
        result["detail"] = detail
        result["preserved_local_cases"] = True
        return result

    try:
        instances = extract_runtime_alert_instances(runtime)
    except Exception as exc:
        detail = {
            "error": type(exc).__name__,
            "message": str(exc)[:500],
            "zero_alerts_assumed": False,
        }
        record_sync_health(database, status="parse_error", detail=detail, now=now)
        result["status"] = "parse_error"
        result["detail"] = detail
        result["preserved_local_cases"] = True
        return result

    result["grafana_available"] = True
    firing = [i for i in instances if i.get("status") == "firing"]
    remote_fps = {str(i["fingerprint"]) for i in firing if i.get("fingerprint")}
    local_fps = local_firing_fingerprints(database)

    missing = remote_fps - local_fps
    stale = local_fps - remote_fps
    result["missing_local"] = sorted(missing)
    result["stale_local"] = sorted(stale)

    unsupported = [
        i for i in firing if (i.get("labels") or {}).get("infraops_unsupported") or i.get("raw_state") not in ("firing", "alerting", "pending", "")
    ]
    # Keep unsupported in the firing set; list for health panel.
    result["unsupported"] = [
        {"fingerprint": i.get("fingerprint"), "raw_state": i.get("raw_state")} for i in unsupported[:100]
    ]

    silences_payload = None
    if fetch_silences is not None:
        try:
            silences_payload = fetch_silences()
            result["silences"] = {
                "available": True,
                "count": len(silences_payload) if isinstance(silences_payload, list) else 0,
            }
        except Exception as exc:
            result["silences"] = {
                "available": False,
                "error": type(exc).__name__,
                "message": str(exc)[:300],
            }

    # Persist last-seen fingerprint map (evidence, not authority).
    with closing(_grafana_sync_connect(database)) as db, db:
        for inst in firing:
            fp = str(inst.get("fingerprint") or "")
            if not fp:
                continue
            db.execute(
                "INSERT OR REPLACE INTO grafana_sync_fingerprints VALUES (?,?,?,?,?)",
                (
                    fp,
                    now,
                    "firing",
                    "grafana_reconciliation",
                    json.dumps(inst.get("labels") or {}, separators=(",", ":")),
                ),
            )

    wrote: list[str] = []
    if write_batches and missing:
        to_write = [i for i in firing if str(i.get("fingerprint")) in missing]
        events = runtime_instances_to_inbox_events(to_write, received=now)
        if events:
            path = write_inbox_batch(events, inbox=inbox, name=f"recon-miss-{int(now)}.json")
            wrote.append(str(path))

    if write_batches and stale:
        # Missed resolve webhooks → enqueue resolved events for known local firing fps.
        resolve_events = []
        for fp in sorted(stale):
            resolve_events.append(
                validate_normalized_event(
                    {
                        "id": f"recon-resolve-{fp}"[:256],
                        "fingerprint": fp[:256],
                        "status": "resolved",
                        "received": now,
                        "labels": {"alertname": "reconciled_resolve", "fingerprint": fp[:128]},
                        "source": "grafana_reconciliation",
                        "invented_data": False,
                        "authority": "none",
                        "reconciliation": True,
                    }
                )
            )
        if resolve_events:
            path = write_inbox_batch(
                resolve_events, inbox=inbox, name=f"recon-stale-{int(now)}.json"
            )
            wrote.append(str(path))

    result["wrote_batches"] = wrote
    result["ok"] = True
    result["status"] = "synced"
    result["firing_remote"] = len(firing)
    result["firing_local"] = len(local_fps)
    detail = {
        "firing_remote": len(firing),
        "firing_local": len(local_fps),
        "missing": len(missing),
        "stale": len(stale),
        "batches": len(wrote),
        "silences": result.get("silences"),
        "unsupported": len(result["unsupported"]),
        "zero_alerts_assumed": False,
    }
    record_sync_health(database, status="synced", detail=detail, now=now)
    result["detail"] = detail
    return result


def default_grafana_runtime_fetcher() -> dict[str, Any]:
    """Best-effort bind to embedded ``grafana_get`` when present in globals."""
    grafana_get = globals().get("grafana_get")
    if callable(grafana_get):
        return grafana_get("/api/prometheus/grafana/api/v1/rules")
    # Package context: try source-style env via urllib if token file exists.
    import os
    import urllib.error
    import urllib.request
    from urllib.parse import urlencode

    base = os.environ.get("INFRAOPS_GRAFANA_URL") or os.environ.get("GRAFANA_URL") or ""
    token_path = os.environ.get("INFRAOPS_GRAFANA_TOKEN_FILE") or "/data/grafana-secrets/token"
    if not base:
        raise RuntimeError("grafana_url_unconfigured")
    token = Path(token_path).read_text(encoding="utf-8").strip()
    if len(token) < 8:
        raise RuntimeError("grafana_token_invalid")
    path = "/api/prometheus/grafana/api/v1/rules"
    req = urllib.request.Request(
        base.rstrip("/") + path,
        headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw = resp.read(2_000_001)
            if len(raw) > 2_000_000:
                raise RuntimeError("grafana_response_too_large")
            return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"grafana_http_{exc.code}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError("grafana_connection_failed") from None
