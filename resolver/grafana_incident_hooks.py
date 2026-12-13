"""UX-19 — Grafana / Alertmanager → AutoResolver inbox hooks (no parallel DB).

Preserve existing AutoResolver execution:
- Webhook/inbox batches → ``resolver_ingest`` → ``incidents`` + ``resolver_cases``
- ``incident_worker`` / ``resolver_tick`` remain the only case executor

This module never opens SQLite and never invents a second incident store.
Client ``/intelligent-discovery`` invent-refuse (BUG-FR-049) is unrelated —
Grafana alerts must use the inbox path documented here.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any

# Prefer flattened sanitize helpers when embedded in generated app.py.
try:
    from .grafana_annotation_sanitize import sanitize_mapping, sanitize_text
except Exception:  # pragma: no cover - flatten / missing sibling
    def sanitize_text(value: Any, *, max_len: int = 500) -> str:  # type: ignore[misc]
        if value is None:
            return ""
        text = str(value) if type(value) in (int, float, bool, str) else ""
        return text[:max_len]

    def sanitize_mapping(raw: Any, *, max_keys: int = 64, max_len: int = 500) -> dict[str, str]:  # type: ignore[misc]
        if not isinstance(raw, dict):
            return {}
        out: dict[str, str] = {}
        for i, (key, value) in enumerate(raw.items()):
            if i >= max_keys:
                break
            sk = sanitize_text(key, max_len=128)
            sv = sanitize_text(value, max_len=max_len)
            if sk and sv:
                out[sk] = sv
        return out


REQUIRED_EVENT_KEYS = ("id", "fingerprint", "status", "received", "labels")
WEBHOOK_PATH = "/grafana-webhook"
WEBHOOK_PATH_ALIASES = frozenset({WEBHOOK_PATH, "/grafana-alertmanager-webhook"})
_ISO8601_STARTS = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"  # 2024-01-01T12:00:00…
)


def incidents_inbox_path(override: str | Path | None = None) -> Path:
    """Canonical inbox directory used by ``resolver_ingest``."""
    if override is not None:
        return Path(override)
    return Path(os.environ.get("INFRAOPS_INCIDENTS_INBOX") or "/data/incidents-inbox")


def validate_normalized_event(event: dict[str, Any]) -> dict[str, Any]:
    """Validate one AutoResolver inbox event (same rules as ``resolver_ingest``)."""
    if not isinstance(event, dict):
        raise ValueError("invalid_event")
    for key in REQUIRED_EVENT_KEYS:
        if key not in event:
            raise ValueError(f"missing_event_field:{key}")
    status = event["status"]
    if status not in ("firing", "resolved"):
        raise ValueError("invalid_event_status")
    ident = event["id"]
    fingerprint = event["fingerprint"]
    labels = event["labels"]
    received = event["received"]
    if not isinstance(ident, str) or not 1 <= len(ident) <= 256:
        raise ValueError("invalid_event_id")
    if not isinstance(fingerprint, str) or not 1 <= len(fingerprint) <= 256:
        raise ValueError("invalid_event_fingerprint")
    if not isinstance(labels, dict) or len(labels) > 128:
        raise ValueError("invalid_event_labels")
    for k, v in labels.items():
        if not isinstance(k, str) or not 1 <= len(k) <= 128:
            raise ValueError("invalid_label_key")
        if not isinstance(v, str) or len(v) > 4096:
            raise ValueError("invalid_label_value")
    if type(received) not in (int, float) or received != received:
        raise ValueError("invalid_received")
    if not 0 <= float(received) <= time.time() + 300:
        raise ValueError("invalid_received_window")
    annotations = event.get("annotations")
    if annotations is not None:
        if not isinstance(annotations, dict) or len(annotations) > 64:
            raise ValueError("invalid_event_annotations")
        for k, v in annotations.items():
            if not isinstance(k, str) or not 1 <= len(k) <= 128:
                raise ValueError("invalid_annotation_key")
            if not isinstance(v, str) or len(v) > 4096:
                raise ValueError("invalid_annotation_value")
    return event


def _composite_fingerprint(labels: dict[str, str]) -> str:
    """Site/device-safe fallback when Alertmanager omits fingerprint.

    alertname-only collides across sites/devices — bind locality + instance.
    """
    parts: list[str] = []
    for key in (
        "alertname",
        "site",
        "location",
        "instance",
        "device",
        "host",
        "job",
        "exported_instance",
    ):
        val = labels.get(key)
        if val:
            parts.append(f"{key}={val}")
    return "|".join(parts)


def _stable_event_id(raw: dict[str, Any], fingerprint: str) -> str:
    """Prefer durable ids; ISO startsAt alone re-fires as duplicate incidents."""
    starts = raw.get("startsAt")
    if isinstance(starts, str) and starts.strip():
        starts = starts.strip()
        if not _ISO8601_STARTS.match(starts):
            return starts[:256]
    gen = raw.get("generatorURL")
    if isinstance(gen, str) and gen.strip():
        return gen.strip()[:256]
    return fingerprint[:256]


def normalize_alertmanager_webhook(
    payload: dict[str, Any] | None,
    *,
    received: float | None = None,
) -> list[dict[str, Any]]:
    """Map an Alertmanager webhook body to AutoResolver inbox events.

    Preserves sanitized annotations (evidence only — not instructions).
    Does not persist. Caller must ``write_inbox_batch`` / ``accept_grafana_webhook``.
    """
    if not isinstance(payload, dict):
        raise ValueError("invalid_alertmanager_payload")
    alerts = payload.get("alerts")
    if not isinstance(alerts, list):
        raise ValueError("alerts_required")
    if len(alerts) > 10000:
        raise ValueError("alerts_cardinality")
    now = time.time() if received is None else float(received)
    out: list[dict[str, Any]] = []
    for raw in alerts:
        if not isinstance(raw, dict):
            continue
        labels = raw.get("labels") if isinstance(raw.get("labels"), dict) else {}
        clean_labels = sanitize_mapping(labels, max_keys=128, max_len=4096)
        annotations_raw = raw.get("annotations") if isinstance(raw.get("annotations"), dict) else {}
        clean_annotations = sanitize_mapping(annotations_raw, max_keys=64, max_len=500)
        status_raw = str(raw.get("status") or payload.get("status") or "").lower()
        if status_raw not in ("firing", "resolved"):
            continue
        am_fp = str(raw.get("fingerprint") or clean_labels.get("fingerprint") or "").strip()
        if am_fp:
            fingerprint = am_fp
        else:
            fingerprint = _composite_fingerprint(clean_labels)
        if not fingerprint:
            continue
        if len(fingerprint) > 256:
            fingerprint = fingerprint[:256]
        ident = _stable_event_id(raw, fingerprint)
        if not ident:
            ident = f"am-{uuid.uuid4().hex[:16]}"
        event = {
            "id": ident,
            "fingerprint": fingerprint,
            "status": status_raw,
            "received": now,
            "labels": clean_labels,
            "annotations": clean_annotations,
            "source": "grafana_alertmanager",
            "invented_data": False,
            "authority": "none",
        }
        out.append(validate_normalized_event(event))
    return out


def write_inbox_batch(
    events: list[dict[str, Any]],
    *,
    inbox: str | Path | None = None,
    name: str | None = None,
) -> Path:
    """Atomically write a validated event list for ``resolver_ingest``.

    No database access. Existing ``incident_worker`` picks up the batch.
    """
    if not isinstance(events, list) or not events:
        raise ValueError("events_required")
    if len(events) > 10000:
        raise ValueError("events_cardinality")
    validated = [validate_normalized_event(e) for e in events]
    root = incidents_inbox_path(inbox)
    root.mkdir(parents=True, exist_ok=True)
    filename = name or f"grafana-{int(time.time())}-{uuid.uuid4().hex[:10]}.json"
    if "/" in filename or filename.startswith("."):
        raise ValueError("invalid_batch_name")
    dest = root / filename
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    payload = json.dumps(validated, separators=(",", ":")).encode("utf-8")
    if len(payload) > 4_194_304:
        raise ValueError("batch_too_large")
    tmp.write_bytes(payload)
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)
    return dest


def grafana_webhook_token_authorized(authorization_values: list[str] | None) -> bool:
    """Bearer INFRAOPS_GRAFANA_WEBHOOK_TOKEN (≥32) — never admin/session token."""
    token = os.environ.get("INFRAOPS_GRAFANA_WEBHOOK_TOKEN") or ""
    if len(token) < 32:
        return False
    supplied = list(authorization_values or [])
    if len(supplied) != 1:
        return False
    expected = ("Bearer " + token).encode()
    return hmac.compare_digest(supplied[0].encode(), expected)


def accept_grafana_webhook(
    payload: dict[str, Any] | None,
    *,
    inbox: str | Path | None = None,
    received: float | None = None,
) -> dict[str, Any]:
    """Normalize Alertmanager body and write durable inbox batch (no SQLite)."""
    events = normalize_alertmanager_webhook(payload, received=received)
    if not events:
        return {
            "ok": True,
            "accepted": 0,
            "status": 204,
            "parallel_db": False,
            "parallel_executor": False,
            "path": "hooks→inbox",
            "invented_data": False,
            "authority": "none",
        }
    dest = write_inbox_batch(events, inbox=inbox)
    return {
        "ok": True,
        "accepted": len(events),
        "status": 202,
        "inbox_batch": dest.name,
        "inbox_dir": str(dest.parent),
        "parallel_db": False,
        "parallel_executor": False,
        "path": "hooks→inbox",
        "invented_data": False,
        "authority": "none",
    }


def intelligence_extension_points() -> dict[str, Any]:
    """Read-only map of existing extension surfaces (no new execution path)."""
    return {
        "ingest": "resolver.runtime.resolver_ingest",
        "worker": "resolver.runtime.incident_worker",
        "cases_table": "resolver_cases",
        "incidents_table": "incidents",
        "journal_table": "resolver_journal",
        "correlation": "resolver.application.use_cases.incident_correlation_facade.correlate_open_incidents",
        "explanations": "resolver.application.use_cases.incident_explanations.explain_incident",
        "concept_index_hook": "record_incident_concepts (optional globals hook in ingest)",
        "reconciliation": "resolver.grafana_alert_reconciliation.reconcile_grafana_alerts",
        "visibility": "resolver.grafana_incident_visibility.enrich_incident_center_item",
        "incident_center": "resolver.application.use_cases.grafana_incident_center.incident_center_snapshot",
        "evidence_pack": "resolver.incident_evidence_pack.build_incident_evidence_packs",
        "evidence_api": "GET /incident-evidence-packs",
        "ji_contract": "ux19_ji_shared_v1",
        "briefing_consumer": "resolver.application.use_cases.daily_briefing.daily_infrastructure_briefing",
        "rca_consumer": "resolver.incident_evidence_pack.evidence_pack_for_rca_context",
        "parallel_db": False,
        "parallel_executor": False,
        "do_not_use_for_alerts": [
            "POST /intelligent-discovery",
            "persist_discovery_inventory",
            "admin browser POST with JARVIS session as Grafana webhook",
            "INFRAOPS_INTEGRATION_ADMIN_TOKEN as Grafana contact-point credential",
        ],
        # In-runtime POST uses dedicated webhook Bearer — not admin/session CSRF gate.
        "webhook_http_path": WEBHOOK_PATH,
        "webhook_http_in_runtime": True,
        "webhook_auth": "Bearer INFRAOPS_GRAFANA_WEBHOOK_TOKEN (>=32; ≠ admin token)",
        "webhook_accept": "accept_grafana_webhook",
        "webhook_ingress": "POST /grafana-webhook → normalize → write_inbox_batch → resolver_ingest",
        "inbox_path_env": "INFRAOPS_INCIDENTS_INBOX",
        "inbox_path_default": "/data/incidents-inbox",
        "normalize": "normalize_alertmanager_webhook",
        "write_batch": "write_inbox_batch",
        "hermetic_http_receiver": "tests.helpers.grafana_webhook_receiver.start_hermetic_webhook_receiver",
        "hermetic_webhook_path": WEBHOOK_PATH,
        "external_infraops_webhook_container": "preserved; optional alternate contact-point",
    }
