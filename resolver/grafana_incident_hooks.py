"""UX-19 — Grafana / Alertmanager → AutoResolver inbox hooks (no parallel DB).

Preserve existing AutoResolver execution:
- Webhook/inbox batches → ``resolver_ingest`` → ``incidents`` + ``resolver_cases``
- ``incident_worker`` / ``resolver_tick`` remain the only case executor

This module never opens SQLite and never invents a second incident store.
Client ``/intelligent-discovery`` invent-refuse (BUG-FR-049) is unrelated —
Grafana alerts must use the inbox path documented here.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Any


REQUIRED_EVENT_KEYS = ("id", "fingerprint", "status", "received", "labels")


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
    return event


def normalize_alertmanager_webhook(
    payload: dict[str, Any] | None,
    *,
    received: float | None = None,
) -> list[dict[str, Any]]:
    """Map an Alertmanager webhook body to AutoResolver inbox events.

    Does not persist. Caller must ``write_inbox_batch`` then rely on
    ``resolver_ingest`` / ``incident_worker``.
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
        clean_labels = {
            str(k): str(v)
            for k, v in labels.items()
            if isinstance(k, (str, int)) and isinstance(v, (str, int, float, bool))
        }
        status_raw = str(raw.get("status") or payload.get("status") or "").lower()
        if status_raw not in ("firing", "resolved"):
            continue
        fingerprint = str(
            raw.get("fingerprint")
            or clean_labels.get("fingerprint")
            or clean_labels.get("alertname")
            or ""
        ).strip()
        if not fingerprint:
            continue
        ident = str(raw.get("startsAt") or raw.get("generatorURL") or fingerprint)
        # Bound id length for ingest validator.
        if len(ident) > 256:
            ident = ident[:256]
        if len(fingerprint) > 256:
            fingerprint = fingerprint[:256]
        event = {
            "id": ident or f"am-{uuid.uuid4().hex[:16]}",
            "fingerprint": fingerprint,
            "status": status_raw,
            "received": now,
            "labels": clean_labels,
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
        ],
    }
