"""UX-19 — Grafana / Alertmanager → AutoResolver inbox hooks (no parallel DB).

Preserve existing AutoResolver execution:
- Webhook/inbox batches → ``resolver_ingest`` → ``incidents`` + ``resolver_cases``
- ``incident_worker`` / ``resolver_tick`` remain the only case executor

This module never opens SQLite and never invents a second incident store.
Client ``/intelligent-discovery`` invent-refuse (BUG-FR-049) is unrelated —
Grafana alerts must use the inbox path documented here.
"""
from __future__ import annotations

import hashlib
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
WEBHOOK_MAX_BYTES = 1_048_576
WEBHOOK_REPLAY_SKEW_SECONDS = 300
# Attacker-controlled annotation/label keys that must never drive recovery/policy.
FORBIDDEN_INSTRUCTION_KEYS = frozenset(
    {
        "recovery_instruction",
        "recovery_instructions",
        "execute_recovery",
        "auto_execute",
        "auto_approve",
        "policy_override",
        "bypass_policy",
        "emergency_stop",
        "force_recovery",
        "runbook_override",
        "mutation_authorized",
        "write_authorization",
        "authority",
        "automatic_replay",
    }
)
# SEC-07: webhook-sourced infraops_action may select enrolled paths only — drop unknowns.
ALLOWED_INFRAOPS_ACTIONS = frozenset(
    {
        "start_alloy",
        "recover_technitium",
        "recover_linux_service",
        "recover_container",
        "recover_network_link",
    }
)
_ISO8601_STARTS = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"  # 2024-01-01T12:00:00…
)


def _strip_forbidden_instruction_keys(mapping: dict[str, str]) -> dict[str, str]:
    """Drop keys that look like recovery/policy instructions (SEC-07)."""
    out: dict[str, str] = {}
    for key, value in mapping.items():
        if key.lower().replace("-", "_") in FORBIDDEN_INSTRUCTION_KEYS:
            continue
        out[key] = value
    return out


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


def trusted_grafana_source_scope() -> dict[str, str]:
    """Trusted configured source/tenant/site — never authorization from payload labels."""
    source = (os.environ.get("INFRAOPS_GRAFANA_SOURCE_ID") or "grafana-default").strip()[:128]
    tenant = (os.environ.get("INFRAOPS_GRAFANA_TENANT_ID") or "default").strip()[:128]
    site = (os.environ.get("INFRAOPS_GRAFANA_SITE_ID") or "").strip()[:128]
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", source):
        source = "grafana-default"
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", tenant):
        tenant = "default"
    if site and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", site):
        site = ""
    return {"source_id": source, "tenant_id": tenant, "site_id": site}


def _canonical_fingerprint_material(
    *,
    labels: dict[str, str],
    am_fingerprint: str | None = None,
    scope: dict[str, str] | None = None,
) -> str:
    """Collision-resistant material for source-aware fingerprints (AUD-RC-05)."""
    scope = scope or trusted_grafana_source_scope()
    parts: list[str] = [
        f"source={scope['source_id']}",
        f"tenant={scope['tenant_id']}",
    ]
    if scope.get("site_id"):
        parts.append(f"cfg_site={scope['site_id']}")
    if am_fingerprint:
        parts.append(f"am_fp={am_fingerprint}")
    else:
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
    return "\n".join(parts)


def canonical_incident_fingerprint(
    labels: dict[str, str],
    *,
    am_fingerprint: str | None = None,
    scope: dict[str, str] | None = None,
) -> str:
    """SHA-256 hex fingerprint; keeps AM fp as alert_identity separately when present."""
    material = _canonical_fingerprint_material(
        labels=labels, am_fingerprint=am_fingerprint, scope=scope
    )
    if not material.strip() or material.count("\n") < 1:
        # Require more than source/tenant alone.
        return ""
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _composite_fingerprint(labels: dict[str, str]) -> str:
    """Backward-compatible display string; prefer ``canonical_incident_fingerprint``."""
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


def _parse_optional_timestamp(value: Any) -> str | None:
    if value is None:
        return None
    if type(value) in (int, float) and value == value:
        return str(float(value))
    if isinstance(value, str) and value.strip():
        return value.strip()[:128]
    return None


def _occurrence_identity(raw: dict[str, Any]) -> str | None:
    """Durable occurrence id — not ISO startsAt alone, not generatorURL-only (AUD-RC-08)."""
    for key in ("activeAt", "startsAt"):
        val = raw.get(key)
        if isinstance(val, str) and val.strip():
            val = val.strip()
            if not _ISO8601_STARTS.match(val):
                return val[:256]
    return None


def _case_incident_id(
    *,
    alert_identity: str,
    occurrence_identity: str | None,
    status: str,
    raw: dict[str, Any],
) -> str:
    """AutoResolver case/incident id — durable occurrence preferred; never generatorURL-only."""
    if occurrence_identity:
        return occurrence_identity[:256]
    # Compatible with prior AM-fingerprint case keys when occurrence is absent.
    if alert_identity and not str(raw.get("generatorURL") or "").strip():
        return alert_identity[:256]
    gen = raw.get("generatorURL") if isinstance(raw.get("generatorURL"), str) else ""
    starts = _parse_optional_timestamp(raw.get("startsAt")) or ""
    # Fold generatorURL into a hash — never use it as the sole identity (AUD-RC-08).
    material = f"alert={alert_identity}\nstatus={status}\nstarts={starts}\ngen={gen.strip()[:512]}"
    return "am-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:40]


def _event_identity(
    *,
    alert_identity: str,
    occurrence_identity: str | None,
    case_id: str,
    status: str,
    raw: dict[str, Any],
) -> str:
    """Per-delivery event identity (distinct from alert / occurrence / recovery claim)."""
    starts = _parse_optional_timestamp(raw.get("startsAt")) or ""
    ends = _parse_optional_timestamp(raw.get("endsAt")) or ""
    material = (
        f"case={case_id}\nalert={alert_identity}\nocc={occurrence_identity or ''}"
        f"\nstatus={status}\nstarts={starts}\nends={ends}"
    )
    return "evt-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:48]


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
    scope = trusted_grafana_source_scope()
    processing_started = now
    out: list[dict[str, Any]] = []
    for raw in alerts:
        if not isinstance(raw, dict):
            continue
        labels = raw.get("labels") if isinstance(raw.get("labels"), dict) else {}
        clean_labels = _strip_forbidden_instruction_keys(
            sanitize_mapping(labels, max_keys=128, max_len=4096)
        )
        action = clean_labels.get("infraops_action")
        if action and action not in ALLOWED_INFRAOPS_ACTIONS:
            # Forged free-form actions (e.g. shell) never select recovery.
            clean_labels.pop("infraops_action", None)
        annotations_raw = raw.get("annotations") if isinstance(raw.get("annotations"), dict) else {}
        clean_annotations = _strip_forbidden_instruction_keys(
            sanitize_mapping(annotations_raw, max_keys=64, max_len=500)
        )
        # SEC-07: never carry forged recovery claims from payload into inbox events.
        for banned in (
            "recovery_execution_identity",
            "recovery_instruction",
            "auto_execute",
            "policy_override",
            "write_authorization",
        ):
            raw.pop(banned, None)
        status_raw = str(raw.get("status") or payload.get("status") or "").lower()
        if status_raw not in ("firing", "resolved"):
            continue
        am_fp = str(raw.get("fingerprint") or clean_labels.get("fingerprint") or "").strip()
        # AUD-RC-05: keep Alertmanager fingerprint for compatibility; hash fallbacks.
        if am_fp:
            fingerprint = am_fp[:256]
            alert_identity = am_fp[:256]
        else:
            fingerprint = canonical_incident_fingerprint(clean_labels, scope=scope)
            if not fingerprint:
                continue
            alert_identity = fingerprint
        occurrence = _occurrence_identity(raw)
        ident = _case_incident_id(
            alert_identity=alert_identity,
            occurrence_identity=occurrence,
            status=status_raw,
            raw=raw,
        )
        event_identity = _event_identity(
            alert_identity=alert_identity,
            occurrence_identity=occurrence,
            case_id=ident,
            status=status_raw,
            raw=raw,
        )
        starts_at = _parse_optional_timestamp(raw.get("startsAt"))
        ends_at = _parse_optional_timestamp(raw.get("endsAt"))
        active_at = _parse_optional_timestamp(raw.get("activeAt"))
        event = {
            "id": ident,
            "fingerprint": fingerprint,
            "status": status_raw,
            "received": now,
            "labels": clean_labels,
            "annotations": clean_annotations,
            "source": "grafana_alertmanager",
            "source_id": scope["source_id"],
            "tenant_id": scope["tenant_id"],
            "site_id": scope["site_id"] or clean_labels.get("site") or "",
            "alert_identity": alert_identity,
            "occurrence_identity": occurrence or ident,
            "event_identity": event_identity,
            # Recovery execution identity lives on AutoResolver claims — never forged here.
            "recovery_execution_identity": None,
            "starts_at": starts_at,
            "ends_at": ends_at,
            "active_at": active_at,
            "received_at": now,
            "processing_started_at": processing_started,
            "invented_data": False,
            "authority": "none",
            # Label match never grants mutation; enrollment + observe/verify still required.
            "webhook_label_authority": "none",
        }
        out.append(validate_normalized_event(event))
    return out


def inbox_growth_limits() -> dict[str, int]:
    """Bound pending inbox growth (AUD-RC-10)."""
    try:
        max_pending = int(os.environ.get("INFRAOPS_INCIDENTS_INBOX_MAX_PENDING") or "500")
    except ValueError:
        max_pending = 500
    return {"max_pending_batches": max(1, min(max_pending, 10000))}


def write_rejected_batch(
    reason: str,
    *,
    inbox: str | Path | None = None,
    payload: bytes | None = None,
) -> Path | None:
    """Expose rejected/failed batches beside the inbox (AUD-RC-10/17)."""
    root = incidents_inbox_path(inbox)
    try:
        root.mkdir(parents=True, exist_ok=True)
        name = f"rejected-{int(time.time())}-{uuid.uuid4().hex[:8]}.bad"
        dest = root / name
        body = {
            "reason": str(reason)[:500],
            "rejected_at": time.time(),
            "payload_bytes": len(payload or b""),
        }
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        return dest
    except OSError:
        return None


def write_inbox_batch(
    events: list[dict[str, Any]],
    *,
    inbox: str | Path | None = None,
    name: str | None = None,
) -> Path:
    """Atomically write a validated event list for ``resolver_ingest``.

    AUD-RC-10: exclusive create, 0600, fsync, atomic rename, directory fsync when
    supported; refuse unbounded pending growth. No database access.
    """
    if not isinstance(events, list) or not events:
        raise ValueError("events_required")
    if len(events) > 10000:
        raise ValueError("events_cardinality")
    validated = [validate_normalized_event(e) for e in events]
    root = incidents_inbox_path(inbox)
    root.mkdir(parents=True, exist_ok=True)
    limits = inbox_growth_limits()
    pending = list(root.glob("*.json"))
    if len(pending) >= limits["max_pending_batches"]:
        write_rejected_batch("inbox_pending_cap", inbox=root)
        raise ValueError("inbox_pending_cap")
    filename = name or f"grafana-{int(time.time())}-{uuid.uuid4().hex[:10]}.json"
    if "/" in filename or filename.startswith(".") or ".." in filename:
        raise ValueError("invalid_batch_name")
    dest = root / filename
    tmp = root / (filename + ".tmp")
    payload = json.dumps(validated, separators=(",", ":")).encode("utf-8")
    if len(payload) > 4_194_304:
        write_rejected_batch("batch_too_large", inbox=root, payload=payload)
        raise ValueError("batch_too_large")
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, dest)
    try:
        dir_fd = os.open(str(root), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass
    return dest


def grafana_webhook_token_authorized(authorization_values: list[str] | None) -> bool:
    """Bearer INFRAOPS_GRAFANA_WEBHOOK_TOKEN (≥32) — never admin/session token."""
    token = os.environ.get("INFRAOPS_GRAFANA_WEBHOOK_TOKEN") or ""
    if len(token) < 32:
        return False
    admin = os.environ.get("INFRAOPS_INTEGRATION_ADMIN_TOKEN") or ""
    # SEC-07: dedicated M2M webhook secret must not equal interactive admin Bearer.
    if admin and hmac.compare_digest(token.encode(), admin.encode()):
        return False
    supplied = list(authorization_values or [])
    if len(supplied) != 1:
        return False
    expected = ("Bearer " + token).encode()
    return hmac.compare_digest(supplied[0].encode(), expected)


def grafana_webhook_hmac_required() -> bool:
    secret = os.environ.get("INFRAOPS_GRAFANA_WEBHOOK_HMAC_SECRET") or ""
    if len(secret) >= 32:
        return True
    return (os.environ.get("INFRAOPS_GRAFANA_WEBHOOK_REQUIRE_HMAC") or "").strip() == "1"


def grafana_webhook_signature_valid(
    *,
    raw_body: bytes,
    timestamp_header: str | None,
    signature_header: str | None,
    now: float | None = None,
) -> bool:
    """HMAC-SHA256 over ``{timestamp}.{body}`` (SEC-07 signatures + replay skew)."""
    secret = os.environ.get("INFRAOPS_GRAFANA_WEBHOOK_HMAC_SECRET") or ""
    if len(secret) < 32:
        return False
    if not timestamp_header or not signature_header:
        return False
    ts_raw = str(timestamp_header).strip()
    if not ts_raw.isdigit():
        return False
    ts = int(ts_raw)
    now_ts = time.time() if now is None else float(now)
    if abs(now_ts - ts) > WEBHOOK_REPLAY_SKEW_SECONDS:
        return False
    sig = str(signature_header).strip()
    if sig.lower().startswith("v1="):
        sig = sig[3:]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sig):
        return False
    material = f"{ts}.".encode("ascii") + (raw_body or b"")
    expected = hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.lower(), sig.lower())


def authorize_grafana_webhook_request(
    *,
    authorization_values: list[str] | None,
    raw_body: bytes,
    timestamp_header: str | None = None,
    signature_header: str | None = None,
    cookie_header: str | None = None,
    now: float | None = None,
) -> bool:
    """Machine auth for webhook ingress — Bearer (+ optional HMAC). No cookies."""
    if cookie_header and str(cookie_header).strip():
        # Interactive session cookies must never authorize M2M webhooks.
        return False
    if not grafana_webhook_token_authorized(authorization_values):
        return False
    if grafana_webhook_hmac_required():
        return grafana_webhook_signature_valid(
            raw_body=raw_body,
            timestamp_header=timestamp_header,
            signature_header=signature_header,
            now=now,
        )
    return True


def _idempotency_dir(inbox: Path) -> Path:
    return inbox / ".webhook-seen"


def _event_idempotency_key(event: dict[str, Any]) -> str:
    identity = event.get("event_identity") or event.get("id") or ""
    material = f"{identity}|{event.get('status')}|{event.get('fingerprint')}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def claim_webhook_event_identities(
    events: list[dict[str, Any]],
    *,
    inbox: str | Path | None = None,
    now: float | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Replay/idempotency ledger — skip already-seen event identities (SEC-07)."""
    root = incidents_inbox_path(inbox)
    seen_root = _idempotency_dir(root)
    try:
        seen_root.mkdir(parents=True, exist_ok=True)
    except OSError:
        return events, []
    now_ts = time.time() if now is None else float(now)
    fresh: list[dict[str, Any]] = []
    duplicates: list[str] = []
    ttl = float(os.environ.get("INFRAOPS_WEBHOOK_IDEMPOTENCY_TTL_SECONDS") or "86400")
    ttl = max(60.0, min(ttl, 7 * 86400.0))
    for event in events:
        key = _event_idempotency_key(event)
        marker = seen_root / f"{key}.seen"
        try:
            if marker.is_file():
                age = now_ts - marker.stat().st_mtime
                if age <= ttl:
                    duplicates.append(key)
                    continue
        except OSError:
            pass
        try:
            fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, str(now_ts).encode("ascii"))
                os.fsync(fd)
            finally:
                os.close(fd)
            fresh.append(event)
        except FileExistsError:
            duplicates.append(key)
        except OSError:
            # Fail open to accept on ledger errors would enable replay storms;
            # fail closed by skipping write is safer than unbounded inbox growth.
            duplicates.append(key)
    return fresh, duplicates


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
            "recovery_authorized_by_webhook": False,
        }
    fresh, duplicates = claim_webhook_event_identities(events, inbox=inbox, now=received)
    if not fresh:
        return {
            "ok": True,
            "accepted": 0,
            "duplicate": True,
            "duplicates": len(duplicates),
            "status": 202,
            "parallel_db": False,
            "parallel_executor": False,
            "path": "hooks→inbox",
            "invented_data": False,
            "authority": "none",
            "recovery_authorized_by_webhook": False,
        }
    dest = write_inbox_batch(fresh, inbox=inbox)
    return {
        "ok": True,
        "accepted": len(fresh),
        "duplicates": len(duplicates),
        "status": 202,
        "inbox_batch": dest.name,
        "inbox_dir": str(dest.parent),
        "parallel_db": False,
        "parallel_executor": False,
        "path": "hooks→inbox",
        "invented_data": False,
        "authority": "none",
        "recovery_authorized_by_webhook": False,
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
        # In-runtime POST uses dedicated webhook Bearer (+ optional HMAC) — not admin/session.
        "webhook_http_path": WEBHOOK_PATH,
        "webhook_http_in_runtime": True,
        "webhook_auth": "Bearer INFRAOPS_GRAFANA_WEBHOOK_TOKEN (>=32; ≠ admin) + optional HMAC",
        "webhook_hmac_headers": [
            "X-InfraOps-Webhook-Timestamp",
            "X-InfraOps-Webhook-Signature",
        ],
        "webhook_accept": "accept_grafana_webhook",
        "webhook_authorize": "authorize_grafana_webhook_request",
        "webhook_ingress": "POST /grafana-webhook → authorize → normalize → idempotency → inbox",
        "webhook_cannot_authorize_recovery": True,
        "inbox_path_env": "INFRAOPS_INCIDENTS_INBOX",
        "inbox_path_default": "/data/incidents-inbox",
        "normalize": "normalize_alertmanager_webhook",
        "write_batch": "write_inbox_batch",
        "hermetic_http_receiver": "tests.helpers.grafana_webhook_receiver.start_hermetic_webhook_receiver",
        "hermetic_webhook_path": WEBHOOK_PATH,
        "external_infraops_webhook_container": "preserved; optional alternate contact-point",
    }
