"""Workspace domain events on the existing durable projection path."""
import hashlib
import json
import time
import uuid

from resolver.domain.contracts.events import infrastructure_event
from resolver.application.ports.workspace_store import (
    workspace_port_append_event as workspace_append_event,
    workspace_port_ensure_schema as workspace_ensure_schema,
    workspace_port_event_bus,
    workspace_port_mark_event_processed as workspace_mark_event_processed,
    workspace_port_replay_events as workspace_replay_events,
    workspace_port_sqlite as workspace_sqlite,
)

WORKSPACE_EVENT_TYPES = (
    "preference.changed",
    "dashboard.configured",
    "incident.history_indexed",
    "jira.knowledge_synced",
    "resolution.recommended",
    "resolution.accepted",
    "resolution.rejected",
    "resolution.executed",
    "resolution.verified",
    "resolution.failed",
    "problem.recurring_detected",
    "infrastructure.risk_changed",
    "recommendation.proactive",
    "integration.configured",
    "integration.enabled",
    "integration.disabled",
    "connection.verified",
    "connection.failed",
    "authentication.failed",
    "credential.profile_created",
    "credential.reference_changed",
    "credential.rotated",
    "credential.expiration_approaching",
    "credential.revoked",
    "capabilities.changed",
    "integration.health_changed",
    "credential.provider_unavailable",
    "credential.provider_restored",
    "credential.vault_locked",
    "credential.binding_changed",
    "credential.validation_failed",
    "credential.validation_succeeded",
    "credential.rotation_required",
    "credential.rotation_completed",
    "credential.sync_requested",
    "credential.sync_started",
    "credential.sync_completed",
    "credential.sync_failed",
    "credential.provider_rate_limited",
    "credential.circuit_opened",
    "credential.circuit_recovered",
    "credential.update_available",
    "credential.provisioned",
    "credential.expired",
    "incident.detected",
    "incident.correlated",
    "incident.reopened",
    "incident.evidence_updated",
    "incident.diagnosis_completed",
    "recovery.plan_created",
    "recovery.authorization_evaluated",
    "recovery.execution_recorded",
    "recovery.verification_recorded",
    "recovery.stability_confirmed",
    "operator.feedback_recorded",
    "knowledge.updated",
    "runbook.proposed",
    "runbook.approved",
    "postmortem.published",
)


def workspace_event_identity(event_type, subject, payload, occurrence=None):
    raw = json.dumps({"type": event_type, "subject": subject, "payload": payload or {}, "occurrence": occurrence}, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def _workspace_event_bus(database, bus=None):
    if bus is not None:
        return bus
    try:
        return workspace_port_event_bus(database)
    except Exception:
        return None


def workspace_publish_event(database, event_type, subject, payload=None, *, correlation_id=None, causation_id=None, now=None, bus=None, occurrence=None):
    if event_type not in WORKSPACE_EVENT_TYPES:
        raise ValueError("unknown_workspace_event")
    stamp = time.time() if now is None else now
    body = payload if isinstance(payload, dict) else {}
    occurrence_key = occurrence if occurrence is not None else body.get("occurrence")
    idempotency = workspace_event_identity(event_type, subject, body, occurrence_key)
    event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "workspace:" + idempotency))
    contract = infrastructure_event(
        type=event_type,
        source="operations.workspace",
        subject=str(subject or "workspace"),
        observed_at=stamp,
        evidence_class="observed",
        authority="none",
        correlation_id=correlation_id or event_id,
        causation_id=causation_id,
        event_id=event_id,
        idempotency_key=idempotency,
        payload=body,
    )
    stored = workspace_append_event(
        database,
        {
            "event_id": contract.get("event_id") or event_id,
            "idempotency_key": contract.get("idempotency_key") or idempotency,
            "type": event_type,
            "source": "operations.workspace",
            "subject": str(subject or "workspace"),
            "correlation_id": contract.get("correlation_id"),
            "causation_id": contract.get("causation_id"),
            "observed_at": stamp,
            "payload": body,
        },
        now=stamp,
    )
    if stored.get("duplicate"):
        return {**stored, "event": contract, "authority": "none"}
    target = _workspace_event_bus(database, bus)
    published = False
    if target is not None and hasattr(target, "publish"):
        try:
            result = target.publish(contract)
            published = bool(result.get("published") or result.get("ok") or result.get("status") in ("appended", "duplicate", "accepted") or result.get("duplicate"))
        except Exception as exc:
            workspace_mark_event_processed(database, stored["event_id"], ok=False, error=type(exc).__name__, now=stamp)
            return {**stored, "event": contract, "bus_published": False, "authority": "none"}
    try:
        from resolver.application.use_cases.cache_invalidation import cache_invalidate_event
        from resolver.application.use_cases.workspace_event_hub import workspace_event_hub_notify
        cache_invalidate_event(event_type, subject, body, now=stamp)
        workspace_event_hub_notify(stored.get("sequence"))
    except Exception:
        pass
    return {**stored, "event": contract, "bus_published": published, "authority": "none"}


def workspace_consume_pending(database, now=None):
    """Idempotent in-order projection. Out-of-order sequences wait for the gap to fill."""
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    processed = 0
    last = 0
    while True:
        batch = 0
        with workspace_sqlite(database) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cursor_row = db.execute(
                "SELECT last_sequence FROM workspace_event_cursors WHERE consumer=?",
                ("workspace.projection",),
            ).fetchone()
            last = int(cursor_row["last_sequence"]) if cursor_row else 0
            pending = db.execute(
                "SELECT event_id, sequence FROM workspace_events WHERE processed=0 ORDER BY sequence ASC LIMIT 50"
            ).fetchall()
            for row in pending:
                sequence = int(row["sequence"])
                if sequence != last + 1:
                    break
                db.execute("UPDATE workspace_events SET processed=1 WHERE event_id=?", (row["event_id"],))
                batch += 1
                last = sequence
            if batch:
                db.execute(
                    "INSERT INTO workspace_event_cursors(consumer,last_sequence,updated) VALUES (?,?,?) "
                    "ON CONFLICT(consumer) DO UPDATE SET last_sequence=excluded.last_sequence,updated=excluded.updated",
                    ("workspace.projection", last, stamp),
                )
        processed += batch
        if batch:
            try:
                from resolver.application.use_cases.workspace_projections import workspace_projection_apply_event
                workspace_projection_apply_event(database, {"sequence": last}, now=stamp)
            except Exception:
                pass
        if batch < 50:
            break
    return {"processed": processed, "cursor": last, "authority": "none"}


def workspace_event_snapshot(database, after_sequence=0, limit=100, consume=True):
    if consume:
        workspace_consume_pending(database)
    events = workspace_replay_events(database, after_sequence=after_sequence, limit=limit)
    cursor = events[-1]["sequence"] if events else after_sequence
    return {
        "events": events,
        "cursor": cursor,
        "replay": True,
        "authority": "none",
        "transport": "sse",
    }
