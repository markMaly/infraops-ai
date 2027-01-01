"""Publish and consume recovery lifecycle events on an injected Event Bus.

Publication never authorizes execution. Consumers reevaluate stored decisions
and do not dispatch repairs. Synchronous pre-dispatch checks stay in place.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from resolver.application.ports.recovery_events import (
    bind_recovery_event_database_check,
    bind_recovery_event_publisher,
)
from resolver.domain.contracts.recovery_lifecycle_events import (
    dependency_decision_event,
    dependency_health_changed_event,
    recovery_decision_event,
    recovery_learning_event,
)

_BUSES = {}
_FANOUT_LIMIT = 50


def bind_recovery_event_bus(database, bus):
    _BUSES[str(database)] = bus
    bind_recovery_event_publisher(_publish_bound)
    bind_recovery_event_database_check(_shares_database)
    return bus


def recovery_event_bus(database):
    return _BUSES.get(str(database))


def _shares_database(database):
    bus = recovery_event_bus(database)
    if bus is None:
        return False
    try:
        return Path(getattr(bus, "bus_path")).resolve() == Path(database).resolve()
    except (OSError, TypeError, ValueError):
        return False


def _publish_bound(database, event, admit=None, followups=None):
    bus = recovery_event_bus(database)
    if bus is None or not hasattr(bus, "publish"):
        return {
            "published": False,
            "reason": "event_bus_unbound",
            "authority": "none",
            "physical_writes": False,
            "execution_authorized": False,
        }
    kwargs = {}
    if admit is not None and _shares_database(database):
        kwargs["_admit"] = admit
        kwargs["_admit_duplicate_ok"] = True
    if followups and _shares_database(database):
        kwargs["_followups"] = list(followups)
    result = bus.publish(event, **kwargs)
    published = bool(result.get("published") or result.get("ok") or result.get("status") in ("appended", "duplicate", "accepted"))
    if result.get("status") == "duplicate" or result.get("duplicate"):
        published = True
    return {
        "published": published,
        "result": result,
        "event_id": event.get("event_id"),
        "idempotency_key": event.get("idempotency_key"),
        "authority": "none",
        "physical_writes": False,
        "execution_authorized": False,
    }


def publish_dependency_health_change(database, sample, graph_revision=None, now=None, admit=None):
    from resolver.application.ports.recovery_events import publish_recovery_lifecycle

    event = dependency_health_changed_event(
        asset=str(sample.get("asset")),
        site=str(sample.get("site") or "legacy"),
        status=str(sample.get("status") or "UNKNOWN"),
        sample_time=sample.get("sample_time"),
        source=str(sample.get("source") or "monitoring"),
        graph_revision=graph_revision,
        observed_at=now,
    )
    return publish_recovery_lifecycle(database, event, admit=admit)


def publish_dependency_operator_decision(database, edge_id, action, now=None, detail=None):
    from resolver.application.ports.recovery_events import publish_recovery_lifecycle

    detail = detail if isinstance(detail, dict) else {}
    event_type = {
        "reject": "dependency.rejected",
        "confirm": "dependency.confirmed",
    }.get(action, "dependency.changed")
    event = dependency_decision_event(
        event_type=event_type,
        edge_id=str(edge_id),
        action=str(action),
        site=detail.get("site"),
        source_asset=detail.get("source"),
        target_asset=detail.get("target"),
        observed_at=now,
    )
    return publish_recovery_lifecycle(database, event)


def publish_recovery_decision(database, incident, generation, decision, now=None):
    from resolver.application.ports.recovery_events import publish_recovery_lifecycle

    decision = decision if isinstance(decision, dict) else {}
    event = recovery_decision_event(
        incident=str(incident),
        generation=int(generation),
        decision=str(decision.get("decision") or "DIAGNOSE_FIRST"),
        reason=decision.get("reason"),
        site=(decision.get("participants") or {}).get("site") if isinstance(decision.get("participants"), dict) else decision.get("site"),
        target=decision.get("target"),
        observed_at=now,
    )
    return publish_recovery_lifecycle(database, event)


def publish_recovery_learning(database, incident, generation, outcome, now=None):
    from resolver.application.ports.recovery_events import publish_recovery_lifecycle

    if outcome == "RELAPSED":
        event_type = "recovery.relapsed"
    elif outcome == "VERIFIED_SUCCESS":
        event_type = "recovery.stability_verified"
    else:
        event_type = "recovery.learning_updated"
    event = recovery_learning_event(
        event_type=event_type,
        incident=str(incident),
        generation=int(generation),
        outcome=str(outcome),
        observed_at=now,
    )
    published = publish_recovery_lifecycle(database, event)
    if event_type != "recovery.learning_updated":
        follow = recovery_learning_event(
            event_type="recovery.learning_updated",
            incident=str(incident),
            generation=int(generation),
            outcome=str(outcome),
            observed_at=now,
        )
        publish_recovery_lifecycle(database, follow)
    return published


def _affected_incidents(database, asset):
    rows = []
    try:
        with closing(sqlite3.connect(database, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "resolver_cases" not in tables:
                return []
            columns = {row[1] for row in db.execute("PRAGMA table_info(resolver_cases)")}
            if "event" in columns:
                query = "SELECT id, generation, fingerprint, event, phase FROM resolver_cases WHERE phase NOT IN ('resolved') LIMIT ?"
                params = (_FANOUT_LIMIT,)
            elif "incidents" in tables:
                query = """SELECT c.id, c.generation, c.fingerprint, i.event, c.phase
                           FROM resolver_cases c JOIN incidents i ON i.id=c.id
                           WHERE c.phase NOT IN ('resolved') LIMIT ?"""
                params = (_FANOUT_LIMIT,)
            else:
                return []
            for row in db.execute(query, params):
                rows.append(dict(row))
    except sqlite3.Error:
        return []
    affected = []
    for row in rows:
        try:
            event = json.loads(row.get("event") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            event = {}
        labels = event.get("labels") if isinstance(event, dict) else {}
        device = str((labels or {}).get("device") or (labels or {}).get("instance") or "")
        device = device.split(":")[0]
        if not asset or asset == device or device.startswith(asset):
            affected.append(row)
            continue
        if device in _dependent_assets(database, asset):
            affected.append(row)
    return affected[:_FANOUT_LIMIT]


def _dependent_assets(database, asset):
    try:
        from resolver.application.ports.dependency_graph import dependency_port_graph_load, dependency_port_impact
        graph = dependency_port_graph_load(database)
        impact = dependency_port_impact(graph, [asset], {}, None)
    except Exception:
        return set()
    names = set(impact.get("directly_affected") or []) | set(impact.get("indirectly_affected") or [])
    names.add(asset)
    return names


def consume_recovery_lifecycle_event(database, event):
    """Reevaluate open incidents after a dependency lifecycle event. Never dispatch."""
    event = event if isinstance(event, dict) else {}
    event_type = str(event.get("type") or "")
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    if event_type not in (
        "dependency.health_changed",
        "dependency.rejected",
        "dependency.confirmed",
        "dependency.changed",
        "recovery.reevaluation_requested",
    ):
        return {
            "ok": True,
            "reevaluated": 0,
            "ignored": True,
            "physical_writes": False,
            "execution_authorized": False,
            "authority": "none",
        }
    asset = str(payload.get("asset") or payload.get("target_asset") or payload.get("source_asset") or event.get("subject") or "")
    decide = globals().get("adaptive_apply_runtime_decision")
    if not callable(decide):
        from resolver.application.use_cases.adaptive_recovery import adaptive_apply_runtime_decision as decide
    reevaluated = []
    for case in _affected_incidents(database, asset):
        try:
            stored = json.loads(case.get("event") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            stored = {}
        labels = stored.get("labels") if isinstance(stored, dict) else {}
        device = str((labels or {}).get("device") or str((labels or {}).get("instance") or "unknown").split(":")[0])
        target = {
            "kind": (labels or {}).get("kind") or "ubuntu",
            "device": device[:128],
            "unit": (labels or {}).get("unit") or device[:128],
        }
        applied = decide(
            database,
            {"id": case["id"], "generation": case["generation"], "fingerprint": case.get("fingerprint"), "event": case.get("event")},
            target,
            {"emergency_stop": False, "auto_mode": "full"},
            [],
            False,
        )
        reevaluated.append({
            "incident": case["id"],
            "generation": case["generation"],
            "decision": (applied.get("decision") or {}).get("decision"),
            "block_dispatch": applied.get("block_dispatch"),
        })
    return {
        "ok": True,
        "persisted": True,
        "reevaluated": len(reevaluated),
        "decisions": reevaluated,
        "physical_writes": False,
        "execution_authorized": False,
        "authority": "none",
    }


def make_recovery_lifecycle_consumer(database):
    def handler(event):
        delivery = event.get("__delivery__") if isinstance(event, dict) else None
        if delivery is None:
            raise RuntimeError("unfenced_protected_effect_forbidden")
        return consume_recovery_lifecycle_event(database, event)

    return handler


def register_recovery_lifecycle_consumer(database, bus):
    if bus is None or not hasattr(bus, "register_consumer"):
        return {"registered": False, "reason": "event_bus_unbound", "authority": "none"}
    result = bus.register_consumer(
        consumer_id="recovery.lifecycle",
        handler=make_recovery_lifecycle_consumer(database),
        idempotency_key="recovery.lifecycle",
        mutates=False,
        event_types=None,
        require_durable_ack=True,
        kind="observational",
        allowed_projections=("infrastructure", "incident"),
    )
    return {"registered": True, "result": result, "authority": "none", "physical_writes": False}


def drain_recovery_event_bus(database):
    bus = recovery_event_bus(database)
    tick = globals().get("run_event_bus_tick")
    if bus is None:
        return {"drained": False, "reason": "event_bus_unbound", "authority": "none", "physical_writes": False}
    if not callable(tick):
        try:
            from resolver.application.orchestration.event_bus_runtime import run_event_bus_tick as tick
        except Exception:
            tick = None
    if not callable(tick):
        return {"drained": False, "reason": "event_bus_tick_unavailable", "authority": "none", "physical_writes": False}
    result = tick(event_bus=bus, publish=False, drain=True)
    result["physical_writes"] = False
    result["execution_authorization"] = False
    result["authority"] = "none"
    return result
