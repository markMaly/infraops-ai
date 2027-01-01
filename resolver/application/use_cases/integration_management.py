"""Unified integration management over the honest adapter catalog."""
import time

from resolver.application.ports.integration_management import integration_port_store
from resolver.application.use_cases.connection_diagnostics import connection_diagnostics_run
from resolver.application.use_cases.workspace_events import workspace_publish_event
from resolver.domain.integrations.catalog import integration_catalog_entries, integration_catalog_require_adapter
from resolver.domain.integrations.health import integration_health_explain


def integration_management_open_store(database):
    return integration_port_store(database)


def integration_management_catalog(query=None):
    return {"integrations": integration_catalog_entries(query), "unsupported_claimed": False, "secrets_returned": False}


def _public_integration(database, record):
    store = integration_management_open_store(database)
    latest = store.latest_diagnostic(record["id"]) or {}
    profile = store.get_profile(record.get("credential_profile")) if record.get("credential_profile") else None
    state = "DISABLED" if not record.get("enabled") else (latest.get("state") or "UNKNOWN")
    health = integration_health_explain(state)
    return {
        "id": record["id"],
        "display_name": record.get("display_name") or record["id"],
        "integration_type": record.get("integration_type"),
        "environment": record.get("environment") or "default",
        "site": record.get("site") or "default",
        "endpoint": record.get("endpoint"),
        "credential_profile": record.get("credential_profile"),
        "connection_state": health["state"],
        "authentication_state": health["state"] if health["state"] in ("AUTHENTICATION_FAILED", "HEALTHY") else "UNKNOWN",
        "authorization_state": "AUTHORIZATION_FAILED" if health["state"] == "AUTHORIZATION_FAILED" else "UNKNOWN",
        "available_capabilities": record.get("available_capabilities") or [],
        "enabled_capabilities": record.get("enabled_capabilities") or [],
        "monitoring_enabled": record.get("monitoring_enabled") is True,
        "recovery_enabled": False if record.get("recovery_enabled") is not True else True,
        "last_successful_connection": record.get("last_successful_connection"),
        "last_failed_connection": record.get("last_failed_connection"),
        "last_diagnostic": latest,
        "dependent_services": record.get("dependent_services") or [],
        "configuration_version": record.get("config_version") or 1,
        "credential_version": None if not profile else profile.get("version"),
        "synchronization_state": record.get("synchronization_state") or "idle",
        "enabled": bool(record.get("enabled")),
        "draft": bool(record.get("draft")),
        "health": health,
        "secrets_returned": False,
    }


def integration_management_list(database, *, actor, role, query=None):
    store = integration_management_open_store(database)
    owner = None if role in ("admin", "machine") else actor
    rows = [_public_integration(database, item) for item in store.list_integrations(owner)]
    if query:
        needle = query.lower()
        rows = [row for row in rows if needle in json_hay(row)]
    return {"integrations": rows, "catalog": integration_catalog_entries(query), "secrets_returned": False}


def json_hay(row):
    return " ".join(str(row.get(key) or "") for key in ("id", "display_name", "integration_type", "endpoint", "site")).lower()


def _next_config_version(previous, payload):
    requested = int(payload.get("config_version") or 1)
    if not previous:
        return requested
    changed = any(
        (previous.get(field) or None) != (payload.get(field) or previous.get(field) or None)
        for field in ("endpoint", "credential_profile", "environment", "site")
    )
    current = int(previous.get("config_version") or 1)
    return current + 1 if changed else max(current, requested)


def integration_management_save(database, payload, *, actor, role, activate=False, now=None):
    if role not in ("admin", "machine", "operator"):
        raise PermissionError("unauthorized")
    spec = integration_catalog_require_adapter(payload.get("integration_type"))
    stamp = time.time() if now is None else now
    store = integration_management_open_store(database)
    ident = payload.get("id")
    if not ident:
        raise ValueError("invalid_integration_id")
    profile_id = payload.get("credential_profile")
    if profile_id:
        profile = store.get_profile(profile_id)
        if not profile:
            raise ValueError("unknown_credential")
        if role not in ("admin", "machine") and profile.get("owner") != actor:
            raise PermissionError("unauthorized_credential_assignment")
        allowed = profile.get("allowed_integrations") or []
        if allowed and payload.get("integration_type") not in allowed:
            raise PermissionError("credential_scope_mismatch")
        if profile.get("environment") not in (None, "default", payload.get("environment") or "default"):
            raise PermissionError("credential_scope_mismatch")
    previous = store.get_integration(ident) if ident else None
    draft = not activate
    if activate:
        if not payload.get("endpoint") or not profile_id:
            raise ValueError("incomplete_configuration")
        if payload.get("recovery_enabled") is True and payload.get("monitoring_enabled") is not True:
            # Recovery cannot be granted implicitly; require explicit monitoring-independent confirmation.
            if payload.get("recovery_confirmed") is not True:
                raise ValueError("recovery_requires_explicit_confirmation")
    record = {
        "id": ident,
        "owner": actor,
        "enabled": bool(activate),
        "draft": draft,
        "config_version": _next_config_version(previous, payload),
        "updated": stamp,
        "payload": {
            "display_name": payload.get("display_name") or ident,
            "integration_type": payload.get("integration_type"),
            "environment": payload.get("environment") or "default",
            "site": payload.get("site") or "default",
            "endpoint": payload.get("endpoint"),
            "credential_profile": profile_id,
            "available_capabilities": list(spec["capabilities"]),
            "enabled_capabilities": payload.get("enabled_capabilities") or [],
            "monitoring_enabled": payload.get("monitoring_enabled") is True,
            "recovery_enabled": payload.get("recovery_enabled") is True and payload.get("recovery_confirmed") is True,
            "dependent_services": payload.get("dependent_services") or [],
            "expected_host_fingerprint": payload.get("expected_host_fingerprint"),
            "expected_identity": payload.get("expected_identity"),
            "jira": payload.get("jira") or {},
        },
    }
    store.save_integration(record)
    event = "integration.configured" if draft else "integration.enabled"
    workspace_publish_event(database, event, ident, {"type": payload.get("integration_type"), "draft": draft}, now=stamp)
    store.audit(actor, event, ident, {"draft": draft, "type": payload.get("integration_type")}, now=stamp)
    return _public_integration(database, store.get_integration(ident))


def integration_management_test(database, integration_id, *, observed=None, now=None):
    store = integration_management_open_store(database)
    record = store.get_integration(integration_id)
    if not record:
        raise KeyError("unknown_integration")
    if record.get("integration_type") == "jira" and isinstance(observed, dict):
        observed = dict(observed)
        observed["created_issue"] = False
    previous = (store.latest_diagnostic(integration_id) or {}).get("state")
    result = connection_diagnostics_run(database, record, observed=observed, now=now)
    result["jira_issue_created"] = False
    event = "connection.verified" if result["state"] == "HEALTHY" else "connection.failed"
    if result["state"] == "AUTHENTICATION_FAILED":
        event = "authentication.failed"
    workspace_publish_event(database, event, integration_id, {"state": result["state"]}, now=now, occurrence=str(now or "") + ":" + str(result["state"]))
    workspace_publish_event(
        database,
        "integration.health_changed",
        integration_id,
        {"state": result["state"], "previous": previous},
        now=now,
        occurrence=str(now or "") + ":" + str(previous) + ":" + str(result["state"]),
    )
    return result


def integration_management_disable(database, integration_id, *, actor):
    store = integration_management_open_store(database)
    record = store.get_integration(integration_id)
    if not record:
        raise KeyError("unknown_integration")
    record_save = {
        "id": integration_id, "owner": record["owner"], "enabled": False, "draft": record.get("draft"),
        "config_version": record.get("config_version") or 1, "updated": time.time(),
        "payload": {k: v for k, v in record.items() if k not in ("id", "owner", "enabled", "draft", "config_version", "updated")},
    }
    store.save_integration(record_save)
    workspace_publish_event(database, "integration.disabled", integration_id, {"enabled": False})
    store.audit(actor, "integration_disabled", integration_id, {"enabled": False})
    return _public_integration(database, store.get_integration(integration_id))


def integration_management_remove(database, integration_id, *, actor):
    store = integration_management_open_store(database)
    record = store.get_integration(integration_id)
    if not record:
        raise KeyError("unknown_integration")
    if record.get("enabled"):
        raise ValueError("disable_before_remove")
    integration_management_disable(database, integration_id, actor=actor)
    return {"removed": False, "disabled": True, "reason": "safe_remove_disables_and_retains_audit"}
