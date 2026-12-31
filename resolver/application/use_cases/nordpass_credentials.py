"""NordPass enrollment, status, provisioning, and grouped credential failures."""
import os
import time
from pathlib import Path

from resolver.application.ports.integration_management import integration_port_nordpass, integration_port_store
from resolver.application.use_cases.workspace_events import workspace_publish_event
from resolver.domain.credentials.credential_bindings import credential_binding_validate
from resolver.domain.credentials.credential_health import credential_failure_explanation, credential_health_classify
from resolver.domain.credentials.profiles import nordpass_item_id_valid


def nordpass_provider_status():
    return integration_port_nordpass("nordpass_provider_status")


def nordpass_runtime_mode():
    return integration_port_nordpass("nordpass_runtime_mode")


def nordpass_item_metadata(item_id):
    return integration_port_nordpass("nordpass_item_metadata", item_id)


def nordpass_folder_metadata(folder):
    return integration_port_nordpass("nordpass_folder_metadata", folder)


def nordpass_read_field(item_id, field="password", account=None):
    return integration_port_nordpass("nordpass_read_field", item_id, field, account=account)


def nordpass_credentials_status(database):
    store = integration_port_store(database)
    status = nordpass_provider_status()
    profiles = [row for row in store.list_profiles() if row.get("secret_provider") == "nordpass"]
    integrations = store.list_integrations()
    bindings = [item for item in integrations if item.get("credential_profile") in {row["id"] for row in profiles}]
    expiring = [row["id"] for row in profiles if row.get("expires_at")]
    affected = []
    for item in bindings:
        diagnostic = store.latest_diagnostic(item["id"]) or {}
        if diagnostic.get("state") in ("AUTHENTICATION_FAILED", "CREDENTIAL_UNAVAILABLE", "CREDENTIAL_EXPIRED"):
            affected.append(item["id"])
    status.update({
        "enrolled_credentials": len(profiles),
        "active_bindings": len(bindings),
        "expiring_credentials": expiring,
        "affected_integrations": affected,
        "last_sync": store.nordpass_last_sync(),
        "folder": os.environ.get("INFRAOPS_NORDPASS_FOLDER") or "InfraOps",
        "folder_is_not_access_control": True,
        "secrets_returned": False,
        "browser_secret_entry": False,
    })
    return status


def nordpass_credentials_validate(database, *, actor):
    status = nordpass_credentials_status(database)
    store = integration_port_store(database)
    store.audit(actor, "nordpass_validated", "nordpass", {"cli_available": status["cli_available"], "mode": status["runtime_mode"]})
    event = "credential.provider_restored" if status.get("authenticated") and status.get("vault_locked") is False else "credential.provider_unavailable"
    if status.get("vault_locked"):
        event = "credential.vault_locked"
    workspace_publish_event(database, event, "nordpass", {"mode": status["runtime_mode"], "cli_available": status["cli_available"]})
    return status


def nordpass_credentials_refresh_metadata(database, *, actor):
    store = integration_port_store(database)
    folder = os.environ.get("INFRAOPS_NORDPASS_FOLDER") or "InfraOps"
    enrolled = {row.get("secret_ref"): row for row in store.list_profiles() if row.get("secret_provider") == "nordpass"}
    refreshed = []
    try:
        listed = nordpass_folder_metadata(folder)
    except RuntimeError as exc:
        health = credential_health_classify(str(exc))
        workspace_publish_event(database, "credential.provider_unavailable", "nordpass", {"state": health["state"]})
        raise
    for item in listed:
        profile = enrolled.get(item.get("id"))
        if not profile:
            continue
        refreshed.append({"profile_id": profile["id"], "item_id": item.get("id"), "title": item.get("title"), "type": item.get("type")})
    store.nordpass_mark_sync(time.time())
    store.audit(actor, "nordpass_metadata_refreshed", "nordpass", {"count": len(refreshed)})
    return {"items": refreshed, "unrelated_items_omitted": True, "secrets_returned": False}


def nordpass_credentials_enroll(database, payload, *, actor, role):
    if role not in ("admin", "machine"):
        raise PermissionError("unauthorized")
    item_id = payload.get("nordpass_item_id") or payload.get("secret_ref")
    if not nordpass_item_id_valid(item_id):
        raise ValueError("invalid_nordpass_item_id")
    account = payload.get("nordpass_account") or os.environ.get("INFRAOPS_NORDPASS_ACCOUNT")
    if not account:
        raise ValueError("nordpass_account_required")
    metadata = None
    if nordpass_runtime_mode() == "NORDPASS_DIRECT":
        metadata = nordpass_item_metadata(item_id)
        folder = os.environ.get("INFRAOPS_NORDPASS_FOLDER") or "InfraOps"
        if metadata.get("folder") and metadata.get("folder") != folder:
            raise PermissionError("unauthorized_item")
    from resolver.application.use_cases.credential_manager import credential_manager_add
    created = credential_manager_add(
        database,
        {
            "id": payload.get("id"),
            "display_name": payload.get("display_name") or payload.get("id"),
            "credential_type": payload.get("credential_type") or "api_token",
            "secret_provider": "nordpass",
            "secret_ref": item_id,
            "nordpass_account": account,
            "nordpass_item_id": item_id,
            "allowed_integrations": payload.get("allowed_integrations") or [],
            "allowed_targets": payload.get("allowed_targets") or [],
            "environment": payload.get("environment") or "default",
            "site": payload.get("site") or "default",
        },
        actor=actor,
        role=role,
        secret=None,
        source="cli",
    )
    store = integration_port_store(database)
    store.audit(actor, "nordpass_enrolled", created["id"], {"item_id": item_id, "account": account})
    workspace_publish_event(database, "credential.reference_changed", created["id"], {"provider": "nordpass", "item_id": item_id})
    created["nordpass_metadata"] = metadata
    created["secrets_returned"] = False
    return created


def nordpass_credentials_provision(database, profile_id, *, actor, role, field="password"):
    if role not in ("admin", "machine"):
        raise PermissionError("unauthorized")
    if nordpass_runtime_mode() == "EXISTING_EXTERNAL_SECRET":
        raise ValueError("provisioning_not_used_in_external_mode")
    store = integration_port_store(database)
    profile = store.get_profile(profile_id)
    if not profile or profile.get("secret_provider") != "nordpass":
        raise KeyError("unknown_credential")
    secret = nordpass_read_field(profile["secret_ref"], field, account=profile.get("nordpass_account"))
    root = Path(os.environ.get("INFRAOPS_SECRET_DIR") or "/run/secrets")
    root.mkdir(parents=True, exist_ok=True)
    target = root / profile["secret_ref"]
    target.write_bytes(secret)
    os.chmod(target, 0o600)
    store.audit(actor, "nordpass_provisioned", profile_id, {"runtime_mode": "NORDPASS_PROVISIONED", "bytes_written": True})
    workspace_publish_event(database, "credential.reference_changed", profile_id, {"runtime_mode": "NORDPASS_PROVISIONED"})
    return {
        "profile_id": profile_id,
        "runtime_mode": "NORDPASS_PROVISIONED",
        "provisioned": True,
        "reprovision_required_after_rotation": True,
        "automatic_synchronization": False,
        "secrets_returned": False,
    }


def nordpass_credentials_bind(database, payload, *, actor, role):
    if role not in ("admin", "machine", "operator"):
        raise PermissionError("unauthorized")
    store = integration_port_store(database)
    profile = store.get_profile(payload.get("profile_id"))
    binding = credential_binding_validate(payload, profile)
    integration = store.get_integration(binding["integration_id"])
    if not integration:
        raise KeyError("unknown_integration")
    integration["credential_profile"] = profile["id"]
    store.save_integration({
        "id": integration["id"],
        "owner": integration["owner"],
        "enabled": integration.get("enabled"),
        "draft": integration.get("draft"),
        "config_version": integration.get("config_version") or 1,
        "updated": time.time(),
        "payload": {key: value for key, value in integration.items() if key not in ("id", "owner", "enabled", "draft", "config_version", "updated")},
    })
    store.audit(actor, "credential_binding_changed", profile["id"], {"integration_id": integration["id"]})
    workspace_publish_event(database, "credential.binding_changed", profile["id"], {"integration_id": integration["id"]})
    return {"bound": True, "binding": binding, "secrets_returned": False}


def nordpass_credentials_failure_group(database):
    store = integration_port_store(database)
    groups = {}
    for item in store.list_integrations():
        diagnostic = store.latest_diagnostic(item["id"]) or {}
        state = diagnostic.get("state")
        if state not in ("AUTHENTICATION_FAILED", "CREDENTIAL_UNAVAILABLE", "CREDENTIAL_EXPIRED"):
            continue
        profile_id = item.get("credential_profile") or "unbound"
        groups.setdefault(profile_id, []).append(item["id"])
    findings = []
    for profile_id, affected in groups.items():
        profile = store.get_profile(profile_id) if profile_id != "unbound" else None
        health = credential_health_classify("CREDENTIAL_MISSING" if not profile or profile.get("secret_provider") == "nordpass" else "AUTHENTICATION_FAILED")
        findings.append({
            "root_cause": "nordpass_credential_unavailable" if (profile or {}).get("secret_provider") == "nordpass" else "shared_credential_failure",
            "profile_id": profile_id,
            "affected_integrations": affected,
            "affected_count": len(affected),
            "explanation": credential_failure_explanation(health["state"], len(affected)),
            "recommend_infrastructure_restart": False,
            "separate_outage_incidents": False,
        })
    return {"groups": findings, "secrets_returned": False}


def nordpass_compatible_profiles(database, *, integration_type, environment="default", site="default", actor=None, role="admin"):
    store = integration_port_store(database)
    owner = None if role in ("admin", "machine") else actor
    rows = []
    for profile in store.list_profiles(owner):
        if profile.get("state") not in (None, "active", "rotating"):
            continue
        allowed = profile.get("allowed_integrations") or []
        if allowed and integration_type not in allowed:
            continue
        if profile.get("environment") not in (None, "default", environment):
            continue
        if profile.get("site") not in (None, "default", site):
            continue
        rows.append({
            "id": profile["id"],
            "display_name": profile.get("display_name"),
            "credential_type": profile.get("credential_type"),
            "secret_provider": profile.get("secret_provider"),
            "environment": profile.get("environment"),
            "site": profile.get("site"),
        })
    return {"profiles": rows, "automatic_credential_attempts": False, "secrets_returned": False}
