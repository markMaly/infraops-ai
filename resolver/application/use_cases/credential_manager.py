"""Credential profile lifecycle. Secret material stays inside trusted providers."""
import json
import sqlite3
import time
from contextlib import closing

from resolver.application.ports.integration_management import integration_port_secret_provider, integration_port_store
from resolver.application.use_cases.workspace_events import workspace_publish_event
from resolver.domain.credentials.profiles import (
    credential_browser_secret_entry_allowed,
    credential_entry_mode,
    credential_profile_public,
    credential_profile_validate,
)
from resolver.domain.workspace.untrusted_input import workspace_redact_text


def credential_manager_entry_policy():
    return {
        "entry_mode": credential_entry_mode(),
        "browser_secret_entry": credential_browser_secret_entry_allowed(),
    }


def credential_manager_store(database):
    return integration_port_store(database)


def credential_manager_list(database, *, actor, role):
    store = credential_manager_store(database)
    owner = None if role in ("admin", "machine") else actor
    rows = []
    integrations = store.list_integrations()
    for profile in store.list_profiles(owner):
        refs = [item["id"] for item in integrations if item.get("credential_profile") == profile["id"]]
        public = credential_profile_public(profile)
        public["usage_count"] = len(refs)
        public["referencing_services"] = refs
        public["health_state"] = profile.get("state") or "UNKNOWN"
        rows.append(public)
    return {"profiles": rows, "entry_mode": credential_entry_mode(), "browser_secret_entry": credential_browser_secret_entry_allowed(), "secrets_returned": False}


def credential_manager_add(database, payload, *, actor, role, secret=None, source="cli", now=None):
    if role not in ("admin", "machine", "operator"):
        raise PermissionError("unauthorized")
    if source == "browser" and secret is not None and not credential_browser_secret_entry_allowed():
        raise PermissionError("browser_secret_entry_disabled")
    if source == "browser" and credential_entry_mode() == "EXTERNAL_ONLY" and secret is not None:
        raise PermissionError("external_only")
    stamp = time.time() if now is None else now
    meta = credential_profile_validate(payload, owner=actor if role != "admin" else (payload.get("owner") or actor))
    store = credential_manager_store(database)
    if store.get_profile(meta["id"]):
        raise ValueError("credential_exists")
    secret_ref = payload.get("secret_ref") or ("cred-" + meta["id"] + "-v1")
    if meta["secret_provider"] == "nordpass":
        if secret is not None:
            raise ValueError("nordpass_secret_entry_forbidden")
        secret_ref = payload.get("secret_ref") or payload.get("nordpass_item_id")
        from resolver.domain.credentials.profiles import nordpass_item_id_valid
        if not nordpass_item_id_valid(secret_ref):
            raise ValueError("invalid_nordpass_item_id")
        if not meta.get("nordpass_account"):
            raise ValueError("nordpass_account_required")
    elif secret is not None:
        provider = integration_port_secret_provider(meta["secret_provider"], store)
        provider.put(secret_ref, secret if isinstance(secret, bytes) else str(secret).encode("utf-8"))
    elif meta["secret_provider"] in ("environment", "docker_file", "vault"):
        secret_ref = payload.get("secret_ref") or meta["id"]
        provider = integration_port_secret_provider(meta["secret_provider"], store)
        if not provider.available():
            raise RuntimeError(meta["secret_provider"] + "_unavailable")
    else:
        raise ValueError("secret_required")
    record = {
        "id": meta["id"],
        "owner": meta["owner"],
        "metadata": meta,
        "provider": meta["secret_provider"],
        "secret_ref": secret_ref,
        "version": 1,
        "state": "active",
        "created": stamp,
        "updated": stamp,
        "expires_at": meta.get("expires_at"),
    }
    store.save_profile(record)
    store.audit(actor, "credential_created", meta["id"], {"provider": meta["secret_provider"], "type": meta["credential_type"]}, now=stamp)
    workspace_publish_event(database, "credential.profile_created", meta["id"], {"provider": meta["secret_provider"], "version": 1}, now=stamp)
    return credential_profile_public(store.get_profile(meta["id"]))


def credential_manager_resolve_secret(database, profile_id, *, purpose="monitoring"):
    """Trusted backend only. Never call from HTTP response builders."""
    store = credential_manager_store(database)
    profile = store.get_profile(profile_id)
    if not profile or profile.get("state") in ("disabled", "revoked"):
        raise KeyError("credential_unavailable")
    from resolver.application.use_cases.credential_resolver import credential_resolver_secret
    return credential_resolver_secret(database, profile_id, purpose=purpose)


def credential_manager_disable(database, profile_id, *, actor, role):
    store = credential_manager_store(database)
    profile = store.get_profile(profile_id)
    if not profile:
        raise KeyError("unknown_credential")
    if role not in ("admin", "machine") and profile.get("owner") != actor:
        raise PermissionError("unauthorized")
    profile_record = {
        "id": profile_id, "owner": profile["owner"], "metadata": profile, "provider": profile["secret_provider"],
        "secret_ref": profile["secret_ref"], "version": profile["version"], "state": "disabled",
        "created": profile["created"], "updated": time.time(), "expires_at": profile.get("expires_at"),
        "last_validated": profile.get("last_validated"), "last_rotated": profile.get("last_rotated"),
    }
    store.save_profile(profile_record)
    store.audit(actor, "credential_disabled", profile_id, {"state": "disabled"})
    workspace_publish_event(database, "credential.revoked", profile_id, {"state": "disabled"})
    return credential_profile_public(store.get_profile(profile_id))


def credential_manager_remove(database, profile_id, *, actor, role):
    store = credential_manager_store(database)
    profile = store.get_profile(profile_id)
    if not profile:
        raise KeyError("unknown_credential")
    refs = [item["id"] for item in store.list_integrations() if item.get("credential_profile") == profile_id]
    if refs:
        raise ValueError("credential_in_use")
    return credential_manager_disable(database, profile_id, actor=actor, role=role)


def credential_manager_export(database, *, actor, role):
    listing = credential_manager_list(database, actor=actor, role=role)
    blob = json.dumps(listing, sort_keys=True)
    if any(word in blob.lower() for word in ("password=", "begin private", "token=")):
        raise RuntimeError("secret_export_blocked")
    return {"export": listing, "secrets_included": False, "redacted": workspace_redact_text(blob, 200) is not None}


def credential_manager_migrate_legacy(database, *, actor="migration"):
    """Create profile references for existing integration_credentials rows without exposing secrets."""
    store = credential_manager_store(database)
    migrated = []
    with closing(sqlite3.connect(database)) as db:
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='integration_credentials'").fetchone()
        rows = db.execute("SELECT integration, device FROM integration_credentials").fetchall() if exists else []
    for integration, device in rows:
        profile_id = "legacy-" + integration + "-" + device
        if store.get_profile(profile_id):
            continue
        stamp = time.time()
        meta = {
            "id": profile_id, "display_name": profile_id, "description": "Migrated legacy integration credential",
            "credential_type": "api_token", "secret_provider": "encrypted_local", "environment": "default", "site": "default",
            "allowed_integrations": [integration], "allowed_targets": [device], "owner": actor,
        }
        store.save_profile({
            "id": profile_id, "owner": actor, "metadata": meta, "provider": "encrypted_local",
            "secret_ref": "legacy:" + integration + ":" + device, "version": 1, "state": "active",
            "created": stamp, "updated": stamp,
        })
        migrated.append(profile_id)
    return {"migrated": migrated, "secrets_returned": False, "legacy_table_preserved": True}
