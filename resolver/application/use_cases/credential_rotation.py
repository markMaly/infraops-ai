"""Staged credential rotation with impact preview and rollback."""
import sqlite3
import time
from contextlib import closing

from resolver.application.ports.integration_management import integration_port_secret_provider, integration_port_store
from resolver.application.use_cases.connection_diagnostics import connection_diagnostics_run
from resolver.application.use_cases.workspace_events import workspace_publish_event


def credential_rotation_store(database):
    return integration_port_store(database)


def credential_rotation_impact(database, profile_id):
    store = credential_rotation_store(database)
    profile = store.get_profile(profile_id)
    if not profile:
        raise KeyError("unknown_credential")
    integrations = [item for item in store.list_integrations() if item.get("credential_profile") == profile_id]
    return {
        "profile_id": profile_id,
        "referencing_integrations": [item["id"] for item in integrations],
        "affected_infrastructure": [item.get("endpoint") for item in integrations],
        "dependent_monitoring": [item["id"] for item in integrations if item.get("monitoring_enabled")],
        "active_operations": [],
        "potential_impact": "Integrations using this credential must revalidate before recovery plans execute.",
        "secrets_returned": False,
    }


def credential_rotation_stage(database, profile_id, new_secret, *, actor, role, now=None):
    if role not in ("admin", "machine"):
        raise PermissionError("unauthorized")
    store = credential_rotation_store(database)
    profile = store.get_profile(profile_id)
    if not profile or profile.get("state") == "revoked":
        raise ValueError("credential_not_rotatable")
    stamp = time.time() if now is None else now
    version = int(profile["version"]) + 1
    secret_ref = profile_id + "-v" + str(version)
    provider = integration_port_secret_provider(profile["secret_provider"], store)
    provider.put(secret_ref, new_secret if isinstance(new_secret, bytes) else str(new_secret).encode("utf-8"))
    # Persist staged version without activating it.
    store.save_profile({
        **{k: profile.get(k) for k in ("owner", "expires_at", "last_validated")},
        "id": profile_id,
        "owner": profile["owner"],
        "metadata": profile,
        "provider": profile["secret_provider"],
        "secret_ref": profile["secret_ref"],
        "version": profile["version"],
        "state": "rotating",
        "created": profile["created"],
        "updated": stamp,
        "last_rotated": profile.get("last_rotated"),
    })
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "INSERT OR REPLACE INTO credential_secret_versions(profile_id,version,secret_ref,state,created) VALUES (?,?,?,?,?)",
            (profile_id, version, secret_ref, "staged", stamp),
        )
        db.commit()
    return {"staged": True, "version": version, "activated": False, "impact": credential_rotation_impact(database, profile_id), "secrets_returned": False}


def credential_rotation_validate(database, profile_id, version, *, observed=None):
    store = credential_rotation_store(database)
    profile = store.get_profile(profile_id)
    integrations = [item for item in store.list_integrations() if item.get("credential_profile") == profile_id]
    results = []
    for item in integrations:
        results.append({"integration": item["id"], "diagnostic": connection_diagnostics_run(database, item, observed=observed)})
    ok = all(row["diagnostic"]["state"] == "HEALTHY" for row in results) if results else True
    return {"version": version, "validated": ok, "results": results, "secrets_returned": False}


def credential_rotation_activate(database, profile_id, version, *, actor, role, observed=None, now=None):
    if role not in ("admin", "machine"):
        raise PermissionError("unauthorized")
    validation = credential_rotation_validate(database, profile_id, version, observed=observed)
    if not validation["validated"]:
        return {"activated": False, "reason": "validation_failed", "validation": validation}
    store = credential_rotation_store(database)
    profile = store.get_profile(profile_id)
    stamp = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        row = db.execute(
            "SELECT secret_ref,state FROM credential_secret_versions WHERE profile_id=? AND version=?",
            (profile_id, version),
        ).fetchone()
    if not row or row[1] not in ("staged", "active"):
        raise ValueError("staged_version_missing")
    previous = profile["version"]
    store.save_profile({
        "id": profile_id, "owner": profile["owner"], "metadata": profile, "provider": profile["secret_provider"],
        "secret_ref": row[0], "version": version, "state": "active", "created": profile["created"],
        "updated": stamp, "last_rotated": stamp, "last_validated": stamp, "expires_at": profile.get("expires_at"),
    })
    workspace_publish_event(database, "credential.rotated", profile_id, {"version": version, "previous": previous}, now=stamp)
    store.audit(actor, "credential_rotated", profile_id, {"version": version})
    return {"activated": True, "version": version, "previous_version": previous, "validation": validation, "secrets_returned": False}


def credential_rotation_rollback(database, profile_id, *, actor, role):
    if role not in ("admin", "machine"):
        raise PermissionError("unauthorized")
    store = credential_rotation_store(database)
    profile = store.get_profile(profile_id)
    if not profile or profile.get("state") == "revoked":
        raise ValueError("revoked_credential_not_restored")
    previous = int(profile["version"]) - 1
    if previous < 1:
        raise ValueError("no_previous_version")
    with closing(sqlite3.connect(database)) as db:
        row = db.execute(
            "SELECT secret_ref,state FROM credential_secret_versions WHERE profile_id=? AND version=?",
            (profile_id, previous),
        ).fetchone()
    if not row or row[1] == "revoked":
        raise ValueError("previous_version_unavailable")
    store.save_profile({
        "id": profile_id, "owner": profile["owner"], "metadata": profile, "provider": profile["secret_provider"],
        "secret_ref": row[0], "version": previous, "state": "active", "created": profile["created"],
        "updated": time.time(), "last_rotated": profile.get("last_rotated"), "expires_at": profile.get("expires_at"),
    })
    store.audit(actor, "credential_rollback", profile_id, {"version": previous})
    return {"rolled_back": True, "version": previous, "secrets_returned": False}
