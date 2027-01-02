"""Staged credential rotation with trusted validation and transactional activation."""
import hashlib
import json
import time
import uuid

from resolver.application.ports.integration_management import integration_port_secret_provider, integration_port_store
from resolver.application.use_cases.connection_diagnostics import connection_diagnostics_run
from resolver.application.use_cases.workspace_events import workspace_publish_event

EVIDENCE_MAX_AGE_SECONDS = 300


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


def _authorized_integrations(store, profile):
    allowed = set(profile.get("allowed_integrations") or [])
    rows = []
    for item in store.list_integrations():
        if item.get("credential_profile") != profile["id"]:
            continue
        if item.get("enabled") is False and item.get("draft") is not True:
            continue
        kind = item.get("integration_type")
        if allowed and kind not in allowed:
            continue
        rows.append(item)
    return rows


def credential_rotation_resolve_staged_secret(database, profile_id, version):
    """Trusted backend only. Resolves the exact staged version, never a client secret."""
    store = credential_rotation_store(database)
    profile = store.get_profile(profile_id)
    if not profile or profile.get("state") in ("disabled", "revoked"):
        raise KeyError("credential_unavailable")
    row = store.get_secret_version(profile_id, version)
    if not row or row["state"] not in ("staged", "active"):
        raise ValueError("staged_version_missing")
    provider = integration_port_secret_provider(profile["secret_provider"], store)
    secret = provider.get(row["secret_ref"])
    if not secret:
        raise RuntimeError("CREDENTIAL_UNAVAILABLE")
    return secret


def credential_rotation_stage(database, profile_id, new_secret, *, actor, role, now=None):
    if role not in ("admin", "machine"):
        raise PermissionError("unauthorized")
    store = credential_rotation_store(database)
    profile = store.get_profile(profile_id)
    if not profile or profile.get("state") in ("revoked", "disabled"):
        raise ValueError("credential_not_rotatable")
    if profile.get("secret_provider") == "nordpass":
        from resolver.application.use_cases.nordpass_credentials import nordpass_credentials_status
        status = nordpass_credentials_status(database)
        if status.get("runtime_mode") == "NORDPASS_DIRECT" and status.get("unattended") is True:
            raise PermissionError("nordpass_unattended_direct_forbidden")
    stamp = time.time() if now is None else now
    version = int(profile["version"]) + 1
    secret_ref = profile_id + "-v" + str(version)
    provider = integration_port_secret_provider(profile["secret_provider"], store)
    if profile.get("secret_provider") in ("environment", "docker_file", "vault"):
        raise ValueError("external_secret_requires_reprovision")
    provider.put(secret_ref, new_secret if isinstance(new_secret, bytes) else str(new_secret).encode("utf-8"))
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
    store.save_secret_version(profile_id, version, secret_ref, "staged", now=stamp)
    return {"staged": True, "version": version, "activated": False, "impact": credential_rotation_impact(database, profile_id), "secrets_returned": False}


def _evidence_digest(profile_id, version, integration, result, stamp):
    material = {
        "profile_id": profile_id,
        "version": int(version),
        "integration_id": integration["id"],
        "target_identity": integration.get("endpoint") or integration["id"],
        "config_revision": int(integration.get("config_version") or 1),
        "state": result.get("state"),
        "validated_at": stamp,
    }
    return hashlib.sha256(json.dumps(material, sort_keys=True, default=str).encode()).hexdigest()


def credential_rotation_validate(database, profile_id, version, *, observed=None, now=None):
    if observed:
        raise ValueError("client_observation_untrusted")
    stamp = time.time() if now is None else now
    store = credential_rotation_store(database)
    profile = store.get_profile(profile_id)
    if not profile:
        raise KeyError("unknown_credential")
    row = store.get_secret_version(profile_id, version)
    if not row or row["state"] not in ("staged", "active"):
        return {"version": version, "validated": False, "reason": "staged_version_missing", "results": [], "secrets_returned": False}
    try:
        secret = credential_rotation_resolve_staged_secret(database, profile_id, version)
    except Exception:
        return {"version": version, "validated": False, "reason": "staged_secret_unavailable", "results": [], "secrets_returned": False}
    integrations = _authorized_integrations(store, profile)
    if not integrations:
        return {"version": version, "validated": False, "reason": "zero_validated_targets", "results": [], "secrets_returned": False}
    results = []
    evidence = []
    for item in integrations:
        diagnostic = connection_diagnostics_run(database, item, observed=None, now=stamp, secret=secret)
        results.append({"integration": item["id"], "diagnostic": diagnostic, "config_revision": item.get("config_version") or 1})
        evidence.append({
            "profile_id": profile_id,
            "version": int(version),
            "integration_id": item["id"],
            "target_identity": item.get("endpoint") or item["id"],
            "config_revision": int(item.get("config_version") or 1),
            "state": diagnostic.get("state"),
            "evidence_digest": _evidence_digest(profile_id, version, item, diagnostic, stamp),
        })
    store.save_rotation_evidence(evidence, now=stamp)
    ok = all(row["diagnostic"]["state"] == "HEALTHY" for row in results)
    return {
        "version": int(version),
        "validated": ok,
        "reason": None if ok else "validation_failed",
        "results": results,
        "validated_at": stamp,
        "secrets_returned": False,
        "active_version_preserved": True,
    }


def _evidence_fresh(store, profile, version, stamp):
    integrations = _authorized_integrations(store, profile)
    if not integrations:
        return False, "zero_validated_targets"
    rows = {row["integration_id"]: row for row in store.list_rotation_evidence(profile["id"], version)}
    if not rows:
        return False, "evidence_missing"
    for item in integrations:
        evidence = rows.get(item["id"])
        if not evidence:
            return False, "evidence_missing"
        if evidence["state"] != "HEALTHY":
            return False, "validation_failed"
        if int(evidence["config_revision"]) != int(item.get("config_version") or 1):
            return False, "stale_configuration"
        if (item.get("endpoint") or item["id"]) != evidence["target_identity"]:
            return False, "stale_target"
        if stamp - float(evidence["validated_at"]) > EVIDENCE_MAX_AGE_SECONDS:
            return False, "stale_evidence"
        expected = _evidence_digest(profile["id"], version, item, {"state": evidence["state"]}, evidence["validated_at"])
        if expected != evidence["evidence_digest"]:
            return False, "stale_evidence"
    return True, None


def credential_rotation_activate(database, profile_id, version, *, actor, role, observed=None, now=None):
    if role not in ("admin", "machine"):
        raise PermissionError("unauthorized")
    if observed:
        raise ValueError("client_observation_untrusted")
    stamp = time.time() if now is None else now
    store = credential_rotation_store(database)
    owner = actor + ":" + uuid.uuid4().hex
    if not store.acquire_rotation_lock(profile_id, owner, now=stamp):
        return {"activated": False, "reason": "activation_in_progress", "secrets_returned": False}
    try:
        profile = store.get_profile(profile_id)
        if not profile or profile.get("state") in ("revoked", "disabled"):
            raise ValueError("credential_not_rotatable")
        row = store.get_secret_version(profile_id, version)
        if not row or row["state"] not in ("staged", "active"):
            raise ValueError("staged_version_missing")
        fresh, reason = _evidence_fresh(store, profile, version, stamp)
        if not fresh:
            validation = credential_rotation_validate(database, profile_id, version, now=stamp)
            if not validation["validated"]:
                return {"activated": False, "reason": reason or "validation_failed", "validation": validation, "secrets_returned": False}
            profile = store.get_profile(profile_id)
            fresh, reason = _evidence_fresh(store, profile, version, stamp)
            if not fresh:
                return {"activated": False, "reason": reason or "stale_evidence", "validation": validation, "secrets_returned": False}
        previous = int(profile["version"])
        if int(version) == previous and profile.get("state") == "active":
            return {"activated": True, "version": previous, "previous_version": previous, "duplicate": True, "secrets_returned": False}
        store.save_profile({
            "id": profile_id, "owner": profile["owner"], "metadata": profile, "provider": profile["secret_provider"],
            "secret_ref": row["secret_ref"], "version": int(version), "state": "active", "created": profile["created"],
            "updated": stamp, "last_rotated": stamp, "last_validated": stamp, "expires_at": profile.get("expires_at"),
        })
        store.save_secret_version(profile_id, previous, profile["secret_ref"], "superseded", now=stamp)
        store.save_secret_version(profile_id, version, row["secret_ref"], "active", now=stamp)
        health = []
        secret = credential_rotation_resolve_staged_secret(database, profile_id, version)
        for item in _authorized_integrations(store, store.get_profile(profile_id)):
            health.append({"integration": item["id"], "diagnostic": connection_diagnostics_run(database, item, observed=None, now=stamp, secret=secret)})
        if not health or any(entry["diagnostic"]["state"] != "HEALTHY" for entry in health):
            store.save_profile({
                "id": profile_id, "owner": profile["owner"], "metadata": profile, "provider": profile["secret_provider"],
                "secret_ref": profile["secret_ref"], "version": previous, "state": "active", "created": profile["created"],
                "updated": stamp, "last_rotated": profile.get("last_rotated"), "last_validated": profile.get("last_validated"),
                "expires_at": profile.get("expires_at"),
            })
            store.save_secret_version(profile_id, previous, profile["secret_ref"], "active", now=stamp)
            store.save_secret_version(profile_id, version, row["secret_ref"], "staged", now=stamp)
            return {"activated": False, "reason": "post_activation_health_failed", "health": health, "secrets_returned": False}
        workspace_publish_event(database, "credential.rotated", profile_id, {"version": int(version), "previous": previous}, now=stamp)
        store.audit(actor, "credential_rotated", profile_id, {"version": int(version)})
        return {"activated": True, "version": int(version), "previous_version": previous, "health": health, "secrets_returned": False}
    finally:
        store.release_rotation_lock(profile_id, owner)


def credential_rotation_rollback(database, profile_id, *, actor, role):
    if role not in ("admin", "machine"):
        raise PermissionError("unauthorized")
    store = credential_rotation_store(database)
    profile = store.get_profile(profile_id)
    if not profile or profile.get("state") in ("revoked", "disabled"):
        raise ValueError("revoked_credential_not_restored")
    previous = int(profile["version"]) - 1
    if previous < 1:
        raise ValueError("no_previous_version")
    row = store.get_secret_version(profile_id, previous)
    if not row or row["state"] == "revoked":
        raise ValueError("previous_version_unavailable")
    store.save_profile({
        "id": profile_id, "owner": profile["owner"], "metadata": profile, "provider": profile["secret_provider"],
        "secret_ref": row["secret_ref"], "version": previous, "state": "active", "created": profile["created"],
        "updated": time.time(), "last_rotated": profile.get("last_rotated"), "expires_at": profile.get("expires_at"),
    })
    store.save_secret_version(profile_id, previous, row["secret_ref"], "active")
    store.audit(actor, "credential_rollback", profile_id, {"version": previous})
    return {"rolled_back": True, "version": previous, "secrets_returned": False}
