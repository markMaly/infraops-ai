"""Explain credential and integration risks. Never rotate or expand permissions automatically."""
import time

from resolver.application.ports.integration_management import integration_port_store


def credential_recommendations(database, *, now=None):
    store = integration_port_store(database)
    stamp = time.time() if now is None else now
    profiles = store.list_profiles()
    integrations = store.list_integrations()
    findings = []
    for profile in profiles:
        refs = [item for item in integrations if item.get("credential_profile") == profile["id"]]
        if profile.get("expires_at") and float(profile["expires_at"]) - stamp <= 14 * 86400:
            findings.append({
                "kind": "expiration_approaching",
                "profile_id": profile["id"],
                "explanation": str(len(refs)) + " integrations depend on a credential approaching expiration.",
            })
        if not refs:
            findings.append({"kind": "unused_profile", "profile_id": profile["id"], "explanation": "Credential profile is unused."})
        if len(refs) >= 3:
            findings.append({"kind": "shared_dependency_risk", "profile_id": profile["id"], "explanation": "Shared credential creates concentrated dependency risk."})
        if profile.get("privileged_recovery") and any(item.get("monitoring_enabled") and not item.get("recovery_enabled") for item in refs):
            findings.append({"kind": "monitoring_credential_too_privileged", "profile_id": profile["id"], "explanation": "Monitoring credentials unnecessarily capable of privileged recovery."})
        latest_fail = False
        for item in refs:
            diag = store.latest_diagnostic(item["id"]) or {}
            if diag.get("state") == "AUTHENTICATION_FAILED":
                latest_fail = True
            if diag.get("state") == "DISCONNECTED":
                findings.append({"kind": "disconnected_integration", "profile_id": profile["id"], "explanation": "Credential is associated with a disconnected integration."})
            if diag.get("state") == "AUTHORIZATION_FAILED":
                findings.append({"kind": "insufficient_permissions", "profile_id": profile["id"], "explanation": "Monitoring remains available, but automatic recovery is blocked by insufficient permissions."})
        if latest_fail:
            findings.append({"kind": "repeated_authentication_failure", "profile_id": profile["id"], "explanation": "Authentication failed for an integration using this credential."})
        if profile.get("expires_at") and float(profile["expires_at"]) <= stamp:
            findings.append({"kind": "expired", "profile_id": profile["id"], "explanation": "Jira synchronization failed because the configured API token has expired." if any(item.get("integration_type") == "jira" for item in refs) else "Credential has expired."})
    return {
        "recommendations": findings,
        "automatic_rotation": False,
        "automatic_permission_expansion": False,
        "secrets_returned": False,
    }
