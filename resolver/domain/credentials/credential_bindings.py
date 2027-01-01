"""Explicit credential bindings. Folder names are not access control."""


def credential_binding_validate(payload, profile):
    if not isinstance(payload, dict) or not profile:
        raise ValueError("invalid_credential_binding")
    integration_id = payload.get("integration_id")
    if not isinstance(integration_id, str) or not integration_id:
        raise ValueError("invalid_integration_id")
    if profile.get("state") in ("disabled", "revoked"):
        raise ValueError("credential_revoked")
    allowed = profile.get("allowed_integrations") or []
    integration_type = payload.get("integration_type")
    if allowed and integration_type and integration_type not in allowed:
        raise PermissionError("credential_scope_mismatch")
    targets = profile.get("allowed_targets") or []
    target = payload.get("target")
    if targets and target and target not in targets:
        raise PermissionError("credential_target_mismatch")
    environment = payload.get("environment") or "default"
    if profile.get("environment") not in (None, "default", environment):
        raise PermissionError("credential_scope_mismatch")
    return {
        "profile_id": profile["id"],
        "integration_id": integration_id,
        "integration_type": integration_type,
        "environment": environment,
        "site": payload.get("site") or profile.get("site") or "default",
        "target": target,
        "nordpass_item_id": profile.get("secret_ref") if profile.get("secret_provider") == "nordpass" else None,
        "nordpass_account": profile.get("nordpass_account"),
    }
