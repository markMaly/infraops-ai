"""Credential profile metadata. Secret material is never part of the public record."""
import re

CREDENTIAL_TYPES = (
    "username_password",
    "api_token",
    "bearer_token",
    "ssh_private_key",
    "ssh_key_passphrase",
    "ssh_certificate",
    "oauth",
    "client_certificate",
    "mutual_tls",
    "webhook_secret",
    "service_account",
)
SECRET_PROVIDERS = ("nordpass", "environment", "docker_file", "encrypted_local", "vault")
CREDENTIAL_ENTRY_MODES = ("EXTERNAL_ONLY", "LOCAL_SECURE", "MANAGED_UI")
_CREDENTIAL_PROFILE_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_NORDPASS_ITEM_ID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def nordpass_item_id_valid(item_id):
    return isinstance(item_id, str) and bool(_NORDPASS_ITEM_ID.fullmatch(item_id))


def credential_entry_mode(environ=None):
    import os
    env = os.environ if environ is None else environ
    mode = str(env.get("INFRAOPS_CREDENTIAL_ENTRY_MODE") or "LOCAL_SECURE").upper()
    if mode not in CREDENTIAL_ENTRY_MODES:
        return "LOCAL_SECURE"
    return mode


def credential_browser_secret_entry_allowed(environ=None):
    import os
    env = os.environ if environ is None else environ
    if env.get("INFRAOPS_BROWSER_SECRET_ENTRY") == "0":
        return False
    return credential_entry_mode(env) == "MANAGED_UI"


def credential_profile_validate(payload, *, owner):
    if not isinstance(payload, dict):
        raise ValueError("invalid_credential_profile")
    ident = payload.get("id") or payload.get("profile_id")
    if not isinstance(ident, str) or not _CREDENTIAL_PROFILE_ID.fullmatch(ident):
        raise ValueError("invalid_credential_id")
    cred_type = payload.get("credential_type")
    if cred_type not in CREDENTIAL_TYPES:
        raise ValueError("invalid_credential_type")
    provider = payload.get("secret_provider") or "nordpass"
    if provider not in SECRET_PROVIDERS:
        raise ValueError("invalid_secret_provider")
    name = payload.get("display_name") or ident
    if not isinstance(name, str) or not name.strip():
        raise ValueError("invalid_display_name")
    allowed = payload.get("allowed_integrations") or []
    if not isinstance(allowed, list) or any(not isinstance(item, str) for item in allowed):
        raise ValueError("invalid_allowed_integrations")
    targets = payload.get("allowed_targets") or []
    if not isinstance(targets, list) or any(not isinstance(item, str) for item in targets):
        raise ValueError("invalid_allowed_targets")
    return {
        "id": ident,
        "display_name": name.strip()[:80],
        "description": str(payload.get("description") or "")[:240],
        "credential_type": cred_type,
        "secret_provider": provider,
        "environment": str(payload.get("environment") or "default")[:64],
        "site": str(payload.get("site") or "default")[:64],
        "allowed_integrations": allowed[:32],
        "allowed_targets": targets[:32],
        "owner": owner,
        "expires_at": payload.get("expires_at"),
        "monitoring_only": payload.get("monitoring_only") is True,
        "privileged_recovery": payload.get("privileged_recovery") is True,
        "nordpass_account": payload.get("nordpass_account"),
        "nordpass_item_id": payload.get("nordpass_item_id") or payload.get("secret_ref"),
    }


def credential_profile_public(record):
    public = dict(record)
    for key in ("secret", "password", "token", "private_key", "passphrase", "ciphertext"):
        public.pop(key, None)
    public["secret_material_returned"] = False
    return public
