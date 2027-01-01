"""Credential and NordPass failure classes. Provider failure is not an infrastructure outage."""

CREDENTIAL_FAILURE_STATES = (
    "NORDPASS_UNAVAILABLE",
    "CLI_UNAVAILABLE",
    "VAULT_LOCKED",
    "SESSION_EXPIRED",
    "CREDENTIAL_MISSING",
    "CREDENTIAL_REVOKED",
    "BINDING_INVALID",
    "AUTHENTICATION_REJECTED",
    "PERMISSION_DENIED",
    "INFRASTRUCTURE_OFFLINE",
)


def credential_health_classify(reason):
    text = str(reason or "")
    mapping = {
        "nordpass_cli_unavailable": "CLI_UNAVAILABLE",
        "nordpass_cli_rejected": "CLI_UNAVAILABLE",
        "VAULT_LOCKED": "VAULT_LOCKED",
        "SESSION_EXPIRED": "SESSION_EXPIRED",
        "CREDENTIAL_MISSING": "CREDENTIAL_MISSING",
        "credential_unavailable": "CREDENTIAL_MISSING",
        "provisioned_credential_unavailable": "CREDENTIAL_MISSING",
        "CREDENTIAL_EXPIRED": "CREDENTIAL_MISSING",
        "RATE_LIMITED": "NORDPASS_UNAVAILABLE",
        "NETWORK_TIMEOUT": "NORDPASS_UNAVAILABLE",
        "PERMISSION_DENIED": "PERMISSION_DENIED",
        "wrong_nordpass_account": "BINDING_INVALID",
        "invalid_nordpass_item_id": "BINDING_INVALID",
        "unauthorized_item": "PERMISSION_DENIED",
        "AUTHENTICATION_FAILED": "AUTHENTICATION_REJECTED",
        "AUTHORIZATION_FAILED": "PERMISSION_DENIED",
        "DISCONNECTED": "INFRASTRUCTURE_OFFLINE",
    }
    state = mapping.get(text, "NORDPASS_UNAVAILABLE" if "nordpass" in text.lower() else "CREDENTIAL_MISSING")
    provider_failure = state in {
        "NORDPASS_UNAVAILABLE",
        "CLI_UNAVAILABLE",
        "VAULT_LOCKED",
        "SESSION_EXPIRED",
        "CREDENTIAL_MISSING",
        "CREDENTIAL_REVOKED",
        "BINDING_INVALID",
    }
    return {
        "state": state,
        "provider_failure": provider_failure,
        "infrastructure_outage": state == "INFRASTRUCTURE_OFFLINE",
        "recommend_infrastructure_restart": False,
        "secrets_returned": False,
    }


def credential_failure_explanation(state, affected_count):
    if state in ("VAULT_LOCKED", "SESSION_EXPIRED", "CLI_UNAVAILABLE", "NORDPASS_UNAVAILABLE", "CREDENTIAL_MISSING"):
        return (
            "Monitoring of "
            + str(affected_count)
            + " systems is degraded because their NordPass credential is unavailable."
        )
    return "Credential health is " + str(state) + "."
