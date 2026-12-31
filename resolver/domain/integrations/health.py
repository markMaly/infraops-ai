"""Common integration connection health model."""

INTEGRATION_HEALTH_STATES = (
    "HEALTHY",
    "DEGRADED",
    "DISCONNECTED",
    "AUTHENTICATION_FAILED",
    "AUTHORIZATION_FAILED",
    "CREDENTIAL_EXPIRED",
    "CREDENTIAL_UNAVAILABLE",
    "HOST_IDENTITY_CHANGED",
    "CERTIFICATE_INVALID",
    "RATE_LIMITED",
    "CONFIGURATION_INVALID",
    "DISABLED",
    "UNKNOWN",
)

_HEALTH_EXPLANATIONS = {
    "HEALTHY": "The configured target authenticated and the authorized read check succeeded.",
    "DEGRADED": "The integration responded, but a required capability or freshness check is incomplete.",
    "DISCONNECTED": "The integration endpoint did not complete a bounded connection. This does not by itself mean monitored infrastructure is down.",
    "AUTHENTICATION_FAILED": "The credential was rejected. Do not restart infrastructure for an authentication failure.",
    "AUTHORIZATION_FAILED": "Authentication succeeded, but the credential lacks a required permission.",
    "CREDENTIAL_EXPIRED": "The credential is expired or past its recorded expiration.",
    "CREDENTIAL_UNAVAILABLE": "Secret material could not be loaded from the configured provider.",
    "HOST_IDENTITY_CHANGED": "The SSH host key changed. Connections stay blocked until the new identity is independently reviewed.",
    "CERTIFICATE_INVALID": "TLS certificate validation failed for the configured endpoint.",
    "RATE_LIMITED": "The target asked the client to slow down. Retries stay bounded to avoid lockouts.",
    "CONFIGURATION_INVALID": "Required configuration or mappings are missing or inconsistent.",
    "DISABLED": "The integration is disabled and is not probed.",
    "UNKNOWN": "No current diagnostic evidence is available.",
}


def integration_health_explain(state, *, detail=None):
    normalized = state if state in INTEGRATION_HEALTH_STATES else "UNKNOWN"
    explanation = _HEALTH_EXPLANATIONS[normalized]
    if detail:
        explanation = explanation + " " + str(detail)[:240]
    infrastructure_unavailable = normalized == "DISCONNECTED" and detail == "infrastructure_unavailable"
    return {
        "state": normalized,
        "explanation": explanation,
        "authentication_failure_marks_infrastructure_unavailable": False,
        "recommend_infrastructure_restart": False if normalized in (
            "AUTHENTICATION_FAILED", "AUTHORIZATION_FAILED", "CREDENTIAL_EXPIRED",
            "CREDENTIAL_UNAVAILABLE", "HOST_IDENTITY_CHANGED", "CONFIGURATION_INVALID",
        ) else None,
        "infrastructure_unavailable": infrastructure_unavailable,
        "cause_class": {
            "DISCONNECTED": "integration_unavailable",
            "AUTHENTICATION_FAILED": "invalid_credentials",
            "AUTHORIZATION_FAILED": "insufficient_permissions",
            "CONFIGURATION_INVALID": "missing_configuration",
            "CERTIFICATE_INVALID": "expired_or_invalid_certificate",
            "CREDENTIAL_UNAVAILABLE": "secret_provider_unavailable",
            "HOST_IDENTITY_CHANGED": "host_identity_changed",
            "DEGRADED": "stale_or_partial_observation",
        }.get(normalized, "unknown"),
    }
