"""Trusted credential resolution. Secrets never leave this backend path."""
import time

from resolver.application.ports.integration_management import integration_port_secret_provider, integration_port_store
from resolver.domain.credentials.credential_health import credential_health_classify


def credential_resolver_secret(database, profile_id, *, purpose="monitoring"):
    store = integration_port_store(database)
    profile = store.get_profile(profile_id)
    if not profile or profile.get("state") in ("disabled", "revoked"):
        raise KeyError("credential_unavailable")
    if profile.get("expires_at") and float(profile["expires_at"]) <= time.time():
        raise RuntimeError("CREDENTIAL_EXPIRED")
    if purpose == "recovery":
        import os
        validated = profile.get("last_validated")
        try:
            freshness = int(os.environ.get("INFRAOPS_CREDENTIAL_MAX_FRESHNESS_RECOVERY_SECONDS") or 86400)
        except (TypeError, ValueError):
            freshness = 86400
        if not validated or time.time() - float(validated) > freshness:
            raise RuntimeError("CREDENTIAL_UNAVAILABLE")
    provider = integration_port_secret_provider(profile["secret_provider"], store)
    try:
        return provider.get(profile["secret_ref"])
    except Exception as exc:
        health = credential_health_classify(str(exc))
        raise RuntimeError(health["state"]) from None
