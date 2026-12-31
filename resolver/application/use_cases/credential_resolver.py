"""Trusted credential resolution. Secrets never leave this backend path."""
from resolver.application.ports.integration_management import integration_port_secret_provider, integration_port_store
from resolver.domain.credentials.credential_health import credential_health_classify


def credential_resolver_secret(database, profile_id):
    store = integration_port_store(database)
    profile = store.get_profile(profile_id)
    if not profile or profile.get("state") in ("disabled", "revoked"):
        raise KeyError("credential_unavailable")
    provider = integration_port_secret_provider(profile["secret_provider"], store)
    try:
        return provider.get(profile["secret_ref"])
    except Exception as exc:
        health = credential_health_classify(str(exc))
        raise RuntimeError(health["state"]) from None
