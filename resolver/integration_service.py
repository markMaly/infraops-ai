"""Server-side integration settings service. HTTP callers must authenticate and authorize administrators."""
from .credential_store import CredentialStore
from .integration_profiles import public_profiles, validate_profile

class IntegrationService:
    def __init__(self, database, key):
        self.store = CredentialStore(database, key)

    def settings(self):
        return {"schemas": public_profiles(), "profiles": self.store.list_profiles()}

    def change(self, body):
        if not isinstance(body, dict):
            raise ValueError("Invalid request")
        action = body.get("action")
        if action == "save" and set(body) == {"action", "integration", "device", "endpoint", "credentials"}:
            profile = validate_profile(body["integration"], body["endpoint"], body["credentials"])
            self.store.put(body["integration"], body["device"], profile)
        elif action == "delete" and set(body) == {"action", "integration", "device"}:
            self.store.delete(body["integration"], body["device"])
        else:
            raise ValueError("Invalid integration action")
        return self.settings()

    def resolve_for_adapter(self, integration, device):
        """Internal only; never expose through HTTP or model tools."""
        return self.store.resolve(integration, device)
