"""Integration profile validation and public setup metadata; never returns secret values."""
from urllib.parse import urlsplit

PROFILES = {
    "jira": {"fields": ["email", "token", "project"], "help": "Create an Atlassian API token at https://id.atlassian.com/manage-profile/security/api-tokens. Use a dedicated account with access to the intended Jira project. Enter the Jira Cloud HTTPS site origin, account email and project key. Writing and automatic closure require separate server-side opt-in."},
    "fibaro": {"fields": ["username", "password"], "help": "Use a dedicated HC3 local user with permissions for the required devices. Configure users in the HC3 administration interface; local REST authentication uses the account credentials, not an assumed API key."},
    "technitium": {"fields": ["token"], "help": "In the DNS web console, create an API token for a dedicated account with the required permissions. Copy the token at creation."},
    "mikrotik": {"fields": ["username", "password"], "help": "Create a dedicated RouterOS user and restricted group. Enable HTTPS REST only on the management network if using REST; do not expose it publicly."},
    "qnap": {"fields": ["username", "password"], "help": "Create a dedicated NAS account with minimum permissions. Confirm the adapter supports the selected authentication method before enabling writes."},
    "cloudflare": {"fields": ["token"], "help": "In My Profile > API Tokens, create a custom token scoped to the required zone and permissions."},
    "ssh": {"fields": ["username", "private_key"], "help": "Generate a dedicated SSH key pair and install only the public key in the target account's authorized_keys. Verify the host key independently."},
    "zyxel_nebula": {"fields": ["api_key"], "help": "Create a Nebula OpenAPI key for an administrator with Professional Pack access. Enroll only https://api.nebula.zyxel.com. Undocumented endpoints are rejected."},
    "netatmo": {"fields": ["access_token"], "help": "Use an official Netatmo Energy OAuth access token for a dedicated application. Enroll only https://api.netatmo.com. Token refresh remains operator-managed; heating writes are never enabled here."}
}

def public_profiles():
    return {name: {"fields": list(spec["fields"]), "help": spec["help"]}
            for name, spec in PROFILES.items()}

def validate_profile(integration, endpoint, credentials):
    if integration not in PROFILES:
        raise ValueError("Unsupported integration")
    if not isinstance(endpoint, str) or len(endpoint) > 2048:
        raise ValueError("Invalid endpoint")
    url = urlsplit(endpoint)
    schemes = ("ssh",) if integration == "ssh" else ("https",)
    if url.scheme not in schemes or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError("Use a credential-free secure endpoint")
    if not isinstance(credentials, dict) or set(credentials) != set(PROFILES[integration]["fields"]):
        raise ValueError("Invalid credential fields")
    if not all(isinstance(v, str) and v.strip() and len(v) <= 16384 for v in credentials.values()):
        raise ValueError("Invalid credential value")
    if integration == "jira":
        import re
        if not url.hostname.endswith(".atlassian.net") or url.port not in (None,443) or url.path not in ("","/") or not re.fullmatch(r"[A-Z][A-Z0-9_]{1,30}",credentials["project"]):
            raise ValueError("Invalid Jira site or project")
    if integration == "zyxel_nebula":
        if url.hostname != "api.nebula.zyxel.com" or url.port not in (None, 443) or url.path not in ("", "/"):
            raise ValueError("Invalid Zyxel Nebula API origin")
    if integration == "cloudflare":
        if url.hostname != "api.cloudflare.com" or url.port not in (None,443) or url.path not in ("","/"):
            raise ValueError("Invalid Cloudflare API origin")
    if integration == "netatmo":
        if url.hostname != "api.netatmo.com" or url.port not in (None, 443) or url.path not in ("", "/"):
            raise ValueError("Invalid Netatmo API origin")
    return {"endpoint": endpoint, **credentials}
