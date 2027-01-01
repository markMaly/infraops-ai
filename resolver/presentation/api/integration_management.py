"""HTTP mapping for integration and credential management. Secrets are never returned."""
import json
from urllib.parse import parse_qs, urlsplit

from resolver.application.use_cases.credential_manager import (
    credential_manager_add,
    credential_manager_disable,
    credential_manager_export,
    credential_manager_list,
    credential_manager_migrate_legacy,
    credential_manager_remove,
)
from resolver.application.use_cases.credential_recommendations import credential_recommendations
from resolver.application.use_cases.credential_rotation import (
    credential_rotation_activate,
    credential_rotation_impact,
    credential_rotation_rollback,
    credential_rotation_stage,
    credential_rotation_validate,
)
from resolver.application.use_cases.integration_management import (
    integration_management_catalog,
    integration_management_disable,
    integration_management_list,
    integration_management_remove,
    integration_management_save,
    integration_management_test,
)
from resolver.application.use_cases.integration_onboarding import integration_onboarding_advance, integration_onboarding_start
from resolver.application.use_cases.jira_integration_config import jira_connection_test, jira_discover_metadata
from resolver.application.use_cases.connection_diagnostics import ssh_enroll_host_key
from resolver.application.use_cases.credential_manager import credential_manager_entry_policy
from resolver.application.ports.integration_management import integration_port_store
from resolver.application.use_cases.nordpass_credentials import (
    nordpass_compatible_profiles,
    nordpass_credentials_bind,
    nordpass_credentials_enroll,
    nordpass_credentials_failure_group,
    nordpass_credentials_provision,
    nordpass_credentials_provision_selected,
    nordpass_credentials_refresh_metadata,
    nordpass_credentials_status,
    nordpass_credentials_validate,
)

INTEGRATION_GET_PATHS = frozenset({
    "/operations-workspace/integrations",
    "/operations-workspace/integrations/catalog",
    "/operations-workspace/credentials",
    "/operations-workspace/credentials/export",
    "/operations-workspace/credentials/recommendations",
    "/operations-workspace/credentials/audit",
    "/operations-workspace/integrations/audit",
    "/operations-workspace/credentials/nordpass",
    "/operations-workspace/credentials/compatible",
    "/operations-workspace/credentials/failures",
})
INTEGRATION_POST_PATHS = frozenset({
    "/operations-workspace/integrations",
    "/operations-workspace/integrations/test",
    "/operations-workspace/integrations/disable",
    "/operations-workspace/integrations/remove",
    "/operations-workspace/integrations/onboarding",
    "/operations-workspace/credentials",
    "/operations-workspace/credentials/rotate",
    "/operations-workspace/credentials/disable",
    "/operations-workspace/credentials/remove",
    "/operations-workspace/credentials/migrate",
    "/operations-workspace/ssh/enroll-host",
    "/operations-workspace/jira/discover",
    "/operations-workspace/jira/test",
    "/operations-workspace/credentials/nordpass/validate",
    "/operations-workspace/credentials/nordpass/refresh",
    "/operations-workspace/credentials/nordpass/enroll",
    "/operations-workspace/credentials/nordpass/provision",
    "/operations-workspace/credentials/nordpass/provision-selected",
    "/operations-workspace/credentials/nordpass/bind",
})


def integration_management_http_query(path):
    parsed = urlsplit(path)
    return parsed.path, {k: v[-1] for k, v in parse_qs(parsed.query).items()}


def integration_management_identity(handler):
    ident_fn = globals().get("operations_workspace_identity_from_handler")
    if ident_fn is None:
        try:
            from resolver.presentation.api.operations_workspace import operations_workspace_identity_from_handler as ident_fn
        except Exception:
            ident_fn = None
    if callable(ident_fn):
        ident = ident_fn(handler)
        if ident:
            return ident
    return None


def integration_management_http_dispatch(handler, database, body=None):
    path, query = integration_management_http_query(handler.path)
    if path not in INTEGRATION_GET_PATHS and path not in INTEGRATION_POST_PATHS:
        return False
    get_ok = handler.command == "GET" and path in INTEGRATION_GET_PATHS
    post_ok = handler.command == "POST" and path in INTEGRATION_POST_PATHS
    if not get_ok and not post_ok:
        handler.respond(405, json.dumps({"error": "method_not_allowed", "secrets_returned": False}))
        return True
    if not handler.application_admin_authorized():
        handler.respond(403, json.dumps({"error": "Administrator authorization required", "authority": "none"}))
        return True
    ident = integration_management_identity(handler)
    if not ident or not ident.get("user_id"):
        handler.respond(403, json.dumps({"error": "verified_identity_required", "authority": "none", "secrets_returned": False}))
        return True
    actor, role = ident["user_id"], ident.get("role") or "admin"
    body = body if isinstance(body, dict) else {}
    try:
        if handler.command == "GET" and path == "/operations-workspace/integrations/catalog":
            handler.respond(200, json.dumps(integration_management_catalog(query.get("q")), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/integrations":
            handler.respond(200, json.dumps(integration_management_list(database, actor=actor, role=role, query=query.get("q")), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/credentials/nordpass":
            handler.respond(200, json.dumps(nordpass_credentials_status(database), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/credentials/compatible":
            handler.respond(200, json.dumps(nordpass_compatible_profiles(database, integration_type=query.get("integration_type") or "", environment=query.get("environment") or "default", site=query.get("site") or "default", actor=actor, role=role), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/credentials/failures":
            handler.respond(200, json.dumps(nordpass_credentials_failure_group(database), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/credentials":
            handler.respond(200, json.dumps(credential_manager_list(database, actor=actor, role=role), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/credentials/export":
            handler.respond(200, json.dumps(credential_manager_export(database, actor=actor, role=role), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/credentials/recommendations":
            handler.respond(200, json.dumps(credential_recommendations(database), default=str))
            return True
        if handler.command == "GET" and path in ("/operations-workspace/credentials/audit", "/operations-workspace/integrations/audit"):
            store = integration_port_store(database)
            handler.respond(200, json.dumps({"audit": store.list_audit(), "secrets_returned": False}, default=str))
            return True
        if path == "/operations-workspace/integrations":
            handler.respond(200, json.dumps(integration_management_save(database, body, actor=actor, role=role, activate=body.get("activate") is True), default=str))
            return True
        if path == "/operations-workspace/integrations/test":
            # Browser-supplied probe results are untrusted. Diagnostics use server evidence only.
            handler.respond(200, json.dumps(integration_management_test(database, body.get("id"), observed=None), default=str))
            return True
        if path == "/operations-workspace/integrations/disable":
            handler.respond(200, json.dumps(integration_management_disable(database, body.get("id"), actor=actor), default=str))
            return True
        if path == "/operations-workspace/integrations/remove":
            handler.respond(200, json.dumps(integration_management_remove(database, body.get("id"), actor=actor), default=str))
            return True
        if path == "/operations-workspace/integrations/onboarding":
            if body.get("action") == "start":
                handler.respond(200, json.dumps(integration_onboarding_start(body.get("integration_type")), default=str))
            else:
                handler.respond(200, json.dumps(integration_onboarding_advance(database, body, actor=actor, role=role, observed=None), default=str))
            return True
        if path == "/operations-workspace/credentials/nordpass/validate":
            handler.respond(200, json.dumps(nordpass_credentials_validate(database, actor=actor), default=str))
            return True
        if path == "/operations-workspace/credentials/nordpass/refresh":
            handler.respond(200, json.dumps(nordpass_credentials_refresh_metadata(database, actor=actor), default=str))
            return True
        if path == "/operations-workspace/credentials/nordpass/enroll":
            handler.respond(200, json.dumps(nordpass_credentials_enroll(database, body, actor=actor, role=role), default=str))
            return True
        if path == "/operations-workspace/credentials/nordpass/provision":
            handler.respond(200, json.dumps(nordpass_credentials_provision(database, body.get("id"), actor=actor, role=role, field=body.get("field") or "password"), default=str))
            return True
        if path == "/operations-workspace/credentials/nordpass/provision-selected":
            handler.respond(200, json.dumps(nordpass_credentials_provision_selected(database, body.get("ids") or [], actor=actor, role=role), default=str))
            return True
        if path == "/operations-workspace/credentials/nordpass/bind":
            handler.respond(200, json.dumps(nordpass_credentials_bind(database, body, actor=actor, role=role), default=str))
            return True
        if path == "/operations-workspace/credentials":
            secret = None
            if body.get("secret") is not None:
                if not credential_manager_entry_policy()["browser_secret_entry"]:
                    handler.respond(403, json.dumps({"error": "browser_secret_entry_disabled", "secrets_returned": False}))
                    return True
                secret = body.get("secret")
            safe = {k: v for k, v in body.items() if k != "secret"}
            created = credential_manager_add(database, safe, actor=actor, role=role, secret=secret, source="browser")
            handler.respond(200, json.dumps(created, default=str))
            return True
        if path == "/operations-workspace/credentials/rotate":
            action = body.get("action") or "impact"
            allowed_fields = {"action", "id", "version", "secret"} if action == "stage" else {"action", "id", "version"}
            if set(body) - allowed_fields:
                raise ValueError("unexpected_rotation_field")
            if action == "impact":
                result = credential_rotation_impact(database, body.get("id"))
            elif action == "stage":
                if body.get("secret") is not None and not credential_manager_entry_policy()["browser_secret_entry"]:
                    handler.respond(403, json.dumps({"error": "browser_secret_entry_disabled"}))
                    return True
                result = credential_rotation_stage(database, body.get("id"), body.get("secret") or "", actor=actor, role=role)
            elif action == "validate":
                result = credential_rotation_validate(database, body.get("id"), body.get("version"))
            elif action == "activate":
                result = credential_rotation_activate(database, body.get("id"), body.get("version"), actor=actor, role=role)
            elif action == "rollback":
                result = credential_rotation_rollback(database, body.get("id"), actor=actor, role=role)
            else:
                raise ValueError("invalid_rotation_action")
            handler.respond(200, json.dumps(result, default=str))
            return True
        if path == "/operations-workspace/credentials/disable":
            handler.respond(200, json.dumps(credential_manager_disable(database, body.get("id"), actor=actor, role=role), default=str))
            return True
        if path == "/operations-workspace/credentials/remove":
            handler.respond(200, json.dumps(credential_manager_remove(database, body.get("id"), actor=actor, role=role), default=str))
            return True
        if path == "/operations-workspace/credentials/migrate":
            handler.respond(200, json.dumps(credential_manager_migrate_legacy(database, actor=actor), default=str))
            return True
        if path == "/operations-workspace/ssh/enroll-host":
            handler.respond(200, json.dumps(ssh_enroll_host_key(database, body.get("host"), body.get("port") or 22, body.get("fingerprint"), confirm=body.get("confirm") is True, actor=actor), default=str))
            return True
        if path == "/operations-workspace/jira/discover":
            client = None
            if "resolver_jira_client" in globals():
                try:
                    client = resolver_jira_client()
                except Exception:
                    client = None
            handler.respond(200, json.dumps(jira_discover_metadata(client), default=str))
            return True
        if path == "/operations-workspace/jira/test":
            client = None
            if "resolver_jira_client" in globals():
                try:
                    client = resolver_jira_client()
                except Exception:
                    client = None
            result = jira_connection_test(client, body)
            result["entry_mode"] = credential_manager_entry_policy()["entry_mode"]
            handler.respond(200, json.dumps(result, default=str))
            return True
    except PermissionError as exc:
        handler.respond(403, json.dumps({"error": str(exc), "secrets_returned": False}))
        return True
    except (ValueError, KeyError) as exc:
        handler.respond(400, json.dumps({"error": str(exc), "secrets_returned": False}))
        return True
    except Exception as exc:
        handler.respond(503, json.dumps({"error": "integration_management_unavailable", "reason": type(exc).__name__, "secrets_returned": False}))
        return True
    return False
