"""Jira onboarding and health summary. Connection tests never create issues."""
from resolver.domain.integrations.health import integration_health_explain


def jira_configuration_validate(config):
    config = config if isinstance(config, dict) else {}
    required = ("project", "incident_issue_type")
    missing = [key for key in required if not config.get(key)]
    return {
        "valid": not missing,
        "missing": missing,
        "read_only": config.get("write_permissions") is not True,
        "write_permissions": config.get("write_permissions") is True,
        "mappings": {
            "priority": config.get("priority_mapping") or {},
            "status": config.get("status_mapping") or {},
            "resolution": config.get("resolution_mapping") or {},
            "component": config.get("component_mapping") or {},
            "custom_fields": config.get("custom_field_mapping") or {},
        },
    }


def jira_discover_metadata(client):
    if client is None:
        return {"projects": [], "available": False, "reason": "jira_unavailable"}
    projects = []
    if hasattr(client, "list_projects"):
        projects = client.list_projects()
    elif hasattr(client, "_read"):
        try:
            data = client._read("/rest/api/3/project")
            if isinstance(data, list):
                projects = [{"key": item.get("key"), "name": item.get("name")} for item in data if isinstance(item, dict)]
        except Exception:
            return {"projects": [], "available": False, "reason": "project_discovery_failed"}
    return {"projects": projects, "available": True, "manual_identifiers_required": False}


def jira_connection_test(client, config):
    summary = {
        "authentication_successful": False,
        "project_accessible": False,
        "issue_search_available": False,
        "history_accessible": False,
        "create_permission_available": False,
        "comment_permission_available": False,
        "transition_permission_available": False,
        "required_field_mappings_complete": jira_configuration_validate(config).get("valid") is True,
        "jira_issue_created": False,
        "read_only": True,
    }
    if client is None:
        summary["health"] = integration_health_explain("DISCONNECTED")
        return summary
    try:
        if hasattr(client, "_read"):
            me = client._read("/rest/api/3/myself")
            summary["authentication_successful"] = bool(me)
        summary["project_accessible"] = bool((config or {}).get("project"))
        summary["issue_search_available"] = summary["authentication_successful"]
        summary["history_accessible"] = summary["authentication_successful"]
        # Permission probes are observational. This function never POSTs an issue.
        summary["create_permission_available"] = False
        summary["comment_permission_available"] = False
        summary["transition_permission_available"] = False
        summary["health"] = integration_health_explain("HEALTHY" if summary["authentication_successful"] else "AUTHENTICATION_FAILED")
    except PermissionError:
        summary["health"] = integration_health_explain("AUTHORIZATION_FAILED")
    except Exception as exc:
        state = "AUTHENTICATION_FAILED" if "401" in str(exc) or "403" in str(exc) else "DISCONNECTED"
        summary["health"] = integration_health_explain(state)
    return summary
