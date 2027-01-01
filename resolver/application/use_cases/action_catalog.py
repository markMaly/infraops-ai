"""Backend-validated contextual actions. Frontend risk and authorization are ignored."""
from resolver.domain.workspace.actions import action_catalog_for_component
from resolver.rbac import PERM_API_READ, PERM_RECOVERY_EXECUTE, has_permission


def action_catalog_build(components, *, role="viewer", mode="SIMPLE"):
    catalog = []
    noc_readonly = str(mode).upper() == "NOC"
    permissions = []
    if has_permission(role, PERM_API_READ):
        permissions.append(PERM_API_READ)
    if has_permission(role, PERM_RECOVERY_EXECUTE):
        permissions.append(PERM_RECOVERY_EXECUTE)
        permissions.append("api.write")
    for component in components or []:
        if not isinstance(component, dict):
            continue
        rows = action_catalog_for_component(
            component.get("kind") or component.get("type"),
            supported=component.get("supported_actions"),
            available=component.get("available", True) is not False,
            permissions=permissions,
            enrolled=component.get("enrolled", True) is not False,
        )
        for row in rows:
            row["target"] = component.get("id") or component.get("name")
            if noc_readonly and row["state_changing"]:
                row["executable"] = False
                row["one_click"] = False
                row["blocked_reason"] = "noc_read_only"
            if row["state_changing"]:
                row["executable"] = False
                row["one_click"] = False
                row["requires_approval"] = True
            catalog.append(row)
    return {
        "actions": catalog,
        "frontend_authorization_trusted": False,
        "client_risk_trusted": False,
        "noc_read_only": noc_readonly,
        "authority": "none",
    }


def action_catalog_authorize(action, *, role, mode, client_risk=None, client_authorized=None):
    """Independent backend validation. Client claims are ignored."""
    _ = client_risk, client_authorized
    if not isinstance(action, dict):
        return {"allowed": False, "reason": "invalid_action", "authority": "none"}
    if str(mode).upper() == "NOC" and action.get("state_changing"):
        return {"allowed": False, "reason": "noc_read_only", "authority": "none"}
    if action.get("state_changing"):
        if not has_permission(role, PERM_RECOVERY_EXECUTE):
            return {"allowed": False, "reason": "unauthorized", "authority": "none"}
        return {
            "allowed": False,
            "reason": "approval_required",
            "required_permissions": [PERM_RECOVERY_EXECUTE],
            "authority": "none",
            "execution_authorized": False,
        }
    if not has_permission(role, PERM_API_READ):
        return {"allowed": False, "reason": "unauthorized", "authority": "none"}
    if not action.get("available", True):
        return {"allowed": False, "reason": "unavailable", "authority": "none"}
    return {
        "allowed": True,
        "reason": "read_only",
        "execution_authorized": False,
        "observe_only": True,
        "authority": "none",
    }
