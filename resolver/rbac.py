"""Server-side RBAC for JARVIS HTTP identities (deny-by-default).

Domain-pure: no I/O, no framework imports. Roles map to explicit permissions;
unknown roles and unknown permissions are denied.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

# Identity kinds expected by SEC-03.
ROLE_ADMIN = "admin"
ROLE_OPERATOR = "operator"
ROLE_VIEWER = "viewer"
ROLE_MACHINE = "machine"

ROLES = frozenset({ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER, ROLE_MACHINE})

# Fine-grained permissions. Deny-by-default: only listed grants succeed.
PERM_API_ACCESS = "api.access"
PERM_API_READ = "api.read"
PERM_API_WRITE = "api.write"
PERM_SETTINGS_ADMIN = "settings.admin"
PERM_AUTH_PASSWORD_CHANGE = "auth.password_change"
PERM_AUTH_PASSWORD_RECOVERY = "auth.password_recovery"
PERM_AUTH_MFA_MANAGE = "auth.mfa_manage"
PERM_RECOVERY_EXECUTE = "recovery.execute"
PERM_RECOVERY_APPROVE = "recovery.approve"
PERM_RECOVERY_ADMIN = "recovery.admin"
PERM_INTEGRATIONS_ADMIN = "integrations.admin"

PERMISSIONS = frozenset(
    {
        PERM_API_ACCESS,
        PERM_API_READ,
        PERM_API_WRITE,
        PERM_SETTINGS_ADMIN,
        PERM_AUTH_PASSWORD_CHANGE,
        PERM_AUTH_PASSWORD_RECOVERY,
        PERM_AUTH_MFA_MANAGE,
        PERM_RECOVERY_EXECUTE,
        PERM_RECOVERY_APPROVE,
        PERM_RECOVERY_ADMIN,
        PERM_INTEGRATIONS_ADMIN,
    }
)

_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    ROLE_VIEWER: frozenset(
        {
            PERM_API_ACCESS,
            PERM_API_READ,
        }
    ),
    ROLE_OPERATOR: frozenset(
        {
            PERM_API_ACCESS,
            PERM_API_READ,
            PERM_API_WRITE,
            PERM_RECOVERY_EXECUTE,
            PERM_RECOVERY_APPROVE,
        }
    ),
    ROLE_ADMIN: frozenset(PERMISSIONS),
    ROLE_MACHINE: frozenset(
        {
            PERM_API_ACCESS,
            PERM_API_READ,
            PERM_API_WRITE,
            PERM_RECOVERY_EXECUTE,
            PERM_RECOVERY_APPROVE,
            PERM_INTEGRATIONS_ADMIN,
            # Password recovery intentionally omitted — requires explicit elevation.
        }
    ),
}

# Path prefixes / exact paths that escalate beyond default method→permission mapping.
_EXACT_PATH_PERMISSIONS: dict[tuple[str, str], str] = {
    ("POST", "/auth/password"): PERM_AUTH_PASSWORD_CHANGE,
    ("POST", "/auth/mfa/enable"): PERM_AUTH_MFA_MANAGE,
    ("POST", "/auth/mfa/disable"): PERM_AUTH_MFA_MANAGE,
    ("POST", "/auth/recovery"): PERM_AUTH_PASSWORD_RECOVERY,
    ("POST", "/operator-config"): PERM_SETTINGS_ADMIN,
    ("GET", "/operator-config"): PERM_SETTINGS_ADMIN,
    ("POST", "/integrations"): PERM_INTEGRATIONS_ADMIN,
    # Operational infrastructure reads — viewers with api.read alone are denied.
    ("GET", "/wan-health"): PERM_API_WRITE,
    ("GET", "/recovery-readiness"): PERM_API_WRITE,
}

_PREFIX_PATH_PERMISSIONS: tuple[tuple[str, str, str], ...] = (
    ("POST", "/resolver", PERM_RECOVERY_EXECUTE),
    ("POST", "/repair", PERM_RECOVERY_EXECUTE),
    ("POST", "/recovery", PERM_RECOVERY_EXECUTE),
    ("POST", "/service-recovery", PERM_RECOVERY_EXECUTE),
    ("POST", "/bound-service", PERM_RECOVERY_APPROVE),
    ("POST", "/approvals", PERM_RECOVERY_APPROVE),
    ("POST", "/emergency", PERM_RECOVERY_ADMIN),
    ("POST", "/autonomy", PERM_RECOVERY_ADMIN),
    ("POST", "/cascade-protection", PERM_RECOVERY_ADMIN),
    # Premium UX operational compose is administrator-only (not viewer api.read).
    ("GET", "/api/premium-ux/operations", PERM_SETTINGS_ADMIN),
    ("GET", "/premium-ux/operations", PERM_SETTINGS_ADMIN),
    ("POST", "/api/premium-ux", PERM_SETTINGS_ADMIN),
    ("POST", "/premium-ux", PERM_SETTINGS_ADMIN),
)


@dataclass(frozen=True)
class Identity:
    """Authenticated caller resolved server-side (never trust client role claims)."""

    kind: str  # browser | access | machine
    role: str
    username: str
    session_id: str | None = None


def normalize_role(role: str | None, *, default: str = ROLE_ADMIN) -> str:
    value = (role or default).strip().lower()
    if value not in ROLES:
        return ""  # unknown → deny
    return value


def permissions_for_role(role: str) -> frozenset[str]:
    return _ROLE_PERMISSIONS.get(normalize_role(role, default=""), frozenset())


def has_permission(role: str | None, permission: str) -> bool:
    """Deny-by-default authorization oracle."""
    if not permission or permission not in PERMISSIONS:
        return False
    normalized = normalize_role(role, default="")
    if not normalized:
        return False
    return permission in _ROLE_PERMISSIONS.get(normalized, frozenset())


def identity_allows(identity: Identity | None, permission: str) -> bool:
    if identity is None:
        return False
    return has_permission(identity.role, permission)


def permission_for_http(method: str, path: str) -> str:
    """Map an HTTP method+path to the required permission (deny-by-default semantics)."""
    method_u = (method or "GET").upper()
    path_only = (path or "/").split("?", 1)[0]
    exact = _EXACT_PATH_PERMISSIONS.get((method_u, path_only))
    if exact:
        return exact
    for m, prefix, perm in _PREFIX_PATH_PERMISSIONS:
        if method_u == m and (path_only == prefix or path_only.startswith(prefix + "/")):
            return perm
    if method_u in ("GET", "HEAD", "OPTIONS"):
        return PERM_API_READ
    return PERM_API_WRITE


def assert_permissions_cover(roles: Iterable[str] | None = None) -> None:
    """Dev/test helper: every role mapping only references known permissions."""
    for role in roles or ROLES:
        for perm in _ROLE_PERMISSIONS.get(role, frozenset()):
            if perm not in PERMISSIONS:
                raise AssertionError(f"role {role} grants unknown permission {perm}")
