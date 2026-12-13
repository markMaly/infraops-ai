"""Cloudflare Access SSO as primary browser IdP (SEC-02 / SEC-06).

Maps **verified** Access JWT claims to enrolled RBAC roles. Never trusts
unsigned identity headers (``Cf-Access-Authenticated-User-Email``, etc.).
Never auto-promotes unknown identities to admin. Machine Bearer and Grafana
webhooks remain separate from SSO. Password browser login is optional only
when Access SSO is not primary (lab / migration).

Public password-recovery endpoints are intentionally **not** provided.
NUC emergency password reset remains CLI-only (``scripts/jarvis_admin_init.py``).
"""
from __future__ import annotations

import json
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from .rbac import (
        ROLE_ADMIN,
        ROLE_OPERATOR,
        ROLE_VIEWER,
        Identity,
        normalize_role,
    )
except ImportError:  # pragma: no cover - flattened embed
    pass

try:
    from .cloudflare_access import (
        ACCESS_JWT_HEADER,
        access_enforced,
        access_misconfigured,
        access_required,
        fetch_access_jwks,
        verify_access_jwt,
    )
except ImportError:  # pragma: no cover - flattened embed
    pass

_LOCK = threading.RLock()
_ENROLLMENT_CACHE: dict[str, Any] = {"path": "", "mtime": None, "map": {}}

# Spoofable Cloudflare / proxy identity headers — never authorize from these.
UNSIGNED_IDENTITY_HEADERS = (
    "Cf-Access-Authenticated-User-Email",
    "Cf-Access-Authenticated-User-Id",
    "Cf-Access-Authenticated-User-Name",
    "CF-Access-Authenticated-User-Email",
    "CF-Access-Authenticated-User-Id",
    "X-Forwarded-Email",
    "X-Forwarded-User",
    "X-User-Email",
    "X-Auth-Email",
    "X-Auth-User",
)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@dataclass(frozen=True)
class AccessEnrollment:
    """Enrolled Access subject → role (deny-by-default outside this map)."""

    key: str  # normalized email or sub:
    role: str


def access_sso_primary() -> bool:
    """True when Access JWT is the primary browser IdP.

    Default ON whenever Access TEAM+AUD are configured. Explicit
    ``JARVIS_CF_ACCESS_SSO=0`` keeps password+session behind the JWT gate
    during migration. Production misconfiguration stays fail-closed via
    ``access_misconfigured`` — never unauthenticated fallback.
    """
    if access_misconfigured():
        return False
    if not access_enforced():
        return False
    flag = (os.environ.get("JARVIS_CF_ACCESS_SSO") or "1").strip().lower()
    if flag in ("0", "false", "no", "off"):
        return False
    return True


def browser_password_auth_allowed() -> bool:
    """Password/TOTP browser login allowed only when Access SSO is not primary."""
    if access_sso_primary():
        return False
    flag = (os.environ.get("JARVIS_BROWSER_PASSWORD_AUTH") or "1").strip().lower()
    return flag not in ("0", "false", "no", "off")


def access_logout_url() -> str | None:
    """Cloudflare Access logout URL for the configured team (no secrets)."""
    team = (os.environ.get("JARVIS_CF_ACCESS_TEAM") or "").strip()
    if not team or not re.fullmatch(r"[A-Za-z0-9._-]+", team):
        return None
    return f"https://{team}.cloudflareaccess.com/cdn-cgi/access/logout"


def _header_get(headers_get, name: str) -> str | None:
    if headers_get is None:
        return None
    if callable(headers_get):
        value = headers_get(name) or headers_get(name.lower())
    else:
        value = headers_get.get(name) or headers_get.get(name.lower())
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _header_values(headers_get, name: str) -> list[str]:
    if headers_get is None:
        return []
    if hasattr(headers_get, "get_all"):
        values = headers_get.get_all(name) or []
        return [str(v) for v in values if isinstance(v, str) and v.strip()]
    single = _header_get(headers_get, name)
    return [single] if single else []


def extract_access_jwt(headers_get) -> str | None:
    """Return the single Access JWT or None. Rejects smuggled duplicates."""
    values = _header_values(headers_get, ACCESS_JWT_HEADER)
    if len(values) != 1:
        return None
    return values[0].strip()


def unsigned_identity_headers_present(headers_get) -> bool:
    """True if spoofable identity headers are present (must not authorize)."""
    for name in UNSIGNED_IDENTITY_HEADERS:
        if _header_get(headers_get, name):
            return True
    return False


def verify_access_claims(
    headers_get,
    *,
    now: float | None = None,
    jwks: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Verify Access JWT from headers; return claims or None (fail closed)."""
    if access_misconfigured():
        return None
    if not access_enforced():
        return None
    # Presence of unsigned identity headers never substitutes for JWT verify.
    token = extract_access_jwt(headers_get)
    if not token:
        return None
    team = (os.environ.get("JARVIS_CF_ACCESS_TEAM") or "").strip()
    aud = (os.environ.get("JARVIS_CF_ACCESS_AUD") or "").strip()
    if not team or not aud:
        return None
    try:
        return verify_access_jwt(token, team=team, audience=aud, now=now, jwks=jwks)
    except Exception:
        return None


def _normalize_email(value: str) -> str:
    return value.strip().lower()


def _parse_role_map_env(raw: str) -> dict[str, str]:
    """Parse ``email:role,sub:role`` (comma-separated). Unknown roles dropped."""
    out: dict[str, str] = {}
    for part in raw.split(","):
        piece = part.strip()
        if not piece or ":" not in piece:
            continue
        key, role = piece.rsplit(":", 1)
        key = key.strip()
        role_n = normalize_role(role.strip(), default="")
        if not key or role_n not in (ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER):
            continue
        if "@" in key:
            out[_normalize_email(key)] = role_n
        else:
            out[f"sub:{key}"] = role_n
    return out


def _load_enrollment_file(path: Path) -> dict[str, str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    out: dict[str, str] = {}
    rows = data.get("identities") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        role_n = normalize_role(str(row.get("role") or ""), default="")
        if role_n not in (ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER):
            continue
        email = row.get("email")
        sub = row.get("sub")
        if isinstance(email, str) and email.strip() and _EMAIL_RE.match(email.strip()):
            out[_normalize_email(email)] = role_n
        if isinstance(sub, str) and sub.strip():
            out[f"sub:{sub.strip()}"] = role_n
    return out


def load_access_enrollment_map(*, force: bool = False) -> dict[str, str]:
    """Load enrolled Access identities → roles. Empty map denies everyone."""
    env_map = _parse_role_map_env(os.environ.get("JARVIS_CF_ACCESS_ROLE_MAP") or "")
    path_raw = (os.environ.get("JARVIS_CF_ACCESS_ENROLLMENT_FILE") or "").strip()
    if not path_raw:
        return dict(env_map)
    path = Path(path_raw)
    try:
        mtime = path.stat().st_mtime if path.is_file() else None
    except OSError:
        mtime = None
    with _LOCK:
        if (
            not force
            and _ENROLLMENT_CACHE.get("path") == path_raw
            and _ENROLLMENT_CACHE.get("mtime") == mtime
            and isinstance(_ENROLLMENT_CACHE.get("map"), dict)
        ):
            merged = dict(_ENROLLMENT_CACHE["map"])
            merged.update(env_map)
            return merged
        file_map = _load_enrollment_file(path) if mtime is not None else {}
        _ENROLLMENT_CACHE["path"] = path_raw
        _ENROLLMENT_CACHE["mtime"] = mtime
        _ENROLLMENT_CACHE["map"] = file_map
        merged = dict(file_map)
        merged.update(env_map)
        return merged


def reset_access_enrollment_cache() -> None:
    """Test helper."""
    with _LOCK:
        _ENROLLMENT_CACHE["path"] = ""
        _ENROLLMENT_CACHE["mtime"] = None
        _ENROLLMENT_CACHE["map"] = {}


def claims_subject_keys(claims: dict[str, Any]) -> list[str]:
    """Ordered lookup keys for enrollment (email then sub)."""
    keys: list[str] = []
    email = claims.get("email")
    if isinstance(email, str) and email.strip() and _EMAIL_RE.match(email.strip()):
        keys.append(_normalize_email(email))
    common = claims.get("common_name")
    if isinstance(common, str) and "@" in common and _EMAIL_RE.match(common.strip()):
        keys.append(_normalize_email(common))
    sub = claims.get("sub")
    if isinstance(sub, str) and sub.strip():
        keys.append(f"sub:{sub.strip()}")
    # Deduplicate preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for key in keys:
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def enrolled_role_for_claims(claims: dict[str, Any]) -> str | None:
    """Return enrolled role or None (deny). Never defaults to admin."""
    mapping = load_access_enrollment_map()
    if not mapping:
        return None
    for key in claims_subject_keys(claims):
        role = mapping.get(key)
        if role in (ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER):
            return role
    return None


def access_display_identity(claims: dict[str, Any]) -> str:
    """Stable display username from verified claims (no secrets)."""
    for key in ("email", "common_name", "sub"):
        value = claims.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:180]
    return "access-user"


def resolve_access_sso_identity(
    headers_get,
    *,
    now: float | None = None,
    jwks: dict[str, Any] | None = None,
) -> Identity | None:
    """Resolve browser Identity from verified Access JWT + enrollment map.

    Returns None when SSO is inactive, JWT invalid/missing, or identity is not
    enrolled. Unsigned identity headers are ignored for authorization (and do
    not grant access even when present alongside a valid JWT).
    """
    if not access_sso_primary():
        return None
    # Defense: never short-circuit on unsigned headers.
    _ = unsigned_identity_headers_present(headers_get)
    claims = verify_access_claims(headers_get, now=now, jwks=jwks)
    if not claims:
        return None
    role = enrolled_role_for_claims(claims)
    if not role:
        return None
    username = access_display_identity(claims)
    return Identity(kind="access", role=role, username=username, session_id=None)


def access_sso_session_payload(
    headers_get,
    *,
    now: float | None = None,
    jwks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Public ``/auth/session`` payload for Access SSO (enumeration-safe)."""
    base = {
        "authenticated": False,
        "identity_provider": "cloudflare_access",
        "sso": True,
    }
    if access_misconfigured():
        return {**base, "error": "cloudflare_access_misconfigured"}
    if not access_enforced():
        return {**base, "sso": False, "identity_provider": "none"}
    claims = verify_access_claims(headers_get, now=now, jwks=jwks)
    if not claims:
        return {**base, "error": "cloudflare_access_required"}
    role = enrolled_role_for_claims(claims)
    email = claims.get("email") if isinstance(claims.get("email"), str) else None
    display = access_display_identity(claims)
    if not role:
        return {
            **base,
            "error": "access_identity_not_enrolled",
            "email": email,
            "username": display,
        }
    logout = access_logout_url()
    payload = {
        "authenticated": True,
        "identity_provider": "cloudflare_access",
        "sso": True,
        "username": display,
        "email": email,
        "role": role,
        "mfa": True,  # Access policy MFA is edge-enforced; local TOTP not required.
    }
    if logout:
        payload["access_logout_url"] = logout
    return payload


def jwks_rotation_refresh(team: str, *, now: float | None = None) -> dict[str, Any]:
    """Force JWKS refetch for key rotation tests / operators."""
    return fetch_access_jwks(team, now=now, force=True)


def access_sso_status_summary() -> dict[str, Any]:
    """Operator-safe status (no secrets / no enrollment emails)."""
    return {
        "access_enforced": bool(access_enforced()),
        "access_required": bool(access_required()),
        "access_misconfigured": bool(access_misconfigured()),
        "sso_primary": bool(access_sso_primary()),
        "browser_password_auth_allowed": bool(browser_password_auth_allowed()),
        "enrollment_count": len(load_access_enrollment_map()),
        "logout_configured": bool(access_logout_url()),
    }
