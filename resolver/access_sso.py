"""Cloudflare Access SSO as primary browser IdP (SEC-02 / SEC-06).

Maps **verified** Access JWT claims to enrolled RBAC roles. Never trusts
unsigned identity headers (``Cf-Access-Authenticated-User-Email``, etc.).
Never auto-promotes unknown identities to admin. Machine Bearer and Grafana
webhooks remain separate from SSO. Password browser login is optional only
when Access SSO is not primary (lab / migration).

Public password-recovery endpoints are intentionally **not** provided.
NUC emergency password reset remains CLI-only (``scripts/jarvis_admin_init.py``).

AUD-R4-05: never report ``mfa=true`` solely because an Access JWT is valid.
Distinguish verified auth / MFA required by policy / MFA evidenced / unknown.
Do not weaken Access edge policy.

AUD-R4-06: prefer immutable issuer-bound ``sub`` for session identity; detect
conflicting role mappings and reject ambiguous authz; distinguish user vs
service tokens; preserve explicit admin enrollment.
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
        MAX_ACCESS_JWT_CHARS,
        access_enforced,
        access_misconfigured,
        access_required,
        fetch_access_jwks,
        verify_access_jwt,
    )
except ImportError:  # pragma: no cover - flattened embed
    MAX_ACCESS_JWT_CHARS = 8192  # type: ignore[misc]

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

# AUD-R4-05 MFA classification (never inferred from JWT validity alone).
MFA_STATUS_VERIFIED_AUTH = "verified_auth"
MFA_STATUS_POLICY_REQUIRED = "policy_required"
MFA_STATUS_EVIDENCED = "evidenced"
MFA_STATUS_UNKNOWN = "unknown"

_MFA_AMR_MARKERS = frozenset(
    {
        "mfa",
        "otp",
        "totp",
        "hotp",
        "hwk",
        "sms",
        "swk",
        "wia",
        "multi-factor",
        "mf",
    }
)


@dataclass(frozen=True)
class AccessEnrollment:
    """Enrolled Access subject → role (deny-by-default outside this map)."""

    key: str  # normalized email or sub: / cn:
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


def access_mfa_policy_required() -> bool:
    """Operator attestation that Access *policy* requires MFA (edge-enforced).

    Does **not** prove a given JWT completed MFA. Does **not** weaken Access
    policy — local code never skips edge MFA; this only labels session state.
    """
    flag = (os.environ.get("JARVIS_CF_ACCESS_MFA_REQUIRED") or "").strip().lower()
    return flag in ("1", "true", "yes", "on")


def access_mfa_evidenced(claims: dict[str, Any]) -> bool:
    """True only when verified claims carry MFA evidence (amr/acr/explicit)."""
    if not isinstance(claims, dict):
        return False
    amr = claims.get("amr")
    if isinstance(amr, str):
        amr_list: list[Any] = [amr]
    elif isinstance(amr, list):
        amr_list = amr
    else:
        amr_list = []
    for item in amr_list:
        if isinstance(item, str) and item.strip().lower() in _MFA_AMR_MARKERS:
            return True
    acr = claims.get("acr")
    if isinstance(acr, str):
        acr_l = acr.strip().lower()
        # Common ACR values that denote MFA / phishing-resistant auth.
        if acr_l in ("mfa", "phr", "pop", "aal2", "aal3") or acr_l.endswith("/mfa"):
            return True
    for key in ("mfa", "mfa_authenticated", "multifactor"):
        val = claims.get(key)
        if val is True or val == 1:
            return True
        if isinstance(val, str) and val.strip().lower() in ("1", "true", "yes", "on"):
            return True
    return False


def classify_access_mfa(claims: dict[str, Any] | None) -> dict[str, Any]:
    """Classify MFA state without claiming MFA from JWT validity alone.

    Returns:
      mfa: True **only** when MFA is evidenced in claims
      mfa_status: evidenced | policy_required | verified_auth | unknown
      mfa_evidenced / mfa_policy_required / auth_verified
    """
    if not claims:
        return {
            "mfa": False,
            "mfa_status": MFA_STATUS_UNKNOWN,
            "mfa_evidenced": False,
            "mfa_policy_required": bool(access_mfa_policy_required()),
            "auth_verified": False,
        }
    evidenced = access_mfa_evidenced(claims)
    policy = access_mfa_policy_required()
    if evidenced:
        status = MFA_STATUS_EVIDENCED
    elif policy:
        status = MFA_STATUS_POLICY_REQUIRED
    else:
        # JWT verified at call site; MFA neither evidenced nor policy-labeled.
        status = MFA_STATUS_VERIFIED_AUTH
    return {
        "mfa": bool(evidenced),
        "mfa_status": status,
        "mfa_evidenced": bool(evidenced),
        "mfa_policy_required": bool(policy),
        "auth_verified": True,
    }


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
    token = values[0].strip()
    if len(token) > MAX_ACCESS_JWT_CHARS:
        return None
    return token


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
    """Parse ``email:role,sub:id:role,cn:id:role`` (comma-separated). Unknown roles dropped."""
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
        key_l = key.lower()
        if key_l.startswith("sub:"):
            sub_id = key.split(":", 1)[1].strip()
            if sub_id:
                out[f"sub:{sub_id}"] = role_n
        elif key_l.startswith("cn:"):
            cn_id = key.split(":", 1)[1].strip()
            if cn_id:
                out[f"cn:{cn_id}"] = role_n
        elif "@" in key:
            out[_normalize_email(key)] = role_n
        else:
            # Bare id → treat as immutable subject enrollment.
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
        common_name = row.get("common_name") or row.get("cn")
        if isinstance(email, str) and email.strip() and _EMAIL_RE.match(email.strip()):
            out[_normalize_email(email)] = role_n
        if isinstance(sub, str) and sub.strip():
            out[f"sub:{sub.strip()}"] = role_n
        if isinstance(common_name, str) and common_name.strip():
            out[f"cn:{common_name.strip()}"] = role_n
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


def is_access_service_token(claims: dict[str, Any]) -> bool:
    """Detect Cloudflare Access service/machine tokens vs interactive user JWTs.

    Service tokens typically carry ``common_name`` (client id) without a user
    email. Explicit ``type`` hints are honored when present. User app tokens
    (``type=app`` with email) are never treated as service tokens.
    """
    if not isinstance(claims, dict):
        return False
    typ = claims.get("type")
    if isinstance(typ, str):
        typ_l = typ.strip().lower()
        if typ_l in ("service_token", "service", "client"):
            return True
        if typ_l == "app":
            return False
    email = claims.get("email")
    has_email = isinstance(email, str) and bool(email.strip()) and bool(
        _EMAIL_RE.match(email.strip())
    )
    cn = claims.get("common_name")
    has_cn = isinstance(cn, str) and bool(cn.strip())
    if has_cn and not has_email:
        return True
    return False


def claims_subject_keys(claims: dict[str, Any]) -> list[str]:
    """Ordered lookup keys — prefer immutable ``sub``, then email, then ``cn``."""
    keys: list[str] = []
    sub = claims.get("sub")
    if isinstance(sub, str) and sub.strip():
        keys.append(f"sub:{sub.strip()}")
    email = claims.get("email")
    if isinstance(email, str) and email.strip() and _EMAIL_RE.match(email.strip()):
        keys.append(_normalize_email(email))
    common = claims.get("common_name")
    if isinstance(common, str) and common.strip():
        # Service client id enrollment.
        keys.append(f"cn:{common.strip()}")
        # Legacy: email-shaped common_name also matches email enrollment.
        if "@" in common and _EMAIL_RE.match(common.strip()):
            keys.append(_normalize_email(common))
    # Deduplicate preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for key in keys:
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def matched_enrollment_roles(claims: dict[str, Any]) -> dict[str, str]:
    """Return enrollment key → role for all keys that match this token."""
    mapping = load_access_enrollment_map()
    matched: dict[str, str] = {}
    if not mapping:
        return matched
    for key in claims_subject_keys(claims):
        role = mapping.get(key)
        if role in (ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER):
            matched[key] = role
    return matched


def enrollment_roles_conflict(matched: dict[str, str]) -> bool:
    """True when the same token maps to more than one distinct role."""
    return len({role for role in matched.values()}) > 1


def enrolled_role_for_claims(claims: dict[str, Any]) -> str | None:
    """Return enrolled role or None (deny).

    Never defaults to admin. Conflicting role mappings for the same token
    (e.g. email→admin and sub→viewer) are **rejected** — no silent privilege.
    Explicit admin enrollment still works when all matched keys agree on admin.
    """
    matched = matched_enrollment_roles(claims)
    if not matched:
        return None
    if enrollment_roles_conflict(matched):
        return None
    return next(iter(matched.values()))


def access_stable_subject(claims: dict[str, Any]) -> str | None:
    """Immutable issuer-bound subject for session binding (prefer ``sub``)."""
    sub = claims.get("sub")
    if isinstance(sub, str) and sub.strip():
        return f"sub:{sub.strip()[:160]}"
    if is_access_service_token(claims):
        cn = claims.get("common_name")
        if isinstance(cn, str) and cn.strip():
            return f"cn:{cn.strip()[:160]}"
    return None


def access_display_identity(claims: dict[str, Any]) -> str:
    """Human-facing display name from verified claims (no secrets)."""
    if is_access_service_token(claims):
        for key in ("common_name", "sub"):
            value = claims.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()[:180]
        return "access-service"
    for key in ("email", "common_name", "sub"):
        value = claims.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:180]
    return "access-user"


def access_session_username(claims: dict[str, Any]) -> str:
    """Stable session username — issuer-bound ``sub`` preferred over email."""
    stable = access_stable_subject(claims)
    if stable:
        return stable
    return access_display_identity(claims)[:180]


def resolve_access_sso_identity(
    headers_get,
    *,
    now: float | None = None,
    jwks: dict[str, Any] | None = None,
) -> Identity | None:
    """Resolve browser Identity from verified Access JWT + enrollment map.

    Returns None when SSO is inactive, JWT invalid/missing, identity is not
    enrolled, or enrollment role mappings conflict. Unsigned identity headers
    are ignored for authorization (and do not grant access even when present
    alongside a valid JWT). Service tokens require explicit enrollment
    (``sub:`` / ``cn:``) — never auto-admin.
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
    username = access_session_username(claims)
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
        "mfa": False,
        "mfa_status": MFA_STATUS_UNKNOWN,
        "auth_verified": False,
    }
    if access_misconfigured():
        return {**base, "error": "cloudflare_access_misconfigured"}
    if not access_enforced():
        return {**base, "sso": False, "identity_provider": "none"}
    claims = verify_access_claims(headers_get, now=now, jwks=jwks)
    if not claims:
        return {**base, "error": "cloudflare_access_required"}
    mfa_info = classify_access_mfa(claims)
    role = enrolled_role_for_claims(claims)
    email = claims.get("email") if isinstance(claims.get("email"), str) else None
    display = access_display_identity(claims)
    token_kind = "service" if is_access_service_token(claims) else "user"
    matched = matched_enrollment_roles(claims)
    if enrollment_roles_conflict(matched):
        return {
            **base,
            **mfa_info,
            "error": "access_role_mapping_conflict",
            "email": email,
            "username": display,
            "token_kind": token_kind,
        }
    if not role:
        return {
            **base,
            **mfa_info,
            "error": "access_identity_not_enrolled",
            "email": email,
            "username": display,
            "token_kind": token_kind,
        }
    logout = access_logout_url()
    payload = {
        "authenticated": True,
        "identity_provider": "cloudflare_access",
        "sso": True,
        "username": access_session_username(claims),
        "display_name": display,
        "email": email,
        "role": role,
        "token_kind": token_kind,
        **mfa_info,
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
        "mfa_policy_required": bool(access_mfa_policy_required()),
    }
