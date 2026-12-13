"""Cloudflare Access JWT validation at the origin (SEC-06 / SEC-16 F-02).

**Architectural control (not docs-only):** in production/release deployment,
origin Access trust is **mandatory**. Missing ``JARVIS_CF_ACCESS_TEAM`` /
``JARVIS_CF_ACCESS_AUD`` fails closed for interactive and public routes — an
operator attestation checklist is complementary, never the sole control.

When configured, interactive/public routes must present a valid
``Cf-Access-Jwt-Assertion``. Machine webhooks must NOT use this path — they
stay on dedicated Bearer/HMAC auth (SEC-07).

Never trusts ``X-Forwarded-*``, ``X-Real-IP``, or ``CF-Connecting-IP`` for auth.
"""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

# Optional: cryptography is a pinned production dependency.
try:
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
except Exception:  # pragma: no cover - import probed in tests
    default_backend = None  # type: ignore[assignment]
    hashes = None  # type: ignore[assignment]
    padding = None  # type: ignore[assignment]
    RSAPublicNumbers = None  # type: ignore[assignment]

_JWKS_CACHE: dict[str, Any] = {"fetched_at": 0.0, "keys": {}, "team": ""}
_JWKS_TTL_SECONDS = 3600
ACCESS_JWT_HEADER = "Cf-Access-Jwt-Assertion"
_PRODUCTION_DEPLOYMENTS = frozenset({"production", "prod", "release"})


def production_or_release_mode() -> bool:
    """True for production/release deployment labels (fail-closed Access mandate).

    Checks ``INFRAOPS_DEPLOYMENT`` and ``INFRAOPS_ENV`` (same production markers
    used elsewhere in the runtime). Labels: production, prod, release.
    """
    for name in ("INFRAOPS_DEPLOYMENT", "INFRAOPS_ENV"):
        if (os.environ.get(name) or "").strip().lower() in _PRODUCTION_DEPLOYMENTS:
            return True
    return False


def access_enforced() -> bool:
    """True when origin-side Access TEAM+AUD are configured."""
    team = (os.environ.get("JARVIS_CF_ACCESS_TEAM") or "").strip()
    aud = (os.environ.get("JARVIS_CF_ACCESS_AUD") or "").strip()
    return bool(team and aud)


def access_required() -> bool:
    """SEC-16 F-02: Access trust required for production/release (or explicit flag).

    Explicit ``JARVIS_CF_ACCESS_REQUIRED=0`` is ignored under production/release
    labels — operators cannot disable the fail-closed mandate there.
    """
    if production_or_release_mode():
        return True
    flag = (os.environ.get("JARVIS_CF_ACCESS_REQUIRED") or "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return True
    if flag in ("0", "false", "no", "off"):
        return False
    return access_enforced()


def access_misconfigured() -> bool:
    """Production/release (or required) without TEAM+AUD — fail closed."""
    return access_required() and not access_enforced()


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _int_from_b64url(segment: str) -> int:
    return int.from_bytes(_b64url_decode(segment), "big")


def _load_rsa_public(jwk: dict[str, Any]):
    if RSAPublicNumbers is None or default_backend is None:
        raise RuntimeError("cryptography_unavailable")
    n = _int_from_b64url(str(jwk["n"]))
    e = _int_from_b64url(str(jwk["e"]))
    return RSAPublicNumbers(e, n).public_key(default_backend())


def _jwks_url(team: str) -> str:
    return f"https://{team}.cloudflareaccess.com/cdn-cgi/access/certs"


def fetch_access_jwks(team: str, *, now: float | None = None, force: bool = False) -> dict[str, Any]:
    """Fetch/cache Cloudflare Access JWKS for ``team`` (no secrets logged)."""
    now = time.time() if now is None else float(now)
    if (
        not force
        and _JWKS_CACHE.get("team") == team
        and isinstance(_JWKS_CACHE.get("keys"), dict)
        and now - float(_JWKS_CACHE.get("fetched_at") or 0) < _JWKS_TTL_SECONDS
    ):
        return _JWKS_CACHE["keys"]  # type: ignore[return-value]
    req = urllib.request.Request(
        _jwks_url(team),
        headers={"Accept": "application/json", "User-Agent": "infraops-jarvis-access-origin/1"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read(65536)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError("access_jwks_unavailable") from exc
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError("access_jwks_invalid") from exc
    keys: dict[str, Any] = {}
    for item in payload.get("keys") or []:
        if not isinstance(item, dict):
            continue
        kid = item.get("kid")
        if isinstance(kid, str) and kid and item.get("kty") == "RSA":
            keys[kid] = item
    if not keys:
        raise RuntimeError("access_jwks_empty")
    _JWKS_CACHE["team"] = team
    _JWKS_CACHE["keys"] = keys
    _JWKS_CACHE["fetched_at"] = now
    return keys


def reset_access_jwks_cache() -> None:
    """Test helper — clear cached JWKS."""
    _JWKS_CACHE["fetched_at"] = 0.0
    _JWKS_CACHE["keys"] = {}
    _JWKS_CACHE["team"] = ""


def _aud_matches(claim_aud: Any, expected: str) -> bool:
    if isinstance(claim_aud, str):
        return hmac_compare(claim_aud, expected)
    if isinstance(claim_aud, list):
        return any(isinstance(x, str) and hmac_compare(x, expected) for x in claim_aud)
    return False


def hmac_compare(a: str, b: str) -> bool:
    import hmac as _hmac

    return _hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def verify_access_jwt(
    token: str,
    *,
    team: str,
    audience: str,
    now: float | None = None,
    jwks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify Cloudflare Access RS256 JWT. Returns claims or raises ValueError."""
    if hashes is None or padding is None:
        raise ValueError("cryptography_unavailable")
    if not isinstance(token, str) or token.count(".") != 2:
        raise ValueError("access_jwt_malformed")
    header_b64, payload_b64, sig_b64 = token.split(".")
    try:
        header = json.loads(_b64url_decode(header_b64))
        claims = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except Exception as exc:
        raise ValueError("access_jwt_decode") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("access_jwt_decode")
    if header.get("alg") != "RS256":
        raise ValueError("access_jwt_alg")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise ValueError("access_jwt_kid")
    keys = jwks if jwks is not None else fetch_access_jwks(team, now=now)
    jwk = keys.get(kid)
    if not isinstance(jwk, dict):
        # One refresh on unknown kid.
        keys = fetch_access_jwks(team, now=now, force=True)
        jwk = keys.get(kid)
    if not isinstance(jwk, dict):
        raise ValueError("access_jwt_unknown_kid")
    public = _load_rsa_public(jwk)
    signed = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        public.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
    except Exception as exc:
        raise ValueError("access_jwt_signature") from exc
    now_ts = time.time() if now is None else float(now)
    exp = claims.get("exp")
    nbf = claims.get("nbf")
    if type(exp) not in (int, float) or now_ts >= float(exp) + 30:
        raise ValueError("access_jwt_expired")
    if nbf is not None and (type(nbf) not in (int, float) or now_ts + 30 < float(nbf)):
        raise ValueError("access_jwt_nbf")
    iss = claims.get("iss")
    expected_iss = f"https://{team}.cloudflareaccess.com"
    if not isinstance(iss, str) or not hmac_compare(iss.rstrip("/"), expected_iss):
        raise ValueError("access_jwt_iss")
    if not _aud_matches(claims.get("aud"), audience):
        raise ValueError("access_jwt_aud")
    return claims


def cloudflare_access_authorized(
    headers_get,
    *,
    now: float | None = None,
    jwks: dict[str, Any] | None = None,
) -> bool:
    """Authorize interactive callers via Access JWT when required/configured.

    Production/release without TEAM+AUD → **False** (fail closed).
    Non-production without Access config → True (dev/CI convenience).
    Never reads forwarded client IP headers.
    """
    if access_misconfigured():
        return False
    if not access_enforced():
        return True
    team = (os.environ.get("JARVIS_CF_ACCESS_TEAM") or "").strip()
    aud = (os.environ.get("JARVIS_CF_ACCESS_AUD") or "").strip()
    if callable(headers_get):
        token = headers_get(ACCESS_JWT_HEADER) or headers_get(ACCESS_JWT_HEADER.lower())
    else:
        token = headers_get.get(ACCESS_JWT_HEADER) or headers_get.get(ACCESS_JWT_HEADER.lower())
    if not token or not isinstance(token, str):
        return False
    # Multiple assertion headers → reject (header smuggling).
    if hasattr(headers_get, "get_all"):
        values = headers_get.get_all(ACCESS_JWT_HEADER) or []
        if len(values) != 1:
            return False
        token = values[0]
    try:
        verify_access_jwt(token.strip(), team=team, audience=aud, now=now, jwks=jwks)
        return True
    except Exception:
        return False


def proxy_ip_headers_must_be_ignored() -> tuple[str, ...]:
    """Documented spoofable headers — never use for auth or rate-limit identity."""
    return (
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "X-Real-IP",
        "CF-Connecting-IP",
        "True-Client-IP",
        "Forwarded",
    )


def client_is_loopback(client_address) -> bool:
    """True when the TCP peer is loopback (tunnel connector / local probe)."""
    host = ""
    if isinstance(client_address, (tuple, list)) and client_address:
        host = str(client_address[0] or "")
    elif isinstance(client_address, str):
        host = client_address
    return host in ("127.0.0.1", "::1", "localhost")


def webhook_host_authorized(host_header: str | None, *, host_valid: bool) -> bool:
    """SEC-06/F-02: webhook must pass Host gate — localhost valid() or explicit list.

    Public Host alone is never enough unless listed in ``JARVIS_WEBHOOK_TRUSTED_HOSTS``.
    """
    if host_valid:
        return True
    host = (host_header or "").strip().lower().split(",")[0].strip()
    if not host:
        return False
    allowed = {
        h.strip().lower()
        for h in (os.environ.get("JARVIS_WEBHOOK_TRUSTED_HOSTS") or "").split(",")
        if h.strip()
    }
    # Also accept interactive trusted hosts only when explicitly enabled for hooks.
    if (os.environ.get("JARVIS_WEBHOOK_ALLOW_TRUSTED_HOSTS") or "").strip() == "1":
        for h in (os.environ.get("JARVIS_TRUSTED_HOSTS") or "").split(","):
            if h.strip():
                allowed.add(h.strip().lower())
    return host in allowed


def path_bypasses_access_jwt(path: str) -> bool:
    """Machine webhook paths use dedicated Bearer/HMAC — not Access JWT."""
    base = (path or "").split("?", 1)[0]
    return base in ("/grafana-webhook", "/grafana-alertmanager-webhook")


def loopback_health_bypass_allowed(path: str, *, host_valid: bool, client_address) -> bool:
    """Local tunnel/health probes may skip Access when Host+peer are loopback."""
    base = (path or "").split("?", 1)[0]
    if base not in ("/health", "/health/inventory"):
        return False
    return bool(host_valid and client_is_loopback(client_address))


def access_identity_for_rate_limit(
    headers_get,
    *,
    fallback: str | None = None,
    now: float | None = None,
    jwks: dict[str, Any] | None = None,
) -> str | None:
    """Prefer Access JWT subject/email for login lockout behind cloudflared (SEC-06).

    Never uses ``X-Forwarded-For`` / ``CF-Connecting-IP``. Falls back to TCP peer
    when Access is unset or JWT missing/invalid.
    """
    if not access_enforced():
        return fallback
    team = (os.environ.get("JARVIS_CF_ACCESS_TEAM") or "").strip()
    aud = (os.environ.get("JARVIS_CF_ACCESS_AUD") or "").strip()
    if callable(headers_get):
        token = headers_get(ACCESS_JWT_HEADER) or headers_get(ACCESS_JWT_HEADER.lower())
    else:
        token = headers_get.get(ACCESS_JWT_HEADER) or headers_get.get(ACCESS_JWT_HEADER.lower())
    if hasattr(headers_get, "get_all"):
        values = headers_get.get_all(ACCESS_JWT_HEADER) or []
        if len(values) != 1:
            return fallback
        token = values[0]
    if not token or not isinstance(token, str):
        return fallback
    try:
        claims = verify_access_jwt(
            token.strip(), team=team, audience=aud, now=now, jwks=jwks
        )
    except Exception:
        return fallback
    for key in ("email", "common_name", "sub"):
        value = claims.get(key)
        if isinstance(value, str) and value.strip():
            return f"cfaccess:{value.strip()[:180]}"
    return fallback


def origin_access_deny_reason() -> str:
    """Stable public error token for Access denials (no secrets)."""
    if access_misconfigured():
        return "cloudflare_access_misconfigured"
    return "cloudflare_access_required"


def origin_access_gate(
    *,
    path: str,
    headers_get,
    host_valid: bool,
    client_address=None,
    now: float | None = None,
    jwks: dict[str, Any] | None = None,
) -> bool:
    """SEC-16 F-02: require Access trust on interactive/public routes.

    Production/release **always** requires configured TEAM+AUD + valid JWT
    (fail closed). Webhooks bypass Access (machine auth elsewhere). Loopback
    ``/health`` may bypass for cloudflared/local probes. Spoofed
    ``X-Forwarded-*`` never grants access.
    """
    if path_bypasses_access_jwt(path):
        return True
    if loopback_health_bypass_allowed(path, host_valid=host_valid, client_address=client_address):
        return True
    if not access_required() and not access_enforced():
        return True
    if access_misconfigured():
        return False
    return cloudflare_access_authorized(headers_get, now=now, jwks=jwks)
