"""Cloudflare Access JWT validation at the origin (SEC-06 / SEC-16 F-02).

**Architectural control (not docs-only):** in production/release deployment,
origin Access trust is **mandatory**. Missing ``JARVIS_CF_ACCESS_TEAM`` /
``JARVIS_CF_ACCESS_AUD`` fails closed for interactive and public routes — an
operator attestation checklist is complementary, never the sole control.

When configured, interactive/public routes must present a valid
``Cf-Access-Jwt-Assertion``. Machine webhooks must NOT use this path — they
stay on dedicated Bearer/HMAC auth (SEC-07).

Never trusts ``X-Forwarded-*``, ``X-Real-IP``, or ``CF-Connecting-IP`` for auth.

AUD-R4-04: JWKS fetch is single-flight, rate-bounded, negatively caches unknown
kids, limits token/header size, and fails closed (invalid JWTs must not cause
unlimited external JWKS requests).

AUD-R5-02: refresh exceptions may serve cached keys only within a hard max stale
age; past that window auth fails closed. Refresh attempts are bounded. Degraded
JWKS state is exposed via diagnostics (no secrets).
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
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

_JWKS_STATE_LOCK = threading.RLock()
_JWKS_FETCH_LOCK = threading.Lock()  # single-flight network refresh
_JWKS_FETCH_SEM = threading.Semaphore(1)  # concurrency limit (1 in-flight fetch)

_JWKS_CACHE: dict[str, Any] = {
    "fetched_at": 0.0,
    "last_fetch_at": 0.0,
    "keys": {},
    "team": "",
    "negative_kids": {},  # kid -> expires_at (float)
    "degraded": False,
    "degraded_reason": "",
    "refresh_failures": 0,
    "last_error": "",
}
_JWKS_TTL_SECONDS = 3600
# Hard ceiling for serving keys after a failed refresh (AUD-R5-02). Soft TTL may
# elapse during a CF outage, but keys older than this fail closed.
_JWKS_MAX_STALE_SECONDS = 7200
_JWKS_MIN_FETCH_INTERVAL_SECONDS = 15.0
_JWKS_NEGATIVE_KID_TTL_SECONDS = 120.0
_JWKS_NEGATIVE_KID_MAX = 256
_JWKS_TIMEOUT_SECONDS = 3.0
_JWKS_MAX_BODY_BYTES = 65536
_JWKS_REFRESH_MAX_ATTEMPTS = 3
_JWKS_REFRESH_RETRY_BACKOFF_SECONDS = 0.05
MAX_ACCESS_JWT_CHARS = 8192
MAX_ACCESS_KID_CHARS = 128
_MAX_ACCESS_JWT_CHARS = MAX_ACCESS_JWT_CHARS  # backward-compatible alias
_MAX_ACCESS_KID_CHARS = MAX_ACCESS_KID_CHARS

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


def _prune_negative_kids(now: float) -> None:
    neg = _JWKS_CACHE.get("negative_kids")
    if not isinstance(neg, dict):
        _JWKS_CACHE["negative_kids"] = {}
        return
    expired = [kid for kid, exp in neg.items() if float(exp) <= now]
    for kid in expired:
        neg.pop(kid, None)
    # Bound memory: drop oldest expirations first if over cap.
    if len(neg) > _JWKS_NEGATIVE_KID_MAX:
        ordered = sorted(neg.items(), key=lambda item: float(item[1]))
        for kid, _ in ordered[: len(neg) - _JWKS_NEGATIVE_KID_MAX]:
            neg.pop(kid, None)


def _negative_kid_cached(team: str, kid: str, now: float) -> bool:
    with _JWKS_STATE_LOCK:
        if _JWKS_CACHE.get("team") != team:
            return False
        _prune_negative_kids(now)
        neg = _JWKS_CACHE.get("negative_kids") or {}
        exp = neg.get(kid)
        return exp is not None and float(exp) > now


def _remember_negative_kid(team: str, kid: str, now: float) -> None:
    with _JWKS_STATE_LOCK:
        if _JWKS_CACHE.get("team") and _JWKS_CACHE.get("team") != team:
            # Team changed — reset negative map.
            _JWKS_CACHE["negative_kids"] = {}
        _JWKS_CACHE.setdefault("negative_kids", {})
        _prune_negative_kids(now)
        _JWKS_CACHE["negative_kids"][kid] = now + _JWKS_NEGATIVE_KID_TTL_SECONDS


def _cache_age_seconds(now: float) -> float | None:
    fetched_at = float(_JWKS_CACHE.get("fetched_at") or 0)
    if fetched_at <= 0:
        return None
    return max(0.0, now - fetched_at)


def _have_team_keys_unlocked(team: str) -> bool:
    keys = _JWKS_CACHE.get("keys")
    return (
        _JWKS_CACHE.get("team") == team
        and isinstance(keys, dict)
        and bool(keys)
    )


def _mark_jwks_degraded(
    reason: str, error: str, *, count_failure: bool = True
) -> None:
    """Record degraded JWKS auth state (stable reason tokens only; no secrets)."""
    _JWKS_CACHE["degraded"] = True
    _JWKS_CACHE["degraded_reason"] = str(reason or "refresh_failed")[:64]
    _JWKS_CACHE["last_error"] = str(error or "access_jwks_unavailable")[:64]
    if count_failure:
        _JWKS_CACHE["refresh_failures"] = int(_JWKS_CACHE.get("refresh_failures") or 0) + 1


def _clear_jwks_degraded() -> None:
    _JWKS_CACHE["degraded"] = False
    _JWKS_CACHE["degraded_reason"] = ""
    _JWKS_CACHE["last_error"] = ""
    _JWKS_CACHE["refresh_failures"] = 0


def _cache_keys_if_fresh(team: str, now: float) -> dict[str, Any] | None:
    """Return a copy of cached JWKS when team matches and soft TTL is still valid."""
    with _JWKS_STATE_LOCK:
        if not _have_team_keys_unlocked(team):
            return None
        age = _cache_age_seconds(now)
        if age is None or age >= _JWKS_TTL_SECONDS:
            return None
        return dict(_JWKS_CACHE["keys"])


def _cached_keys_within_max_stale(team: str, now: float) -> dict[str, Any] | None:
    """Return cached keys only when age is strictly below the hard max-stale ceiling.

    AUD-R5-02: refresh failures must not serve keys forever. Soft-TTL expiry is
    allowed during a brief outage; past ``_JWKS_MAX_STALE_SECONDS`` fail closed.
    """
    with _JWKS_STATE_LOCK:
        if not _have_team_keys_unlocked(team):
            return None
        age = _cache_age_seconds(now)
        if age is None or age >= _JWKS_MAX_STALE_SECONDS:
            return None
        return dict(_JWKS_CACHE["keys"])


def _error_token(exc: BaseException) -> str:
    msg = str(exc).strip() if exc else ""
    if msg.startswith("access_jwks_"):
        return msg.split(":", 1)[0][:64]
    return "access_jwks_unavailable"


def _fetch_jwks_network(team: str) -> dict[str, Any]:
    """Network JWKS fetch with bounded timeout and body size (no secrets logged)."""
    if not team or not isinstance(team, str) or len(team) > 128:
        raise RuntimeError("access_jwks_team_invalid")
    req = urllib.request.Request(
        _jwks_url(team),
        headers={"Accept": "application/json", "User-Agent": "infraops-jarvis-access-origin/1"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=_JWKS_TIMEOUT_SECONDS) as resp:
            raw = resp.read(_JWKS_MAX_BODY_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError("access_jwks_unavailable") from exc
    if len(raw) > _JWKS_MAX_BODY_BYTES:
        raise RuntimeError("access_jwks_too_large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError("access_jwks_invalid") from exc
    keys: dict[str, Any] = {}
    for item in payload.get("keys") or []:
        if not isinstance(item, dict):
            continue
        kid = item.get("kid")
        if (
            isinstance(kid, str)
            and kid
            and len(kid) <= _MAX_ACCESS_KID_CHARS
            and item.get("kty") == "RSA"
        ):
            keys[kid] = item
    if not keys:
        raise RuntimeError("access_jwks_empty")
    return keys


def _fetch_jwks_network_with_retries(team: str) -> dict[str, Any]:
    """Bounded retries for a single refresh attempt (still under single-flight)."""
    attempts = max(1, int(_JWKS_REFRESH_MAX_ATTEMPTS))
    last_exc: BaseException | None = None
    for attempt in range(attempts):
        try:
            return _fetch_jwks_network(team)
        except Exception as exc:
            last_exc = exc
            if attempt + 1 >= attempts:
                break
            backoff = float(_JWKS_REFRESH_RETRY_BACKOFF_SECONDS) * (2**attempt)
            if backoff > 0:
                time.sleep(min(backoff, 0.5))
    assert last_exc is not None
    raise last_exc


def _jwks_from_optional_file() -> dict[str, Any] | None:
    """CI/lab override: ``JARVIS_CF_ACCESS_JWKS_FILE`` → kid→JWK map (no network).

    Production NUC must leave this unset and use live Cloudflare JWKS. Missing or
    unreadable file returns None so callers fail closed via normal fetch path.
    """
    raw = (os.environ.get("JARVIS_CF_ACCESS_JWKS_FILE") or "").strip()
    if not raw:
        return None
    path = Path(raw)
    if not path.is_file():
        raise RuntimeError("access_jwks_file_missing")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError("access_jwks_file_invalid") from exc
    keys: dict[str, Any] = {}
    if isinstance(payload, dict) and isinstance(payload.get("keys"), list):
        for jwk in payload["keys"]:
            if isinstance(jwk, dict) and isinstance(jwk.get("kid"), str):
                keys[jwk["kid"]] = jwk
    elif isinstance(payload, dict):
        # Already a kid→JWK map.
        for kid, jwk in payload.items():
            if isinstance(kid, str) and isinstance(jwk, dict):
                keys[kid] = jwk
    if not keys:
        raise RuntimeError("access_jwks_file_empty")
    return keys


def fetch_access_jwks(team: str, *, now: float | None = None, force: bool = False) -> dict[str, Any]:
    """Fetch/cache Cloudflare Access JWKS for ``team`` (no secrets logged).

    AUD-R4-04 controls:
    - single-flight refresh (one network fetch at a time)
    - bounded fetch frequency (min interval)
    - concurrency limit (semaphore)
    - bounded timeout + response size
    - fail closed when refresh cannot proceed and no usable cache exists

    AUD-R5-02 controls:
    - hard max stale age for exception / outage fallback
    - bounded refresh retries per single-flight attempt
    - degraded auth diagnostics when serving within the stale window

    Optional ``JARVIS_CF_ACCESS_JWKS_FILE`` (CI/lab only) short-circuits network.
    """
    now = time.time() if now is None else float(now)
    file_keys = _jwks_from_optional_file()
    if file_keys is not None:
        with _JWKS_STATE_LOCK:
            _JWKS_CACHE["team"] = team
            _JWKS_CACHE["keys"] = dict(file_keys)
            _JWKS_CACHE["fetched_at"] = now
            _JWKS_CACHE["last_fetch_at"] = now
            _clear_jwks_degraded()
        return dict(file_keys)
    if not force:
        cached = _cache_keys_if_fresh(team, now)
        if cached is not None:
            return cached

    # Single-flight: only one thread performs network refresh.
    with _JWKS_FETCH_LOCK:
        # Re-check after lock — another thread may have refreshed.
        if not force:
            cached = _cache_keys_if_fresh(team, now)
            if cached is not None:
                return cached

        with _JWKS_STATE_LOCK:
            last_fetch = float(_JWKS_CACHE.get("last_fetch_at") or 0)
            have_team_keys = _have_team_keys_unlocked(team)
            rate_limited = (now - last_fetch) < _JWKS_MIN_FETCH_INTERVAL_SECONDS and last_fetch > 0

        if rate_limited:
            # Bounded frequency: never stampede CF on invalid/unknown tokens.
            # Forced refresh (unknown-kid path) must not pretend the kid is absent —
            # raise so callers fail closed *without* writing a negative-kid entry.
            if force:
                raise RuntimeError("access_jwks_rate_limited")
            stale = _cached_keys_within_max_stale(team, now)
            if stale is not None:
                with _JWKS_STATE_LOCK:
                    # Past soft TTL while rate-limited → degraded; within TTL is fine.
                    age = _cache_age_seconds(now)
                    if age is not None and age >= _JWKS_TTL_SECONDS:
                        _mark_jwks_degraded(
                            "rate_limited_stale",
                            "access_jwks_rate_limited",
                            count_failure=False,
                        )
                    return dict(stale)
            raise RuntimeError("access_jwks_stale" if have_team_keys else "access_jwks_rate_limited")

        if not _JWKS_FETCH_SEM.acquire(blocking=False):
            if force:
                raise RuntimeError("access_jwks_busy")
            stale = _cached_keys_within_max_stale(team, now)
            if stale is not None:
                with _JWKS_STATE_LOCK:
                    age = _cache_age_seconds(now)
                    if age is not None and age >= _JWKS_TTL_SECONDS:
                        _mark_jwks_degraded(
                            "busy_stale", "access_jwks_busy", count_failure=False
                        )
                    return dict(stale)
            raise RuntimeError("access_jwks_stale" if have_team_keys else "access_jwks_busy")

        try:
            # Mark attempt time before network I/O so concurrent waiters see rate limit.
            with _JWKS_STATE_LOCK:
                _JWKS_CACHE["last_fetch_at"] = now
            keys = _fetch_jwks_network_with_retries(team)
            with _JWKS_STATE_LOCK:
                _JWKS_CACHE["team"] = team
                _JWKS_CACHE["keys"] = keys
                _JWKS_CACHE["fetched_at"] = now
                _JWKS_CACHE["last_fetch_at"] = now
                _clear_jwks_degraded()
                neg = _JWKS_CACHE.setdefault("negative_kids", {})
                if isinstance(neg, dict):
                    for kid in list(neg):
                        if kid in keys:
                            neg.pop(kid, None)
                return dict(keys)
        except Exception as exc:
            # AUD-R5-02: serve prior keys only within max stale age; else fail closed.
            err = _error_token(exc)
            if not force:
                stale = _cached_keys_within_max_stale(team, now)
                if stale is not None:
                    with _JWKS_STATE_LOCK:
                        _mark_jwks_degraded("refresh_failed", err)
                    return dict(stale)
                with _JWKS_STATE_LOCK:
                    if _have_team_keys_unlocked(team):
                        _mark_jwks_degraded("max_stale_exceeded", err)
                        raise RuntimeError("access_jwks_stale") from exc
            with _JWKS_STATE_LOCK:
                _mark_jwks_degraded("refresh_failed", err)
            raise
        finally:
            _JWKS_FETCH_SEM.release()


def reset_access_jwks_cache() -> None:
    """Test helper — clear cached JWKS, negative-kid map, and degraded diagnostics."""
    with _JWKS_STATE_LOCK:
        _JWKS_CACHE["fetched_at"] = 0.0
        _JWKS_CACHE["last_fetch_at"] = 0.0
        _JWKS_CACHE["keys"] = {}
        _JWKS_CACHE["team"] = ""
        _JWKS_CACHE["negative_kids"] = {}
        _clear_jwks_degraded()


def jwks_auth_diagnostics(*, now: float | None = None) -> dict[str, Any]:
    """Operator/auth diagnostics for JWKS cache health (no key material / secrets).

    Status:
    - ``ok`` — keys present and within soft TTL
    - ``degraded`` — serving (or last served) within max-stale after refresh trouble
    - ``stale`` — keys present but past max stale (fail-closed for auth)
    - ``empty`` — no cached keys for the configured/cached team
    """
    now_ts = time.time() if now is None else float(now)
    with _JWKS_STATE_LOCK:
        keys = _JWKS_CACHE.get("keys")
        have_keys = isinstance(keys, dict) and bool(keys)
        age = _cache_age_seconds(now_ts)
        degraded = bool(_JWKS_CACHE.get("degraded"))
        if not have_keys:
            status = "empty"
        elif age is None:
            status = "empty"
        elif age >= _JWKS_MAX_STALE_SECONDS:
            status = "stale"
        elif degraded or age >= _JWKS_TTL_SECONDS:
            status = "degraded"
        else:
            status = "ok"
        return {
            "status": status,
            "team": str(_JWKS_CACHE.get("team") or ""),
            "keys_cached": have_keys,
            "key_count": len(keys) if have_keys else 0,
            "age_seconds": None if age is None else round(age, 3),
            "ttl_seconds": _JWKS_TTL_SECONDS,
            "max_stale_seconds": _JWKS_MAX_STALE_SECONDS,
            "degraded": degraded,
            "degraded_reason": str(_JWKS_CACHE.get("degraded_reason") or ""),
            "refresh_failures": int(_JWKS_CACHE.get("refresh_failures") or 0),
            "last_error": str(_JWKS_CACHE.get("last_error") or ""),
            "within_max_stale": bool(
                have_keys and age is not None and age < _JWKS_MAX_STALE_SECONDS
            ),
        }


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
    if len(token) > _MAX_ACCESS_JWT_CHARS:
        raise ValueError("access_jwt_too_large")
    header_b64, payload_b64, sig_b64 = token.split(".")
    # Bound each segment before decode (header/payload abuse).
    if max(len(header_b64), len(payload_b64), len(sig_b64)) > _MAX_ACCESS_JWT_CHARS:
        raise ValueError("access_jwt_too_large")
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
    if not isinstance(kid, str) or not kid or len(kid) > _MAX_ACCESS_KID_CHARS:
        raise ValueError("access_jwt_kid")
    now_ts = time.time() if now is None else float(now)
    if jwks is not None:
        keys = jwks
        jwk = keys.get(kid) if isinstance(keys, dict) else None
        if not isinstance(jwk, dict):
            raise ValueError("access_jwt_unknown_kid")
    else:
        keys = fetch_access_jwks(team, now=now_ts)
        jwk = keys.get(kid)
        if not isinstance(jwk, dict):
            # Unknown kid: one controlled refresh unless negatively cached / rate-limited.
            if _negative_kid_cached(team, kid, now_ts):
                raise ValueError("access_jwt_unknown_kid")
            try:
                keys = fetch_access_jwks(team, now=now_ts, force=True)
            except RuntimeError as exc:
                # Fail closed — do not retry unboundedly on invalid tokens.
                raise ValueError("access_jwt_unknown_kid") from exc
            jwk = keys.get(kid)
            if not isinstance(jwk, dict):
                _remember_negative_kid(team, kid, now_ts)
                raise ValueError("access_jwt_unknown_kid")
    public = _load_rsa_public(jwk)
    signed = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        public.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
    except Exception as exc:
        raise ValueError("access_jwt_signature") from exc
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
    if len(token) > _MAX_ACCESS_JWT_CHARS:
        return False
    # Multiple assertion headers → reject (header smuggling).
    if hasattr(headers_get, "get_all"):
        values = headers_get.get_all(ACCESS_JWT_HEADER) or []
        if len(values) != 1:
            return False
        token = values[0]
        if not isinstance(token, str) or len(token) > _MAX_ACCESS_JWT_CHARS:
            return False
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
    """Prefer Access JWT subject for login lockout behind cloudflared (SEC-06).

    Prefers immutable ``sub`` over email/common_name. Never uses
    ``X-Forwarded-For`` / ``CF-Connecting-IP``. Falls back to TCP peer when
    Access is unset or JWT missing/invalid.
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
    if not token or not isinstance(token, str) or len(token) > _MAX_ACCESS_JWT_CHARS:
        return fallback
    try:
        claims = verify_access_jwt(
            token.strip(), team=team, audience=aud, now=now, jwks=jwks
        )
    except Exception:
        return fallback
    # Prefer immutable issuer-bound subject.
    sub = claims.get("sub")
    if isinstance(sub, str) and sub.strip():
        return f"cfaccess:sub:{sub.strip()[:160]}"
    for key in ("email", "common_name"):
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
