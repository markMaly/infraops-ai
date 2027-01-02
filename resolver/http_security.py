"""HTTP ASVS helpers for JARVIS agent responses (SEC-04 / SEC-05).

Security response headers, endpoint rate limits, sanitized public errors,
and short-TTL idempotency/replay admission. No secrets logged.
"""
from __future__ import annotations

import hashlib
import os
import threading
import time
from typing import Iterable

_LOCK = threading.RLock()
_RATE: dict[str, list[float]] = {}
_IDEMPOTENCY: dict[str, float] = {}

# Sliding-window limits: (max_events, window_seconds)
_RATE_CLASSES: dict[str, tuple[int, int]] = {
    "public": (180, 60),
    "auth": (40, 60),
    "admin": (360, 60),
    "ai": (24, 60),
    "webhook": (90, 60),
}

_AI_PATHS = frozenset(
    {
        "/chat",
        "/hybrid-ai",
        "/infrastructure-assistant",
        "/hybrid-ai-optimization",
        "/daily-briefing",
        "/intelligent-discovery",
    }
)
# Phase 3 Digital Twin REST surfaces — admin rate class (auth enforced by handler).
_TWIN_PATH_PREFIXES = (
    "/api/digital-twin",
    "/digital-twin",
)
_AUTH_PATHS = frozenset({"/auth/login", "/auth/logout", "/auth/password", "/auth/session"})
_WEBHOOK_PATHS = frozenset({"/grafana-webhook", "/grafana-alertmanager-webhook", "/remote-site-observations"})
_PUBLIC_PATHS = frozenset(
    {
        "/",
        "/health",
        "/health/inventory",
        "/offline.html",
        "/manifest.webmanifest",
        "/sw.js",
        "/ui-icon.svg",
        "/assets",
    }
)
# Phase 10 Premium UX honesty / acceptance — admin rate class; GO flip refused in handler.
_PREMIUM_UX_PATH_PREFIXES = (
    "/api/premium-ux",
    "/premium-ux",
)
_MODEL_MANAGEMENT_PATHS = frozenset({"/model-registry"})
# Union of Phase 3 + Phase 10 + JI-12.1 admin arms — keep all; do not replace either.
_ADMIN_PATH_PREFIXES = _TWIN_PATH_PREFIXES + _PREMIUM_UX_PATH_PREFIXES

# Stable public error codes — never echo exception text to clients.
PUBLIC_ERRORS = {
    "rate_limited": "rate_limited",
    "unauthorized": "unauthorized",
    "forbidden": "forbidden",
    "bad_request": "bad_request",
    "payload_size": "payload_size",
    "invalid_json": "invalid_json",
    "auth_unavailable": "auth_unavailable",
    "login_failed": "login_failed",
    "replay": "replay",
    "unavailable": "unavailable",
}


def _http_security_env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def hsts_enabled() -> bool:
    """Emit HSTS when explicitly enabled or cookie Secure is on (HTTPS/tunnel)."""
    flag = (os.environ.get("JARVIS_HSTS") or "").strip().lower()
    if flag in ("0", "false", "off", "no"):
        return False
    if flag in ("1", "true", "on", "yes"):
        return True
    # Default: match cookie Secure (production / Cloudflare Tunnel).
    return (os.environ.get("JARVIS_COOKIE_SECURE") or "1") != "0"


def _bundled_csp_sources(tag: str) -> str:
    """Authorize only immutable agent templates, never request or response data."""
    import base64
    import re

    sources = set()
    for name in ("HTML", "JARVIS_OFFLINE"):
        document = globals().get(name)
        if not isinstance(document, str):
            continue
        for block in re.findall(f"<{tag}>(.*?)</{tag}>", document, re.DOTALL):
            normalized = block.replace("\r\n", "\n").replace("\r", "\n")
            digest = hashlib.sha256(normalized.encode("utf-8")).digest()
            sources.add("'sha256-" + base64.b64encode(digest).decode("ascii") + "'")
    return " ".join(sorted(sources)) or "'none'"


def _csp_src(tag: str) -> str:
    bundled = _bundled_csp_sources(tag)
    html = globals().get("HTML")
    if isinstance(html, str) and "/assets/" in html:
        # Hashed SPA assets are same-origin. 'none' must not sit beside 'self'.
        if bundled == "'none'":
            return "'self'"
        return "'self' " + bundled
    return bundled


def security_response_headers(content_type: str | None = None) -> list[tuple[str, str]]:
    """Baseline ASVS response headers for all agent HTTP replies."""
    ctype = (content_type or "").lower()
    headers: list[tuple[str, str]] = [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
    ]
    if "text/html" in ctype:
        # Inline SPA: scripts/styles are embedded; still block framing + foreign bases.
        csp = (
            "default-src 'none'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'self'; "
            f"script-src {_csp_src('script')}; "
            f"style-src {_csp_src('style')}; "
            "img-src 'self' data:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "manifest-src 'self'; "
            "worker-src 'self'"
        )
    elif "javascript" in ctype:
        csp = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    else:
        # JSON / plain / other APIs — no active content.
        csp = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    headers.append(("Content-Security-Policy", csp))
    if hsts_enabled():
        max_age = _http_security_env_int("JARVIS_HSTS_MAX_AGE", 31536000)
        headers.append(("Strict-Transport-Security", f"max-age={max_age}; includeSubDomains"))
    return headers


def apply_security_headers(send_header, content_type: str | None = None) -> None:
    for name, value in security_response_headers(content_type):
        send_header(name, value)


def sanitize_public_error(code: str) -> str:
    return PUBLIC_ERRORS.get(code, "unavailable")


def api_rate_bucket_for_path(path: str, method: str = "GET") -> str:
    path0 = (path or "/").split("?", 1)[0]
    if path0 in _WEBHOOK_PATHS:
        return "webhook"
    if path0 in _AUTH_PATHS:
        return "auth"
    if path0 in _AI_PATHS:
        return "ai"
    if path0 in _MODEL_MANAGEMENT_PATHS:
        return "admin"
    if path0 in _PUBLIC_PATHS or path0 == "/" or path0.startswith("/assets/"):
        return "public"
    if any(path0 == p or path0.startswith(p + "/") for p in _ADMIN_PATH_PREFIXES):
        return "admin"
    # Authenticated application API (default-deny elsewhere).
    return "admin"


def _rate_limits_for(bucket: str) -> tuple[int, int]:
    base = _RATE_CLASSES.get(bucket, _RATE_CLASSES["admin"])
    # Optional operator overrides without code changes.
    max_events = _http_security_env_int(f"JARVIS_RATE_{bucket.upper()}_MAX", base[0])
    window = _http_security_env_int(f"JARVIS_RATE_{bucket.upper()}_WINDOW", base[1])
    return max_events, window


def api_rate_limit_admit(remote: str | None, bucket: str, *, now: float | None = None) -> bool:
    """Sliding-window admit for endpoint rate classes. Fail closed on overflow."""
    max_events, window = _rate_limits_for(bucket)
    key = f"{bucket}:{(remote or 'unknown')[:128]}"
    stamp = time.time() if now is None else float(now)
    with _LOCK:
        # Opportunistic global prune when map grows large.
        if len(_RATE) > 4096:
            cutoff = stamp - 3600
            dead = [k for k, stamps in _RATE.items() if not stamps or stamps[-1] < cutoff]
            for k in dead[:512]:
                _RATE.pop(k, None)
        stamps = _RATE.get(key)
        if stamps is None:
            stamps = []
            _RATE[key] = stamps
        floor = stamp - window
        # Drop expired in place.
        i = 0
        while i < len(stamps) and stamps[i] < floor:
            i += 1
        if i:
            del stamps[:i]
        if len(stamps) >= max_events:
            return False
        stamps.append(stamp)
        return True


def _idempotency_digest(key: str, path: str, method: str) -> str:
    material = f"{method.upper()}\n{path}\n{key}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def admit_idempotency_key(
    key: str | None,
    *,
    path: str,
    method: str = "POST",
    ttl_seconds: int | None = None,
    now: float | None = None,
) -> bool:
    """Return True if this key is new (admit), False if replay within TTL.

    Missing/empty key → admit (caller may require a key separately).
    """
    if not key or not str(key).strip():
        return True
    raw = str(key).strip()
    if len(raw) > 256:
        return False
    ttl = int(ttl_seconds if ttl_seconds is not None else _http_security_env_int("JARVIS_IDEMPOTENCY_TTL", 300))
    digest = _idempotency_digest(raw, path.split("?", 1)[0], method)
    stamp = time.time() if now is None else float(now)
    with _LOCK:
        # Prune expired.
        if len(_IDEMPOTENCY) > 8192:
            expired = [k for k, exp in _IDEMPOTENCY.items() if exp < stamp]
            for k in expired[:1024]:
                _IDEMPOTENCY.pop(k, None)
        expires = _IDEMPOTENCY.get(digest)
        if expires is not None and expires >= stamp:
            return False
        _IDEMPOTENCY[digest] = stamp + ttl
        return True


def reset_http_security_state_for_tests() -> None:
    """Test-only: clear in-memory rate/idempotency maps."""
    with _LOCK:
        _RATE.clear()
        _IDEMPOTENCY.clear()


def iter_security_header_names() -> Iterable[str]:
    return (
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Content-Security-Policy",
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Resource-Policy",
    )
