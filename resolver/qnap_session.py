"""QNAP session lifecycle helpers. Read-only inventory only; no storage writes."""
from __future__ import annotations

import math
import re
import time

# Align with QTS authSid acceptance used by the HTTPS probe: opaque token, 1–256.
SESSION_ID = re.compile(r"[A-Za-z0-9_-]{1,256}")
MAX_ABSOLUTE_LIFETIME = 1800
MAX_IDLE_LIFETIME = 900


def session_contract(
    *,
    session_id,
    issued_at,
    renewed_at=None,
    last_activity_at=None,
    transport="https",
    now=None,
):
    """Validate a bounded authenticated QNAP session without performing writes.

    Validates the complete original SID. Never truncates credentials.
    Distinguishes absolute lifetime expiry from idle expiry.
    """
    now = time.time() if now is None else now
    if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
        raise ValueError("Invalid QNAP session id")
    if transport not in ("https",):
        raise ValueError("Insecure QNAP transport rejected")
    for label, stamp in (
        ("issued_at", issued_at),
        ("renewed_at", renewed_at),
        ("last_activity_at", last_activity_at),
        ("now", now),
    ):
        if stamp is None and label in ("renewed_at", "last_activity_at"):
            continue
        if type(stamp) not in (int, float) or not math.isfinite(stamp) or stamp < 0:
            raise ValueError(f"Invalid {label}")
    basis = renewed_at if renewed_at is not None else issued_at
    if not issued_at <= basis <= now:
        raise ValueError("Invalid QNAP session chronology")
    activity = last_activity_at if last_activity_at is not None else basis
    if not issued_at <= activity <= now:
        raise ValueError("Invalid QNAP activity chronology")
    absolute_age = now - issued_at
    idle_age = now - activity
    redacted = session_id[:4] + "…" if len(session_id) > 4 else "****"
    if absolute_age > MAX_ABSOLUTE_LIFETIME:
        return {
            "session_id_redacted": redacted,
            "alive": False,
            "reason": "absolute_expired",
            "age_seconds": absolute_age,
            "idle_seconds": idle_age,
            "max_absolute_lifetime_seconds": MAX_ABSOLUTE_LIFETIME,
            "max_idle_lifetime_seconds": MAX_IDLE_LIFETIME,
            "destructive_storage_ops": False,
            "authority": "none",
        }
    if idle_age > MAX_IDLE_LIFETIME:
        return {
            "session_id_redacted": redacted,
            "alive": False,
            "reason": "idle_expired",
            "age_seconds": absolute_age,
            "idle_seconds": idle_age,
            "max_absolute_lifetime_seconds": MAX_ABSOLUTE_LIFETIME,
            "max_idle_lifetime_seconds": MAX_IDLE_LIFETIME,
            "destructive_storage_ops": False,
            "authority": "none",
        }
    return {
        "session_id_redacted": redacted,
        "alive": True,
        "reason": "active",
        "age_seconds": absolute_age,
        "idle_seconds": idle_age,
        "max_absolute_lifetime_seconds": MAX_ABSOLUTE_LIFETIME,
        "max_idle_lifetime_seconds": MAX_IDLE_LIFETIME,
        "renewal_required": absolute_age > MAX_ABSOLUTE_LIFETIME / 2 or idle_age > MAX_IDLE_LIFETIME / 2,
        "destructive_storage_ops": False,
        "inventory_readonly": True,
        "authority": "none",
        "production_write_enabled": False,
    }


def redact_credentials(payload):
    """Strip credential material from QNAP/Plex diagnostic payloads (nested dict/list)."""
    blocked = {"password", "passwd", "pwd", "sid", "authsid", "auth_token", "token", "cookie", "authorization"}
    if isinstance(payload, list):
        return [redact_credentials(item) if isinstance(item, (dict, list)) else item for item in payload]
    if not isinstance(payload, dict):
        raise ValueError("Invalid payload")
    out = {}
    for key, value in payload.items():
        if str(key).lower() in blocked:
            out[key] = "[redacted]"
        elif isinstance(value, (dict, list)):
            out[key] = redact_credentials(value)
        else:
            out[key] = value
    return out
