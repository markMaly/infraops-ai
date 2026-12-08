"""QNAP session lifecycle helpers. Read-only inventory only; no storage writes."""
from __future__ import annotations

import math
import re
import time

SESSION_ID = re.compile(r"[A-Za-z0-9_-]{8,128}")
MAX_SESSION_LIFETIME = 1800


def session_contract(*, session_id, issued_at, renewed_at=None, transport="https", now=None):
    """Validate a bounded authenticated QNAP session without performing writes."""
    now = time.time() if now is None else now
    if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
        raise ValueError("Invalid QNAP session id")
    if transport not in ("https",):
        raise ValueError("Insecure QNAP transport rejected")
    for label, stamp in (("issued_at", issued_at), ("renewed_at", renewed_at), ("now", now)):
        if stamp is None and label == "renewed_at":
            continue
        if type(stamp) not in (int, float) or not math.isfinite(stamp) or stamp < 0:
            raise ValueError(f"Invalid {label}")
    basis = renewed_at if renewed_at is not None else issued_at
    if not issued_at <= basis <= now:
        raise ValueError("Invalid QNAP session chronology")
    age = now - basis
    if age > MAX_SESSION_LIFETIME:
        return {
            "session_id_redacted": session_id[:4] + "…",
            "alive": False,
            "reason": "expired",
            "age_seconds": age,
            "max_lifetime_seconds": MAX_SESSION_LIFETIME,
            "destructive_storage_ops": False,
            "authority": "none",
        }
    return {
        "session_id_redacted": session_id[:4] + "…",
        "alive": True,
        "reason": "active",
        "age_seconds": age,
        "max_lifetime_seconds": MAX_SESSION_LIFETIME,
        "renewal_required": age > MAX_SESSION_LIFETIME / 2,
        "destructive_storage_ops": False,
        "inventory_readonly": True,
        "authority": "none",
        "production_write_enabled": False,
    }


def redact_credentials(payload):
    """Strip credential material from QNAP/Plex diagnostic payloads."""
    if not isinstance(payload, dict):
        raise ValueError("Invalid payload")
    blocked = {"password", "passwd", "sid", "auth_token", "token", "cookie", "authorization"}
    out = {}
    for key, value in payload.items():
        if key.lower() in blocked:
            out[key] = "[redacted]"
        elif isinstance(value, dict):
            out[key] = redact_credentials(value)
        else:
            out[key] = value
    return out
