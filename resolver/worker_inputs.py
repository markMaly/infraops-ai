"""Shared worker input policy: environment is configuration / test inject only.

BUG-235 / AUD-008 / AUD-021: production workers must not treat
OBSERVATIONS/EVIDENCE/CASES/POLICY JSON from the environment as live device feeds,
and must never silently substitute empty inventories for missing collectors.
"""
import json
import os


_PRODUCTION_MARKERS = frozenset(("production", "prod"))


def _overlay_raw(name):
    """Prefer UI operator-config overlay when present (flattened or package mode)."""
    getter = globals().get("operator_config_overlay_get")
    if callable(getter):
        return getter(name)
    try:
        from .operator_config import operator_config_overlay_get
    except ImportError:
        return None
    return operator_config_overlay_get(name)


def env_flag(name):
    """Effective feature flag: overlay then process env."""
    raw = _overlay_raw(name)
    if raw is None:
        raw = os.environ.get(name)
    return raw == "1"


def env_raw(name, default=None):
    raw = _overlay_raw(name)
    if raw is None:
        raw = os.environ.get(name)
    return default if raw is None else raw


def env_json(name, default):
    raw = _overlay_raw(name)
    if raw is None:
        raw = os.environ.get(name)
    if raw is None or raw == "":
        return json.loads(default) if isinstance(default, str) else default
    return json.loads(raw)


def deployment_is_production():
    return any((os.environ.get(name) or "").strip().lower() in _PRODUCTION_MARKERS
               for name in ("INFRAOPS_DEPLOYMENT", "INFRAOPS_ENV"))


def test_inject_enabled(*flag_names):
    """Return True only when an explicit TEST_INJECT flag is set to 1.

    AUD-021: production deployment + test inject is a hard conflict — fail closed.
    """
    enabled = False
    for name in flag_names:
        if os.environ.get(name) == "1":
            enabled = True
            break
    markers = {(os.environ.get(k) or "").strip().lower() for k in ("INFRAOPS_DEPLOYMENT","INFRAOPS_ENV")} - {""}
    if enabled and (not markers or not markers <= {"test","testing","lab"}):
        raise RuntimeError("TEST_INJECT requires explicit test deployment; conflicting markers forbidden")
    return enabled


def live_payload_or_skip(inject_flag, env_name, default):
    """Load OBSERVATIONS/EVIDENCE-style env JSON only under explicit test inject.

    Without TEST_INJECT, return None so callers report unavailable / not_configured
    and preserve the last valid snapshot instead of writing empty production data.

    Empty dicts stay empty/falsy so `if payload:` gates cannot treat provenance-only
    objects as live operational input.
    """
    if not test_inject_enabled(inject_flag):
        return None
    payload = env_json(env_name, default)
    if isinstance(payload, dict) and payload:
        payload = dict(payload)
        payload.setdefault("_provenance", "synthetic_test_inject")
    return payload


def substantive_payload(payload):
    """True when payload carries operational data (ignores synthetic provenance)."""
    if payload is None:
        return False
    if isinstance(payload, dict):
        return any(key != "_provenance" for key in payload)
    if isinstance(payload, list):
        return bool(payload)
    return False


def require_live_or_unavailable(payload, *, worker=None):
    """Normalize worker payload: None means collection unavailable."""
    if payload is None or not substantive_payload(payload):
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
            "worker": worker,
        }
    return payload
