"""Shared worker input policy: environment is configuration / test inject only.

BUG-235 / AUD-008 / AUD-021: production workers must not treat
OBSERVATIONS/EVIDENCE/CASES/POLICY JSON from the environment as live device feeds,
and must never silently substitute empty inventories for missing collectors.
"""
import json
import os


_PRODUCTION_MARKERS = frozenset(("production", "prod"))


def env_json(name, default):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return json.loads(default) if isinstance(default, str) else default
    return json.loads(raw)


def deployment_is_production():
    marker = (os.environ.get("INFRAOPS_DEPLOYMENT") or os.environ.get("INFRAOPS_ENV") or "").strip().lower()
    return marker in _PRODUCTION_MARKERS


def test_inject_enabled(*flag_names):
    """Return True only when an explicit TEST_INJECT flag is set to 1.

    AUD-021: production deployment + test inject is a hard conflict — fail closed.
    """
    enabled = False
    for name in flag_names:
        if os.environ.get(name) == "1":
            enabled = True
            break
    if enabled and deployment_is_production():
        raise RuntimeError("TEST_INJECT is forbidden when INFRAOPS_DEPLOYMENT/ENV is production")
    return enabled


def live_payload_or_skip(inject_flag, env_name, default):
    """Load OBSERVATIONS/EVIDENCE-style env JSON only under explicit test inject.

    Without TEST_INJECT, return None so callers report unavailable / not_configured
    and preserve the last valid snapshot instead of writing empty production data.
    """
    if not test_inject_enabled(inject_flag):
        return None
    payload = env_json(env_name, default)
    if isinstance(payload, dict):
        payload = dict(payload)
        payload.setdefault("_provenance", "synthetic_test_inject")
    return payload


def require_live_or_unavailable(payload, *, worker=None):
    """Normalize worker payload: None means collection unavailable."""
    if payload is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
            "worker": worker,
        }
    return payload
