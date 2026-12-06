"""Shared worker input policy: environment is configuration / test inject only.

BUG-235: production workers must not treat OBSERVATIONS/EVIDENCE/CASES/POLICY
JSON from the environment as live device feeds.
"""
import json
import os


def env_json(name, default):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return json.loads(default) if isinstance(default, str) else default
    return json.loads(raw)


def test_inject_enabled(*flag_names):
    """Return True only when an explicit TEST_INJECT flag is set to 1."""
    for name in flag_names:
        if os.environ.get(name) == "1":
            return True
    return False


def live_payload_or_skip(inject_flag, env_name, default):
    """Load OBSERVATIONS/EVIDENCE-style env JSON only under explicit test inject.

    Without TEST_INJECT, return the empty default and ignore any env fixture so
    production workers cannot treat static JSON as live device state.
    """
    if not test_inject_enabled(inject_flag):
        return json.loads(default) if isinstance(default, str) else default
    return env_json(env_name, default)
