#!/usr/bin/env python3
"""Minimal staging acceptance: real HTTP checks against the running agent."""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request


def _auth_headers() -> dict[str, str]:
    token = (
        os.environ.get("INFRAOPS_STAGING_TOKEN")
        or os.environ.get("INFRAOPS_INTEGRATION_ADMIN_TOKEN")
        or ""
    )
    if isinstance(token, str) and len(token) >= 32:
        return {"Authorization": f"Bearer {token}"}
    return {}


def get(url):
    req = urllib.request.Request(url, headers=_auth_headers())
    with urllib.request.urlopen(req, timeout=5) as response:
        body = response.read(65536)
        return response.status, json.loads(body.decode("utf-8"))


def main():
    base = os.environ.get("INFRAOPS_STAGING_AGENT_URL", "http://127.0.0.1:8090").rstrip("/")
    code, health = get(base + "/health")
    assert code == 200, health
    assert health.get("status") == "ok", health
    assert health.get("staging") is True, health
    assert health.get("production_writes") is False, health

    code, ready = get(base + "/ready")
    assert code == 200, ready
    assert ready.get("ready") is True, ready
    assert ready.get("database") is True, ready
    assert ready.get("workers") is True, ready
    assert ready.get("trusted_database") is True, ready
    assert ready.get("unified_stop_active") is False, ready
    assert ready.get("mock_bypass") is False, ready
    assert ready.get("emergency_stop") is False, ready
    assert isinstance(ready.get("heartbeats"), list) and ready["heartbeats"], ready

    code, authority = get(base + "/v1/authority/inventory")
    assert code == 200, authority
    assert isinstance(authority.get("inventory"), list) and authority["inventory"], authority
    assert "boundary" in authority.get("call_graph", {}), authority
    assert authority.get("mock_bypass") is False, authority
    print("staging acceptance smoke passed", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, urllib.error.URLError, json.JSONDecodeError) as exc:
        print("staging acceptance failed:", exc, file=sys.stderr)
        raise SystemExit(1)
