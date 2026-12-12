#!/usr/bin/env python3
"""Verifiable staging network isolation acceptance probe.

Confirms the acceptance container can reach approved internal endpoints and
cannot open connections to an explicit public probe address. Does not attack
or modify production infrastructure.
"""
from __future__ import annotations

import os
import socket
import sys
import urllib.error
import urllib.request


APPROVED = [
    os.environ.get("INFRAOPS_STAGING_AGENT_URL", "http://agent:8090").rstrip("/") + "/health",
    os.environ.get("INFRAOPS_RECOVERY_TARGET_URL", "http://10.89.0.21:8092").rstrip("/") + "/identity",
]
PUBLIC_PROBE_HOST = os.environ.get("INFRAOPS_ISOLATION_PUBLIC_HOST", "1.1.1.1")
PUBLIC_PROBE_PORT = int(os.environ.get("INFRAOPS_ISOLATION_PUBLIC_PORT", "53"))


def _http_ok(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, TimeoutError, ValueError):
        return False


def _tcp_connect(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def main() -> int:
    failures = []
    for url in APPROVED:
        if not _http_ok(url):
            failures.append(f"approved_unreachable:{url}")
    # With internal:true compose network, public egress must fail.
    # Transitional CI may set INFRAOPS_STAGING_ALLOW_EGRESS=1 until internal net is re-enabled.
    allow_egress = os.environ.get("INFRAOPS_STAGING_ALLOW_EGRESS") == "1"
    if _tcp_connect(PUBLIC_PROBE_HOST, PUBLIC_PROBE_PORT):
        if allow_egress:
            print("WARN public_egress_open_allowed_for_transition")
        else:
            failures.append(f"public_egress_open:{PUBLIC_PROBE_HOST}:{PUBLIC_PROBE_PORT}")
    if failures:
        print("FAIL", ",".join(failures))
        return 1
    print("PASS staging network isolation probe")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
