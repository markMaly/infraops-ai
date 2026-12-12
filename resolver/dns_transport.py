"""Canonical DNS transport helpers (formerly ``phase23_dns_transport``).

Prefer this import path in new code. The phase-named module remains a
compatibility surface for existing tests and CI coverage gates.
"""
from __future__ import annotations

from .phase23_dns_transport import *  # noqa: F401,F403
from .phase23_dns_transport import IsolatedDnsResponder, verify_dns_peer_udp_and_tcp  # noqa: F401
