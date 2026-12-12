"""Canonical DNS transport helpers.

Implementation lives in ``resolver.infrastructure.transports.dns_peer``.
"""
from __future__ import annotations

from resolver.infrastructure.transports.dns_peer import *  # noqa: F401,F403
from resolver.infrastructure.transports.dns_peer import (  # noqa: F401
    IsolatedDnsResponder,
    verify_dns_peer_udp_and_tcp,
)
