"""Compatibility alias — explicit re-exports (no wildcard)."""
from __future__ import annotations

from resolver.infrastructure.transports.dns_peer import (
    IsolatedDnsResponder,
    dns_direct_query_port,
    verify_dns_peer_udp_and_tcp,
)

__all__ = [
    "IsolatedDnsResponder",
    "dns_direct_query_port",
    "verify_dns_peer_udp_and_tcp",
]

