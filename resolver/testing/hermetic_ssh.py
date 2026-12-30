"""Hermetic SSH stub access for tests (INT-004 isolation surface).

``HermeticStubTransport`` remains defined in ``resolver.ssh_transport`` because
v2.38.1 agent/executor generation embeds that module (BUILD-002/003 bind).
Moving the class body would drift frozen Exact digests. Tests should import
from this package so production call sites stay Paramiko-first.
"""
from __future__ import annotations

from resolver.ssh_transport import HermeticStubTransport

__all__ = ["HermeticStubTransport"]
