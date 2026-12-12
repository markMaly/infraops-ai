"""Presentation-layer health/readiness shaping (no recovery authority)."""
from __future__ import annotations

from typing import Any, Mapping


def ready_payload(
    *,
    stop_active: bool,
    trusted_database: bool,
    freeze_intact: bool,
    unresolved_claims: int = 0,
    quarantined: int = 0,
) -> dict[str, Any]:
    """Serialize readiness for HTTP/CLI without granting mutation rights."""
    blockers: list[str] = []
    if stop_active:
        blockers.append("emergency_stop")
    if not trusted_database:
        blockers.append("untrusted_database")
    if not freeze_intact:
        blockers.append("production_freeze_violated")
    if unresolved_claims:
        blockers.append("unresolved_execution_claims")
    if quarantined:
        blockers.append("quarantined_claims")
    return {
        "ready": not blockers,
        "blockers": blockers,
        "authorize_mutation": False,
    }


def health_payload(*, ok: bool, detail: Mapping[str, Any] | None = None) -> dict[str, Any]:
    body = {"status": "ok" if ok else "degraded", "authorize_mutation": False}
    if detail:
        body["detail"] = dict(detail)
    return body
