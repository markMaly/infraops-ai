"""Autonomous recovery verification (software-completable; audit R2 B).

Verifies recovery plans against independent evidence without authorizing
physical writes. Fail-closed when evidence is missing.
"""
from __future__ import annotations

from typing import Any


def verify_recovery_outcome(
    *,
    plan_id: str | None,
    expected_probes: list[str] | None = None,
    observed_probes: dict[str, Any] | None = None,
    emergency_stop: bool = False,
) -> dict[str, Any]:
    if emergency_stop:
        return {
            "ok": False,
            "verified": False,
            "reason": "emergency_stop",
            "authority": "none",
            "physical_writes": False,
            "autonomous_execution": False,
        }
    if not plan_id or not isinstance(plan_id, str):
        return {
            "ok": False,
            "verified": False,
            "reason": "plan_id_required",
            "authority": "none",
            "physical_writes": False,
        }
    expected = [p for p in (expected_probes or []) if isinstance(p, str) and p]
    observed = observed_probes if isinstance(observed_probes, dict) else {}
    if not expected:
        return {
            "ok": False,
            "verified": False,
            "reason": "expected_probes_required",
            "authority": "none",
            "physical_writes": False,
            "invented_data": False,
        }
    missing = [p for p in expected if observed.get(p) not in (True, "ok", "pass", "healthy")]
    verified = not missing
    return {
        "ok": True,
        "verified": verified,
        "plan_id": plan_id,
        "expected_probes": expected,
        "missing_probes": missing,
        "reason": None if verified else "probe_evidence_incomplete",
        "authority": "none",
        "physical_writes": False,
        "autonomous_execution": False,
        "invented_data": False,
        "requires_independent_evidence": True,
    }
