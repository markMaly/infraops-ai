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
    claim_state: str | None = None,
    journal_outcome: str | None = None,
    independent_verified: bool | None = None,
    process_status: str | None = None,
    dns_health: str | None = None,
) -> dict[str, Any]:
    """Typed recovery verification evidence (AUD-RC-03).

    Fail-closed. Never invents probes. Optional claim/journal fields produce a
    typed evidence block for E2E / Incident Center without authorizing writes.
    """
    evidence: dict[str, Any] = {
        "contract": "verify_recovery_outcome_v1",
        "claim_state": claim_state,
        "journal_outcome": journal_outcome,
        "independent_verified": independent_verified,
        "process_status": process_status,
        "dns_health": dns_health,
        "invented_data": False,
    }
    if emergency_stop:
        return {
            "ok": False,
            "verified": False,
            "reason": "emergency_stop",
            "authority": "none",
            "physical_writes": False,
            "autonomous_execution": False,
            "evidence": evidence,
        }
    if not plan_id or not isinstance(plan_id, str):
        return {
            "ok": False,
            "verified": False,
            "reason": "plan_id_required",
            "authority": "none",
            "physical_writes": False,
            "evidence": evidence,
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
            "evidence": evidence,
        }
    _ok = (True, "ok", "pass", "healthy", "active")
    missing = [p for p in expected if observed.get(p) not in _ok]
    # Typed claim path: journal must admit independent verification when provided.
    if independent_verified is False or (
        journal_outcome is not None and journal_outcome != "verified_automatic_repair"
    ):
        missing = missing or ["independent_verified_claim"]
    if claim_state is not None and claim_state != "resolved":
        missing = list(dict.fromkeys(missing + ["claim_not_resolved"]))
    verified = not missing
    evidence["missing_probes"] = missing
    evidence["observed_probes"] = {k: observed.get(k) for k in expected}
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
        "evidence": evidence,
    }
