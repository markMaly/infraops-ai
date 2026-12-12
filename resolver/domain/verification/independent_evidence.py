"""Independent recovery evidence validation (domain verification)."""
from __future__ import annotations

import time
from typing import Any

EVIDENCE_FRESH_SECONDS = 30
EVIDENCE_FUTURE_TOLERANCE = 5
EVIDENCE_SOURCES = frozenset({
    "local_reader",
    "trusted_probe",
    "staging_probe",
    "recovery_target_observe",
})

def _finite_number(value) -> bool:
    import math

    return type(value) in (int, float) and math.isfinite(float(value))


def validate_independent_evidence(
    evidence: dict | None,
    *,
    resource: str,
    operation: str,
    dispatch: str,
    incident: str,
    generation: int,
    expected_state: dict,
    now: float | None = None,
    not_before: float | None = None,
    allow_fabricated_timestamp: bool = False,
) -> tuple[bool, str]:
    """Missing/invalid independent verification never counts as success.

    Timestamps must come from the verifier observation itself. Fabricating
    time.time() for missing observed values is forbidden (PR15-AUD-002).
    """
    if allow_fabricated_timestamp:
        return False, "fabricated_timestamp_forbidden"
    if evidence is None:
        return False, "missing_verifier_evidence"
    if not isinstance(evidence, dict):
        return False, "invalid_evidence_type"
    stamp = time.time() if now is None else float(now)
    if not _finite_number(stamp) or stamp <= 0:
        return False, "invalid_clock"
    observed = evidence.get("observed")
    if type(observed) not in (int, float):
        return False, "missing_observation_timestamp"
    if not _finite_number(observed) or float(observed) <= 0:
        return False, "invalid_observation_timestamp"
    observed_f = float(observed)
    # Reject future clocks beyond tolerance and stale evidence.
    if observed_f - stamp > EVIDENCE_FUTURE_TOLERANCE:
        return False, "future_observation"
    if stamp - observed_f > EVIDENCE_FRESH_SECONDS:
        return False, "stale_observation"
    if not_before is not None:
        if not _finite_number(not_before) or observed_f < float(not_before):
            return False, "observation_before_operation"
    if evidence.get("source") not in EVIDENCE_SOURCES:
        return False, "invalid_verification_source"
    if evidence.get("resource") != resource:
        return False, "wrong_resource"
    if evidence.get("operation") != operation:
        return False, "wrong_operation"
    if evidence.get("dispatch") != dispatch:
        return False, "wrong_dispatch"
    if evidence.get("incident") != incident:
        return False, "wrong_incident"
    if evidence.get("generation") != generation:
        return False, "wrong_generation"
    observed_state = evidence.get("observed_state")
    if not isinstance(observed_state, dict):
        return False, "missing_observed_state"
    # Transport observations must never be smuggled in as independent evidence.
    if evidence.get("from_transport") is True or evidence.get("transport_copy") is True:
        return False, "transport_observation_forbidden"
    for key, value in expected_state.items():
        if observed_state.get(key) != value:
            return False, "observed_state_mismatch"
    return True, "ok"


