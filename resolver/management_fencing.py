"""Management-path fencing proof for network auto writes (BUG-FR-016).

Env boolean alone never unlocks actuation — a matching fencing proof token
is required at dispatch time.
"""
from __future__ import annotations

import os


def management_path_verified(
    *,
    verified_flag: str | None = None,
    proof: str | None = None,
    expected: str | None = None,
) -> bool:
    flag = verified_flag if verified_flag is not None else os.environ.get("INFRAOPS_MANAGEMENT_PATH_VERIFIED")
    if flag != "1":
        return False
    proof_value = (proof if proof is not None else os.environ.get("INFRAOPS_MANAGEMENT_FENCING_PROOF") or "").strip()
    expected_value = (
        expected if expected is not None else os.environ.get("INFRAOPS_MANAGEMENT_FENCING_EXPECTED") or ""
    ).strip()
    if not proof_value or not expected_value or proof_value != expected_value or len(proof_value) < 16:
        return False
    return True
