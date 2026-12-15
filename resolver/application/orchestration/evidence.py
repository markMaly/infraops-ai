"""P2-D evidence seam — extracted from runtime.py (no package-relative flatten deps).

BUG-FR-016: env flag alone never unlocks network auto writes.
"""
from __future__ import annotations


def management_path_verified_from_env(*, environ: dict | None = None) -> bool:
    """Fail-closed management fencing proof check (pure env)."""
    import os

    env = environ if environ is not None else os.environ
    if env.get("INFRAOPS_MANAGEMENT_PATH_VERIFIED") != "1":
        return False
    proof = (env.get("INFRAOPS_MANAGEMENT_FENCING_PROOF") or "").strip()
    expected = (env.get("INFRAOPS_MANAGEMENT_FENCING_EXPECTED") or "").strip()
    if not proof or not expected or proof != expected or len(proof) < 16:
        return False
    return True
