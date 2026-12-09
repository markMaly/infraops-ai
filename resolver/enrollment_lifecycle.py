"""Enrollment lifecycle for rollback/multi-step contracts (fail-closed default).

Software-complete contracts may exist, but production registries remain empty
until an explicit acceptance artifact is presented. This module never writes
into PRODUCTION_ROLLBACK_ADAPTERS / PRODUCTION_MULTI_STEP_PLANS.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import software_rollback_contracts as contracts
from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

SHA256 = re.compile(r"^[a-f0-9]{64}$")


def list_unenrolled_software() -> dict:
    status = contracts.enrollment_status()
    return {
        **status,
        "enrollment_default": "fail_closed",
        "can_auto_enroll": False,
    }


def evaluate_enrollment_request(request: dict, *, acceptance_path: str | None = None) -> dict:
    """Evaluate whether a contract *could* enroll; never mutates registries."""
    if not isinstance(request, dict):
        return {"status": "rejected", "reason": "invalid_request", "enrolled": False}
    target = request.get("target")
    version = request.get("version")
    contract = request.get("contract_sha256")
    if not isinstance(target, str) or not isinstance(version, str):
        return {"status": "rejected", "reason": "identity_required", "enrolled": False}
    if not isinstance(contract, str) or not SHA256.fullmatch(contract):
        return {"status": "rejected", "reason": "contract_sha_required", "enrolled": False}
    key = (target, version)
    known_rollback = key in contracts.SOFTWARE_ROLLBACK_SPECS
    known_multi = target in contracts.SOFTWARE_MULTI_STEP_SPECS
    if not known_rollback and not known_multi:
        return {"status": "rejected", "reason": "unknown_software_contract", "enrolled": False}
    if PRODUCTION_ROLLBACK_ADAPTERS or PRODUCTION_MULTI_STEP_PLANS:
        # Defensive: registries must stay empty in this phase.
        return {"status": "rejected", "reason": "registry_not_empty", "enrolled": False}
    if acceptance_path is None:
        return {
            "status": "pending_acceptance",
            "reason": "acceptance_artifact_required",
            "enrolled": False,
            "production_enrolled": False,
        }
    path = Path(acceptance_path)
    if not path.is_absolute() or not path.is_file():
        return {"status": "rejected", "reason": "acceptance_missing", "enrolled": False}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"status": "rejected", "reason": "acceptance_unreadable", "enrolled": False}
    if not isinstance(payload, dict) or payload.get("contract_sha256") != contract:
        return {"status": "rejected", "reason": "acceptance_mismatch", "enrolled": False}
    if payload.get("accepted") is not True:
        return {"status": "rejected", "reason": "not_accepted", "enrolled": False}
    # Still do not enroll — operator/runtime wiring must copy into registries explicitly.
    return {
        "status": "acceptance_valid_unenrolled",
        "enrolled": False,
        "production_enrolled": False,
        "note": "registries_remain_empty_until_manual_enrollment",
    }
