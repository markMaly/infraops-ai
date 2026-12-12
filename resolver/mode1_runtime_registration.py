"""Mode 1 trusted runtime registration without filling PRODUCTION_* registries.

Isolated software contracts are enabled by enrollment acceptance artifacts in a
private enrollment database. Acceptance alone never mutates
``PRODUCTION_ROLLBACK_ADAPTERS`` / ``PRODUCTION_MULTI_STEP_PLANS``. Automatic
rollback requires a separate enrolled ``rollback_operation``.
"""
from __future__ import annotations

from pathlib import Path

from . import enrollment_lifecycle as enroll
from . import software_rollback_contracts as contracts
from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


def production_registries_empty() -> bool:
    return PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}


def assert_production_registries_empty() -> None:
    if not production_registries_empty():
        raise RuntimeError("production_registries_must_remain_empty")


def register_isolated_software_operation(
    *,
    enrollment_database: str | Path,
    acceptance_path: str | Path,
    expected_release_commit_sha: str,
    expected_artifact_sha256: str,
    expected_device_id: str,
    expected_resource_id: str,
    expected_operation: str,
    expected_contract_version: str,
) -> dict:
    """Enroll one software contract operation from a trusted acceptance artifact."""
    assert_production_registries_empty()
    result = enroll.enroll(
        enrollment_database=str(enrollment_database),
        acceptance_path=str(acceptance_path),
        expected_release_commit_sha=expected_release_commit_sha,
        expected_artifact_sha256=expected_artifact_sha256,
        expected_device_id=expected_device_id,
        expected_resource_id=expected_resource_id,
        expected_operation=expected_operation,
        expected_contract_version=expected_contract_version,
    )
    assert_production_registries_empty()
    return result


def mode1_automatic_rollback_authorized(
    *,
    enrollment_database: str | Path,
    target: str,
    version: str,
    device_id: str,
    resource_id: str,
    release_commit_sha: str | None = None,
    contract_sha256: str | None = None,
    now: float | None = None,
) -> dict:
    """True only when both recovery operation and rollback_operation are enrolled."""
    assert_production_registries_empty()
    spec = contracts.SOFTWARE_ROLLBACK_SPECS.get((target, version))
    if spec is None:
        return {"allowed": False, "reason": "unknown_software_contract"}
    if spec.rollback_operation in (None, "", "none", "no_stop"):
        return {
            "allowed": False,
            "reason": "technitium_generic_rollback_forbidden",
            "rollback_operation": spec.rollback_operation,
        }
    start = enroll.require_execution_enrollment(
        enrollment_database,
        target=target,
        version=version,
        resource_id=resource_id,
        operation=spec.operation,
        device_id=device_id,
        release_commit_sha=release_commit_sha,
        contract_sha256=contract_sha256,
        now=now,
    )
    if start.get("allowed") is not True:
        return {"allowed": False, "reason": f"start:{start.get('reason')}", "start": start}
    rollback = enroll.require_execution_enrollment(
        enrollment_database,
        target=target,
        version=version,
        resource_id=resource_id,
        operation=spec.rollback_operation,
        device_id=device_id,
        release_commit_sha=release_commit_sha,
        contract_sha256=contract_sha256,
        now=now,
    )
    if rollback.get("allowed") is not True:
        return {
            "allowed": False,
            "reason": f"rollback:{rollback.get('reason')}",
            "start": start,
            "rollback": rollback,
        }
    return {
        "allowed": True,
        "reason": "ok",
        "operation": spec.operation,
        "rollback_operation": spec.rollback_operation,
        "start": start,
        "rollback": rollback,
        "production_registries_empty": True,
    }


def execute_mode1_enrolled_recovery(**kwargs) -> dict:
    """Execute software recovery gated by Mode 1 enrollment; registries stay empty."""
    assert_production_registries_empty()
    enrollment_database = kwargs.get("enrollment_database")
    rollback_on_failure = kwargs.get("rollback_on_failure") is True
    if enrollment_database is None:
        return {
            "status": "blocked",
            "reason": "enrollment_database_required",
            "outcome": "blocked",
        }
    if rollback_on_failure:
        transport = kwargs.get("transport")
        if transport is None:
            return {"status": "blocked", "reason": "transport_required", "outcome": "blocked"}
        payload = transport.contract_payload()
        target = payload.get("target") or transport.resource_id()
        version = payload.get("version") or "v1"
        gate = mode1_automatic_rollback_authorized(
            enrollment_database=enrollment_database,
            target=target,
            version=version,
            device_id=kwargs.get("device_id") or "",
            resource_id=transport.resource_id(),
            release_commit_sha=kwargs.get("release_commit_sha"),
        )
        if gate.get("allowed") is not True:
            return {
                "status": "blocked",
                "reason": f"mode1_rollback_not_enrolled:{gate.get('reason')}",
                "outcome": "blocked",
                "mode1": gate,
            }
    result = contracts.execute_software_contract(**kwargs)
    assert_production_registries_empty()
    return {**result, "production_registries_empty": True}


def register_isolated_multi_step_plan(
    *,
    enrollment_database: str | Path,
    acceptance_path: str | Path,
    expected_release_commit_sha: str,
    expected_artifact_sha256: str,
    expected_device_id: str,
    expected_plan_name: str = "dns-then-app-start-v1",
    expected_contract_version: str = "v1",
) -> dict:
    """Enroll a software multi-step plan without filling PRODUCTION_MULTI_STEP_PLANS."""
    assert_production_registries_empty()
    if expected_plan_name not in contracts.SOFTWARE_MULTI_STEP_SPECS:
        return {"enrolled": False, "status": "rejected", "reason": "unknown_multi_step_plan"}
    result = enroll.enroll(
        enrollment_database=str(enrollment_database),
        acceptance_path=str(acceptance_path),
        expected_release_commit_sha=expected_release_commit_sha,
        expected_artifact_sha256=expected_artifact_sha256,
        expected_device_id=expected_device_id,
        expected_resource_id=f"plan:{expected_plan_name}",
        expected_operation="execute_plan",
        expected_contract_version=expected_contract_version,
    )
    assert_production_registries_empty()
    return result


def execute_mode1_enrolled_multi_step(**kwargs) -> dict:
    """Execute dns→app (or other) multi-step plan gated by enrollment; registries stay empty."""
    assert_production_registries_empty()
    enrollment_database = kwargs.get("enrollment_database")
    if enrollment_database is None:
        return {
            "status": "blocked",
            "reason": "enrollment_database_required",
            "outcome": "blocked",
            "production_enrolled": False,
        }
    if kwargs.get("device_id") is None:
        return {
            "status": "blocked",
            "reason": "device_id_required",
            "outcome": "blocked",
            "production_enrolled": False,
        }
    result = contracts.execute_software_multi_step(**kwargs)
    assert_production_registries_empty()
    return {**result, "production_registries_empty": True}
