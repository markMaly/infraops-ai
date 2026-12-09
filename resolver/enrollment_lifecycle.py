"""Operator-controlled enrollment lifecycle (fail-closed default).

Validates trusted acceptance artifacts, persists enrollments in an isolated
durable store, and never mutates PRODUCTION_ROLLBACK_ADAPTERS /
PRODUCTION_MULTI_STEP_PLANS. Production default remains empty.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path

from . import software_rollback_contracts as contracts
from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

SHA256 = re.compile(r"^[a-f0-9]{64}$")
DEVICE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
OPERATOR = re.compile(r"^[A-Za-z0-9_@.:-]{1,128}$")
MAX_ACCEPTANCE_BYTES = 65536


def list_unenrolled_software() -> dict:
    status = contracts.enrollment_status()
    return {
        **status,
        "enrollment_default": "fail_closed",
        "can_auto_enroll": False,
    }


def list_supported_contracts() -> list[dict]:
    rows = []
    for (target, version), spec in contracts.SOFTWARE_ROLLBACK_SPECS.items():
        rows.append(
            {
                "target": target,
                "version": version,
                "resource_type": spec.resource_type,
                "operation": spec.operation,
                "rollback_operation": spec.rollback_operation,
                "verification": spec.verification,
                "contract_sha256": contracts.contract_sha256(spec_payload(target, version, spec)),
            }
        )
    for name, plan in contracts.SOFTWARE_MULTI_STEP_SPECS.items():
        rows.append(
            {
                "target": name,
                "version": plan.get("version", "v1"),
                "resource_type": "multi_step_plan",
                "operation": "execute_plan",
                "rollback_operation": plan.get("strategy"),
                "verification": "step_evidence",
                "contract_sha256": contracts.contract_sha256({"plan": name, **{k: plan[k] for k in plan if k != "steps"}}),
            }
        )
    return rows


def spec_payload(target: str, version: str, spec: contracts.SoftwareContractSpec) -> dict:
    return {
        "target": target,
        "version": version,
        "resource_type": spec.resource_type,
        "operation": spec.operation,
        "rollback_operation": spec.rollback_operation,
        "verification": spec.verification,
    }


def acceptance_requirements(target: str, version: str) -> dict:
    key = (target, version)
    if key in contracts.SOFTWARE_ROLLBACK_SPECS:
        spec = contracts.SOFTWARE_ROLLBACK_SPECS[key]
        digest = contracts.contract_sha256(spec_payload(target, version, spec))
        return {
            "target": target,
            "version": version,
            "required_fields": (
                "accepted",
                "release_sha",
                "device_id",
                "resource_id",
                "operation",
                "contract_version",
                "operator",
                "accepted_at",
                "expires_at",
                "test_evidence",
            ),
            "computed_contract_sha256": digest,
            "note": "caller_hash_not_authoritative",
        }
    if target in contracts.SOFTWARE_MULTI_STEP_SPECS:
        plan = contracts.SOFTWARE_MULTI_STEP_SPECS[target]
        return {
            "target": target,
            "version": version,
            "required_fields": (
                "accepted",
                "release_sha",
                "device_id",
                "resource_id",
                "operation",
                "contract_version",
                "operator",
                "accepted_at",
                "expires_at",
                "test_evidence",
            ),
            "computed_contract_sha256": contracts.contract_sha256({"plan": target, "version": plan.get("version", "v1")}),
            "note": "caller_hash_not_authoritative",
        }
    return {"status": "rejected", "reason": "unknown_software_contract"}


def _trusted_acceptance_path(path: Path) -> Path:
    if not path.is_absolute():
        raise ValueError("acceptance_not_absolute")
    try:
        info = path.lstat()
    except OSError as exc:
        raise ValueError("acceptance_missing") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("acceptance_symlink_forbidden")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("acceptance_not_regular")
    if info.st_nlink != 1:
        raise ValueError("acceptance_hardlink_forbidden")
    if info.st_uid not in (0, os.geteuid()):
        raise ValueError("acceptance_untrusted_owner")
    if info.st_mode & 0o022:
        raise ValueError("acceptance_writable_by_others")
    if info.st_size <= 0 or info.st_size > MAX_ACCEPTANCE_BYTES:
        raise ValueError("acceptance_size")
    # Parents must not be symlinks. World-writable parents are denied unless sticky
    # (e.g. /tmp). Immediate parent should preferably be owner-controlled.
    parent = path.parent
    for depth in range(8):
        pinfo = parent.lstat()
        if stat.S_ISLNK(pinfo.st_mode):
            raise ValueError("acceptance_parent_symlink")
        if pinfo.st_mode & 0o022 and not (pinfo.st_mode & stat.S_ISVTX):
            raise ValueError("acceptance_parent_writable")
        if depth == 0 and pinfo.st_uid not in (0, os.geteuid()) and not (pinfo.st_mode & stat.S_ISVTX):
            raise ValueError("acceptance_parent_untrusted_owner")
        if parent == parent.parent:
            break
        parent = parent.parent
    return path


def validate_acceptance_evidence(
    acceptance_path: str,
    *,
    expected_release_sha: str,
    expected_device_id: str,
    expected_resource_id: str,
    expected_operation: str,
    expected_contract_version: str,
    now: float | None = None,
) -> dict:
    """Validate trusted acceptance artifact; compute digest — do not trust caller hash."""
    if not isinstance(expected_release_sha, str) or not SHA256.fullmatch(expected_release_sha):
        return {"status": "rejected", "reason": "release_sha_required", "enrolled": False}
    if not DEVICE.fullmatch(expected_device_id or ""):
        return {"status": "rejected", "reason": "device_id_required", "enrolled": False}
    path = Path(acceptance_path)
    try:
        path = _trusted_acceptance_path(path)
    except ValueError as exc:
        return {"status": "rejected", "reason": str(exc), "enrolled": False}
    raw = path.read_bytes()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        return {"status": "rejected", "reason": "acceptance_unreadable", "enrolled": False}
    if not isinstance(payload, dict) or payload.get("accepted") is not True:
        return {"status": "rejected", "reason": "not_accepted", "enrolled": False}
    target = payload.get("target")
    version = payload.get("contract_version") or payload.get("version")
    if not isinstance(target, str) or not isinstance(version, str):
        return {"status": "rejected", "reason": "identity_required", "enrolled": False}
    if version != expected_contract_version:
        return {"status": "rejected", "reason": "contract_version_mismatch", "enrolled": False}
    if payload.get("release_sha") != expected_release_sha:
        return {"status": "rejected", "reason": "release_sha_mismatch", "enrolled": False}
    if payload.get("device_id") != expected_device_id:
        return {"status": "rejected", "reason": "device_mismatch", "enrolled": False}
    if payload.get("resource_id") != expected_resource_id:
        return {"status": "rejected", "reason": "resource_mismatch", "enrolled": False}
    if payload.get("operation") != expected_operation:
        return {"status": "rejected", "reason": "operation_mismatch", "enrolled": False}
    operator = payload.get("operator")
    if not isinstance(operator, str) or not OPERATOR.fullmatch(operator):
        return {"status": "rejected", "reason": "operator_required", "enrolled": False}
    stamp = time.time() if now is None else float(now)
    accepted_at = payload.get("accepted_at")
    expires_at = payload.get("expires_at")
    if type(accepted_at) not in (int, float) or type(expires_at) not in (int, float):
        return {"status": "rejected", "reason": "acceptance_timestamps_required", "enrolled": False}
    if not (accepted_at <= stamp <= expires_at):
        return {"status": "rejected", "reason": "acceptance_expired_or_future", "enrolled": False}
    evidence = payload.get("test_evidence")
    if not isinstance(evidence, dict) or evidence.get("verified") is not True:
        return {"status": "rejected", "reason": "test_evidence_required", "enrolled": False}

    key = (target, version)
    if key in contracts.SOFTWARE_ROLLBACK_SPECS:
        computed = contracts.contract_sha256(spec_payload(target, version, contracts.SOFTWARE_ROLLBACK_SPECS[key]))
    elif target in contracts.SOFTWARE_MULTI_STEP_SPECS:
        computed = contracts.contract_sha256({"plan": target, "version": version})
    else:
        return {"status": "rejected", "reason": "unknown_software_contract", "enrolled": False}

    # Caller-provided hash is informational only; mismatch is rejected.
    provided = payload.get("contract_sha256")
    if provided is not None and provided != computed:
        return {"status": "rejected", "reason": "caller_hash_mismatch", "enrolled": False}

    if PRODUCTION_ROLLBACK_ADAPTERS or PRODUCTION_MULTI_STEP_PLANS:
        return {"status": "rejected", "reason": "registry_not_empty", "enrolled": False}

    return {
        "status": "acceptance_valid",
        "enrolled": False,
        "target": target,
        "version": version,
        "contract_sha256": computed,
        "release_sha": expected_release_sha,
        "device_id": expected_device_id,
        "resource_id": expected_resource_id,
        "operation": expected_operation,
        "operator": operator,
        "accepted_at": accepted_at,
        "expires_at": expires_at,
        "evidence_sha256": hashlib.sha256(raw).hexdigest(),
    }


def _enrollment_db(path: Path) -> Path:
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("enrollment_db_not_absolute")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.touch()
        os.chmod(path, 0o600)
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("enrollment_db_unsafe")
    if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o077:
        raise ValueError("enrollment_db_untrusted")
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS software_enrollments (
                id INTEGER PRIMARY KEY,
                target TEXT NOT NULL,
                version TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                operation TEXT NOT NULL,
                contract_sha256 TEXT NOT NULL,
                release_sha TEXT NOT NULL,
                device_id TEXT NOT NULL,
                operator TEXT NOT NULL,
                state TEXT NOT NULL,
                accepted_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                evidence_sha256 TEXT NOT NULL,
                updated REAL NOT NULL,
                UNIQUE(target, version, resource_id, operation, device_id)
            )"""
        )
    return path


def enroll(
    *,
    enrollment_database: str,
    acceptance_path: str,
    expected_release_sha: str,
    expected_device_id: str,
    expected_resource_id: str,
    expected_operation: str,
    expected_contract_version: str,
    now: float | None = None,
) -> dict:
    validated = validate_acceptance_evidence(
        acceptance_path,
        expected_release_sha=expected_release_sha,
        expected_device_id=expected_device_id,
        expected_resource_id=expected_resource_id,
        expected_operation=expected_operation,
        expected_contract_version=expected_contract_version,
        now=now,
    )
    if validated.get("status") != "acceptance_valid":
        return {**validated, "enrolled": False}
    path = _enrollment_db(Path(enrollment_database))
    stamp = time.time() if now is None else float(now)
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """INSERT INTO software_enrollments
               (target,version,resource_id,operation,contract_sha256,release_sha,device_id,operator,
                state,accepted_at,expires_at,evidence_sha256,updated)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(target,version,resource_id,operation,device_id) DO UPDATE SET
                 state='active',
                 contract_sha256=excluded.contract_sha256,
                 release_sha=excluded.release_sha,
                 operator=excluded.operator,
                 accepted_at=excluded.accepted_at,
                 expires_at=excluded.expires_at,
                 evidence_sha256=excluded.evidence_sha256,
                 updated=excluded.updated
            """,
            (
                validated["target"],
                validated["version"],
                validated["resource_id"],
                validated["operation"],
                validated["contract_sha256"],
                validated["release_sha"],
                validated["device_id"],
                validated["operator"],
                "active",
                validated["accepted_at"],
                validated["expires_at"],
                validated["evidence_sha256"],
                stamp,
            ),
        )
    # Still never touch production registries.
    assert PRODUCTION_ROLLBACK_ADAPTERS == {}
    assert PRODUCTION_MULTI_STEP_PLANS == {}
    return {
        "status": "enrolled",
        "enrolled": True,
        "production_registry_enrolled": False,
        "target": validated["target"],
        "resource_id": validated["resource_id"],
        "operation": validated["operation"],
        "contract_sha256": validated["contract_sha256"],
        "state": "active",
    }


def list_enrollments(enrollment_database: str) -> list[dict]:
    path = _enrollment_db(Path(enrollment_database))
    with closing(sqlite3.connect(path, timeout=5)) as db:
        rows = db.execute(
            """SELECT id,target,version,resource_id,operation,contract_sha256,device_id,state,expires_at
               FROM software_enrollments ORDER BY id"""
        ).fetchall()
    return [
        {
            "id": r[0],
            "target": r[1],
            "version": r[2],
            "resource_id": r[3],
            "operation": r[4],
            "contract_sha256": r[5],
            "device_id": r[6],
            "state": r[7],
            "expires_at": r[8],
        }
        for r in rows
    ]


def inspect_enrollment(enrollment_database: str, enrollment_id: int) -> dict:
    path = _enrollment_db(Path(enrollment_database))
    with closing(sqlite3.connect(path, timeout=5)) as db:
        row = db.execute(
            """SELECT id,target,version,resource_id,operation,contract_sha256,release_sha,device_id,operator,state,accepted_at,expires_at,evidence_sha256
               FROM software_enrollments WHERE id=?""",
            (enrollment_id,),
        ).fetchone()
    if row is None:
        return {"status": "not_found"}
    keys = (
        "id",
        "target",
        "version",
        "resource_id",
        "operation",
        "contract_sha256",
        "release_sha",
        "device_id",
        "operator",
        "state",
        "accepted_at",
        "expires_at",
        "evidence_sha256",
    )
    return {"status": "ok", **dict(zip(keys, row))}


def _set_state(enrollment_database: str, enrollment_id: int, state: str) -> dict:
    path = _enrollment_db(Path(enrollment_database))
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        changed = db.execute(
            "UPDATE software_enrollments SET state=?, updated=? WHERE id=?",
            (state, time.time(), enrollment_id),
        ).rowcount
    if changed != 1:
        return {"status": "not_found", "enrolled": False}
    return {"status": "ok", "id": enrollment_id, "state": state}


def suspend_enrollment(enrollment_database: str, enrollment_id: int) -> dict:
    return _set_state(enrollment_database, enrollment_id, "suspended")


def revoke_enrollment(enrollment_database: str, enrollment_id: int) -> dict:
    return _set_state(enrollment_database, enrollment_id, "revoked")


def revalidate_enrollment(enrollment_database: str, enrollment_id: int, *, now: float | None = None) -> dict:
    row = inspect_enrollment(enrollment_database, enrollment_id)
    if row.get("status") != "ok":
        return row
    stamp = time.time() if now is None else float(now)
    if row["state"] == "revoked":
        return {"status": "rejected", "reason": "revoked", "enrolled": False}
    if row["state"] == "suspended":
        return {"status": "rejected", "reason": "suspended", "enrolled": False}
    if not (row["accepted_at"] <= stamp <= row["expires_at"]):
        _set_state(enrollment_database, enrollment_id, "expired")
        return {"status": "rejected", "reason": "expired", "enrolled": False}
    return {"status": "active", "enrolled": True, "id": enrollment_id}


def is_operation_enrolled(
    enrollment_database: str,
    *,
    target: str,
    version: str,
    resource_id: str,
    operation: str,
    device_id: str,
    now: float | None = None,
) -> bool:
    path = _enrollment_db(Path(enrollment_database))
    stamp = time.time() if now is None else float(now)
    with closing(sqlite3.connect(path, timeout=5)) as db:
        row = db.execute(
            """SELECT state,accepted_at,expires_at FROM software_enrollments
               WHERE target=? AND version=? AND resource_id=? AND operation=? AND device_id=?""",
            (target, version, resource_id, operation, device_id),
        ).fetchone()
    if row is None:
        return False
    state, accepted_at, expires_at = row
    return state == "active" and accepted_at <= stamp <= expires_at


# Back-compat name used by Phase XII tests — validates only, never enrolls registries.
def evaluate_enrollment_request(request: dict, *, acceptance_path: str | None = None) -> dict:
    if not isinstance(request, dict):
        return {"status": "rejected", "reason": "invalid_request", "enrolled": False}
    target = request.get("target")
    version = request.get("version")
    if not isinstance(target, str) or not isinstance(version, str):
        return {"status": "rejected", "reason": "identity_required", "enrolled": False}
    if acceptance_path is None:
        return {
            "status": "pending_acceptance",
            "reason": "acceptance_artifact_required",
            "enrolled": False,
            "production_enrolled": False,
        }
    # Without full expected_* fields this API cannot authorize enrollment.
    required = (
        "expected_release_sha",
        "expected_device_id",
        "expected_resource_id",
        "expected_operation",
    )
    if any(k not in request for k in required):
        return {"status": "rejected", "reason": "authoritative_fields_required", "enrolled": False}
    return validate_acceptance_evidence(
        acceptance_path,
        expected_release_sha=request["expected_release_sha"],
        expected_device_id=request["expected_device_id"],
        expected_resource_id=request["expected_resource_id"],
        expected_operation=request["expected_operation"],
        expected_contract_version=version,
    )
