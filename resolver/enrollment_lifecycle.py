"""Operator-controlled enrollment lifecycle (fail-closed default).

Phase XV: separate Git/release identities, immutable revocation history,
canonical contract digests, and runtime execution enrollment enforcement.
Never mutates PRODUCTION_ROLLBACK_ADAPTERS / PRODUCTION_MULTI_STEP_PLANS.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path

# Package mode imports siblings; flattened artifacts share one module namespace
# (``__package__`` is falsy), so ``contracts`` aliases the current module.
if __package__:
    from . import software_rollback_contracts as contracts
    from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
    from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
else:  # flattened production artifact
    import sys

    contracts = sys.modules[__name__]
    PRODUCTION_MULTI_STEP_PLANS = {}
    PRODUCTION_ROLLBACK_ADAPTERS = {}

SHA256 = re.compile(r"^[a-f0-9]{64}$")
GIT_SHA = re.compile(r"^[a-f0-9]{40}$")
DEVICE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
OPERATOR = re.compile(r"^[A-Za-z0-9_@.:-]{1,128}$")
MAX_ACCEPTANCE_BYTES = 65536

ENROLLMENT_STATES = frozenset({"pending", "active", "suspended", "revoked", "expired"})
ENROLLMENT_TRANSITIONS = {
    None: frozenset({"pending", "active"}),
    "pending": frozenset({"active", "revoked", "expired"}),
    "active": frozenset({"suspended", "revoked", "expired"}),
    "suspended": frozenset({"active", "revoked", "expired"}),
    "revoked": frozenset(),  # re-enrollment requires a NEW acceptance identity
    "expired": frozenset({"active"}),  # only with fresh acceptance via enroll()
}


def _euid() -> int:
    return os.geteuid() if hasattr(os, "geteuid") else 0


def _unix_perm_enforcement() -> bool:
    return os.name != "nt" and hasattr(os, "geteuid")


def _enrollment_finite(value) -> bool:
    return type(value) in (int, float) and math.isfinite(float(value))


def list_unenrolled_software() -> dict:
    status = contracts.enrollment_status()
    return {
        **status,
        "enrollment_default": "fail_closed",
        "can_auto_enroll": False,
    }


def computed_contract_digest(target: str, version: str) -> str | None:
    key = (target, version)
    if key in contracts.SOFTWARE_ROLLBACK_SPECS:
        return contracts.contract_sha256(
            contracts.software_spec_canonical_payload(
                target, version, contracts.SOFTWARE_ROLLBACK_SPECS[key]
            )
        )
    if target in contracts.SOFTWARE_MULTI_STEP_SPECS:
        plan = contracts.SOFTWARE_MULTI_STEP_SPECS[target]
        return contracts.contract_sha256(contracts.multi_step_canonical_payload(target, plan))
    return None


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
                "contract_sha256": computed_contract_digest(target, version),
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
                "contract_sha256": computed_contract_digest(name, plan.get("version", "v1")),
            }
        )
    return rows


def spec_payload(target: str, version: str, spec: contracts.SoftwareContractSpec) -> dict:
    """Canonical payload — includes the same fields as acceptance/execution digests."""
    return contracts.software_spec_canonical_payload(target, version, spec)


def acceptance_requirements(target: str, version: str) -> dict:
    digest = computed_contract_digest(target, version)
    if digest is None:
        return {"status": "rejected", "reason": "unknown_software_contract"}
    return {
        "target": target,
        "version": version,
        "required_fields": (
            "accepted",
            "release_commit_sha",
            "artifact_sha256",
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
        "note": "caller_hash_not_authoritative; release_commit_sha is 40-char Git SHA; artifact_sha256 is 64-char digest",
    }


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
    if _unix_perm_enforcement():
        if info.st_uid not in (0, _euid()):
            raise ValueError("acceptance_untrusted_owner")
        if info.st_mode & 0o022:
            raise ValueError("acceptance_writable_by_others")
    if info.st_size <= 0 or info.st_size > MAX_ACCEPTANCE_BYTES:
        raise ValueError("acceptance_size")
    parent = path.parent
    for depth in range(8):
        pinfo = parent.lstat()
        if stat.S_ISLNK(pinfo.st_mode):
            raise ValueError("acceptance_parent_symlink")
        if _unix_perm_enforcement():
            if pinfo.st_mode & 0o022 and not (pinfo.st_mode & stat.S_ISVTX):
                raise ValueError("acceptance_parent_writable")
            if depth == 0 and pinfo.st_uid not in (0, _euid()) and not (pinfo.st_mode & stat.S_ISVTX):
                raise ValueError("acceptance_parent_untrusted_owner")
        if parent == parent.parent:
            break
        parent = parent.parent
    return path


def _validate_test_evidence(evidence: dict) -> str | None:
    if not isinstance(evidence, dict):
        return "test_evidence_required"
    if evidence.get("verified") is not True:
        return "test_evidence_required"
    # Provenance requirements beyond a bare verified boolean.
    for key in ("suite", "observed_at", "operator"):
        if key not in evidence:
            return f"test_evidence_missing_{key}"
    if not _enrollment_finite(evidence.get("observed_at")):
        return "test_evidence_invalid_timestamp"
    if not isinstance(evidence.get("suite"), str) or not evidence["suite"]:
        return "test_evidence_suite_required"
    if not isinstance(evidence.get("operator"), str) or not OPERATOR.fullmatch(evidence["operator"]):
        return "test_evidence_operator_required"
    return None


def validate_acceptance_evidence(
    acceptance_path: str,
    *,
    expected_release_commit_sha: str | None = None,
    expected_artifact_sha256: str | None = None,
    expected_device_id: str,
    expected_resource_id: str,
    expected_operation: str,
    expected_contract_version: str,
    expected_release_sha: str | None = None,
    now: float | None = None,
) -> dict:
    """Validate trusted acceptance artifact with separated release identities."""
    # Back-compat: expected_release_sha alone is ambiguous — reject 64-char as Git SHA.
    release_commit = expected_release_commit_sha
    artifact = expected_artifact_sha256
    if release_commit is None and expected_release_sha is not None:
        if GIT_SHA.fullmatch(expected_release_sha or ""):
            release_commit = expected_release_sha
        elif SHA256.fullmatch(expected_release_sha or ""):
            return {
                "status": "rejected",
                "reason": "release_commit_sha_required_not_artifact_digest",
                "enrolled": False,
            }
        else:
            return {"status": "rejected", "reason": "release_commit_sha_required", "enrolled": False}
    if not isinstance(release_commit, str) or not GIT_SHA.fullmatch(release_commit):
        return {"status": "rejected", "reason": "release_commit_sha_required", "enrolled": False}
    if artifact is not None and not SHA256.fullmatch(artifact):
        return {"status": "rejected", "reason": "artifact_sha256_invalid", "enrolled": False}
    if not DEVICE.fullmatch(expected_device_id or ""):
        return {"status": "rejected", "reason": "device_id_required", "enrolled": False}

    path = Path(acceptance_path)
    try:
        path = _trusted_acceptance_path(path)
    except ValueError as exc:
        return {"status": "rejected", "reason": str(exc), "enrolled": False}

    # Stable identity during read: size + mtime must not change mid-read.
    before = path.lstat()
    raw = path.read_bytes()
    if len(raw) > MAX_ACCEPTANCE_BYTES:
        return {"status": "rejected", "reason": "acceptance_size", "enrolled": False}
    after = path.lstat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
        return {"status": "rejected", "reason": "acceptance_identity_changed", "enrolled": False}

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

    payload_commit = payload.get("release_commit_sha") or payload.get("release_sha")
    if payload.get("release_sha") and not payload.get("release_commit_sha"):
        # Legacy field present alone: if 64-char, reject as confused identity.
        if SHA256.fullmatch(str(payload.get("release_sha"))):
            return {
                "status": "rejected",
                "reason": "release_commit_sha_required_not_artifact_digest",
                "enrolled": False,
            }
    if payload_commit != release_commit:
        return {"status": "rejected", "reason": "release_commit_mismatch", "enrolled": False}

    payload_artifact = payload.get("artifact_sha256")
    if artifact is not None:
        if payload_artifact != artifact:
            return {"status": "rejected", "reason": "artifact_sha256_mismatch", "enrolled": False}
    elif payload_artifact is not None and not SHA256.fullmatch(str(payload_artifact)):
        return {"status": "rejected", "reason": "artifact_sha256_invalid", "enrolled": False}
    elif payload_artifact is None:
        return {"status": "rejected", "reason": "artifact_sha256_required", "enrolled": False}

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
    if not _enrollment_finite(stamp):
        return {"status": "rejected", "reason": "invalid_clock", "enrolled": False}
    accepted_at = payload.get("accepted_at")
    expires_at = payload.get("expires_at")
    if not _enrollment_finite(accepted_at) or not _enrollment_finite(expires_at):
        return {"status": "rejected", "reason": "acceptance_timestamps_required", "enrolled": False}
    if not (accepted_at <= stamp <= expires_at):
        return {"status": "rejected", "reason": "acceptance_expired_or_future", "enrolled": False}

    evidence = payload.get("test_evidence")
    evidence_err = _validate_test_evidence(evidence if isinstance(evidence, dict) else {})
    if evidence_err:
        return {"status": "rejected", "reason": evidence_err, "enrolled": False}

    computed = computed_contract_digest(target, version)
    if computed is None:
        return {"status": "rejected", "reason": "unknown_software_contract", "enrolled": False}
    provided = payload.get("contract_sha256")
    if provided is not None and provided != computed:
        return {"status": "rejected", "reason": "caller_hash_mismatch", "enrolled": False}

    if PRODUCTION_ROLLBACK_ADAPTERS or PRODUCTION_MULTI_STEP_PLANS:
        return {"status": "rejected", "reason": "registry_not_empty", "enrolled": False}

    evidence_sha = hashlib.sha256(raw).hexdigest()
    return {
        "status": "acceptance_valid",
        "enrolled": False,
        "target": target,
        "version": version,
        "contract_sha256": computed,
        "release_commit_sha": release_commit,
        "artifact_sha256": payload_artifact,
        "device_id": expected_device_id,
        "resource_id": expected_resource_id,
        "operation": expected_operation,
        "operator": operator,
        "accepted_at": accepted_at,
        "expires_at": expires_at,
        "evidence_sha256": evidence_sha,
    }


def _enrollment_db(path: Path, *, create: bool = True) -> Path:
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("enrollment_db_not_absolute")
    if create:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.touch()
            os.chmod(path, 0o600)
    elif not path.exists():
        raise ValueError("enrollment_db_missing")
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("enrollment_db_unsafe")
    if _unix_perm_enforcement():
        if info.st_uid not in (0, _euid()) or info.st_mode & 0o077:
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
                release_commit_sha TEXT NOT NULL,
                artifact_sha256 TEXT NOT NULL,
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
        db.execute(
            """CREATE TABLE IF NOT EXISTS software_enrollment_history (
                seq INTEGER PRIMARY KEY,
                enrollment_id INTEGER,
                operator TEXT NOT NULL,
                action TEXT NOT NULL,
                previous_state TEXT,
                new_state TEXT NOT NULL,
                acceptance_identity TEXT,
                resource_id TEXT,
                operation TEXT,
                release_commit_sha TEXT,
                artifact_sha256 TEXT,
                contract_sha256 TEXT,
                observed REAL NOT NULL
            )"""
        )
        # Migrate older Phase XIV schema that used release_sha.
        cols = {row[1] for row in db.execute("PRAGMA table_info(software_enrollments)")}
        if "release_sha" in cols and "release_commit_sha" not in cols:
            db.execute("ALTER TABLE software_enrollments RENAME TO software_enrollments_legacy")
            db.execute(
                """CREATE TABLE software_enrollments (
                    id INTEGER PRIMARY KEY,
                    target TEXT NOT NULL,
                    version TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    contract_sha256 TEXT NOT NULL,
                    release_commit_sha TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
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


def _record_history(db, *, enrollment_id, operator, action, previous_state, new_state, row):
    db.execute(
        """INSERT INTO software_enrollment_history
           (enrollment_id,operator,action,previous_state,new_state,acceptance_identity,
            resource_id,operation,release_commit_sha,artifact_sha256,contract_sha256,observed)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            enrollment_id,
            operator,
            action,
            previous_state,
            new_state,
            row.get("evidence_sha256"),
            row.get("resource_id"),
            row.get("operation"),
            row.get("release_commit_sha"),
            row.get("artifact_sha256"),
            row.get("contract_sha256"),
            time.time(),
        ),
    )


def enroll(
    *,
    enrollment_database: str,
    acceptance_path: str,
    expected_device_id: str,
    expected_resource_id: str,
    expected_operation: str,
    expected_contract_version: str,
    expected_release_commit_sha: str | None = None,
    expected_artifact_sha256: str | None = None,
    expected_release_sha: str | None = None,
    now: float | None = None,
) -> dict:
    validated = validate_acceptance_evidence(
        acceptance_path,
        expected_release_commit_sha=expected_release_commit_sha,
        expected_artifact_sha256=expected_artifact_sha256,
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
        existing = db.execute(
            """SELECT id,state,evidence_sha256 FROM software_enrollments
               WHERE target=? AND version=? AND resource_id=? AND operation=? AND device_id=?""",
            (
                validated["target"],
                validated["version"],
                validated["resource_id"],
                validated["operation"],
                validated["device_id"],
            ),
        ).fetchone()
        if existing is not None:
            eid, prior_state, prior_evidence = existing
            if prior_state == "revoked":
                # Replaying the same acceptance after revoke must not reactivate.
                if prior_evidence == validated["evidence_sha256"]:
                    return {
                        "status": "rejected",
                        "reason": "revoked_replay_forbidden",
                        "enrolled": False,
                    }
                # Fresh acceptance identity required for re-enrollment after revoke.
            allowed = ENROLLMENT_TRANSITIONS.get(prior_state, frozenset())
            if "active" not in allowed and prior_state != "revoked":
                return {
                    "status": "rejected",
                    "reason": f"illegal_enrollment_transition:{prior_state}->active",
                    "enrolled": False,
                }
            if prior_state == "revoked":
                # Treat as new active row only with distinct acceptance identity.
                db.execute(
                    """UPDATE software_enrollments SET
                         state='active',
                         contract_sha256=?,
                         release_commit_sha=?,
                         artifact_sha256=?,
                         operator=?,
                         accepted_at=?,
                         expires_at=?,
                         evidence_sha256=?,
                         updated=?
                       WHERE id=?""",
                    (
                        validated["contract_sha256"],
                        validated["release_commit_sha"],
                        validated["artifact_sha256"],
                        validated["operator"],
                        validated["accepted_at"],
                        validated["expires_at"],
                        validated["evidence_sha256"],
                        stamp,
                        eid,
                    ),
                )
                _record_history(
                    db,
                    enrollment_id=eid,
                    operator=validated["operator"],
                    action="re_enroll",
                    previous_state="revoked",
                    new_state="active",
                    row=validated,
                )
            else:
                db.execute(
                    """UPDATE software_enrollments SET
                         state='active',
                         contract_sha256=?,
                         release_commit_sha=?,
                         artifact_sha256=?,
                         operator=?,
                         accepted_at=?,
                         expires_at=?,
                         evidence_sha256=?,
                         updated=?
                       WHERE id=?""",
                    (
                        validated["contract_sha256"],
                        validated["release_commit_sha"],
                        validated["artifact_sha256"],
                        validated["operator"],
                        validated["accepted_at"],
                        validated["expires_at"],
                        validated["evidence_sha256"],
                        stamp,
                        eid,
                    ),
                )
                _record_history(
                    db,
                    enrollment_id=eid,
                    operator=validated["operator"],
                    action="enroll_update",
                    previous_state=prior_state,
                    new_state="active",
                    row=validated,
                )
        else:
            cur = db.execute(
                """INSERT INTO software_enrollments
                   (target,version,resource_id,operation,contract_sha256,release_commit_sha,artifact_sha256,
                    device_id,operator,state,accepted_at,expires_at,evidence_sha256,updated)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    validated["target"],
                    validated["version"],
                    validated["resource_id"],
                    validated["operation"],
                    validated["contract_sha256"],
                    validated["release_commit_sha"],
                    validated["artifact_sha256"],
                    validated["device_id"],
                    validated["operator"],
                    "active",
                    validated["accepted_at"],
                    validated["expires_at"],
                    validated["evidence_sha256"],
                    stamp,
                ),
            )
            _record_history(
                db,
                enrollment_id=cur.lastrowid,
                operator=validated["operator"],
                action="enroll",
                previous_state=None,
                new_state="active",
                row=validated,
            )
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
        "release_commit_sha": validated["release_commit_sha"],
        "artifact_sha256": validated["artifact_sha256"],
        "state": "active",
    }


def list_enrollments(enrollment_database: str) -> list[dict]:
    path = _enrollment_db(Path(enrollment_database))
    with closing(sqlite3.connect(path, timeout=5)) as db:
        rows = db.execute(
            """SELECT id,target,version,resource_id,operation,contract_sha256,device_id,state,expires_at,
                      release_commit_sha,artifact_sha256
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
            "release_commit_sha": r[9],
            "artifact_sha256": r[10],
        }
        for r in rows
    ]


def inspect_enrollment(enrollment_database: str, enrollment_id: int) -> dict:
    path = _enrollment_db(Path(enrollment_database))
    with closing(sqlite3.connect(path, timeout=5)) as db:
        row = db.execute(
            """SELECT id,target,version,resource_id,operation,contract_sha256,release_commit_sha,artifact_sha256,
                      device_id,operator,state,accepted_at,expires_at,evidence_sha256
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
        "release_commit_sha",
        "artifact_sha256",
        "device_id",
        "operator",
        "state",
        "accepted_at",
        "expires_at",
        "evidence_sha256",
    )
    return {"status": "ok", **dict(zip(keys, row))}


def enrollment_history(enrollment_database: str, enrollment_id: int) -> list[dict]:
    path = _enrollment_db(Path(enrollment_database), create=False)
    with closing(sqlite3.connect(path, timeout=5)) as db:
        rows = db.execute(
            """SELECT seq,operator,action,previous_state,new_state,acceptance_identity,observed
               FROM software_enrollment_history WHERE enrollment_id=? ORDER BY seq""",
            (enrollment_id,),
        ).fetchall()
    return [
        {
            "seq": r[0],
            "operator": r[1],
            "action": r[2],
            "previous_state": r[3],
            "new_state": r[4],
            "acceptance_identity": r[5],
            "observed": r[6],
        }
        for r in rows
    ]


def _set_state(enrollment_database: str, enrollment_id: int, state: str, *, operator: str = "system") -> dict:
    if state not in ENROLLMENT_STATES:
        return {"status": "rejected", "reason": "invalid_state"}
    path = _enrollment_db(Path(enrollment_database))
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            """SELECT state,resource_id,operation,release_commit_sha,artifact_sha256,contract_sha256,evidence_sha256
               FROM software_enrollments WHERE id=?""",
            (enrollment_id,),
        ).fetchone()
        if row is None:
            return {"status": "not_found", "enrolled": False}
        prior = row[0]
        allowed = ENROLLMENT_TRANSITIONS.get(prior, frozenset())
        if state not in allowed:
            return {
                "status": "rejected",
                "reason": f"illegal_enrollment_transition:{prior}->{state}",
                "enrolled": False,
            }
        changed = db.execute(
            "UPDATE software_enrollments SET state=?, updated=? WHERE id=?",
            (state, time.time(), enrollment_id),
        ).rowcount
        if changed != 1:
            return {"status": "not_found", "enrolled": False}
        _record_history(
            db,
            enrollment_id=enrollment_id,
            operator=operator,
            action=state,
            previous_state=prior,
            new_state=state,
            row={
                "resource_id": row[1],
                "operation": row[2],
                "release_commit_sha": row[3],
                "artifact_sha256": row[4],
                "contract_sha256": row[5],
                "evidence_sha256": row[6],
            },
        )
    return {"status": "ok", "id": enrollment_id, "state": state}


def suspend_enrollment(enrollment_database: str, enrollment_id: int, *, operator: str = "system") -> dict:
    return _set_state(enrollment_database, enrollment_id, "suspended", operator=operator)


def revoke_enrollment(enrollment_database: str, enrollment_id: int, *, operator: str = "system") -> dict:
    return _set_state(enrollment_database, enrollment_id, "revoked", operator=operator)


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


def require_execution_enrollment(
    enrollment_database: str | Path,
    *,
    target: str,
    version: str,
    resource_id: str,
    operation: str,
    device_id: str,
    release_commit_sha: str | None = None,
    contract_sha256: str | None = None,
    now: float | None = None,
) -> dict:
    """Runtime gate: enrollment must be active, unexpired, matching release/contract."""
    path = Path(enrollment_database)
    try:
        path = _enrollment_db(path, create=False)
    except ValueError as exc:
        return {"allowed": False, "reason": str(exc)}
    stamp = time.time() if now is None else float(now)
    with closing(sqlite3.connect(path, timeout=5)) as db:
        row = db.execute(
            """SELECT state,accepted_at,expires_at,contract_sha256,release_commit_sha,artifact_sha256,id
               FROM software_enrollments
               WHERE target=? AND version=? AND resource_id=? AND operation=? AND device_id=?""",
            (target, version, resource_id, operation, device_id),
        ).fetchone()
    if row is None:
        return {"allowed": False, "reason": "not_enrolled"}
    state, accepted_at, expires_at, digest, release_sha, artifact, eid = row
    if state == "revoked":
        return {"allowed": False, "reason": "revoked", "enrollment_id": eid}
    if state == "suspended":
        return {"allowed": False, "reason": "suspended", "enrollment_id": eid}
    if state == "expired" or not (accepted_at <= stamp <= expires_at):
        return {"allowed": False, "reason": "expired", "enrollment_id": eid}
    if state != "active":
        return {"allowed": False, "reason": f"state:{state}", "enrollment_id": eid}
    if contract_sha256 is not None and contract_sha256 != digest:
        return {"allowed": False, "reason": "contract_digest_mismatch", "enrollment_id": eid}
    if release_commit_sha is not None and release_commit_sha != release_sha:
        return {"allowed": False, "reason": "release_commit_mismatch", "enrollment_id": eid}
    return {
        "allowed": True,
        "reason": "ok",
        "enrollment_id": eid,
        "contract_sha256": digest,
        "release_commit_sha": release_sha,
        "artifact_sha256": artifact,
    }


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
    required = (
        "expected_device_id",
        "expected_resource_id",
        "expected_operation",
    )
    if any(k not in request for k in required):
        return {"status": "rejected", "reason": "authoritative_fields_required", "enrolled": False}
    return validate_acceptance_evidence(
        acceptance_path,
        expected_release_commit_sha=request.get("expected_release_commit_sha"),
        expected_artifact_sha256=request.get("expected_artifact_sha256"),
        expected_release_sha=request.get("expected_release_sha"),
        expected_device_id=request["expected_device_id"],
        expected_resource_id=request["expected_resource_id"],
        expected_operation=request["expected_operation"],
        expected_contract_version=version,
    )
