"""Software recovery / rollback contracts with mandatory durable authority.

Phase XIV: durable ledger markers, authoritative fencing, typed mutation
results, mandatory independent verification, recovery vs rollback-exercise
modes, and pre-rollback revalidation.

PRODUCTION_ROLLBACK_ADAPTERS / PRODUCTION_MULTI_STEP_PLANS remain empty until
operator enrollment. These transports never auto-register into production.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import software_recovery_ledger as ledger

UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\.service$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
PROPERTY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SHA256 = re.compile(r"^[a-f0-9]{64}$")
DISPATCH = re.compile(r"^[a-f0-9]{64}$")
CONTAINER_ID = re.compile(r"^[a-f0-9]{64}$")

MUTATION_OUTCOMES = frozenset({
    "rejected_before_dispatch",
    "confirmed_not_applied",
    "confirmed_applied",
    "no_op",
    "replay_detected",
    "uncertain",
    "invalid_response",
    "verification_failed",
})

TYPED_OUTCOMES = frozenset({
    "verified",
    "rolled_back",
    "blocked",
    "failed",
    "uncertain",
    "conflict",
    "quarantined",
    "reconciliation_required",
})

EVIDENCE_FRESH_SECONDS = 30
EVIDENCE_SOURCES = frozenset({
    "local_reader",
    "trusted_probe",
    "staging_probe",
    "recovery_target_observe",
})


def contract_sha256(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class SoftwareContractSpec:
    target: str
    version: str
    resource_type: str
    operation: str
    rollback_operation: str
    verification: str
    production_enrolled: bool = False


@dataclass(frozen=True)
class TypedMutationResult:
    outcome: str
    detail: str | None = None
    observed: dict | None = None

    def __post_init__(self):
        if self.outcome not in MUTATION_OUTCOMES:
            raise ValueError("invalid_mutation_outcome")


SOFTWARE_ROLLBACK_SPECS = {
    ("systemd-enrolled-start", "v1"): SoftwareContractSpec(
        target="systemd-enrolled-start",
        version="v1",
        resource_type="systemd_unit",
        operation="start",
        rollback_operation="stop_if_started_by_recovery",
        verification="independent_unit_state",
    ),
    ("docker-enrolled-start", "v1"): SoftwareContractSpec(
        target="docker-enrolled-start",
        version="v1",
        resource_type="docker_container",
        operation="start",
        rollback_operation="stop_if_started_by_recovery",
        verification="independent_container_state",
    ),
    ("app-config-property", "v1"): SoftwareContractSpec(
        target="app-config-property",
        version="v1",
        resource_type="application_config",
        operation="apply",
        rollback_operation="restore_previous_value",
        verification="independent_config_read",
    ),
}


SOFTWARE_MULTI_STEP_SPECS = {
    "dns-then-app-start-v1": {
        "version": "v1",
        "steps": (
            {"step_id": "dns_peer_verify", "operation": "observe_only", "reversible": False},
            {"step_id": "management_path_verify", "operation": "observe_only", "reversible": False},
            {"step_id": "observe_app_failure", "operation": "observe_only", "reversible": False},
            {"step_id": "admit_recovery", "operation": "observe_only", "reversible": False},
            {"step_id": "app_start", "operation": "service_start", "reversible": True},
            {"step_id": "verify_app_health", "operation": "observe_only", "reversible": False},
            {"step_id": "persist_success", "operation": "observe_only", "reversible": False},
        ),
        "strategy": "conditional_rollback_on_eligible_failure",
        "authority": "none",
        "production_enrolled": False,
    }
}


def _bool_to_typed(ok: bool | None, *, before: dict | None = None, after: dict | None = None) -> TypedMutationResult:
    """Map legacy bool/None transport replies without treating False as proof of no mutation."""
    if ok is True:
        return TypedMutationResult("confirmed_applied", observed=after)
    if ok is False:
        # False alone is not proof the external mutation did not occur.
        return TypedMutationResult("uncertain", detail="boolean_false_not_proof", observed=after or before)
    return TypedMutationResult("uncertain", detail="lost_response", observed=after or before)


class SystemdStartTransport:
    def __init__(
        self,
        unit: str,
        *,
        read_state: Callable[[], dict],
        start: Callable[[str], TypedMutationResult | bool],
        stop_if_ours: Callable[[str], TypedMutationResult | bool],
    ):
        if not UNIT.fullmatch(unit):
            raise ValueError("invalid_unit")
        self.unit = unit
        self._read = read_state
        self._start = start
        self._stop = stop_if_ours

    def resource_id(self) -> str:
        return f"systemd:{self.unit}"

    def before_state(self) -> dict:
        state = self._read()
        if not isinstance(state, dict):
            raise ValueError("invalid_before_state")
        return dict(state)

    def apply(self, dispatch: str) -> TypedMutationResult:
        if not DISPATCH.fullmatch(dispatch):
            raise ValueError("invalid_dispatch")
        try:
            result = self._start(dispatch)
        except Exception as exc:
            return TypedMutationResult("uncertain", detail=type(exc).__name__)
        if isinstance(result, TypedMutationResult):
            return result
        if isinstance(result, bool) or result is None:
            return _bool_to_typed(result)
        return TypedMutationResult("invalid_response", detail="non_typed_result")

    def verify_applied(self, after: dict, dispatch: str, before: dict) -> bool:
        return (
            isinstance(after, dict)
            and after.get("ActiveState") == "active"
            and isinstance(after.get("InvocationID"), str)
            and bool(after.get("InvocationID"))
            and after.get("InvocationID") != before.get("InvocationID")
        )

    def same_recovery_ownership(self, after: dict, before: dict, dispatch: str) -> bool:
        # Prefer platform ownership evidence; never fabricate started_by.
        if after.get("InvocationID") == before.get("InvocationID"):
            return False
        if "started_by" in after and after.get("started_by") not in (None, dispatch):
            return False
        return True

    def rollback(self, dispatch: str) -> TypedMutationResult:
        try:
            result = self._stop(dispatch)
        except Exception as exc:
            return TypedMutationResult("uncertain", detail=type(exc).__name__)
        if isinstance(result, TypedMutationResult):
            return result
        if isinstance(result, bool) or result is None:
            return _bool_to_typed(result)
        return TypedMutationResult("invalid_response", detail="non_typed_result")

    def verify_restored(self, restored: dict, expected_before: dict) -> bool:
        if not isinstance(restored, dict) or not isinstance(expected_before, dict):
            return False
        # Inactive alone is insufficient — require matching key operational fields.
        if restored.get("ActiveState") != expected_before.get("ActiveState"):
            return False
        if expected_before.get("ActiveState") == "inactive":
            # Require unit identity continuity via UnitFileState or FragmentPath when present.
            for key in ("UnitFileState", "FragmentPath", "Id"):
                if key in expected_before and restored.get(key) != expected_before.get(key):
                    return False
            return True
        return restored.get("InvocationID") == expected_before.get("InvocationID")

    def contract_payload(self) -> dict:
        return {
            "target": "systemd-enrolled-start",
            "version": "v1",
            "unit": self.unit,
            "operation": "start",
            "rollback_operation": "stop_if_started_by_recovery",
        }


class DockerStartTransport:
    def __init__(
        self,
        name: str,
        *,
        read_state: Callable[[], dict],
        start: Callable[[str], TypedMutationResult | bool],
        stop_if_ours: Callable[[str], TypedMutationResult | bool],
    ):
        if not NAME.fullmatch(name):
            raise ValueError("invalid_name")
        self.name = name
        self._read = read_state
        self._start = start
        self._stop = stop_if_ours

    def resource_id(self) -> str:
        return f"docker:{self.name}"

    def before_state(self) -> dict:
        state = self._read()
        if not isinstance(state, dict):
            raise ValueError("invalid_before_state")
        return dict(state)

    def apply(self, dispatch: str) -> TypedMutationResult:
        if not DISPATCH.fullmatch(dispatch):
            raise ValueError("invalid_dispatch")
        try:
            result = self._start(dispatch)
        except Exception as exc:
            return TypedMutationResult("uncertain", detail=type(exc).__name__)
        if isinstance(result, TypedMutationResult):
            return result
        if isinstance(result, bool) or result is None:
            return _bool_to_typed(result)
        return TypedMutationResult("invalid_response", detail="non_typed_result")

    def verify_applied(self, after: dict, dispatch: str, before: dict) -> bool:
        return (
            isinstance(after, dict)
            and isinstance(after.get("Id"), str)
            and CONTAINER_ID.fullmatch(after["Id"] or "")
            and after.get("State") == "running"
            and after.get("Id") == before.get("Id")  # replacement detection
        )

    def same_recovery_ownership(self, after: dict, before: dict, dispatch: str) -> bool:
        if after.get("Id") != before.get("Id"):
            return False
        if "started_by" in after and after.get("started_by") not in (None, dispatch):
            return False
        return True

    def rollback(self, dispatch: str) -> TypedMutationResult:
        try:
            result = self._stop(dispatch)
        except Exception as exc:
            return TypedMutationResult("uncertain", detail=type(exc).__name__)
        if isinstance(result, TypedMutationResult):
            return result
        if isinstance(result, bool) or result is None:
            return _bool_to_typed(result)
        return TypedMutationResult("invalid_response", detail="non_typed_result")

    def verify_restored(self, restored: dict, expected_before: dict) -> bool:
        if not isinstance(restored, dict) or not isinstance(expected_before, dict):
            return False
        # Exited alone is insufficient — require same immutable container ID.
        if restored.get("Id") != expected_before.get("Id"):
            return False
        return restored.get("State") == expected_before.get("State")

    def contract_payload(self) -> dict:
        return {
            "target": "docker-enrolled-start",
            "version": "v1",
            "name": self.name,
            "operation": "start",
            "rollback_operation": "stop_if_started_by_recovery",
        }


class ConfigPropertyTransport:
    def __init__(
        self,
        property_name: str,
        *,
        read_state: Callable[[], dict],
        apply: Callable[[str, str], TypedMutationResult | bool],
        restore: Callable[[str, str], TypedMutationResult | bool],
    ):
        if not PROPERTY.fullmatch(property_name):
            raise ValueError("invalid_property")
        self.property_name = property_name
        self._read = read_state
        self._apply = apply
        self._restore = restore

    def resource_id(self) -> str:
        return f"config:{self.property_name}"

    def before_state(self) -> dict:
        state = self._read()
        if not isinstance(state, dict) or state.get("property") != self.property_name:
            raise ValueError("invalid_before_state")
        return dict(state)

    def apply(self, dispatch: str, new_value: str) -> TypedMutationResult:
        if not DISPATCH.fullmatch(dispatch) or not isinstance(new_value, str) or not new_value or len(new_value) > 256:
            raise ValueError("invalid_apply")
        try:
            result = self._apply(dispatch, new_value)
        except Exception as exc:
            return TypedMutationResult("uncertain", detail=type(exc).__name__)
        if isinstance(result, TypedMutationResult):
            return result
        if isinstance(result, bool) or result is None:
            return _bool_to_typed(result)
        return TypedMutationResult("invalid_response", detail="non_typed_result")

    def verify_applied(self, after: dict, dispatch: str, before: dict, new_value: str | None = None) -> bool:
        if not isinstance(after, dict) or after.get("property") != self.property_name:
            return False
        if after.get("value") != new_value:
            return False
        return True

    def same_recovery_ownership(self, after: dict, before: dict, dispatch: str) -> bool:
        if after.get("property") != self.property_name:
            return False
        if "changed_by" in after and after.get("changed_by") not in (None, dispatch):
            return False
        return True

    def rollback(self, dispatch: str, expected_current: str) -> TypedMutationResult:
        try:
            result = self._restore(dispatch, expected_current)
        except Exception as exc:
            return TypedMutationResult("uncertain", detail=type(exc).__name__)
        if isinstance(result, TypedMutationResult):
            return result
        if isinstance(result, bool) or result is None:
            return _bool_to_typed(result)
        return TypedMutationResult("invalid_response", detail="non_typed_result")

    def verify_restored(self, restored: dict, expected_before: dict) -> bool:
        return (
            isinstance(restored, dict)
            and restored.get("property") == self.property_name
            and restored.get("value") == expected_before.get("value")
        )

    def contract_payload(self) -> dict:
        return {
            "target": "app-config-property",
            "version": "v1",
            "property": self.property_name,
            "operation": "apply",
            "rollback_operation": "restore_previous_value",
        }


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
) -> tuple[bool, str]:
    """Missing/invalid independent verification never counts as success."""
    if evidence is None:
        return False, "missing_verifier_evidence"
    if not isinstance(evidence, dict):
        return False, "invalid_evidence_type"
    stamp = time.time() if now is None else float(now)
    observed = evidence.get("observed")
    if type(observed) not in (int, float) or not -5 <= stamp - float(observed) <= EVIDENCE_FRESH_SECONDS:
        return False, "stale_or_missing_observation"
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
    for key, value in expected_state.items():
        if observed_state.get(key) != value:
            return False, "observed_state_mismatch"
    return True, "ok"


def validate_authoritative_fence(
    *,
    database: str | Path,
    fence_token: int,
    dispatch: str,
    target: str,
    incident: str,
    generation: int,
    operation: str,
    contract_version: str,
) -> tuple[dict | None, str]:
    """Reuse platform_fences / reservation history — never trust bare token strings."""
    if type(fence_token) is not int or fence_token < 1:
        return None, "fence_token_not_int"
    if not DISPATCH.fullmatch(dispatch):
        return None, "invalid_dispatch"
    if not isinstance(operation, str) or not operation:
        return None, "operation_required"
    if not isinstance(contract_version, str) or not contract_version:
        return None, "contract_version_required"
    path = Path(database)
    if not path.is_absolute() or not path.is_file():
        return None, "fence_database_missing"
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            db.execute("BEGIN")
            # Prefer explicit platform_fences rows.
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='platform_fences'"
            ).fetchone():
                rows = db.execute(
                    """SELECT token,dispatch,target,owner,scope,state,incident,generation,operation,contract_version
                       FROM platform_fences WHERE token=? AND dispatch=? AND target=?""",
                    (fence_token, dispatch, target),
                ).fetchall()
                if len(rows) != 1:
                    return None, "fence_not_found"
                token, disp, tgt, owner, scope, state, inc, gen, op, ver = rows[0]
                if state != "active":
                    return None, "fence_not_active"
                if inc != incident or gen != generation:
                    return None, "fence_incident_mismatch"
                if op is not None and op != operation:
                    return None, "fence_operation_mismatch"
                if ver is not None and ver != contract_version:
                    return None, "fence_version_mismatch"
                if not isinstance(owner, str) or not owner:
                    return None, "fence_owner_missing"
                max_token = db.execute(
                    "SELECT MAX(token) FROM platform_fences WHERE target=?",
                    (target,),
                ).fetchone()[0]
                if max_token != token:
                    return None, "fence_stale"
                # Active reservation required when table exists.
                if db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservations'"
                ).fetchone():
                    res = db.execute(
                        """SELECT state FROM recovery_reservations
                           WHERE dispatch=? AND target=? AND incident=? AND generation=?""",
                        (dispatch, target, incident, generation),
                    ).fetchone()
                    if res is None or res[0] not in ("claimed", "admitted", "executing"):
                        return None, "reservation_inactive"
                return {
                    "token": token,
                    "dispatch": disp,
                    "target": tgt,
                    "owner": owner,
                    "scope": scope,
                    "state": state,
                    "incident": inc,
                    "generation": gen,
                    "operation": op or operation,
                    "contract_version": ver or contract_version,
                }, "ok"
    except sqlite3.Error:
        return None, "fence_db_error"
    return None, "platform_fences_required"


def _mark(database, **kwargs):
    try:
        return ledger.persist_marker(database, **kwargs)
    except Exception as exc:
        raise RuntimeError(f"durable_marker_failed:{type(exc).__name__}") from exc


def execute_software_contract(
    *,
    transport,
    dispatch: str,
    stop_clear: Callable[[], bool],
    journal: Callable[..., None],
    fence_token: int,
    ledger_database: str | Path,
    fence_database: str | Path,
    incident: str,
    generation: int,
    independent_evidence: dict | None,
    mode: str = "recovery",
    new_value: str | None = None,
    rollback_on_failure: bool = True,
) -> dict:
    """Execute software recovery with mandatory durable authority.

    mode:
      - recovery: verified repair remains applied
      - rollback_exercise: apply then rollback for acceptance drills
    """
    if not DISPATCH.fullmatch(dispatch):
        raise ValueError("invalid_dispatch")
    if mode not in ("recovery", "rollback_exercise"):
        raise ValueError("invalid_mode")
    if not isinstance(incident, str) or not incident or len(incident) > 128:
        raise ValueError("incident_required")
    if type(generation) is not int or generation < 1:
        raise ValueError("generation_required")
    if stop_clear() is not True:
        return {"status": "blocked", "reason": "emergency_stop", "outcome": "blocked"}

    payload = transport.contract_payload()
    digest = contract_sha256(payload)
    target = transport.resource_id()
    operation = payload.get("operation") or "apply"
    version = payload.get("version") or "v1"

    fence, fence_reason = validate_authoritative_fence(
        database=fence_database,
        fence_token=fence_token,
        dispatch=dispatch,
        target=target,
        incident=incident,
        generation=generation,
        operation=operation,
        contract_version=version,
    )
    if fence is None:
        return {"status": "blocked", "reason": fence_reason, "outcome": "blocked"}

    before = transport.before_state()
    try:
        _mark(
            ledger_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="reserved",
            before_state=before,
            incident=incident,
            generation=generation,
        )
        _mark(
            ledger_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="executing",
            before_state=before,
            incident=incident,
            generation=generation,
        )
    except RuntimeError as exc:
        return {"status": "blocked", "reason": str(exc), "outcome": "blocked"}

    if stop_clear() is not True:
        return {"status": "blocked", "reason": "emergency_stop_recheck", "outcome": "blocked"}
    fence2, fence_reason2 = validate_authoritative_fence(
        database=fence_database,
        fence_token=fence_token,
        dispatch=dispatch,
        target=target,
        incident=incident,
        generation=generation,
        operation=operation,
        contract_version=version,
    )
    if fence2 is None:
        return {"status": "blocked", "reason": fence_reason2, "outcome": "blocked"}

    # Pre-mutation: verifier identity must be present (never fail-open).
    if independent_evidence is None:
        return {"status": "blocked", "reason": "missing_verifier", "outcome": "blocked"}
    if not isinstance(independent_evidence, dict):
        return {"status": "blocked", "reason": "invalid_verifier", "outcome": "blocked"}
    for key in ("resource", "operation", "dispatch", "incident", "generation", "source"):
        if key not in independent_evidence:
            return {"status": "blocked", "reason": f"verifier_missing_{key}", "outcome": "blocked"}
    if independent_evidence.get("resource") != target:
        return {"status": "blocked", "reason": "verifier_wrong_resource", "outcome": "blocked"}
    if independent_evidence.get("dispatch") != dispatch:
        return {"status": "blocked", "reason": "verifier_wrong_dispatch", "outcome": "blocked"}
    if independent_evidence.get("incident") != incident:
        return {"status": "blocked", "reason": "verifier_wrong_incident", "outcome": "blocked"}
    if independent_evidence.get("generation") != generation:
        return {"status": "blocked", "reason": "verifier_wrong_generation", "outcome": "blocked"}
    if independent_evidence.get("source") not in EVIDENCE_SOURCES:
        return {"status": "blocked", "reason": "invalid_verification_source", "outcome": "blocked"}

    if isinstance(transport, ConfigPropertyTransport):
        if new_value is None:
            raise ValueError("new_value_required")
        mutation = transport.apply(dispatch, new_value)
    else:
        mutation = transport.apply(dispatch)

    if mutation.outcome == "rejected_before_dispatch":
        return {"status": "blocked", "reason": mutation.detail or "rejected", "outcome": "blocked", "mutation": mutation.outcome}
    if mutation.outcome == "no_op":
        return {"status": "verified", "reason": "no_op", "outcome": "verified", "mutation": mutation.outcome, "before": before}
    if mutation.outcome == "replay_detected":
        return {"status": "blocked", "reason": "replay_detected", "outcome": "blocked", "mutation": mutation.outcome}
    if mutation.outcome in ("uncertain", "invalid_response"):
        ledger.quarantine(ledger_database, dispatch=dispatch, reason=mutation.outcome, detail=mutation.detail)
        _mark(
            ledger_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="uncertain",
            before_state=before,
            incident=incident,
            generation=generation,
            detail=mutation.detail,
        )
        return {"status": "uncertain", "reason": mutation.detail or mutation.outcome, "outcome": "uncertain", "mutation": mutation.outcome}
    if mutation.outcome == "confirmed_not_applied":
        return {"status": "failed", "reason": "not_applied", "outcome": "failed", "mutation": mutation.outcome}
    if mutation.outcome != "confirmed_applied":
        return {"status": "failed", "reason": mutation.outcome, "outcome": "failed", "mutation": mutation.outcome}

    after = transport.before_state()
    if after == before:
        return {"status": "conflict", "reason": "state_unchanged", "outcome": "conflict", "mutation": mutation.outcome}

    if isinstance(transport, ConfigPropertyTransport):
        applied_ok = transport.verify_applied(after, dispatch, before, new_value)
    else:
        applied_ok = transport.verify_applied(after, dispatch, before)
    if not applied_ok or not transport.same_recovery_ownership(after, before, dispatch):
        ledger.quarantine(ledger_database, dispatch=dispatch, reason="post_state", detail="verify_applied")
        return {"status": "failed", "reason": "post_state", "outcome": "failed", "mutation": mutation.outcome}

    # Post-apply independent evidence must include observed_state matching after.
    post_evidence = dict(independent_evidence)
    post_evidence["observed_state"] = {k: after.get(k) for k in after}
    post_evidence["observed"] = post_evidence.get("observed") or time.time()
    # Build expected subset for health keys.
    if isinstance(transport, SystemdStartTransport):
        expected = {"ActiveState": "active", "InvocationID": after.get("InvocationID")}
    elif isinstance(transport, DockerStartTransport):
        expected = {"State": "running", "Id": after.get("Id")}
    else:
        expected = {"property": after.get("property"), "value": after.get("value")}
    ok_post, post_reason = validate_independent_evidence(
        post_evidence,
        resource=target,
        operation=operation,
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        expected_state=expected,
    )
    if not ok_post:
        ledger.quarantine(ledger_database, dispatch=dispatch, reason="independent_verify", detail=post_reason)
        _mark(
            ledger_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="uncertain",
            before_state=before,
            after_state=after,
            evidence=post_evidence,
            incident=incident,
            generation=generation,
            detail=post_reason,
        )
        return {"status": "uncertain", "reason": post_reason, "outcome": "uncertain", "mutation": mutation.outcome}

    journal(dispatch=dispatch, phase="applied", before=before, after=after, fence=fence_token, contract=digest)
    _mark(
        ledger_database,
        dispatch=dispatch,
        target=target,
        operation=operation,
        contract_sha256=digest,
        fence_token=fence_token,
        phase="applied",
        before_state=before,
        after_state=after,
        evidence=post_evidence,
        incident=incident,
        generation=generation,
    )
    _mark(
        ledger_database,
        dispatch=dispatch,
        target=target,
        operation=operation,
        contract_sha256=digest,
        fence_token=fence_token,
        phase="verified",
        before_state=before,
        after_state=after,
        evidence=post_evidence,
        incident=incident,
        generation=generation,
    )

    if mode == "recovery":
        return {
            "status": "verified",
            "outcome": "verified",
            "contract_sha256": digest,
            "production_enrolled": False,
            "observed": time.time(),
            "before": before,
            "after": after,
            "fence": fence_token,
            "mode": mode,
            "mutation": mutation.outcome,
            "markers": ledger.load_markers(ledger_database, dispatch),
        }

    # rollback_exercise — revalidate current state before rollback
    return _perform_rollback(
        transport=transport,
        dispatch=dispatch,
        stop_clear=stop_clear,
        journal=journal,
        fence_token=fence_token,
        ledger_database=ledger_database,
        fence_database=fence_database,
        incident=incident,
        generation=generation,
        digest=digest,
        target=target,
        operation=operation,
        version=version,
        before=before,
        after=after,
        new_value=new_value,
        independent_evidence=independent_evidence,
    )


def _perform_rollback(
    *,
    transport,
    dispatch,
    stop_clear,
    journal,
    fence_token,
    ledger_database,
    fence_database,
    incident,
    generation,
    digest,
    target,
    operation,
    version,
    before,
    after,
    new_value,
    independent_evidence,
) -> dict:
    if stop_clear() is not True:
        return {"status": "blocked", "reason": "emergency_stop", "outcome": "blocked"}
    fence, reason = validate_authoritative_fence(
        database=fence_database,
        fence_token=fence_token,
        dispatch=dispatch,
        target=target,
        incident=incident,
        generation=generation,
        operation=operation,
        contract_version=version,
    )
    if fence is None:
        return {"status": "blocked", "reason": reason, "outcome": "blocked"}

    current = transport.before_state()
    # Pre-rollback revalidation against previously verified applied state.
    if current != after:
        _mark(
            ledger_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="reconciliation_required",
            before_state=before,
            after_state=current,
            incident=incident,
            generation=generation,
            detail="concurrent_modification",
        )
        ledger.quarantine(ledger_database, dispatch=dispatch, reason="concurrent_modification")
        return {
            "status": "reconciliation_required",
            "outcome": "reconciliation_required",
            "reason": "concurrent_modification",
            "contract_sha256": digest,
        }
    if isinstance(transport, SystemdStartTransport):
        if current.get("InvocationID") != after.get("InvocationID"):
            return {"status": "reconciliation_required", "outcome": "reconciliation_required", "reason": "invocation_changed"}
    if isinstance(transport, DockerStartTransport):
        if current.get("Id") != after.get("Id"):
            return {"status": "reconciliation_required", "outcome": "reconciliation_required", "reason": "container_replaced"}
    if isinstance(transport, ConfigPropertyTransport):
        if current.get("value") != after.get("value"):
            return {"status": "reconciliation_required", "outcome": "reconciliation_required", "reason": "config_changed"}
        if "config_version" in after and current.get("config_version") != after.get("config_version"):
            return {"status": "reconciliation_required", "outcome": "reconciliation_required", "reason": "config_version_changed"}

    try:
        _mark(
            ledger_database,
            dispatch=dispatch,
            target=target,
            operation="rollback",
            contract_sha256=digest,
            fence_token=fence_token,
            phase="rollback_executing",
            before_state=current,
            incident=incident,
            generation=generation,
        )
    except RuntimeError as exc:
        return {"status": "blocked", "reason": str(exc), "outcome": "blocked"}

    if stop_clear() is not True:
        return {"status": "blocked", "reason": "emergency_stop_recheck", "outcome": "blocked"}

    if isinstance(transport, ConfigPropertyTransport):
        rb = transport.rollback(dispatch, new_value)
    else:
        rb = transport.rollback(dispatch)

    if rb.outcome in ("uncertain", "invalid_response"):
        ledger.quarantine(ledger_database, dispatch=dispatch, reason="rollback_uncertain", detail=rb.detail)
        return {"status": "uncertain", "reason": rb.detail or rb.outcome, "outcome": "uncertain", "mutation": rb.outcome}
    if rb.outcome != "confirmed_applied":
        return {"status": "failed", "reason": rb.outcome, "outcome": "failed", "mutation": rb.outcome}

    restored = transport.before_state()
    if not transport.verify_restored(restored, before):
        ledger.quarantine(ledger_database, dispatch=dispatch, reason="rollback_verify")
        return {"status": "failed", "reason": "rollback_verify", "outcome": "failed"}

    restore_evidence = dict(independent_evidence)
    restore_evidence["observed_state"] = dict(restored)
    restore_evidence["observed"] = time.time()
    restore_evidence["operation"] = "rollback"
    ok_rest, rest_reason = validate_independent_evidence(
        restore_evidence,
        resource=target,
        operation="rollback",
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        expected_state={k: before.get(k) for k in before if k in restored},
    )
    if not ok_rest:
        return {"status": "uncertain", "reason": rest_reason, "outcome": "uncertain"}

    journal(dispatch=dispatch, phase="rolled_back", before=after, after=restored, fence=fence_token, contract=digest)
    _mark(
        ledger_database,
        dispatch=dispatch,
        target=target,
        operation="rollback",
        contract_sha256=digest,
        fence_token=fence_token,
        phase="rolled_back",
        before_state=after,
        after_state=restored,
        evidence=restore_evidence,
        incident=incident,
        generation=generation,
    )
    _mark(
        ledger_database,
        dispatch=dispatch,
        target=target,
        operation="rollback",
        contract_sha256=digest,
        fence_token=fence_token,
        phase="rollback_verified",
        before_state=after,
        after_state=restored,
        evidence=restore_evidence,
        incident=incident,
        generation=generation,
    )
    return {
        "status": "rolled_back",
        "outcome": "rolled_back",
        "contract_sha256": digest,
        "production_enrolled": False,
        "observed": time.time(),
        "before": before,
        "restored": restored,
        "fence": fence_token,
        "mode": "rollback_exercise",
        "markers": ledger.load_markers(ledger_database, dispatch),
    }


def execute_software_multi_step(
    *,
    plan_name: str,
    steps: list[Callable[[], dict]],
    stop_clear: Callable[[], bool],
    ledger_database: str | Path,
    plan_id: str,
    incident: str,
    generation: int,
) -> dict:
    """Durable multi-step recovery: marker before mutation; healthy success semantics."""
    plan = SOFTWARE_MULTI_STEP_SPECS.get(plan_name)
    if plan is None:
        return {"status": "not_enrolled", "outcome": "blocked", "production_enrolled": False}
    if stop_clear() is not True:
        return {"status": "blocked", "reason": "emergency_stop", "outcome": "blocked"}
    if not DISPATCH.fullmatch(plan_id):
        raise ValueError("invalid_plan_id")
    if not isinstance(steps, list) or len(steps) != len(plan["steps"]):
        raise ValueError("multi_step_arity")
    results = []
    for index, step_fn in enumerate(steps):
        if stop_clear() is not True:
            return {"status": "blocked", "reason": "emergency_stop", "outcome": "blocked", "completed": results}
        step = plan["steps"][index]
        step_dispatch = hashlib.sha256(f"{plan_id}:{step['step_id']}".encode()).hexdigest()
        # Durable executing marker BEFORE mutation-capable work.
        try:
            _mark(
                ledger_database,
                dispatch=step_dispatch,
                target=f"plan:{plan_name}",
                operation=step["operation"],
                contract_sha256=contract_sha256({"plan": plan_name, "version": plan["version"], "step": step["step_id"]}),
                fence_token=index + 1,
                phase="executing",
                before_state={"step_id": step["step_id"], "index": index},
                incident=incident,
                generation=generation,
                detail=plan_id,
            )
        except RuntimeError as exc:
            return {"status": "blocked", "reason": str(exc), "outcome": "blocked", "completed": results}

        row = step_fn()
        if not isinstance(row, dict) or row.get("outcome") not in TYPED_OUTCOMES:
            return {"status": "uncertain", "reason": "step_outcome", "outcome": "uncertain", "completed": results}
        results.append({"step_id": step["step_id"], **row})
        _mark(
            ledger_database,
            dispatch=step_dispatch,
            target=f"plan:{plan_name}",
            operation=step["operation"],
            contract_sha256=contract_sha256({"plan": plan_name, "version": plan["version"], "step": step["step_id"]}),
            fence_token=index + 1,
            phase="verified" if row["outcome"] == "verified" else row["outcome"] if row["outcome"] in ledger.PHASES else "failed",
            before_state={"step_id": step["step_id"], "index": index},
            after_state=row,
            incident=incident,
            generation=generation,
            detail=plan_id,
        )
        # Production recovery: mutation steps must end verified (healthy), not rolled_back.
        reversible = step.get("reversible") is True
        if reversible:
            ok = row["outcome"] == "verified"
        else:
            ok = row["outcome"] == "verified"
        if not ok:
            return {
                "status": row.get("status") or "failed",
                "reason": "step_failed",
                "outcome": row["outcome"] if row["outcome"] in TYPED_OUTCOMES else "failed",
                "completed": results,
                "production_enrolled": False,
            }
    return {
        "status": "verified",
        "outcome": "verified",
        "production_enrolled": False,
        "plan": plan_name,
        "plan_version": plan["version"],
        "completed": results,
        "healthy": True,
    }


def enrollment_status() -> dict:
    from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
    from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS

    return {
        "software_contracts": {
            f"{t}:{v}": {
                "resource_type": spec.resource_type,
                "operation": spec.operation,
                "rollback_operation": spec.rollback_operation,
                "verification": spec.verification,
                "production_enrolled": False,
            }
            for (t, v), spec in SOFTWARE_ROLLBACK_SPECS.items()
        },
        "software_multi_step_plans": {
            name: {**plan, "production_enrolled": False} for name, plan in SOFTWARE_MULTI_STEP_SPECS.items()
        },
        "production_rollback_registry_empty": PRODUCTION_ROLLBACK_ADAPTERS == {},
        "production_multi_step_registry_empty": PRODUCTION_MULTI_STEP_PLANS == {},
        "automatic_recovery_authorized": False,
    }
