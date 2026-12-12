"""Planning, evidence, and transport contracts for software recovery.

Split from software_rollback_contracts for Clean Architecture layering.
Flattened V2.37 artifacts load this module before software_rollback_contracts
so symbols remain available after relative imports are stripped.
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



NO_OP_CLASSIFICATIONS = frozenset({
    "already_healthy",
    "spontaneously_recovered",
    "confirmed_no_op",
    "uncertain_execution",
})


def contract_sha256(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


def canonical_contract_payload(
    *,
    contract_id: str,
    contract_version: str,
    resource_type: str,
    operations: list | tuple,
    steps: list | tuple | None = None,
    dependencies: list | tuple | None = None,
    verification_requirements: dict | None = None,
    rollback_policy: dict | str | None = None,
    authority_requirements: dict | str | None = None,
    recovery_restrictions: dict | None = None,
) -> dict:
    """Single canonical serialization for listing, acceptance, enrollment, execution."""
    payload = {
        "contract_id": contract_id,
        "contract_version": contract_version,
        "resource_type": resource_type,
        "operations": list(operations),
        "steps": list(steps or ()),
        "dependencies": list(dependencies or ()),
        "verification_requirements": verification_requirements or {},
        "rollback_policy": rollback_policy if rollback_policy is not None else {},
        "authority_requirements": authority_requirements if authority_requirements is not None else {},
        "recovery_restrictions": recovery_restrictions or {},
    }
    return payload


def multi_step_canonical_payload(plan_name: str, plan: dict) -> dict:
    return canonical_contract_payload(
        contract_id=plan_name,
        contract_version=str(plan.get("version") or "v1"),
        resource_type="multi_step_plan",
        operations=["execute_plan"],
        steps=list(plan.get("steps") or ()),
        dependencies=[],
        verification_requirements={"verification": "step_evidence"},
        rollback_policy=plan.get("strategy"),
        authority_requirements=plan.get("authority"),
        recovery_restrictions={"production_enrolled": bool(plan.get("production_enrolled"))},
    )


def software_spec_canonical_payload(target: str, version: str, spec: "SoftwareContractSpec") -> dict:
    return canonical_contract_payload(
        contract_id=target,
        contract_version=version,
        resource_type=spec.resource_type,
        operations=[spec.operation, spec.rollback_operation],
        steps=[],
        dependencies=[],
        verification_requirements={"verification": spec.verification},
        rollback_policy={"rollback_operation": spec.rollback_operation},
        authority_requirements={},
        recovery_restrictions={"production_enrolled": bool(spec.production_enrolled)},
    )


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
    ("http-external-app-start", "v1"): SoftwareContractSpec(
        target="http-external-app-start",
        version="v1",
        resource_type="http_application",
        operation="start",
        rollback_operation="stop_if_started_by_recovery",
        verification="independent_http_health",
    ),
    # Phase XXXII: Technitium start-only recovery via enrolled hosting mechanism.
    # production_enrolled remains False; PRODUCTION_* registries stay empty.
    ("technitium-enrolled-start", "v1"): SoftwareContractSpec(
        target="technitium-enrolled-start",
        version="v1",
        resource_type="dns_service",
        operation="start",
        # BUG-XXXIV-006: Technitium must not use generic stop rollback.
        rollback_operation="none",
        verification="independent_dns_udp_tcp",
        production_enrolled=False,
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


def run_independent_observation(
    independent_verifier: Callable,
    *,
    phase: str,
    resource: str,
    operation: str,
    dispatch: str,
    incident: str,
    generation: int,
    expected_state: dict,
    now: float | None = None,
    not_before: float | None = None,
) -> tuple[dict | None, str]:
    """Execute a fresh independent observation. Never synthesize from transport."""
    if not callable(independent_verifier):
        return None, "missing_verifier"
    try:
        evidence = independent_verifier(phase)
    except Exception as exc:
        return None, f"verifier_exception:{type(exc).__name__}"
    if not isinstance(evidence, dict):
        return None, "invalid_verifier_result"
    # Identity fields are authoritative from the execution context — verifier may omit
    # them but must not contradict. Observed timestamp and state must come from verifier.
    merged = dict(evidence)
    for key, value in (
        ("resource", resource),
        ("operation", operation),
        ("dispatch", dispatch),
        ("incident", incident),
        ("generation", generation),
    ):
        if key in evidence and evidence.get(key) not in (None, value):
            return None, f"verifier_identity_mismatch:{key}"
        merged[key] = value
    if "observed" not in evidence:
        return None, "missing_observation_timestamp"
    if "observed_state" not in evidence or not isinstance(evidence.get("observed_state"), dict):
        return None, "missing_observed_state"
    if evidence.get("source") not in EVIDENCE_SOURCES:
        return None, "invalid_verification_source"
    ok, reason = validate_independent_evidence(
        merged,
        resource=resource,
        operation=operation,
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        expected_state=expected_state,
        now=now,
        not_before=not_before,
    )
    if not ok:
        return None, reason
    return merged, "ok"


def expected_healthy_state(transport, after: dict | None = None) -> dict:
    state = after if isinstance(after, dict) else {}
    if isinstance(transport, SystemdStartTransport):
        return {"ActiveState": "active"}
    if isinstance(transport, DockerStartTransport):
        expected = {"State": "running"}
        if isinstance(state.get("Id"), str):
            expected["Id"] = state["Id"]
        return expected
    if isinstance(transport, ConfigPropertyTransport):
        return {"property": state.get("property"), "value": state.get("value")}
    # HTTP external app / similar: contract-bound health, never copy full transport after-state.
    payload = transport.contract_payload() if hasattr(transport, "contract_payload") else None
    if isinstance(payload, dict) and payload.get("target") == "http-external-app-start":
        return {"ActiveState": "active", "healthy": True}
    return dict(state)


def classify_no_op(*, before: dict, observed: dict, transport) -> str:
    """Distinguish already-healthy / spontaneous / confirmed no-op / uncertain."""
    healthy = expected_healthy_state(transport, observed)
    matches = all(observed.get(k) == v for k, v in healthy.items())
    if not matches:
        return "uncertain_execution"
    before_healthy = all(before.get(k) == v for k, v in healthy.items())
    if before_healthy:
        return "already_healthy"
    # Before was unhealthy but independent observe is healthy without our mutation.
    return "spontaneously_recovered"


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


