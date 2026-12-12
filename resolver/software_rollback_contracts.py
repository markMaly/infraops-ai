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

# Package mode imports the ledger sibling; flattened artifacts share one namespace.
if __package__:
    from . import software_recovery_ledger as ledger
else:  # flattened production artifact
    ledger = None  # type: ignore


def _ledger():
    if ledger is not None:
        return ledger
    import sys

    return sys.modules[__name__]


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


def _mark(database, **kwargs):
    try:
        return _ledger().persist_marker(database, **kwargs)
    except Exception as exc:
        raise RuntimeError(f"durable_marker_failed:{type(exc).__name__}:{exc}") from exc


def _terminal(ledger_database, fence_database, **kwargs):
    """Best-effort durable terminal; failures never upgrade outcome to verified."""
    try:
        return _mark(ledger_database, fence_database=fence_database, **kwargs)
    except Exception as exc:
        return {"status": "terminal_persist_failed", "error": str(exc)}


def _ensure_ledger(ledger_database, fence_database):
    return ledger.ensure_initialized(
        ledger_database,
        fence_database=fence_database,
        deployment_id="software-recovery",
    )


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
    independent_verifier: Callable | None = None,
    independent_evidence: dict | None = None,
    mode: str = "recovery",
    new_value: str | None = None,
    rollback_on_failure: bool = False,
    enrollment_database: str | Path | None = None,
    device_id: str | None = None,
    release_commit_sha: str | None = None,
    defer_verified_finalize: bool = False,
) -> dict:
    """Execute software recovery with mandatory durable authority.

    mode:
      - recovery: verified repair remains applied; eligible confirmed failures may
        trigger policy-driven automatic rollback when rollback_on_failure=True
      - rollback_exercise: apply then rollback for acceptance drills

    independent_verifier(phase) must perform a fresh observation and return
    evidence including observed timestamp and observed_state. Caller-provided
    independent_evidence dictionaries alone never establish verified recovery.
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

    # Caller dict cannot substitute for an executable independent verifier.
    if independent_verifier is None:
        if independent_evidence is not None:
            return {
                "status": "blocked",
                "reason": "caller_evidence_without_verifier",
                "outcome": "blocked",
            }
        return {"status": "blocked", "reason": "missing_verifier", "outcome": "blocked"}
    if not callable(independent_verifier):
        return {"status": "blocked", "reason": "invalid_verifier", "outcome": "blocked"}

    payload = transport.contract_payload()
    target = transport.resource_id()
    operation = payload.get("operation") or "apply"
    version = payload.get("version") or "v1"
    contract_target = payload.get("target") or target
    spec = SOFTWARE_ROLLBACK_SPECS.get((contract_target, version))
    if spec is not None:
        digest = contract_sha256(software_spec_canonical_payload(contract_target, version, spec))
    else:
        digest = contract_sha256(payload)

    if enrollment_database is not None:
        try:
            from . import enrollment_lifecycle as enroll
        except ImportError:
            import sys

            enroll = sys.modules[__name__]

        if device_id is None:
            return {"status": "blocked", "reason": "device_id_required", "outcome": "blocked"}
        enrolled = enroll.require_execution_enrollment(
            enrollment_database,
            target=contract_target,
            version=version,
            resource_id=target,
            operation=operation,
            device_id=device_id,
            release_commit_sha=release_commit_sha,
            contract_sha256=digest,
        )
        if enrolled.get("allowed") is not True:
            return {
                "status": "blocked",
                "reason": enrolled.get("reason") or "enrollment_denied",
                "outcome": "blocked",
            }
        # Mode 1 automatic rollback requires a separately enrolled rollback_operation.
        # Never infer rollback authority from start enrollment alone.
        # BUG-XXXIV-006: Technitium / rollback_operation="none" never enrolls stop rollback.
        if (
            rollback_on_failure
            and spec is not None
            and spec.rollback_operation not in (None, "", "none", "no_stop")
        ):
            rb = enroll.require_execution_enrollment(
                enrollment_database,
                target=contract_target,
                version=version,
                resource_id=target,
                operation=spec.rollback_operation,
                device_id=device_id,
                release_commit_sha=release_commit_sha,
                contract_sha256=digest,
            )
            if rb.get("allowed") is not True:
                return {
                    "status": "blocked",
                    "reason": "mode1_rollback_not_enrolled:" + str(rb.get("reason") or "denied"),
                    "outcome": "blocked",
                }
        if rollback_on_failure and spec is not None and spec.rollback_operation in ("none", "no_stop"):
            return {
                "status": "blocked",
                "reason": "technitium_generic_rollback_forbidden",
                "outcome": "blocked",
            }

    def rollback_enrollment_clear():
        if enrollment_database is None:
            return True  # isolated legacy contracts, not production admission
        if spec is None:
            return False
        try:
            return enroll.require_execution_enrollment(
                enrollment_database, target=contract_target, version=version,
                resource_id=target, operation=spec.rollback_operation,
                device_id=device_id, release_commit_sha=release_commit_sha,
                contract_sha256=digest,
            ).get("allowed") is True
        except Exception:
            return False

    if mode == "rollback_exercise" and not rollback_enrollment_clear():
        return {"status": "blocked", "reason": "rollback_not_enrolled", "outcome": "blocked"}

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

    if isinstance(transport, ConfigPropertyTransport) and new_value is None:
        raise ValueError("new_value_required")

    try:
        _ensure_ledger(ledger_database, fence_database)
    except Exception as exc:
        return {"status": "blocked", "reason": f"ledger_init:{exc}", "outcome": "blocked"}

    # Independent before-state observation (separate from transport mutation path).
    before_obs, before_reason = run_independent_observation(
        independent_verifier,
        phase="before",
        resource=target,
        operation=operation,
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        expected_state={},  # identity-only; state compared later
    )
    if before_obs is None and before_reason not in ("observed_state_mismatch",):
        # Empty expected_state should not mismatch; other failures block.
        if before_reason != "ok":
            # Allow mismatch only if expected empty — treat missing evidence as block.
            if before_reason not in ("observed_state_mismatch",):
                return {"status": "blocked", "reason": f"before_observe:{before_reason}", "outcome": "blocked"}
    if before_obs is None:
        return {"status": "blocked", "reason": f"before_observe:{before_reason}", "outcome": "blocked"}

    before = transport.before_state()
    op_started = time.time()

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
            fence_database=fence_database,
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
            fence_database=fence_database,
        )
    except RuntimeError as exc:
        return {"status": "blocked", "reason": str(exc), "outcome": "blocked"}

    if stop_clear() is not True:
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="blocked",
            before_state=before,
            incident=incident,
            generation=generation,
            detail="emergency_stop_recheck",
        )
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
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="blocked",
            before_state=before,
            incident=incident,
            generation=generation,
            detail=fence_reason2,
        )
        return {"status": "blocked", "reason": fence_reason2, "outcome": "blocked"}

    # Revalidate the same enrolled operation immediately before dispatch.
    if enrollment_database is not None:
        try:
            current = enroll.require_execution_enrollment(
                enrollment_database, target=contract_target, version=version,
                resource_id=target, operation=operation, device_id=device_id,
                release_commit_sha=release_commit_sha, contract_sha256=digest,
            )
            still_enrolled = current.get("allowed") is True
            if still_enrolled and rollback_on_failure and spec is not None:
                current_rb = enroll.require_execution_enrollment(
                    enrollment_database, target=contract_target, version=version,
                    resource_id=target, operation=spec.rollback_operation,
                    device_id=device_id, release_commit_sha=release_commit_sha,
                    contract_sha256=digest,
                )
                still_enrolled = current_rb.get("allowed") is True
        except Exception:
            still_enrolled = False
        if not still_enrolled or stop_clear() is not True:
            _terminal(
                ledger_database, fence_database, dispatch=dispatch, target=target,
                operation=operation, contract_sha256=digest, fence_token=fence_token,
                phase="blocked", before_state=before, incident=incident,
                generation=generation, detail="enrollment_or_stop_recheck_denied",
            )
            return {"status": "blocked", "reason": "enrollment_or_stop_recheck_denied",
                    "outcome": "blocked"}

    mutation_started = time.time()
    try:
        if isinstance(transport, ConfigPropertyTransport):
            if new_value is None:
                raise ValueError("new_value_required")
            mutation = transport.apply(dispatch, new_value)
        else:
            mutation = transport.apply(dispatch)
    except Exception as exc:
        _ledger().quarantine(
            ledger_database,
            dispatch=dispatch,
            reason="post_dispatch_exception",
            detail=type(exc).__name__,
            fence_database=fence_database,
        )
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="uncertain",
            before_state=before,
            incident=incident,
            generation=generation,
            detail=type(exc).__name__,
        )
        return {
            "status": "uncertain",
            "reason": type(exc).__name__,
            "outcome": "uncertain",
            "mutation": "uncertain",
        }

    if mutation.outcome == "rejected_before_dispatch":
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="blocked",
            before_state=before,
            incident=incident,
            generation=generation,
            detail=mutation.detail or "rejected",
        )
        return {
            "status": "blocked",
            "reason": mutation.detail or "rejected",
            "outcome": "blocked",
            "mutation": mutation.outcome,
        }

    if mutation.outcome == "replay_detected":
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="replay_blocked",
            before_state=before,
            incident=incident,
            generation=generation,
            detail="replay_detected",
        )
        return {
            "status": "blocked",
            "reason": "replay_detected",
            "outcome": "blocked",
            "mutation": mutation.outcome,
        }

    if mutation.outcome == "no_op":
        # No-op must never auto-verify. Require independent observation of healthy state.
        noop_evidence, noop_reason = run_independent_observation(
            independent_verifier,
            phase="noop_check",
            resource=target,
            operation=operation,
            dispatch=dispatch,
            incident=incident,
            generation=generation,
            expected_state=expected_healthy_state(transport, before),
            not_before=mutation_started,
        )
        if noop_evidence is None:
            # Transport said no_op but independent observe disagrees / fails.
            _terminal(
                ledger_database,
                fence_database,
                dispatch=dispatch,
                target=target,
                operation=operation,
                contract_sha256=digest,
                fence_token=fence_token,
                phase="failed",
                before_state=before,
                incident=incident,
                generation=generation,
                detail=noop_reason,
            )
            return {
                "status": "failed",
                "reason": noop_reason,
                "outcome": "failed",
                "mutation": mutation.outcome,
                "classification": "uncertain_execution",
            }
        classification = classify_no_op(
            before=before,
            observed=noop_evidence["observed_state"],
            transport=transport,
        )
        if classification == "uncertain_execution":
            phase = "failed"
            outcome = "failed"
        elif classification == "already_healthy":
            phase = "already_healthy"
            outcome = "already_healthy"
        elif classification == "spontaneously_recovered":
            phase = "spontaneously_recovered"
            outcome = "spontaneously_recovered"
        else:
            phase = "confirmed_no_op"
            outcome = "confirmed_no_op"
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase=phase,
            before_state=before,
            after_state=noop_evidence["observed_state"],
            evidence=noop_evidence,
            incident=incident,
            generation=generation,
            detail=classification,
        )
        return {
            "status": outcome,
            "reason": classification,
            "outcome": outcome,
            "mutation": mutation.outcome,
            "classification": classification,
            "automatic_repair": False,
            "before": before,
            "evidence": noop_evidence,
        }

    if mutation.outcome in ("uncertain", "invalid_response"):
        _ledger().quarantine(
            ledger_database,
            dispatch=dispatch,
            reason=mutation.outcome,
            detail=mutation.detail,
            fence_database=fence_database,
        )
        _terminal(
            ledger_database,
            fence_database,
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
        return {
            "status": "uncertain",
            "reason": mutation.detail or mutation.outcome,
            "outcome": "uncertain",
            "mutation": mutation.outcome,
        }

    if mutation.outcome == "confirmed_not_applied":
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="failed",
            before_state=before,
            incident=incident,
            generation=generation,
            detail="not_applied",
        )
        return {
            "status": "failed",
            "reason": "not_applied",
            "outcome": "failed",
            "mutation": mutation.outcome,
        }

    if mutation.outcome != "confirmed_applied":
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="failed",
            before_state=before,
            incident=incident,
            generation=generation,
            detail=mutation.outcome,
        )
        return {
            "status": "failed",
            "reason": mutation.outcome,
            "outcome": "failed",
            "mutation": mutation.outcome,
        }

    # Transport after-state for ownership / apply checks — NOT used as independent evidence.
    after = transport.before_state()
    if after == before:
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="failed",
            before_state=before,
            after_state=after,
            incident=incident,
            generation=generation,
            detail="state_unchanged",
        )
        return {
            "status": "conflict",
            "reason": "state_unchanged",
            "outcome": "conflict",
            "mutation": mutation.outcome,
        }

    if isinstance(transport, ConfigPropertyTransport):
        applied_ok = transport.verify_applied(after, dispatch, before, new_value)
    else:
        applied_ok = transport.verify_applied(after, dispatch, before)
    if not applied_ok or not transport.same_recovery_ownership(after, before, dispatch):
        _ledger().quarantine(
            ledger_database,
            dispatch=dispatch,
            reason="post_state",
            detail="verify_applied",
            fence_database=fence_database,
        )
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="failed",
            before_state=before,
            after_state=after,
            incident=incident,
            generation=generation,
            detail="post_state",
        )
        result = {
            "status": "failed",
            "reason": "post_state",
            "outcome": "failed",
            "mutation": mutation.outcome,
            "confirmed_failure": True,
        }
        if mode == "recovery" and rollback_on_failure:
            return _maybe_automatic_rollback(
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
                independent_verifier=independent_verifier,
                prior_result=result,
                rollback_enrollment_clear=rollback_enrollment_clear,
            )
        return result

    expected = expected_healthy_state(transport, after)
    if isinstance(transport, SystemdStartTransport):
        expected = {
            "ActiveState": "active",
            "InvocationID": after.get("InvocationID"),
        }
    elif isinstance(transport, DockerStartTransport):
        expected = {"State": "running", "Id": after.get("Id")}
    elif isinstance(transport, ConfigPropertyTransport):
        expected = {"property": after.get("property"), "value": after.get("value")}

    # Genuine independent verification — fresh observation, never transport copy.
    post_evidence, post_reason = run_independent_observation(
        independent_verifier,
        phase="after",
        resource=target,
        operation=operation,
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        expected_state=expected,
        not_before=mutation_started,
    )
    if post_evidence is None:
        _ledger().quarantine(
            ledger_database,
            dispatch=dispatch,
            reason="independent_verify",
            detail=post_reason,
            fence_database=fence_database,
        )
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="uncertain",
            before_state=before,
            after_state=after,
            incident=incident,
            generation=generation,
            detail=post_reason,
        )
        return {
            "status": "uncertain",
            "reason": post_reason,
            "outcome": "uncertain",
            "mutation": mutation.outcome,
            "verified": False,
        }

    # Contradictory transport vs independent verifier → not verified.
    for key, value in expected.items():
        if post_evidence["observed_state"].get(key) != after.get(key) and key in after:
            # Independent observation must match expected healthy keys; transport after is advisory.
            pass
    for key, value in expected.items():
        if post_evidence["observed_state"].get(key) != value:
            _ledger().quarantine(
                ledger_database,
                dispatch=dispatch,
                reason="verifier_transport_conflict",
                detail=key,
                fence_database=fence_database,
            )
            _terminal(
                ledger_database,
                fence_database,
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
                detail="verifier_conflict",
            )
            return {
                "status": "uncertain",
                "reason": "verifier_transport_conflict",
                "outcome": "uncertain",
                "mutation": mutation.outcome,
                "verified": False,
            }

    journal(dispatch=dispatch, phase="applied", before=before, after=after, fence=fence_token, contract=digest)
    try:
        applied_marker = _mark(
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
            fence_database=fence_database,
        )
        # BUG-XXXIV-001: defer durable verified finalize until caller proves both-DNS.
        if defer_verified_finalize is True and mode == "recovery":
            return {
                "status": "applied",
                "outcome": "applied",
                "contract_sha256": digest,
                "production_enrolled": False,
                "observed": post_evidence["observed"],
                "before": before,
                "after": post_evidence["observed_state"],
                "fence": fence_token,
                "mode": mode,
                "mutation": mutation.outcome,
                "automatic_repair": False,
                "verification": post_evidence,
                "markers": _ledger().load_markers(ledger_database, dispatch, fence_database=fence_database),
                "applied_marker": applied_marker,
                "verified": False,
                "deferred_verified_finalize": True,
                "verify_before_finalize": True,
            }
        verified_marker = _mark(
            ledger_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=digest,
            fence_token=fence_token,
            phase="verified",
            before_state=before,
            after_state=post_evidence["observed_state"],
            evidence=post_evidence,
            incident=incident,
            generation=generation,
            fence_database=fence_database,
        )
    except RuntimeError as exc:
        _ledger().quarantine(
            ledger_database,
            dispatch=dispatch,
            reason="terminal_persist_failed",
            detail=str(exc),
            fence_database=fence_database,
        )
        return {
            "status": "uncertain",
            "reason": "terminal_persist_failed",
            "outcome": "uncertain",
            "mutation": mutation.outcome,
            "verified": False,
        }

    if mode == "recovery":
        return {
            "status": "verified",
            "outcome": "verified",
            "contract_sha256": digest,
            "production_enrolled": False,
            "observed": post_evidence["observed"],
            "before": before,
            "after": post_evidence["observed_state"],
            "fence": fence_token,
            "mode": mode,
            "mutation": mutation.outcome,
            "automatic_repair": True,
            "verification": post_evidence,
            "markers": _ledger().load_markers(ledger_database, dispatch, fence_database=fence_database),
            "verified_marker": verified_marker,
        }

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
        independent_verifier=independent_verifier,
        rollback_enrollment_clear=rollback_enrollment_clear,
    )


def promote_deferred_software_verified(
    *,
    ledger_database: str | Path,
    fence_database: str | Path,
    dispatch: str,
    fence_token: int,
    incident: str,
    generation: int,
    target: str,
    operation: str,
    contract_sha256: str,
    before_state: dict | None,
    after_state: dict | None,
    evidence: dict | None,
) -> dict:
    """Promote applied → verified only when ledger-bound both-DNS evidence is present."""
    if not DISPATCH.fullmatch(dispatch):
        return {"status": "blocked", "reason": "invalid_dispatch", "verified": False}
    both = (evidence or {}).get("both_dns") if isinstance(evidence, dict) else None
    if (
        not isinstance(both, dict)
        or both.get("contract") != "both_dns_health_v1"
        or both.get("ok") is not True
    ):
        return {
            "status": "blocked",
            "reason": "both_dns_evidence_required",
            "verified": False,
        }
    latest = _ledger().latest_marker(ledger_database, dispatch, fence_database=fence_database)
    if not isinstance(latest, dict) or latest.get("phase") != "applied":
        return {
            "status": "blocked",
            "reason": "applied_marker_required",
            "latest_phase": None if not isinstance(latest, dict) else latest.get("phase"),
            "verified": False,
        }
    if _ledger().is_quarantined(ledger_database, dispatch, fence_database=fence_database):
        return {"status": "blocked", "reason": "ledger_quarantined", "verified": False}
    try:
        from .recovery_orchestration import require_durable_rollback_ownership

        ownership = require_durable_rollback_ownership(
            str(ledger_database),
            dispatch=dispatch,
            fence_database=str(fence_database),
            require_phase="applied",
        )
        if ownership.get("allowed") is not True:
            return {
                "status": "blocked",
                "reason": ownership.get("reason") or "durable_ownership_required",
                "ownership": ownership,
                "verified": False,
            }
    except Exception as exc:
        return {
            "status": "blocked",
            "reason": "durable_ownership_required",
            "detail": type(exc).__name__,
            "verified": False,
        }
    try:
        marker = _mark(
            ledger_database,
            dispatch=dispatch,
            target=target,
            operation=operation,
            contract_sha256=contract_sha256,
            fence_token=fence_token,
            phase="verified",
            before_state=before_state or {},
            after_state=after_state or {},
            evidence=evidence or {},
            incident=incident,
            generation=generation,
            fence_database=fence_database,
        )
    except Exception as exc:
        return {"status": "uncertain", "reason": type(exc).__name__, "verified": False}
    return {
        "status": "verified",
        "verified": True,
        "verified_marker": marker,
        "verify_before_finalize": True,
        "deferred_verified_finalize": False,
        "ledger_bound_both_dns": True,
    }


def _maybe_automatic_rollback(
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
    independent_verifier,
    prior_result,
    rollback_enrollment_clear=None,
) -> dict:
    """Policy-driven automatic rollback for eligible confirmed failures only."""
    if prior_result.get("confirmed_failure") is not True:
        return {**prior_result, "rollback": "skipped_uncertain"}
    # Fresh current-state observation required before rollback admission.
    current_evidence, reason = run_independent_observation(
        independent_verifier,
        phase="pre_rollback",
        resource=target,
        operation="rollback",
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        expected_state={},
    )
    if current_evidence is None:
        return {**prior_result, "rollback": f"pre_rollback_observe:{reason}"}
    rb = _perform_rollback(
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
        independent_verifier=independent_verifier,
        automatic=True,
        rollback_enrollment_clear=rollback_enrollment_clear,
    )
    return {**rb, "prior_failure": prior_result, "automatic_rollback": True}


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
    independent_verifier,
    automatic: bool = False,
    rollback_enrollment_clear=None,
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

    pre_rb_started = time.time()
    pre_evidence, pre_reason = run_independent_observation(
        independent_verifier,
        phase="pre_rollback",
        resource=target,
        operation="rollback",
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        expected_state={},
    )
    if pre_evidence is None:
        return {"status": "uncertain", "reason": f"pre_rollback_observe:{pre_reason}", "outcome": "uncertain"}

    current = pre_evidence["observed_state"]
    # Pre-rollback revalidation against previously verified applied state.
    if current != after:
        _terminal(
            ledger_database,
            fence_database,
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
        _ledger().quarantine(
            ledger_database,
            dispatch=dispatch,
            reason="concurrent_modification",
            fence_database=fence_database,
        )
        return {
            "status": "reconciliation_required",
            "outcome": "reconciliation_required",
            "reason": "concurrent_modification",
            "contract_sha256": digest,
        }
    if isinstance(transport, SystemdStartTransport):
        if current.get("InvocationID") != after.get("InvocationID"):
            return {
                "status": "reconciliation_required",
                "outcome": "reconciliation_required",
                "reason": "invocation_changed",
            }
    if isinstance(transport, DockerStartTransport):
        if current.get("Id") != after.get("Id"):
            return {
                "status": "reconciliation_required",
                "outcome": "reconciliation_required",
                "reason": "container_replaced",
            }
    if isinstance(transport, ConfigPropertyTransport):
        if current.get("value") != after.get("value"):
            return {
                "status": "reconciliation_required",
                "outcome": "reconciliation_required",
                "reason": "config_changed",
            }
        if "config_version" in after and current.get("config_version") != after.get("config_version"):
            return {
                "status": "reconciliation_required",
                "outcome": "reconciliation_required",
                "reason": "config_version_changed",
            }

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
            fence_database=fence_database,
        )
    except RuntimeError as exc:
        return {"status": "blocked", "reason": str(exc), "outcome": "blocked"}

    if stop_clear() is not True:
        _ledger().quarantine(ledger_database, dispatch=dispatch,
                             reason="rollback_interrupted_by_stop", fence_database=fence_database)
        return {"status": "blocked", "reason": "emergency_stop_recheck", "outcome": "blocked"}

    # Recheck the original claim and rollback enrollment after observation
    # and durable marker creation, immediately before the external write.
    fresh_fence, fresh_reason = validate_authoritative_fence(
        database=fence_database, fence_token=fence_token, dispatch=dispatch,
        target=target, incident=incident, generation=generation,
        operation=operation, contract_version=version,
    )
    if fresh_fence is None or (rollback_enrollment_clear is not None
                               and rollback_enrollment_clear() is not True):
        _ledger().quarantine(ledger_database, dispatch=dispatch,
                             reason="rollback_authority_lost", fence_database=fence_database)
        return {"status": "reconciliation_required", "outcome": "reconciliation_required",
                "reason": "rollback_authority_lost"}
    if stop_clear() is not True:
        _ledger().quarantine(ledger_database, dispatch=dispatch,
                             reason="rollback_interrupted_by_stop", fence_database=fence_database)
        return {"status": "blocked", "reason": "emergency_stop_recheck", "outcome": "blocked"}
    rb_started = time.time()
    try:
        if isinstance(transport, ConfigPropertyTransport):
            rb = transport.rollback(dispatch, new_value)
        else:
            rb = transport.rollback(dispatch)
    except Exception as exc:
        _ledger().quarantine(
            ledger_database,
            dispatch=dispatch,
            reason="rollback_exception",
            detail=type(exc).__name__,
            fence_database=fence_database,
        )
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation="rollback",
            contract_sha256=digest,
            fence_token=fence_token,
            phase="uncertain",
            before_state=current,
            incident=incident,
            generation=generation,
            detail=type(exc).__name__,
        )
        return {"status": "uncertain", "reason": type(exc).__name__, "outcome": "uncertain"}

    if rb.outcome in ("uncertain", "invalid_response"):
        _ledger().quarantine(
            ledger_database,
            dispatch=dispatch,
            reason="rollback_uncertain",
            detail=rb.detail,
            fence_database=fence_database,
        )
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation="rollback",
            contract_sha256=digest,
            fence_token=fence_token,
            phase="uncertain",
            before_state=current,
            incident=incident,
            generation=generation,
            detail=rb.detail,
        )
        return {
            "status": "uncertain",
            "reason": rb.detail or rb.outcome,
            "outcome": "uncertain",
            "mutation": rb.outcome,
        }
    if rb.outcome != "confirmed_applied":
        # The forward mutation may still be applied. A rejected or failed
        # rollback must retain durable quarantine, including ownership loss.
        _ledger().quarantine(
            ledger_database, dispatch=dispatch, reason="rollback_not_restored",
            detail=rb.detail or rb.outcome, fence_database=fence_database,
        )
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation="rollback",
            contract_sha256=digest,
            fence_token=fence_token,
            phase="failed",
            before_state=current,
            incident=incident,
            generation=generation,
            detail=rb.outcome,
        )
        return {"status": "failed", "reason": rb.outcome, "outcome": "failed", "mutation": rb.outcome}

    if isinstance(transport, SystemdStartTransport):
        restore_expected = {"ActiveState": before.get("ActiveState")}
        for key in ("UnitFileState", "FragmentPath", "Id"):
            if key in before:
                restore_expected[key] = before.get(key)
    elif isinstance(transport, DockerStartTransport):
        restore_expected = {"Id": before.get("Id"), "State": before.get("State")}
    elif isinstance(transport, ConfigPropertyTransport):
        restore_expected = {"property": before.get("property"), "value": before.get("value")}
    else:
        restore_expected = {k: before.get(k) for k in before}

    restore_evidence, rest_reason = run_independent_observation(
        independent_verifier,
        phase="restored",
        resource=target,
        operation="rollback",
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        expected_state=restore_expected,
        not_before=rb_started,
    )
    if restore_evidence is None:
        _ledger().quarantine(
            ledger_database,
            dispatch=dispatch,
            reason="rollback_verify",
            detail=rest_reason,
            fence_database=fence_database,
        )
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation="rollback",
            contract_sha256=digest,
            fence_token=fence_token,
            phase="uncertain",
            before_state=current,
            incident=incident,
            generation=generation,
            detail=rest_reason,
        )
        return {"status": "uncertain", "reason": rest_reason, "outcome": "uncertain"}

    restored = restore_evidence["observed_state"]
    if not transport.verify_restored(restored, before):
        _ledger().quarantine(
            ledger_database,
            dispatch=dispatch,
            reason="rollback_verify",
            fence_database=fence_database,
        )
        _terminal(
            ledger_database,
            fence_database,
            dispatch=dispatch,
            target=target,
            operation="rollback",
            contract_sha256=digest,
            fence_token=fence_token,
            phase="failed",
            before_state=current,
            after_state=restored,
            evidence=restore_evidence,
            incident=incident,
            generation=generation,
            detail="rollback_verify",
        )
        return {"status": "failed", "reason": "rollback_verify", "outcome": "failed"}

    journal(
        dispatch=dispatch,
        phase="rolled_back",
        before=after,
        after=restored,
        fence=fence_token,
        contract=digest,
    )
    try:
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
            fence_database=fence_database,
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
            fence_database=fence_database,
        )
    except RuntimeError as exc:
        return {
            "status": "uncertain",
            "reason": f"rollback_terminal_persist:{exc}",
            "outcome": "uncertain",
        }
    return {
        "status": "rolled_back",
        "outcome": "rolled_back",
        "contract_sha256": digest,
        "production_enrolled": False,
        "observed": restore_evidence["observed"],
        "before": before,
        "restored": restored,
        "fence": fence_token,
        "mode": "automatic_rollback" if automatic else "rollback_exercise",
        "markers": _ledger().load_markers(ledger_database, dispatch, fence_database=fence_database),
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
    fence_database: str | Path | None = None,
    step_fence_tokens: list[int] | None = None,
    independent_step_verifiers: list[Callable] | None = None,
    enrollment_database: str | Path | None = None,
    device_id: str | None = None,
    release_commit_sha: str | None = None,
) -> dict:
    """Durable multi-step recovery with authoritative per-step fencing.

    Mutation-capable steps require actual admitted fence tokens and independently
    persisted verification. Arbitrary callbacks returning verified are rejected
    without independent step evidence. When enrollment_database is provided,
    execution requires a trusted enrollment for execute_plan (PRODUCTION_* stay empty).
    """
    plan = SOFTWARE_MULTI_STEP_SPECS.get(plan_name)
    if plan is None:
        return {"status": "not_enrolled", "outcome": "blocked", "production_enrolled": False}
    if stop_clear() is not True:
        return {"status": "blocked", "reason": "emergency_stop", "outcome": "blocked"}
    if not DISPATCH.fullmatch(plan_id):
        raise ValueError("invalid_plan_id")
    if not isinstance(steps, list) or len(steps) != len(plan["steps"]):
        raise ValueError("multi_step_arity")

    plan_digest = contract_sha256(multi_step_canonical_payload(plan_name, plan))
    if enrollment_database is not None:
        try:
            from . import enrollment_lifecycle as enroll
        except ImportError:
            import sys

            enroll = sys.modules[__name__]
        if device_id is None:
            return {"status": "blocked", "reason": "device_id_required", "outcome": "blocked"}
        enrolled = enroll.require_execution_enrollment(
            enrollment_database,
            target=plan_name,
            version=plan["version"],
            resource_id=f"plan:{plan_name}",
            operation="execute_plan",
            device_id=device_id,
            release_commit_sha=release_commit_sha,
            contract_sha256=plan_digest,
        )
        if enrolled.get("allowed") is not True:
            return {
                "status": "blocked",
                "reason": enrolled.get("reason") or "enrollment_denied",
                "outcome": "blocked",
                "production_enrolled": False,
            }
    if fence_database is None:
        return {"status": "blocked", "reason": "fence_database_required", "outcome": "blocked"}
    try:
        _ensure_ledger(ledger_database, fence_database)
    except Exception as exc:
        return {"status": "blocked", "reason": f"ledger_init:{exc}", "outcome": "blocked"}

    mutation_indexes = [i for i, s in enumerate(plan["steps"]) if s.get("reversible") is True]
    if step_fence_tokens is None:
        # Synthetic index+1 fencing is explicitly rejected (PR15-AUD-006).
        if mutation_indexes:
            return {
                "status": "blocked",
                "reason": "synthetic_multi_step_fence_rejected",
                "outcome": "blocked",
            }
        step_fence_tokens = [0] * len(plan["steps"])
    if len(step_fence_tokens) != len(plan["steps"]):
        raise ValueError("step_fence_arity")
    if independent_step_verifiers is None:
        independent_step_verifiers = [None] * len(plan["steps"])
    if len(independent_step_verifiers) != len(plan["steps"]):
        raise ValueError("step_verifier_arity")

    results = []
    for index, step_fn in enumerate(steps):
        if stop_clear() is not True:
            return {
                "status": "blocked",
                "reason": "emergency_stop",
                "outcome": "blocked",
                "completed": results,
            }
        step = plan["steps"][index]
        step_dispatch = hashlib.sha256(f"{plan_id}:{step['step_id']}".encode()).hexdigest()
        reversible = step.get("reversible") is True
        fence_token = step_fence_tokens[index]
        if reversible:
            if type(fence_token) is not int or fence_token < 1:
                return {
                    "status": "blocked",
                    "reason": "synthetic_multi_step_fence_rejected",
                    "outcome": "blocked",
                    "completed": results,
                }
            fence, fence_reason = validate_authoritative_fence(
                database=fence_database,
                fence_token=fence_token,
                dispatch=step_dispatch,
                target=f"plan:{plan_name}:{step['step_id']}",
                incident=incident,
                generation=generation,
                operation=step["operation"],
                contract_version=plan["version"],
            )
            if fence is None:
                return {
                    "status": "blocked",
                    "reason": fence_reason,
                    "outcome": "blocked",
                    "completed": results,
                }
        else:
            # Observe-only steps still need a positive fence identity for ledger uniqueness,
            # but must not pretend platform fencing — use admitted plan fence if provided,
            # otherwise a reserved observe token bound to plan_id hash low bits is denied
            # for mutation; observe-only may use fence_token=plan-scoped admitted token.
            if type(fence_token) is not int or fence_token < 1:
                fence_token = (index + 1) * 1000003  # non-authoritative observe marker only
                # Still persist, but never accept this for reversible steps (guarded above).

        before_state = {"step_id": step["step_id"], "index": index, "plan": plan_name}
        try:
            _mark(
                ledger_database,
                dispatch=step_dispatch,
                target=f"plan:{plan_name}",
                operation=step["operation"],
                contract_sha256=plan_digest,
                fence_token=fence_token if type(fence_token) is int and fence_token >= 1 else index + 1,
                phase="reserved",
                before_state=before_state,
                incident=incident,
                generation=generation,
                detail=plan_id,
                fence_database=fence_database,
            )
            _mark(
                ledger_database,
                dispatch=step_dispatch,
                target=f"plan:{plan_name}",
                operation=step["operation"],
                contract_sha256=plan_digest,
                fence_token=fence_token if type(fence_token) is int and fence_token >= 1 else index + 1,
                phase="executing",
                before_state=before_state,
                incident=incident,
                generation=generation,
                detail=plan_id,
                fence_database=fence_database,
            )
        except RuntimeError as exc:
            return {
                "status": "blocked",
                "reason": str(exc),
                "outcome": "blocked",
                "completed": results,
            }

        row = step_fn()
        if not isinstance(row, dict) or row.get("outcome") not in TYPED_OUTCOMES:
            _terminal(
                ledger_database,
                fence_database,
                dispatch=step_dispatch,
                target=f"plan:{plan_name}",
                operation=step["operation"],
                contract_sha256=plan_digest,
                fence_token=fence_token if type(fence_token) is int and fence_token >= 1 else index + 1,
                phase="uncertain",
                before_state=before_state,
                incident=incident,
                generation=generation,
                detail="step_outcome",
            )
            return {
                "status": "uncertain",
                "reason": "step_outcome",
                "outcome": "uncertain",
                "completed": results,
            }

        # Mutation steps: reject arbitrary callback verified without independent evidence.
        if reversible:
            verifier = independent_step_verifiers[index]
            step_evidence = row.get("independent_evidence")
            if not callable(verifier) and not isinstance(step_evidence, dict):
                _terminal(
                    ledger_database,
                    fence_database,
                    dispatch=step_dispatch,
                    target=f"plan:{plan_name}",
                    operation=step["operation"],
                    contract_sha256=plan_digest,
                    fence_token=fence_token,
                    phase="failed",
                    before_state=before_state,
                    after_state=row,
                    incident=incident,
                    generation=generation,
                    detail="arbitrary_callback_verified_rejected",
                )
                return {
                    "status": "failed",
                    "reason": "arbitrary_callback_verified_rejected",
                    "outcome": "failed",
                    "completed": results,
                }
            if callable(verifier):
                evidence, ev_reason = run_independent_observation(
                    verifier,
                    phase="after",
                    resource=f"plan:{plan_name}:{step['step_id']}",
                    operation=step["operation"],
                    dispatch=step_dispatch,
                    incident=incident,
                    generation=generation,
                    expected_state=row.get("expected_state") or {"healthy": True},
                )
                if evidence is None:
                    _terminal(
                        ledger_database,
                        fence_database,
                        dispatch=step_dispatch,
                        target=f"plan:{plan_name}",
                        operation=step["operation"],
                        contract_sha256=plan_digest,
                        fence_token=fence_token,
                        phase="uncertain",
                        before_state=before_state,
                        after_state=row,
                        incident=incident,
                        generation=generation,
                        detail=ev_reason,
                    )
                    return {
                        "status": "uncertain",
                        "reason": ev_reason,
                        "outcome": "uncertain",
                        "completed": results,
                    }
                row = {**row, "independent_evidence": evidence}
            elif isinstance(step_evidence, dict):
                ok, ev_reason = validate_independent_evidence(
                    step_evidence,
                    resource=f"plan:{plan_name}:{step['step_id']}",
                    operation=step["operation"],
                    dispatch=step_dispatch,
                    incident=incident,
                    generation=generation,
                    expected_state=row.get("expected_state") or {"healthy": True},
                )
                if not ok:
                    return {
                        "status": "uncertain",
                        "reason": ev_reason,
                        "outcome": "uncertain",
                        "completed": results,
                    }

        results.append({"step_id": step["step_id"], **row})
        terminal_phase = "verified" if row["outcome"] == "verified" else (
            row["outcome"] if row["outcome"] in _ledger().PHASES else "failed"
        )
        # Observe-only verified goes applied->verified; map carefully for state machine.
        marker_fence = fence_token if type(fence_token) is int and fence_token >= 1 else index + 1
        if terminal_phase == "verified":
            _mark(
                ledger_database,
                dispatch=step_dispatch,
                target=f"plan:{plan_name}",
                operation=step["operation"],
                contract_sha256=plan_digest,
                fence_token=marker_fence,
                phase="applied",
                before_state=before_state,
                after_state=row,
                evidence=row.get("independent_evidence"),
                incident=incident,
                generation=generation,
                detail=plan_id,
                fence_database=fence_database,
            )
            _mark(
                ledger_database,
                dispatch=step_dispatch,
                target=f"plan:{plan_name}",
                operation=step["operation"],
                contract_sha256=plan_digest,
                fence_token=marker_fence,
                phase="verified",
                before_state=before_state,
                after_state=row,
                evidence=row.get("independent_evidence"),
                incident=incident,
                generation=generation,
                detail=plan_id,
                fence_database=fence_database,
            )
        else:
            _terminal(
                ledger_database,
                fence_database,
                dispatch=step_dispatch,
                target=f"plan:{plan_name}",
                operation=step["operation"],
                contract_sha256=plan_digest,
                fence_token=marker_fence,
                phase=terminal_phase if terminal_phase in _ledger().PHASES else "failed",
                before_state=before_state,
                after_state=row,
                incident=incident,
                generation=generation,
                detail=plan_id,
            )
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
        "contract_sha256": plan_digest,
        "completed": results,
        "healthy": True,
    }


class ProductionSystemdTransport(SystemdStartTransport):
    """Production-capable systemd transport using systemctl property reads.

    Does not claim live NUC acceptance from unit tests. Uses argv lists only
    (no shell). Isolated CI units may inject read/start/stop callables.
    """

    def __init__(self, unit: str, *, runner: Callable | None = None):
        if not UNIT.fullmatch(unit):
            raise ValueError("invalid_unit")
        self.unit = unit
        self._runner = runner or _systemctl_runner
        self._started_dispatch = None
        self._started_state = None

        def read_state():
            return self.discover_state()

        def start(dispatch: str):
            return self._mutate("start", dispatch)

        def stop_if_ours(dispatch: str):
            return self._mutate("stop", dispatch)

        super().__init__(unit, read_state=read_state, start=start, stop_if_ours=stop_if_ours)

    def discover_state(self) -> dict:
        props = self._runner(
            ["systemctl", "show", self.unit, "-p", "Id", "-p", "ActiveState", "-p", "InvocationID", "-p", "UnitFileState", "-p", "FragmentPath", "--value=false"]
        )
        if not isinstance(props, dict):
            raise ValueError("systemd_show_failed")
        if props.get("Id") != self.unit:
            raise ValueError("systemd_identity_unverified")
        return {
            "Id": props["Id"],
            "ActiveState": props.get("ActiveState"),
            "InvocationID": props.get("InvocationID") or "",
            "UnitFileState": props.get("UnitFileState"),
            "FragmentPath": props.get("FragmentPath"),
        }

    def _mutate(self, action: str, dispatch: str) -> TypedMutationResult:
        if action not in ("start", "stop"):
            return TypedMutationResult("rejected_before_dispatch", detail="invalid_action")
        before = self.discover_state()
        if action == "start" and before.get("ActiveState") == "active":
            return TypedMutationResult("no_op", observed=before)
        if action == "start" and before.get("ActiveState") not in ("inactive", "failed"):
            return TypedMutationResult("rejected_before_dispatch", detail="systemd_state_not_startable", observed=before)
        if action == "stop" and (self._started_dispatch != dispatch or self._started_state != before):
            return TypedMutationResult("rejected_before_dispatch", detail="systemd_rollback_ownership_lost", observed=before)
        try:
            code = self._runner(["systemctl", action, self.unit], mutate=True)
        except Exception as exc:
            return TypedMutationResult("uncertain", detail=type(exc).__name__, observed=before)
        if code is not True:
            # A failed command does not prove that the manager did not act.
            return TypedMutationResult("uncertain", detail="systemctl_outcome_unconfirmed", observed=before)
        try:
            after = self.discover_state()
        except Exception as exc:
            return TypedMutationResult("uncertain", detail=type(exc).__name__)
        if action == "start" and self.verify_applied(after, dispatch, before):
            self._started_dispatch, self._started_state = dispatch, dict(after)
            return TypedMutationResult("confirmed_applied", observed=after)
        if action == "stop" and after.get("ActiveState") in ("inactive", "failed"):
            self._started_dispatch, self._started_state = None, None
            return TypedMutationResult("confirmed_applied", observed=after)
        if after == before:
            return TypedMutationResult("no_op", observed=after)
        return TypedMutationResult("uncertain", observed=after)


class ProductionDockerTransport(DockerStartTransport):
    """Production-capable docker transport using docker CLI argv (no shell)."""

    def __init__(self, name: str, *, runner: Callable | None = None):
        if not NAME.fullmatch(name):
            raise ValueError("invalid_name")
        self.name = name
        self._runner = runner or _docker_runner
        self._started_dispatch = None
        self._started_state = None

        def read_state():
            return self.discover_state()

        def start(dispatch: str):
            return self._mutate("start", dispatch)

        def stop_if_ours(dispatch: str):
            return self._mutate("stop", dispatch)

        super().__init__(name, read_state=read_state, start=start, stop_if_ours=stop_if_ours)

    def discover_state(self) -> dict:
        props = self._runner(
            ["docker", "inspect", "--format", "{{.Id}} {{.State.Status}} {{.State.StartedAt}}", self.name]
        )
        if not isinstance(props, dict):
            raise ValueError("docker_inspect_failed")
        ident = props.get("Id")
        if not isinstance(ident, str) or not CONTAINER_ID.fullmatch(ident):
            raise ValueError("docker_identity_unverified")
        return {"Id": ident, "State": props.get("State"), "Name": self.name,
                "StartedAt": props.get("StartedAt")}

    def _mutate(self, action: str, dispatch: str) -> TypedMutationResult:
        if action not in ("start", "stop"):
            return TypedMutationResult("rejected_before_dispatch", detail="invalid_action")
        before = self.discover_state()
        if action == "start" and before.get("State") == "running":
            return TypedMutationResult("no_op", observed=before)
        if action == "start" and before.get("State") not in ("created", "exited", "dead"):
            return TypedMutationResult("rejected_before_dispatch", detail="docker_state_not_startable", observed=before)
        if action == "stop" and (self._started_dispatch != dispatch or self._started_state != before
                                 or not before.get("StartedAt")):
            return TypedMutationResult("rejected_before_dispatch", detail="docker_rollback_ownership_lost", observed=before)
        try:
            code = self._runner(["docker", action, before["Id"]], mutate=True)
        except Exception as exc:
            return TypedMutationResult("uncertain", detail=type(exc).__name__, observed=before)
        if code is not True:
            return TypedMutationResult("uncertain", detail="docker_outcome_unconfirmed", observed=before)
        try:
            after = self.discover_state()
        except Exception as exc:
            return TypedMutationResult("uncertain", detail=type(exc).__name__)
        if before.get("Id") and after.get("Id") and before.get("Id") != after.get("Id"):
            return TypedMutationResult("uncertain", detail="container_replaced", observed=after)
        if action == "start" and self.verify_applied(after, dispatch, before):
            if after.get("StartedAt") and after["StartedAt"] != before.get("StartedAt"):
                self._started_dispatch, self._started_state = dispatch, dict(after)
            return TypedMutationResult("confirmed_applied", observed=after)
        if action == "stop" and after.get("State") in ("exited", "dead"):
            self._started_dispatch, self._started_state = None, None
            return TypedMutationResult("confirmed_applied", observed=after)
        if after == before:
            return TypedMutationResult("no_op", observed=after)
        return TypedMutationResult("uncertain", observed=after)


def _systemctl_runner(argv, mutate: bool = False):
    import subprocess

    if not isinstance(argv, list) or not argv or any(not isinstance(a, str) for a in argv):
        raise ValueError("invalid_argv")
    if argv[0] != "systemctl":
        raise ValueError("systemd_runner_restricted")
    if mutate:
        completed = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=30)
        return completed.returncode == 0
    completed = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=15)
    if completed.returncode != 0:
        raise RuntimeError("systemctl_show_failed")
    out = {}
    for line in completed.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            out[key] = value
    return out


def _docker_runner(argv, mutate: bool = False):
    import subprocess

    if not isinstance(argv, list) or not argv or any(not isinstance(a, str) for a in argv):
        raise ValueError("invalid_argv")
    if argv[0] != "docker":
        raise ValueError("docker_runner_restricted")
    if mutate:
        completed = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=30)
        return completed.returncode == 0
    completed = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=15)
    if completed.returncode != 0:
        raise RuntimeError("docker_inspect_failed")
    parts = completed.stdout.strip().split()
    if len(parts) < 2:
        raise RuntimeError("docker_inspect_parse")
    container_id = parts[0]
    if container_id.startswith("sha256:"):
        container_id = container_id.split(":", 1)[1]
    if len(container_id) > 64:
        container_id = container_id[:64]
    return {"Id": container_id, "State": parts[1], "StartedAt": parts[2] if len(parts) == 3 else None}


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
