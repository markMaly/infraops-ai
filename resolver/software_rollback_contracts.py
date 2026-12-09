"""PR11-AUD-010 software-complete rollback/multi-step contracts (unenrolled).

Implements before-state, apply, independent verify, inverse/rollback, rollback
verify, fencing markers, and durable journal hooks for:

* enrolled systemd service recovery
* enrolled Docker recovery
* reversible application configuration

PRODUCTION_ROLLBACK_ADAPTERS / PRODUCTION_MULTI_STEP_PLANS remain empty until
operator enrollment + acceptance. These transports never auto-register.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Callable

UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\.service$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
PROPERTY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SHA256 = re.compile(r"^[a-f0-9]{64}$")
DISPATCH = re.compile(r"^[a-f0-9]{64}$")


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
        "steps": (
            {"step_id": "dns_peer_verify", "operation": "observe_only", "reversible": False},
            {"step_id": "app_start", "operation": "service_start", "reversible": True},
        ),
        "strategy": "forward_recovery_on_nonreversible",
        "authority": "none",
        "production_enrolled": False,
    }
}


class SystemdStartTransport:
    """Software contract transport for an enrolled systemd unit start/stop-if-ours."""

    def __init__(self, unit: str, *, read_state: Callable[[], dict], start: Callable[[str], bool], stop_if_ours: Callable[[str], bool]):
        if not UNIT.fullmatch(unit):
            raise ValueError("invalid_unit")
        self.unit = unit
        self._read = read_state
        self._start = start
        self._stop = stop_if_ours

    def before_state(self) -> dict:
        state = self._read()
        if not isinstance(state, dict):
            raise ValueError("invalid_before_state")
        return dict(state)

    def apply(self, dispatch: str) -> bool:
        if not DISPATCH.fullmatch(dispatch):
            raise ValueError("invalid_dispatch")
        return self._start(dispatch) is True

    def verify(self, after: dict, dispatch: str) -> bool:
        return (
            isinstance(after, dict)
            and after.get("ActiveState") == "active"
            and after.get("started_by") == dispatch
            and isinstance(after.get("InvocationID"), str)
            and bool(after.get("InvocationID"))
        )

    def rollback(self, dispatch: str) -> bool:
        return self._stop(dispatch) is True

    def verify_rollback(self, restored: dict) -> bool:
        return isinstance(restored, dict) and restored.get("ActiveState") == "inactive"

    def contract_payload(self) -> dict:
        return {
            "target": "systemd-enrolled-start",
            "version": "v1",
            "unit": self.unit,
            "operation": "start",
            "rollback_operation": "stop_if_started_by_recovery",
        }


class DockerStartTransport:
    def __init__(self, name: str, *, read_state: Callable[[], dict], start: Callable[[str], bool], stop_if_ours: Callable[[str], bool]):
        if not NAME.fullmatch(name):
            raise ValueError("invalid_container")
        self.name = name
        self._read = read_state
        self._start = start
        self._stop = stop_if_ours

    def before_state(self) -> dict:
        state = self._read()
        if not isinstance(state, dict):
            raise ValueError("invalid_before_state")
        return dict(state)

    def apply(self, dispatch: str) -> bool:
        if not DISPATCH.fullmatch(dispatch):
            raise ValueError("invalid_dispatch")
        return self._start(dispatch) is True

    def verify(self, after: dict, dispatch: str) -> bool:
        return (
            isinstance(after, dict)
            and after.get("State") == "running"
            and after.get("started_by") == dispatch
            and isinstance(after.get("Id"), str)
            and SHA256.fullmatch(after.get("Id") or "")
        )

    def rollback(self, dispatch: str) -> bool:
        return self._stop(dispatch) is True

    def verify_rollback(self, restored: dict) -> bool:
        return isinstance(restored, dict) and restored.get("State") == "exited"

    def contract_payload(self) -> dict:
        return {
            "target": "docker-enrolled-start",
            "version": "v1",
            "container": self.name,
            "operation": "start",
            "rollback_operation": "stop_if_started_by_recovery",
        }


class ConfigPropertyTransport:
    def __init__(
        self,
        property_name: str,
        *,
        read_state: Callable[[], dict],
        apply_value: Callable[[str, str], bool],
        restore_value: Callable[[str, str], bool],
    ):
        if not PROPERTY.fullmatch(property_name):
            raise ValueError("invalid_property")
        self.property_name = property_name
        self._read = read_state
        self._apply = apply_value
        self._restore = restore_value

    def before_state(self) -> dict:
        state = self._read()
        if not isinstance(state, dict) or state.get("property") != self.property_name:
            raise ValueError("invalid_before_state")
        return dict(state)

    def apply(self, dispatch: str, new_value: str) -> bool:
        if not DISPATCH.fullmatch(dispatch) or not isinstance(new_value, str) or not new_value or len(new_value) > 256:
            raise ValueError("invalid_apply")
        return self._apply(dispatch, new_value) is True

    def verify(self, after: dict, dispatch: str, new_value: str) -> bool:
        return (
            isinstance(after, dict)
            and after.get("property") == self.property_name
            and after.get("value") == new_value
            and after.get("changed_by") == dispatch
        )

    def rollback(self, dispatch: str, expected_current: str) -> bool:
        return self._restore(dispatch, expected_current) is True

    def verify_rollback(self, restored: dict, expected_value) -> bool:
        return (
            isinstance(restored, dict)
            and restored.get("property") == self.property_name
            and restored.get("value") == expected_value
            and restored.get("changed_by") is None
        )

    def contract_payload(self) -> dict:
        return {
            "target": "app-config-property",
            "version": "v1",
            "property": self.property_name,
            "operation": "apply",
            "rollback_operation": "restore_previous_value",
        }


def execute_software_contract(
    *,
    transport,
    dispatch: str,
    stop_clear: Callable[[], bool],
    journal: Callable[..., None],
    fence_token: str,
    new_value: str | None = None,
) -> dict:
    """Run apply→verify→rollback→verify_rollback for an unenrolled software contract.

    Requires Emergency Stop clear and an opaque fence token. Never enrolls production
    registries. Intended for isolated CI / staging acceptance only.
    """
    if not DISPATCH.fullmatch(dispatch):
        raise ValueError("invalid_dispatch")
    if not isinstance(fence_token, str) or not fence_token or len(fence_token) > 128:
        raise ValueError("invalid_fence")
    if stop_clear() is not True:
        return {"status": "blocked", "reason": "emergency_stop"}
    payload = transport.contract_payload()
    digest = contract_sha256(payload)
    before = transport.before_state()
    if isinstance(transport, ConfigPropertyTransport):
        if new_value is None:
            raise ValueError("new_value_required")
        if not transport.apply(dispatch, new_value):
            return {"status": "blocked", "reason": "apply_failed"}
        after = transport.before_state()
        if not transport.verify(after, dispatch, new_value):
            return {"status": "failed", "reason": "post_state", "contract_sha256": digest}
        journal(dispatch=dispatch, phase="applied", before=before, after=after, fence=fence_token, contract=digest)
        if stop_clear() is not True or not transport.rollback(dispatch, new_value):
            return {"status": "blocked", "reason": "rollback_denied", "contract_sha256": digest}
        restored = transport.before_state()
        if not transport.verify_rollback(restored, before.get("value")):
            return {"status": "failed", "reason": "rollback_verify", "contract_sha256": digest}
    else:
        if not transport.apply(dispatch):
            return {"status": "blocked", "reason": "apply_failed"}
        after = transport.before_state()
        if not transport.verify(after, dispatch):
            return {"status": "failed", "reason": "post_state", "contract_sha256": digest}
        journal(dispatch=dispatch, phase="applied", before=before, after=after, fence=fence_token, contract=digest)
        if stop_clear() is not True or not transport.rollback(dispatch):
            return {"status": "blocked", "reason": "rollback_denied", "contract_sha256": digest}
        restored = transport.before_state()
        if not transport.verify_rollback(restored):
            return {"status": "failed", "reason": "rollback_verify", "contract_sha256": digest}
    journal(dispatch=dispatch, phase="rolled_back", before=after, after=restored, fence=fence_token, contract=digest)
    return {
        "status": "rolled_back",
        "contract_sha256": digest,
        "production_enrolled": False,
        "observed": time.time(),
        "before": before,
        "restored": restored,
        "fence": fence_token,
    }


def enrollment_status() -> dict:
    """Report software completeness without enabling production registries."""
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
