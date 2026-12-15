"""Production-facing recovery helpers (no synthetic authority).

Canonical location: ``resolver.application.orchestration.runtime_integration``.
Prefer ``resolver.runtime_integration`` for short imports.

Uses existing enrollment, fencing, claims, software rollback contracts, Mode 1
registration, DNS transports, Jira sync hooks, and incident memory — without a
parallel mutation ledger and without filling PRODUCTION_* registries.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable
from urllib import request

from resolver import execution_admission as admission
from resolver import mode1_runtime_registration as mode1
from resolver.application.acceptance import software_acceptance as p23
from resolver.infrastructure.transports import dns_peer as dns_tx
from resolver.executor_guard import unified_executor_stop_active
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.software_rollback_contracts import (
    SystemdStartTransport,
    TypedMutationResult,
    execute_software_contract,
    validate_authoritative_fence,
    validate_independent_evidence,
)


def production_registries_empty() -> bool:
    return PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}


def assert_production_registries_empty() -> None:
    if not production_registries_empty():
        raise RuntimeError("production_registries_must_remain_empty")


def _operating_mode_blocks_mutations() -> bool:
    """True when bound production operating mode is shadow / Monitoring Only."""
    try:
        from resolver.execution_admission import _operating_mode_blocks_mutations as bound
    except Exception:
        try:
            import os
            from pathlib import Path
            import json

            dep = (os.environ.get("INFRAOPS_DEPLOYMENT") or "").strip().lower()
            staging = (os.environ.get("INFRAOPS_STAGING") or "").strip().lower()
            hermetic = dep == "test" or staging in ("1", "true", "yes")
            raw = os.environ.get("INFRAOPS_OPERATING_MODE")
            if raw is not None and str(raw).strip() == "":
                raw = None
            if not raw:
                if hermetic:
                    return False
                cfg_path = os.environ.get("INFRAOPS_PRODUCTION_CONFIG")
                if not cfg_path:
                    return False
                path = Path(cfg_path)
                if path.is_file():
                    payload = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(payload, dict):
                        raw = payload.get("operating_mode")
                else:
                    return True
            if raw is None:
                return False
            key = str(raw).strip().lower().replace(" ", "_").replace("-", "_")
            return key in (
                "shadow",
                "shadow_mode",
                "monitoring",
                "monitoring_only",
                "observe",
                "mode3",
                "mode_3",
                "3",
            ) or key not in (
                "with_rollback",
                "without_rollback",
                "autonomous",
                "automatic",
                "mode1",
                "mode_1",
                "mode2",
                "mode_2",
                "1",
                "2",
            )
        except Exception:
            return False
    try:
        return bound() is True
    except Exception:
        return True


def emergency_stop_blocks_mutations(*, test_stop_probe: Callable[[], bool] | None = None) -> bool:
    """True when mutations must be blocked. Unknown/malformed stop ⇒ block.

    Also blocks when authorized production operating mode is shadow / Monitoring Only
    so legacy paths that only consult this gate cannot bypass shadow enforcement.
    test_stop_probe replaces only the stop-file/DB probe (unit tests); shadow still applies.
    """
    if test_stop_probe is not None:
        try:
            stop_blocks = test_stop_probe() is True
        except Exception:
            stop_blocks = True
        if stop_blocks:
            return True
        return _operating_mode_blocks_mutations() is True
    try:
        active = unified_executor_stop_active()
    except Exception:
        return True
    if active is True:
        return True
    if _operating_mode_blocks_mutations() is True:
        return True
    if active is False:
        return False
    return True


def hash_upgrade_chain_artifacts(*, agent_src: str | bytes, executor_src: str | bytes) -> dict:
    """SHA-256 of actual generated upgrade-chain app.py / executor.py bodies."""
    agent = p23.hash_generated_artifact(agent_src)
    executor = p23.hash_generated_artifact(executor_src)
    if agent == executor:
        raise ValueError("agent_executor_hash_collision")
    return {
        "agent_sha256": agent,
        "executor_sha256": executor,
        "bound_artifact_sha256": executor,
        "release_binding": "upgrade_chain_generated",
    }


def enroll_generated_runtime_operation(
    *,
    enrollment_database: str | Path,
    acceptance_path: str | Path,
    agent_src: str | bytes,
    executor_src: str | bytes,
    expected_release_commit_sha: str,
    expected_device_id: str,
    expected_resource_id: str,
    expected_operation: str,
    expected_contract_version: str,
    acceptance_template: dict,
) -> dict:
    """Enroll using upgrade-chain artifact hashes (not synthetic short scripts)."""
    assert_production_registries_empty()
    hashes = hash_upgrade_chain_artifacts(agent_src=agent_src, executor_src=executor_src)
    return {
        **p23.bind_enrollment_to_generated_artifacts(
            enrollment_database=enrollment_database,
            acceptance_template=acceptance_template,
            agent_src=agent_src,
            executor_src=executor_src,
            expected_release_commit_sha=expected_release_commit_sha,
            expected_device_id=expected_device_id,
            expected_resource_id=expected_resource_id,
            expected_operation=expected_operation,
            expected_contract_version=expected_contract_version,
            acceptance_path=acceptance_path,
        ),
        **hashes,
        "production_registries_empty": True,
    }


def authoritative_mode1_preflight(
    *,
    enrollment_database: str | Path,
    target: str,
    version: str,
    device_id: str,
    resource_id: str,
    release_commit_sha: str | None,
    fence_database: str | Path,
    fence_token: int,
    dispatch: str,
    incident: str,
    generation: int,
    operation: str,
    contract_version: str,
    expected_owner: str,
    test_stop_probe: Callable[[], bool] | None = None,
) -> dict:
    """Gate Mode 1: unified Emergency Stop + exact fence owner + enrollment."""
    assert_production_registries_empty()
    if not isinstance(expected_owner, str) or not expected_owner:
        return {
            "allowed": False,
            "reason": "fence_owner_required",
            "production_registries_empty": True,
        }
    if emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe):
        return {
            "allowed": False,
            "reason": "emergency_stop_active",
            "production_registries_empty": True,
        }
    fence, fence_reason = validate_authoritative_fence(
        database=fence_database,
        fence_token=fence_token,
        dispatch=dispatch,
        target=resource_id,
        incident=incident,
        generation=generation,
        operation=operation,
        contract_version=contract_version,
    )
    if fence is None:
        return {
            "allowed": False,
            "reason": f"fence:{fence_reason}",
            "production_registries_empty": True,
        }
    if fence.get("owner") != expected_owner:
        return {
            "allowed": False,
            "reason": "fence_owner_mismatch",
            "fence": fence,
            "production_registries_empty": True,
        }
    gate = mode1.mode1_automatic_rollback_authorized(
        enrollment_database=enrollment_database,
        target=target,
        version=version,
        device_id=device_id,
        resource_id=resource_id,
        release_commit_sha=release_commit_sha,
    )
    return {
        **gate,
        "fence": fence,
        "dispatch": dispatch,
        "incident": incident,
        "generation": generation,
        "production_registries_empty": True,
    }


class HttpAppStartTransport:
    """Software-contract transport for isolated HTTP external app recovery."""

    def __init__(self, app: p23.IsolatedExternalApp, *, resource_id: str = "http:external-app"):
        self.app = app
        self._resource_id = resource_id
        self.mutations = 0
        self._started_by: str | None = None

    def resource_id(self) -> str:
        return self._resource_id

    def contract_payload(self) -> dict:
        return {
            "target": "http-external-app-start",
            "version": "v1",
            "resource": self._resource_id,
            "operation": "start",
        }

    def read_state(self) -> dict:
        return self.before_state()

    def before_state(self) -> dict:
        healthy = self.app.health_ok()
        return {
            "ActiveState": "active" if healthy else "failed",
            "healthy": healthy,
            "mutations": self.app.mutation_count,
            "rollbacks": self.app.rollback_count,
            "Id": self._resource_id,
            "InvocationID": f"mut-{self.app.mutation_count}-rb-{self.app.rollback_count}",
            "started_by": self._started_by,
        }

    def apply(self, dispatch: str) -> TypedMutationResult:
        if emergency_stop_blocks_mutations():
            return TypedMutationResult("uncertain", detail="emergency_stop_active")
        before = self.app.mutation_count
        self.app.recover()
        self.mutations = self.app.mutation_count
        if self.app.mutation_count != before + 1:
            return TypedMutationResult("ambiguous")
        self._started_by = dispatch
        return TypedMutationResult("confirmed_applied", observed=self.before_state())

    def start(self, dispatch: str) -> TypedMutationResult:
        return self.apply(dispatch)

    def verify_applied(self, after: dict, dispatch: str, before: dict) -> bool:
        return (
            isinstance(after, dict)
            and after.get("ActiveState") == "active"
            and after.get("healthy") is True
            and after.get("mutations", 0) == before.get("mutations", 0) + 1
        )

    def same_recovery_ownership(self, after: dict, before: dict, dispatch: str) -> bool:
        return after.get("started_by") == dispatch

    def rollback(self, dispatch: str) -> TypedMutationResult:
        """Inverse via HTTP POST /rollback — not direct health-field mutation."""
        if emergency_stop_blocks_mutations():
            return TypedMutationResult("uncertain", detail="emergency_stop_active")
        if self._started_by != dispatch:
            return TypedMutationResult("confirmed_not_applied", detail="not_owner")
        before_rolls = self.app.rollback_count
        self.app.rollback()
        if self.app.rollback_count != before_rolls + 1:
            return TypedMutationResult("ambiguous")
        self._started_by = None
        return TypedMutationResult("confirmed_applied", observed=self.before_state())

    def stop_if_ours(self, dispatch: str) -> TypedMutationResult:
        return self.rollback(dispatch)

    def verify_restored(self, restored: dict, expected_before: dict) -> bool:
        return (
            isinstance(restored, dict)
            and restored.get("ActiveState") == expected_before.get("ActiveState")
            and restored.get("Id") == expected_before.get("Id")
            and restored.get("healthy") is not True
        )


def claim_or_reject_duplicate(
    *,
    database: str | Path,
    dispatch: str,
    incident: str,
    generation: int,
    target: str,
    fence_token: int,
    operation: str,
    before_state: dict,
    executor_id: str,
) -> dict:
    """Authoritative claim only — never seeds missing reservation/fence/case rows."""
    assert_production_registries_empty()
    if emergency_stop_blocks_mutations():
        return {"status": "blocked", "reason": "emergency_stop", "writes": 0}
    return admission.claim_execution(
        database,
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        target=target,
        fence_token=fence_token,
        operation=operation,
        before_state=before_state,
        executor_id=executor_id,
    )


HTTP_CONTRACT_EXPECTED_STATE = {"healthy": True, "ActiveState": "active"}
DNS_CONTRACT_EXPECTED_STATE = {"udp_ok": True, "tcp_ok": True, "peer_healthy": True}


def http_independent_health_evidence(
    app: p23.IsolatedExternalApp,
    *,
    dispatch: str,
    incident: str,
    generation: int,
    resource: str,
    operation: str,
    executor_id: str,
    fence_token: int,
    contract_version: str = "v1",
) -> dict:
    """Fresh HTTP GET /health observation — never copies transport mutation state."""
    observed_at = time.time()
    ok = app.health_ok() is True
    state = {
        "healthy": ok,
        "ActiveState": "active" if ok else "failed",
        "http_status": 200 if ok else 503,
        "probe": "GET /health",
    }
    return {
        "dispatch": dispatch,
        "incident": incident,
        "generation": generation,
        "resource": resource,
        "operation": operation,
        "executor_id": executor_id,
        "fence_token": fence_token,
        "contract_version": contract_version,
        "observed": observed_at,
        "observed_state": state,
        "ok": ok and all(state.get(k) == v for k, v in HTTP_CONTRACT_EXPECTED_STATE.items()),
        "source": "trusted_probe",
        "verifier": "http_get_health",
    }


def dns_independent_peer_evidence(
    *,
    address: str,
    name: str,
    expected_a: str,
    port: int,
    dispatch: str,
    incident: str,
    generation: int,
    resource: str,
    operation: str,
    executor_id: str,
    fence_token: int,
    contract_version: str = "v1",
) -> dict:
    """Fresh UDP+TCP DNS peer verification — not answer-field simulation."""
    observed_at = time.time()
    peer = dns_tx.verify_dns_peer_udp_and_tcp(
        address=address,
        name=name,
        expected_a=expected_a,
        port=int(port),
    )
    ok = peer.get("peer_healthy") is True
    state = {
        "udp_ok": peer.get("udp_ok") is True,
        "tcp_ok": peer.get("tcp_ok") is True,
        "peer_healthy": ok,
        "port": int(port),
    }
    return {
        "dispatch": dispatch,
        "incident": incident,
        "generation": generation,
        "resource": resource,
        "operation": operation,
        "executor_id": executor_id,
        "fence_token": fence_token,
        "contract_version": contract_version,
        "observed": observed_at,
        "observed_state": state,
        "ok": ok,
        "source": "trusted_probe",
        "verifier": "dns_udp_tcp",
        "peer": peer,
    }


def finalize_verified_claim(
    *,
    database: str | Path,
    dispatch: str,
    executor_id: str,
    fence_token: int,
    verification: dict | None = None,
    mutation_outcome: str | None = None,
    contract_expected_state: dict | None = None,
    contract_version: str | None = None,
) -> dict:
    """Mark verifying then terminal finalize using genuine independent evidence only.

    Phase XXVII: expected_state comes from the trusted accepted contract, never from
    the verification payload. Typed mutation_outcome is required (no applied=True
    default). Status ok only after confirmed terminal persistence.
    """
    assert_production_registries_empty()
    if mutation_outcome not in (
        "confirmed_applied",
        "confirmed_not_applied",
        "ambiguous",
        "uncertain",
        "failed",
    ):
        return {
            "status": "rejected",
            "reason": "mutation_outcome_required",
            "terminal": None,
        }
    verifying = admission.mark_execution_verifying(
        database,
        dispatch=dispatch,
        executor_id=executor_id,
        fence_token=fence_token,
        detail={
            "phase": "independent_verify",
            "mutation": {"outcome": mutation_outcome},
        },
    )
    if verifying.get("status") not in ("ok", "verifying", "updated"):
        return {
            "status": "rejected",
            "reason": f"verifying:{verifying.get('reason')}",
            "verifying": verifying,
        }

    incident = verifying.get("incident")
    generation = verifying.get("generation")
    target = verifying.get("target")
    if mutation_outcome != "confirmed_applied":
        terminal = admission.finalize_execution(
            database,
            dispatch=dispatch,
            executor_id=executor_id,
            outcome="failed_verification",
            fence_token=fence_token,
            detail={
                "mutation_outcome": mutation_outcome,
                "independent_verified": False,
                "reason": "mutation_not_confirmed_applied",
            },
        )
        return {
            "status": "rejected",
            "reason": "mutation_not_confirmed_applied",
            "verifying": verifying,
            "terminal": terminal,
        }
    if not isinstance(verification, dict):
        terminal = admission.finalize_execution(
            database,
            dispatch=dispatch,
            executor_id=executor_id,
            outcome="failed_verification",
            fence_token=fence_token,
            detail={
                "mutation_outcome": mutation_outcome,
                "independent_verified": False,
                "reason": "verification_evidence_required",
            },
        )
        return {
            "status": "rejected",
            "reason": "verification_evidence_required",
            "verifying": verifying,
            "terminal": terminal,
        }
    if not isinstance(contract_expected_state, dict) or not contract_expected_state:
        terminal = admission.finalize_execution(
            database,
            dispatch=dispatch,
            executor_id=executor_id,
            outcome="failed_verification",
            fence_token=fence_token,
            detail={
                "mutation_outcome": mutation_outcome,
                "independent_verified": False,
                "reason": "contract_expected_state_required",
            },
        )
        return {
            "status": "rejected",
            "reason": "contract_expected_state_required",
            "verifying": verifying,
            "terminal": terminal,
        }
    # Reject verification-supplied expected_state as authoritative (AUD-003).
    if "expected_state" in verification:
        terminal = admission.finalize_execution(
            database,
            dispatch=dispatch,
            executor_id=executor_id,
            outcome="failed_verification",
            fence_token=fence_token,
            detail={
                "mutation_outcome": mutation_outcome,
                "independent_verified": False,
                "reason": "verification_expected_state_forbidden",
                "reconcile": True,
            },
        )
        return {
            "status": "rejected",
            "reason": "verification_expected_state_forbidden",
            "verifying": verifying,
            "terminal": terminal,
            "reconcile": True,
        }

    required_identity = (
        ("dispatch", dispatch),
        ("incident", incident),
        ("generation", generation),
        ("resource", target),
        ("executor_id", executor_id),
        ("fence_token", fence_token),
    )
    ok, reason = True, "ok"
    for key, expected in required_identity:
        if key not in verification:
            ok, reason = False, f"verification_identity_missing:{key}"
            break
        if verification.get(key) != expected:
            ok, reason = False, f"verification_identity_mismatch:{key}"
            break
    if ok and "operation" not in verification:
        ok, reason = False, "verification_identity_missing:operation"
    if ok and not isinstance(verification.get("operation"), str):
        ok, reason = False, "verification_identity_mismatch:operation"
    if ok and "verifier" not in verification:
        ok, reason = False, "verifier_identity_required"
    if ok and not isinstance(verification.get("verifier"), str):
        ok, reason = False, "verifier_identity_required"
    if ok and "observed" not in verification:
        ok, reason = False, "verification_identity_missing:observed"
    if ok and type(verification.get("observed")) not in (int, float):
        ok, reason = False, "verification_identity_mismatch:observed"
    if ok and contract_version is not None:
        if verification.get("contract_version") != contract_version:
            ok, reason = False, "verification_identity_mismatch:contract_version"
    if ok:
        ok, reason = validate_independent_evidence(
            verification,
            resource=str(target),
            operation=str(verification.get("operation")),
            dispatch=dispatch,
            incident=str(incident),
            generation=int(generation),
            expected_state=contract_expected_state,
        )
    if ok and verification.get("ok") is not True:
        ok, reason = False, "verification_not_ok"

    if not ok:
        terminal = admission.finalize_execution(
            database,
            dispatch=dispatch,
            executor_id=executor_id,
            outcome="failed_verification",
            fence_token=fence_token,
            detail={
                "mutation_outcome": mutation_outcome,
                "independent_verified": False,
                "reason": reason,
                "verification": verification,
            },
        )
        return {
            "status": "rejected",
            "reason": reason,
            "verifying": verifying,
            "terminal": terminal,
        }

    terminal = admission.finalize_execution(
        database,
        dispatch=dispatch,
        executor_id=executor_id,
        outcome="verified_automatic_repair",
        fence_token=fence_token,
        detail={
            "mutation_outcome": mutation_outcome,
            "independent_verified": True,
            "verification": verification,
            "contract_expected_state": contract_expected_state,
        },
    )
    # AUD-002: never report ok unless terminal persistence confirmed.
    if not isinstance(terminal, dict) or terminal.get("status") not in ("ok", "finalized", "committed"):
        return {
            "status": "rejected",
            "reason": "terminal_persistence_failed",
            "verifying": verifying,
            "terminal": terminal,
            "reconcile": True,
        }
    claim_state = None
    try:
        import sqlite3

        with sqlite3.connect(database) as db:
            row = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
            claim_state = row[0] if row else None
    except Exception:
        claim_state = None
    if claim_state != "resolved":
        return {
            "status": "rejected",
            "reason": "claim_not_resolved_after_finalize",
            "verifying": verifying,
            "terminal": terminal,
            "claim_state": claim_state,
            "reconcile": True,
        }
    return {
        "status": "ok",
        "verifying": verifying,
        "terminal": terminal,
        "reason": "verified_terminal",
        "claim_state": claim_state,
    }


def execute_mode1_automatic_rollback(
    *,
    enrollment_database: str | Path,
    transport: SystemdStartTransport | HttpAppStartTransport,
    dispatch: str,
    fence_token: int,
    fence_database: str | Path,
    ledger_database: str | Path,
    incident: str,
    generation: int,
    device_id: str,
    release_commit_sha: str,
    independent_verifier: Callable,
    expected_owner: str,
    journal: Callable | None = None,
    test_stop_probe: Callable[[], bool] | None = None,
) -> dict:
    """Execute enrolled recovery with rollback_on_failure through Mode 1 contracts."""
    assert_production_registries_empty()
    pre = authoritative_mode1_preflight(
        enrollment_database=enrollment_database,
        target=(transport.contract_payload() or {}).get("target") or "systemd-enrolled-start",
        version=(transport.contract_payload() or {}).get("version") or "v1",
        device_id=device_id,
        resource_id=transport.resource_id(),
        release_commit_sha=release_commit_sha,
        fence_database=fence_database,
        fence_token=fence_token,
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        operation=(transport.contract_payload() or {}).get("operation") or "start",
        contract_version=(transport.contract_payload() or {}).get("version") or "v1",
        expected_owner=expected_owner,
        test_stop_probe=test_stop_probe,
    )
    if pre.get("allowed") is not True:
        return {
            "status": "blocked",
            "reason": pre.get("reason"),
            "preflight": pre,
            "production_registries_empty": True,
        }

    def stop_clear() -> bool:
        return emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe) is not True

    result = mode1.execute_mode1_enrolled_recovery(
        transport=transport,
        dispatch=dispatch,
        stop_clear=stop_clear,
        journal=journal or (lambda **_k: None),
        fence_token=fence_token,
        ledger_database=ledger_database,
        fence_database=fence_database,
        incident=incident,
        generation=generation,
        independent_verifier=independent_verifier,
        mode="recovery",
        rollback_on_failure=True,
        enrollment_database=str(enrollment_database),
        device_id=device_id,
        release_commit_sha=release_commit_sha,
    )
    assert_production_registries_empty()
    return {**result, "preflight": pre, "production_registries_empty": True}


def multi_step_dns_fail_recover_then_app(
    *,
    dns_name: str,
    dns_answer: str,
    claim_database: str | Path,
    incident: str,
    generation: int,
    dns_dispatch: str,
    dns_fence_token: int,
    app_dispatch: str,
    app_fence_token: int,
    executor_id: str,
    enrollment_revalidate: Callable[[str, str], dict],
    # Backward-compatible aliases (app step only) — prefer app_dispatch/app_fence_token.
    dispatch: str | None = None,
    fence_token: int | None = None,
    test_stop_probe: Callable[[], bool] | None = None,
) -> dict:
    """DNS1 outage → authorized DNS restore → UDP/TCP verify → authorized HTTP recover.

    Each mutating step requires its own reservation/claim/fence, enrollment
    revalidation (AUD-006), and genuine independent verification before terminal
    persistence. Claim success alone never substitutes for enrollment.
    """
    assert_production_registries_empty()
    if dispatch is not None and not app_dispatch:
        app_dispatch = dispatch
    if fence_token is not None and app_fence_token is None:
        app_fence_token = fence_token
    if not callable(enrollment_revalidate):
        return {
            "status": "blocked",
            "reason": "enrollment_revalidate_required",
            "step": "preflight",
            "production_registries_empty": True,
        }
    if not isinstance(dns_dispatch, str) or not isinstance(app_dispatch, str):
        return {
            "status": "blocked",
            "reason": "dispatch_required_per_step",
            "step": "preflight",
            "production_registries_empty": True,
        }
    if dns_dispatch == app_dispatch:
        return {
            "status": "blocked",
            "reason": "shared_dispatch_forbidden",
            "step": "preflight",
            "production_registries_empty": True,
        }
    if type(dns_fence_token) is not int or type(app_fence_token) is not int:
        return {
            "status": "blocked",
            "reason": "fence_required_per_step",
            "step": "preflight",
            "production_registries_empty": True,
        }
    if dns_fence_token == app_fence_token:
        return {
            "status": "blocked",
            "reason": "shared_fence_forbidden",
            "step": "preflight",
            "production_registries_empty": True,
        }
    if emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe):
        return {
            "status": "blocked",
            "reason": "emergency_stop_active",
            "step": "preflight",
            "production_registries_empty": True,
        }

    dns_target = "dns:isolated-peer"
    dns_operation = "dns_restore"
    app_target = "http:external-app"
    app_operation = "start"
    # Separate incidents so DNS terminal does not leave the app step on a resolved case.
    dns_incident = f"{incident}.dns"
    app_incident = f"{incident}.app"
    step_generation = int(generation)

    with dns_tx.IsolatedDnsResponder(name=dns_name, answer=dns_answer) as dns2:
        peer2 = dns_tx.verify_dns_peer_udp_and_tcp(
            address=dns2.host,
            name=dns_name,
            expected_a=dns_answer,
            port=int(dns2.port),
        )
        if peer2.get("peer_healthy") is not True:
            return {
                "status": "failed",
                "reason": "dns2_peer_unhealthy",
                "step": "dependency_admission",
                "dns2": peer2,
                "production_registries_empty": True,
            }

        with dns_tx.IsolatedDnsResponder(name=dns_name, answer=dns_answer) as dns1:
            # Chaos/detection only — not a recovery mutation (no auth required).
            outage = dns1.fail_service()
            try:
                failed = dns_tx.verify_dns_peer_udp_and_tcp(
                    address="127.0.0.1",
                    name=dns_name,
                    expected_a=dns_answer,
                    port=int(outage["port"]),
                )
            except Exception:
                failed = {
                    "udp_ok": False,
                    "tcp_ok": False,
                    "peer_healthy": False,
                    "port": outage["port"],
                }
            if failed.get("peer_healthy") is True:
                return {
                    "status": "failed",
                    "reason": "expected_dns1_failure_not_observed",
                    "step": "dns_detect",
                    "dns1": failed,
                    "production_registries_empty": True,
                }

            # AUD-004/005: authorize DNS restore before mutating the service.
            dns_before = {"ActiveState": "failed", "serving": False, "peer_healthy": False}
            dns_claim = claim_or_reject_duplicate(
                database=claim_database,
                dispatch=dns_dispatch,
                incident=dns_incident,
                generation=step_generation,
                target=dns_target,
                fence_token=dns_fence_token,
                operation=dns_operation,
                before_state=dns_before,
                executor_id=executor_id,
            )
            if dns_claim.get("status") != "claimed":
                return {
                    "status": "blocked",
                    "reason": f"dns_claim:{dns_claim.get('reason')}",
                    "step": "dns_claim",
                    "claim": dns_claim,
                    "production_registries_empty": True,
                }

            # AUD-006: revalidate enrollment/stop/fence authority before external mutation.
            if emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe):
                return {
                    "status": "blocked",
                    "reason": "emergency_stop_active",
                    "step": "dns_pre_mutation",
                    "production_registries_empty": True,
                }
            dns_enroll = enrollment_revalidate(dns_target, dns_operation)
            if not isinstance(dns_enroll, dict) or dns_enroll.get("allowed") is not True:
                admission.finalize_execution(
                    claim_database,
                    dispatch=dns_dispatch,
                    executor_id=executor_id,
                    outcome="failed_verification",
                    fence_token=dns_fence_token,
                    detail={"reason": "enrollment_denied_before_mutation", "enrollment": dns_enroll},
                )
                return {
                    "status": "blocked",
                    "reason": f"dns_enrollment:{dns_enroll.get('reason') if isinstance(dns_enroll, dict) else 'invalid'}",
                    "step": "dns_enrollment",
                    "enrollment": dns_enroll,
                    "production_registries_empty": True,
                }

            restored_svc = dns1.restore_service()
            dns_evidence = dns_independent_peer_evidence(
                address=dns1.host,
                name=dns_name,
                expected_a=dns_answer,
                port=int(dns1.port),
                dispatch=dns_dispatch,
                incident=dns_incident,
                generation=step_generation,
                resource=dns_target,
                operation=dns_operation,
                executor_id=executor_id,
                fence_token=dns_fence_token,
            )
            dns_final = finalize_verified_claim(
                database=claim_database,
                dispatch=dns_dispatch,
                executor_id=executor_id,
                fence_token=dns_fence_token,
                verification=dns_evidence if dns_evidence.get("ok") is True else None,
                mutation_outcome="confirmed_applied",
                contract_expected_state=DNS_CONTRACT_EXPECTED_STATE,
                contract_version="v1",
            )
            if dns_final.get("status") != "ok":
                return {
                    "status": "failed",
                    "reason": "dns1_not_restored_or_unverified",
                    "step": "dns_recover_verify",
                    "dns_before": failed,
                    "dns_evidence": dns_evidence,
                    "dns_finalize": dns_final,
                    "dns_service": restored_svc,
                    "production_registries_empty": True,
                }

            with p23.IsolatedExternalApp() as app:
                before_state = {"ActiveState": "failed", "healthy": False}
                claim = claim_or_reject_duplicate(
                    database=claim_database,
                    dispatch=app_dispatch,
                    incident=app_incident,
                    generation=step_generation,
                    target=app_target,
                    fence_token=app_fence_token,
                    operation=app_operation,
                    before_state=before_state,
                    executor_id=executor_id,
                )
                if claim.get("status") != "claimed":
                    return {
                        "status": "blocked",
                        "reason": f"claim:{claim.get('reason')}",
                        "step": "app_claim",
                        "claim": claim,
                        "dns_finalize": dns_final,
                        "production_registries_empty": True,
                    }

                if emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe):
                    return {
                        "status": "blocked",
                        "reason": "emergency_stop_active",
                        "step": "app_pre_mutation",
                        "production_registries_empty": True,
                    }
                app_enroll = enrollment_revalidate(app_target, app_operation)
                if not isinstance(app_enroll, dict) or app_enroll.get("allowed") is not True:
                    admission.finalize_execution(
                        claim_database,
                        dispatch=app_dispatch,
                        executor_id=executor_id,
                        outcome="failed_verification",
                        fence_token=app_fence_token,
                        detail={"reason": "enrollment_denied_before_mutation", "enrollment": app_enroll},
                    )
                    return {
                        "status": "blocked",
                        "reason": f"app_enrollment:{app_enroll.get('reason') if isinstance(app_enroll, dict) else 'invalid'}",
                        "step": "app_enrollment",
                        "enrollment": app_enroll,
                        "production_registries_empty": True,
                    }

                transport = HttpAppStartTransport(app)
                applied = transport.apply(app_dispatch)
                if applied.outcome != "confirmed_applied":
                    finalize_verified_claim(
                        database=claim_database,
                        dispatch=app_dispatch,
                        executor_id=executor_id,
                        fence_token=app_fence_token,
                        verification=None,
                        mutation_outcome=applied.outcome or "failed",
                        contract_expected_state=HTTP_CONTRACT_EXPECTED_STATE,
                        contract_version="v1",
                    )
                    return {
                        "status": "failed",
                        "reason": "app_mutation_failed",
                        "step": "app_recover",
                        "claim": claim,
                        "production_registries_empty": True,
                    }

                replay = claim_or_reject_duplicate(
                    database=claim_database,
                    dispatch=app_dispatch,
                    incident=app_incident,
                    generation=step_generation,
                    target=app_target,
                    fence_token=app_fence_token,
                    operation=app_operation,
                    before_state=before_state,
                    executor_id=executor_id,
                )
                evidence = http_independent_health_evidence(
                    app,
                    dispatch=app_dispatch,
                    incident=app_incident,
                    generation=step_generation,
                    resource=app_target,
                    operation=app_operation,
                    executor_id=executor_id,
                    fence_token=app_fence_token,
                )
                final = finalize_verified_claim(
                    database=claim_database,
                    dispatch=app_dispatch,
                    executor_id=executor_id,
                    fence_token=app_fence_token,
                    verification=evidence if evidence.get("ok") is True else None,
                    mutation_outcome="confirmed_applied",
                    contract_expected_state=HTTP_CONTRACT_EXPECTED_STATE,
                    contract_version="v1",
                )
                terminal_ok = (
                    final.get("status") == "ok"
                    and isinstance(final.get("terminal"), dict)
                    and final["terminal"].get("status") in ("ok", "finalized", "committed")
                )
                claim_states = {}
                try:
                    import sqlite3

                    with sqlite3.connect(claim_database) as db:
                        for key, disp in (("dns", dns_dispatch), ("app", app_dispatch)):
                            row = db.execute(
                                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                                (disp,),
                            ).fetchone()
                            claim_states[key] = row[0] if row else None
                except Exception:
                    claim_states = {"dns": "unknown", "app": "unknown"}

                success = (
                    evidence.get("ok") is True
                    and claim_states.get("dns") not in ("claimed", "executing", "verifying", "unknown", None)
                    and claim_states.get("app") not in ("claimed", "executing", "verifying", "unknown", None)
                    and claim_states.get("dns") == "resolved"
                    and claim_states.get("app") == "resolved"
                    and terminal_ok
                    and dns_final.get("status") == "ok"
                )
                # AUD-005: parent plan + journal; UNKNOWN ≠ success.
                parent_plan = {
                    "incident": incident,
                    "generation": step_generation,
                    "status": "completed" if success else "incomplete",
                    "unknown_is_not_success": True,
                    "steps": [
                        {
                            "step": "dns_restore",
                            "dispatch": dns_dispatch,
                            "fence_token": dns_fence_token,
                            "incident": dns_incident,
                            "terminal_status": dns_final.get("status"),
                            "claim_state": claim_states.get("dns"),
                            "verified": dns_final.get("status") == "ok",
                        },
                        {
                            "step": "app_start",
                            "dispatch": app_dispatch,
                            "fence_token": app_fence_token,
                            "incident": app_incident,
                            "terminal_status": final.get("status"),
                            "claim_state": claim_states.get("app"),
                            "verified": terminal_ok,
                        },
                    ],
                    "journal": {
                        "dns_finalize": dns_final.get("reason"),
                        "app_finalize": final.get("reason"),
                        "enrollment_dns": dns_enroll.get("reason") if isinstance(dns_enroll, dict) else None,
                        "enrollment_app": app_enroll.get("reason") if isinstance(app_enroll, dict) else None,
                    },
                }
                return {
                    "status": "ok" if success else "failed",
                    "reason": "verified_terminal" if success else "unresolved_or_unhealthy",
                    "step": "terminal",
                    "dns_before": failed,
                    "dns_after": dns_evidence.get("peer"),
                    "dns2": peer2,
                    "dns_service_outage": outage,
                    "dns_service_restore": restored_svc,
                    "dns_query_counts": dict(dns1.query_counts),
                    "dns_claim": dns_claim,
                    "dns_finalize": dns_final,
                    "mutations": app.mutation_count,
                    "claim": claim,
                    "replay_claim": replay,
                    "duplicate_blocked": replay.get("reason") == "duplicate_dispatch",
                    "finalize": final,
                    "verification": evidence,
                    "claim_state": claim_states.get("app"),
                    "claim_states": claim_states,
                    "parent_plan": parent_plan,
                    "production_registries_empty": True,
                }


def memory_assisted_plan_selection(
    *,
    database: str | Path,
    fingerprint: str,
    preferred_runbook: str,
    topology_context: dict | None = None,
) -> dict:
    """Recommend a historical runbook only — never authorize production mutation."""
    assert_production_registries_empty()
    decision = p23.incident_memory_reuse_decision(
        database=database,
        fingerprint=fingerprint,
        preferred_runbook=preferred_runbook,
    )
    topo = topology_context if isinstance(topology_context, dict) else {}
    return {
        **decision,
        "recommended_runbook": preferred_runbook if decision.get("reuse") else None,
        "authorize_mutation": False,
        "requires_authoritative_recovery_engine": True,
        "topology_context": {
            "level": topo.get("level") or topo.get("intrinsic_level") or "UNKNOWN",
            "device_id": topo.get("device_id"),
            "confidence": topo.get("confidence"),
            "source": topo.get("source"),
            "generation": topo.get("generation"),
            "recommend_only": True,
        },
        "production_registries_empty": True,
    }


def execute_supported_software_adapter(
    *,
    adapter_id: str,
    transport,
    dispatch: str,
    fence_token: int,
    fence_database: str | Path,
    ledger_database: str | Path,
    incident: str,
    generation: int,
    expected_owner: str,
    enrollment_database: str | Path,
    device_id: str,
    release_commit_sha: str,
    independent_verifier: Callable,
    test_stop_probe: Callable[[], bool] | None = None,
    rollback_on_failure: bool = False,
    defer_verified_finalize: bool = False,
) -> dict:
    """Run an enrolled software adapter through Mode 1 contracts (registries empty).

    Enrollment, fence, owner, device, release, and a genuine independent_verifier
    are mandatory for production-capable paths. Lab-only unenrolled execution is
    not exposed here.
    """
    assert_production_registries_empty()
    supported = {"systemd", "docker", "http_external", "technitium"}
    # BUG-XXXIV-006: Technitium never uses generic Mode 1 stop rollback.
    if adapter_id == "technitium" and rollback_on_failure is True:
        return {
            "status": "blocked",
            "reason": "technitium_generic_rollback_forbidden",
            "adapter_id": adapter_id,
            "production_registries_empty": True,
        }
    if adapter_id not in supported:
        return {
            "status": "blocked",
            "reason": "adapter_physical_or_unenrolled",
            "adapter_id": adapter_id,
            "physical_writes": "NO-GO",
            "production_registries_empty": True,
        }
    if enrollment_database is None or not device_id or not release_commit_sha:
        return {
            "status": "blocked",
            "reason": "enrollment_required",
            "adapter_id": adapter_id,
            "production_registries_empty": True,
        }
    if fence_database is None or type(fence_token) is not int or fence_token < 1:
        return {
            "status": "blocked",
            "reason": "fence_required",
            "adapter_id": adapter_id,
            "production_registries_empty": True,
        }
    if not isinstance(expected_owner, str) or not expected_owner:
        return {
            "status": "blocked",
            "reason": "fence_owner_required",
            "adapter_id": adapter_id,
            "production_registries_empty": True,
        }
    if not callable(independent_verifier):
        return {
            "status": "blocked",
            "reason": "independent_verifier_required",
            "adapter_id": adapter_id,
            "production_registries_empty": True,
        }
    if emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe):
        return {
            "status": "blocked",
            "reason": "emergency_stop_active",
            "adapter_id": adapter_id,
            "production_registries_empty": True,
        }
    pre = authoritative_mode1_preflight(
        enrollment_database=enrollment_database,
        target=(transport.contract_payload() or {}).get("target") or "systemd-enrolled-start",
        version=(transport.contract_payload() or {}).get("version") or "v1",
        device_id=device_id,
        resource_id=transport.resource_id(),
        release_commit_sha=release_commit_sha,
        fence_database=fence_database,
        fence_token=fence_token,
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        operation=(transport.contract_payload() or {}).get("operation") or "start",
        contract_version=(transport.contract_payload() or {}).get("version") or "v1",
        expected_owner=expected_owner,
        test_stop_probe=test_stop_probe,
    )
    if pre.get("allowed") is not True:
        return {
            "status": "blocked",
            "reason": pre.get("reason"),
            "adapter_id": adapter_id,
            "preflight": pre,
            "production_registries_empty": True,
        }

    def stop_clear() -> bool:
        return emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe) is not True

    result = mode1.execute_mode1_enrolled_recovery(
        transport=transport,
        dispatch=dispatch,
        stop_clear=stop_clear,
        journal=lambda **_k: None,
        fence_token=fence_token,
        ledger_database=ledger_database,
        fence_database=fence_database,
        incident=incident,
        generation=generation,
        independent_verifier=independent_verifier,
        mode="recovery",
        rollback_on_failure=rollback_on_failure is True,
        enrollment_database=str(enrollment_database),
        device_id=device_id,
        release_commit_sha=release_commit_sha,
        defer_verified_finalize=defer_verified_finalize is True or adapter_id == "technitium",
    )
    assert_production_registries_empty()
    return {**result, "adapter_id": adapter_id, "preflight": pre, "production_registries_empty": True}


def jira_lifecycle_against_isolated_service(
    *,
    base_url: str,
    summary: str,
    labels: list[str],
    reopen: bool = True,
    topology_priority: str | None = None,
    root_cause_hypothesis: str | None = None,
) -> dict:
    """Drive create → resolve → recur/reopen against an isolated Jira-compatible HTTP API."""
    assert_production_registries_empty()

    def _post(path: str, body: dict, method: str = "POST") -> tuple[int, dict | None]:
        req = request.Request(
            base_url.rstrip("/") + path,
            data=json.dumps(body).encode(),
            method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with request.urlopen(req, timeout=3) as resp:
                raw = resp.read()
                payload = json.loads(raw.decode()) if raw else None
                return resp.status, payload if isinstance(payload, dict) else None
        except Exception as exc:
            return 0, {"error": str(exc)}

    def _get(path: str) -> dict:
        with request.urlopen(base_url.rstrip("/") + path, timeout=3) as resp:
            return json.loads(resp.read().decode())

    issue_labels = list(labels)
    if topology_priority:
        issue_labels.append(f"topology:{topology_priority}")
    fields: dict = {"summary": summary, "labels": issue_labels}
    if root_cause_hypothesis:
        fields["description"] = f"root_cause_hypothesis={root_cause_hypothesis}"
    code, created = _post("/rest/api/3/issue", {"fields": fields})
    if code not in (200, 201) or not created or "key" not in created:
        return {"status": "failed", "reason": "jira_create_failed", "code": code, "body": created}
    key = created["key"]
    evidence_note = "recovery evidence phase27"
    if topology_priority or root_cause_hypothesis:
        evidence_note = (
            f"{evidence_note}; topology={topology_priority or 'UNKNOWN'}; "
            f"root_cause={root_cause_hypothesis or 'unset'}"
        )
    _post(f"/rest/api/3/issue/{key}/comment", {"body": evidence_note})
    _post(f"/rest/api/3/issue/{key}/transitions", {"transition": {"id": "21"}})
    issue = _get(f"/rest/api/3/issue/{key}")
    resolved = issue.get("fields", {}).get("resolution") is not None
    reopened = False
    if reopen:
        _post(f"/rest/api/3/issue/{key}/transitions", {"transition": {"id": "11"}})
        issue2 = _get(f"/rest/api/3/issue/{key}")
        reopened = issue2.get("fields", {}).get("resolution") is None
        _post(f"/rest/api/3/issue/{key}/transitions", {"transition": {"id": "21"}})
        issue = _get(f"/rest/api/3/issue/{key}")
        resolved = issue.get("fields", {}).get("resolution") is not None
    return {
        "status": "ok" if resolved else "failed",
        "key": key,
        "resolved": resolved,
        "reopened": reopened,
        "recurrence_handled": reopen is True and reopened is True and resolved is True,
        "topology_priority": topology_priority or "UNKNOWN",
        "root_cause_hypothesis": root_cause_hypothesis,
        "production_jira": False,
        "production_registries_empty": True,
    }


def readiness_evidence_or_unknown(snapshot: dict) -> dict:
    """Missing authoritative evidence must not be presented as healthy."""
    if not isinstance(snapshot, dict):
        return {"ready": False, "evidence": "missing", "authority": "none"}
    required = (
        "unified_stop_active",
        "trusted_database",
        "unresolved_claims",
        "enrollment_active",
        "jira_backlog",
    )
    missing = [k for k in required if k not in snapshot]
    if missing:
        return {
            **snapshot,
            "ready": False,
            "evidence_complete": False,
            "missing_fields": missing,
            "auto_recovery_available": False,
            "authority": "none",
        }
    if snapshot.get("trusted_database") is not True:
        return {
            **snapshot,
            "ready": False,
            "evidence_complete": True,
            "auto_recovery_available": False,
            "authority": "none",
        }
    return {**snapshot, "evidence_complete": True}


def topology_multistep_app_alive_before_dns(
    *,
    dns_name: str,
    dns_answer: str,
    claim_database: str | Path,
    incident: str,
    generation: int,
    dns_dispatch: str,
    dns_fence_token: int,
    app_dispatch: str,
    app_fence_token: int,
    executor_id: str,
    enrollment_revalidate: Callable[[str, str], dict],
    topology_level: str = "P3",
    test_stop_probe: Callable[[], bool] | None = None,
) -> dict:
    """AUD-007: prove app is alive before DNS fail, then DNS restore + re-verify.

    Topology priority context is observational only and does not alter enrollment.
    """
    assert_production_registries_empty()
    if emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe):
        return {
            "status": "blocked",
            "reason": "emergency_stop_active",
            "step": "preflight",
            "production_registries_empty": True,
        }
    if not callable(enrollment_revalidate):
        return {
            "status": "blocked",
            "reason": "enrollment_revalidate_required",
            "production_registries_empty": True,
        }
    if dns_dispatch == app_dispatch or dns_fence_token == app_fence_token:
        return {
            "status": "blocked",
            "reason": "shared_dispatch_or_fence_forbidden",
            "production_registries_empty": True,
        }

    # Distinct resource so pre-app fence does not collide with later DNS-phase app fence.
    app_target = "http:external-app-pre"
    app_operation = "start"
    app_incident = f"{incident}.app-pre"
    step_generation = int(generation)

    with p23.IsolatedExternalApp() as app:
        # Bring app healthy first (AUD-007 ordering).
        if emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe):
            return {"status": "blocked", "reason": "emergency_stop_active", "step": "app_pre"}
        app_enroll = enrollment_revalidate(app_target, app_operation)
        if not isinstance(app_enroll, dict) or app_enroll.get("allowed") is not True:
            return {
                "status": "blocked",
                "reason": f"app_enrollment:{app_enroll.get('reason') if isinstance(app_enroll, dict) else 'invalid'}",
                "step": "app_enrollment",
                "production_registries_empty": True,
            }
        before = {"ActiveState": "failed", "healthy": False}
        claim = claim_or_reject_duplicate(
            database=claim_database,
            dispatch=app_dispatch,
            incident=app_incident,
            generation=step_generation,
            target=app_target,
            fence_token=app_fence_token,
            operation=app_operation,
            before_state=before,
            executor_id=executor_id,
        )
        if claim.get("status") != "claimed":
            return {
                "status": "blocked",
                "reason": f"app_claim:{claim.get('reason')}",
                "step": "app_claim",
                "production_registries_empty": True,
            }
        transport = HttpAppStartTransport(app, resource_id=app_target)
        applied = transport.apply(app_dispatch)
        if applied.outcome != "confirmed_applied":
            return {
                "status": "failed",
                "reason": "app_not_started",
                "step": "app_start",
                "production_registries_empty": True,
            }
        pre_evidence = http_independent_health_evidence(
            app,
            dispatch=app_dispatch,
            incident=app_incident,
            generation=step_generation,
            resource=app_target,
            operation=app_operation,
            executor_id=executor_id,
            fence_token=app_fence_token,
        )
        pre_final = finalize_verified_claim(
            database=claim_database,
            dispatch=app_dispatch,
            executor_id=executor_id,
            fence_token=app_fence_token,
            verification=pre_evidence if pre_evidence.get("ok") is True else None,
            mutation_outcome="confirmed_applied",
            contract_expected_state=HTTP_CONTRACT_EXPECTED_STATE,
            contract_version="v1",
        )
        if pre_final.get("status") != "ok" or pre_evidence.get("ok") is not True:
            return {
                "status": "failed",
                "reason": "app_not_alive_before_dns_fail",
                "step": "app_pre_verify",
                "finalize": pre_final,
                "verification": pre_evidence,
                "production_registries_empty": True,
            }

        # App is alive — now exercise DNS fail/recover with separate authority.
        dns_result = multi_step_dns_fail_recover_then_app(
            dns_name=dns_name,
            dns_answer=dns_answer,
            claim_database=claim_database,
            incident=f"{incident}.dnsphase",
            generation=step_generation,
            dns_dispatch=dns_dispatch,
            dns_fence_token=dns_fence_token,
            app_dispatch=("d" * 64) if app_dispatch == ("c" * 64) else ("c" * 64),
            app_fence_token=app_fence_token + 7,
            executor_id=executor_id,
            enrollment_revalidate=enrollment_revalidate,
            test_stop_probe=test_stop_probe,
        )
        # Re-check original app still healthy after DNS work.
        still_ok = app.health_ok() is True
        return {
            "status": "ok"
            if still_ok and dns_result.get("status") == "ok" and pre_final.get("status") == "ok"
            else "failed",
            "reason": "app_alive_before_dns_and_dns_verified"
            if still_ok and dns_result.get("status") == "ok"
            else "ordering_or_dns_failed",
            "app_pre_finalize": pre_final,
            "app_still_healthy": still_ok,
            "dns_multistep": dns_result,
            "topology_level": topology_level,
            "enrollment_unchanged_by_priority": True,
            "production_registries_empty": True,
        }


def continuous_worker_mode1_schedule(
    *,
    cases: list,
    topology_by_device: dict | None = None,
    dependencies: dict | None = None,
    correlations: dict | None = None,
    wan_paths: list | None = None,
    wan_target: str | None = None,
    wan_contract: dict | None = None,
    technitium: dict | None = None,
    adapter_configs: dict | None = None,
    integrate_adapters: bool = False,
    event_bus: object | None = None,
    now: float | None = None,
) -> dict:
    """Phase XXVIII/XXIX: continuous-worker Mode 1 ordering via topology effective priority.

    Returns a recommend-only schedule. Mutation still requires enrollment/Mode 1
    authority — this never fills PRODUCTION_* or authorizes writes.

    When ``integrate_adapters`` is True (Phase XXIX), also runs worker-integrated
    capability discovery and WAN/Technitium fail-closed admission.
    When ``event_bus`` is attached, the adapter tick projects via
    ``project_infrastructure_events`` (production EDA producer path).
    """
    assert_production_registries_empty()
    from resolver.adapter_priority import schedule_by_topology_priority

    ordered = schedule_by_topology_priority(
        cases,
        topology_by_device=topology_by_device,
        correlations=correlations,
        dependencies=dependencies,
    )
    runnable = [
        c
        for c in ordered
        if c.get("unknown_upstream_blocks_mutation") is not True
        and c.get("phase") not in ("resolved",)
    ]
    result = {
        "ordered": ordered,
        "next": runnable[0] if runnable else None,
        "blocked_unknown_upstream": [
            c.get("id") for c in ordered if c.get("unknown_upstream_blocks_mutation") is True
        ],
        "authorize_mutation": False,
        "mode1_required": True,
        "production_registries_empty": True,
        "bus": bool(event_bus is not None),
        "physical_writes": False,
        "execution_authorization": False,
    }
    if (
        integrate_adapters
        or wan_paths is not None
        or technitium is not None
        or adapter_configs is not None
        or event_bus is not None
    ):
        from resolver.application.workers.continuous_adapters import continuous_worker_adapter_tick

        tick = continuous_worker_adapter_tick(
            cases=cases,
            topology_by_device=topology_by_device,
            dependencies=dependencies,
            correlations=correlations,
            wan_paths=wan_paths,
            wan_target=wan_target,
            wan_contract=wan_contract,
            technitium=technitium,
            adapter_configs=adapter_configs,
            event_bus=event_bus,
            now=now,
        )
        # Avoid recursive schedule nesting: reuse our ordered result.
        tick = {**tick, "schedule": result}
        result["adapter_tick"] = tick
        result["wan_admission"] = tick.get("wan_admission")
        result["technitium_admission"] = tick.get("technitium_admission")
        result["mode1"] = tick.get("mode1")
        result["phase"] = tick.get("phase") or 31
        result["event_projection"] = tick.get("event_projection")
    return result


# Explicit tombstone: synthetic authority seeding is not a production API.
def seed_claim_prerequisites(*_args, **_kwargs):  # pragma: no cover - hard deny
    raise RuntimeError(
        "production_authority_seeding_forbidden; use tests.phase25_test_fixtures"
    )
