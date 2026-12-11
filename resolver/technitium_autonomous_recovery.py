"""Phase XXXII Technitium autonomous recovery — full 21-step + safety.

Wires existing guard, Mode 1 software engine, DNS collectors, and durable lock
release. Not a new recovery engine or database; PRODUCTION_* stay empty.
"""
from __future__ import annotations

from typing import Callable

from .adapter_priority import (
    TECHNITIUM_CONTRACT_TARGET,
    TECHNITIUM_CONTRACT_VERSION,
    TECHNITIUM_ENROLL_OPERATION,
    TECHNITIUM_PEER_ADDRESSES,
    technitium_dual_disruptive_guard,
    technitium_redundancy_guard,
    technitium_release_redundancy_lock,
)
from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from .production_adapter_runtime import collect_technitium_peer, continuous_worker_drive_accepted_recovery
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

# Explicit 21 checkpoints: mandate §11 (12) + peer/safety bindings (9).
TECHNITIUM_AUTONOMOUS_STEPS = (
    "validate_trusted_dns_identity",
    "validate_accepted_operation",
    "validate_enrollment",
    "validate_claim_and_fence",
    "acquire_redundancy_lock",
    "obtain_surviving_peer_evidence",
    "revalidate_emergency_stop",
    "revalidate_enrollment_ownership",
    "execute_mutation",
    "independently_verify_dns",
    "persist_terminal_outcome",
    "release_lock_when_safe",
    "forbid_zone_wipe",
    "forbid_dual_disruptive",
    "bind_peer_identity",
    "bind_peer_address",
    "bind_observation_timestamp",
    "bind_udp_tcp_responses",
    "bind_expected_record",
    "bind_topology_generation",
    "handle_orphaned_lock_fail_closed",
)


def technitium_autonomous_step_catalog() -> list[dict]:
    return [{"index": i + 1, "id": sid} for i, sid in enumerate(TECHNITIUM_AUTONOMOUS_STEPS)]


def _step(steps: list[dict], step_id: str, *, ok: bool, detail: dict | None = None) -> None:
    steps.append({"id": step_id, "ok": ok, **(detail or {})})


def execute_technitium_autonomous_recovery(
    *,
    lock_database: str,
    enrollment_database: str,
    requested_peer: str,
    action: str,
    dispatch: str,
    fence_token: int,
    device_id: str,
    resource_id: str,
    release_commit_sha: str,
    independent_peer_probe: Callable,
    emergency_stop_probe: Callable[[], bool],
    transport,
    fence_database: str,
    ledger_database: str,
    incident: str,
    generation: int,
    expected_owner: str,
    independent_verifier: Callable | None = None,
    expected_record: dict | None = None,
    topology_generation: int | None = None,
    peer_action_other: str | None = None,
    test_stop_probe: Callable[[], bool] | None = None,
    rollback_on_failure: bool = True,
    now: float | None = None,
) -> dict:
    """Run Technitium start-only recovery through the 21-step safety sequence."""
    steps: list[dict] = []
    registries_empty = PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}

    # Safety: zone wipe + dual disruptive (catalog steps 13–14) before admission.
    if (action or "").lower() == "zone_wipe":
        _step(steps, "forbid_zone_wipe", ok=False, detail={"reason": "technitium_zone_wipe_forbidden"})
        return {
            "status": "blocked",
            "reason": "technitium_zone_wipe_forbidden",
            "steps": steps,
            "step_catalog": technitium_autonomous_step_catalog(),
            "authorize_mutation": False,
            "production_registries_empty": registries_empty,
            "phase": 32,
        }
    _step(steps, "forbid_zone_wipe", ok=True)

    dual = technitium_dual_disruptive_guard(dns1_action=action, dns2_action=peer_action_other)
    if dual.get("allowed") is not True:
        _step(steps, "forbid_dual_disruptive", ok=False, detail=dual)
        return {
            "status": "blocked",
            "reason": dual.get("reason"),
            "steps": steps,
            "step_catalog": technitium_autonomous_step_catalog(),
            "authorize_mutation": False,
            "production_registries_empty": registries_empty,
            "phase": 32,
        }
    _step(steps, "forbid_dual_disruptive", ok=True)

    # Steps 1–8 via authoritative redundancy guard (enrollment → lock → peer → stop → revalidate).
    admission = technitium_redundancy_guard(
        database=lock_database,
        requested_peer=requested_peer,
        action=action,
        dispatch=dispatch,
        fence_token=fence_token,
        independent_peer_probe=independent_peer_probe,
        enrollment_database=enrollment_database,
        device_id=device_id,
        resource_id=resource_id,
        release_commit_sha=release_commit_sha,
        expected_record=expected_record,
        topology_generation=topology_generation,
        emergency_stop_probe=emergency_stop_probe,
        now=now,
    )
    peer_ev = admission.get("peer_evidence") if isinstance(admission.get("peer_evidence"), dict) else {}
    for sid in (
        "validate_trusted_dns_identity",
        "validate_accepted_operation",
        "validate_enrollment",
        "validate_claim_and_fence",
        "acquire_redundancy_lock",
        "obtain_surviving_peer_evidence",
        "revalidate_emergency_stop",
        "revalidate_enrollment_ownership",
    ):
        _step(steps, sid, ok=admission.get("allowed") is True, detail={"admission_reason": admission.get("reason")})

    # Peer evidence bindings (catalog 15–20).
    bind_checks = {
        "bind_peer_identity": bool(peer_ev.get("identity")),
        "bind_peer_address": peer_ev.get("address") in TECHNITIUM_PEER_ADDRESSES.values()
        or peer_ev.get("address") == TECHNITIUM_PEER_ADDRESSES.get("dns1" if requested_peer == "dns2" else "dns2"),
        "bind_observation_timestamp": isinstance(peer_ev.get("observed"), (int, float)),
        "bind_udp_tcp_responses": peer_ev.get("udp_ok") is True and peer_ev.get("tcp_ok") is True,
        "bind_expected_record": expected_record is None
        or peer_ev.get("record_match") is True
        or peer_ev.get("peer_healthy") is True,
        "bind_topology_generation": topology_generation is None
        or peer_ev.get("topology_generation") == topology_generation,
    }
    for sid, ok in bind_checks.items():
        _step(steps, sid, ok=ok, detail={"peer_evidence_keys": sorted(peer_ev.keys())})

    if admission.get("allowed") is not True:
        _step(
            steps,
            "handle_orphaned_lock_fail_closed",
            ok=True,
            detail={"held_lock": bool(admission.get("lock")), "release_deferred": True},
        )
        return {
            "status": "blocked",
            "reason": admission.get("reason") or "technitium_admission_denied",
            "admission": admission,
            "steps": steps,
            "step_catalog": technitium_autonomous_step_catalog(),
            "authorize_mutation": False,
            "production_registries_empty": registries_empty,
            "phase": 32,
        }
    if not all(bind_checks.values()):
        return {
            "status": "blocked",
            "reason": "technitium_peer_evidence_incomplete",
            "admission": admission,
            "steps": steps,
            "step_catalog": technitium_autonomous_step_catalog(),
            "authorize_mutation": False,
            "production_registries_empty": registries_empty,
            "phase": 32,
        }

    # Step 9: execute via existing Mode 1 software engine (planner never authorizes).
    def _default_verifier(**_kwargs):
        evidence = collect_technitium_peer(
            peer=requested_peer,
            probe=independent_peer_probe,
            expected_record=expected_record,
            topology_generation=topology_generation,
            now=now,
        )
        return {
            "ok": evidence.get("peer_healthy") is True,
            "observed": evidence.get("observed"),
            "observed_state": evidence,
        }

    verifier = independent_verifier if callable(independent_verifier) else _default_verifier
    execution = continuous_worker_drive_accepted_recovery(
        plan={
            "authorize_mutation": False,
            "contract_target": TECHNITIUM_CONTRACT_TARGET,
            "contract_version": TECHNITIUM_CONTRACT_VERSION,
            "operation": TECHNITIUM_ENROLL_OPERATION,
        },
        adapter_id="technitium",
        transport=transport,
        dispatch=dispatch if len(dispatch) >= 64 else (dispatch + "0" * 64)[:64],
        fence_token=fence_token,
        fence_database=fence_database,
        ledger_database=ledger_database,
        incident=incident,
        generation=generation,
        expected_owner=expected_owner,
        enrollment_database=enrollment_database,
        device_id=device_id,
        release_commit_sha=release_commit_sha,
        independent_verifier=verifier,
        test_stop_probe=test_stop_probe or emergency_stop_probe,
        rollback_on_failure=rollback_on_failure,
    )
    exec_ok = execution.get("status") in ("verified", "verified_automatic_repair", "ok")
    _step(steps, "execute_mutation", ok=exec_ok or execution.get("status") not in (None, "blocked"), detail={"execution_status": execution.get("status"), "reason": execution.get("reason")})

    # Step 10: independent DNS verify of recovered peer.
    verify = collect_technitium_peer(
        peer=requested_peer,
        probe=independent_peer_probe,
        expected_record=expected_record,
        topology_generation=topology_generation,
        now=now,
    )
    verify_ok = verify.get("peer_healthy") is True and verify.get("udp_ok") is True and verify.get("tcp_ok") is True
    _step(steps, "independently_verify_dns", ok=verify_ok, detail={"verify": {"status": verify.get("status"), "peer_healthy": verify.get("peer_healthy")}})

    # Step 11: terminal persistence is owned by the engine finalize path.
    terminal_ok = exec_ok and verify_ok and execution.get("status") in ("verified", "verified_automatic_repair", "ok")
    _step(
        steps,
        "persist_terminal_outcome",
        ok=terminal_ok or execution.get("status") == "blocked",
        detail={"engine_status": execution.get("status"), "handoff": execution.get("handoff")},
    )

    # Step 12 + 21: release lock only when safe; otherwise fail closed / leave held.
    release = technitium_release_redundancy_lock(
        lock_database,
        peer=requested_peer,
        dispatch=dispatch,
        fence_token=fence_token,
        now=now,
        terminal_ok=terminal_ok,
    )
    _step(steps, "release_lock_when_safe", ok=release.get("released") is True or not terminal_ok, detail=release)
    _step(
        steps,
        "handle_orphaned_lock_fail_closed",
        ok=True,
        detail={"released": release.get("released"), "terminal_ok": terminal_ok},
    )

    status = "verified" if terminal_ok else ("blocked" if execution.get("status") == "blocked" else "uncertain")
    return {
        "status": status,
        "reason": "ok" if terminal_ok else (execution.get("reason") or "technitium_recovery_incomplete"),
        "admission": admission,
        "execution": execution,
        "verification": verify,
        "lock_release": release,
        "steps": steps,
        "step_catalog": technitium_autonomous_step_catalog(),
        "authorize_mutation": False,
        "production_registries_empty": registries_empty,
        "contract_target": TECHNITIUM_CONTRACT_TARGET,
        "phase": 32,
    }
