"""Phase XXXIII Technitium autonomous recovery — 21-step + BUG-001..007 fixes.

Wires existing guard, Mode 1 software engine, DNS collectors, authoritative DNS
reservation, and durable lock release. Not a new recovery engine or database;
PRODUCTION_* stay empty.
"""
from __future__ import annotations

import math
import re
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
from .production_adapter_runtime import TECHNITIUM_PEER_IDENTITY, collect_technitium_peer, continuous_worker_drive_accepted_recovery
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

DISPATCH_HEX = re.compile(r"^[a-f0-9]{64}$")
VERIFIED_STATUSES = frozenset({"verified", "verified_automatic_repair"})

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


def _blocked(
    *,
    reason: str,
    steps: list[dict],
    registries_empty: bool,
    admission: dict | None = None,
    extra: dict | None = None,
) -> dict:
    out = {
        "status": "blocked",
        "reason": reason,
        "steps": steps,
        "step_catalog": technitium_autonomous_step_catalog(),
        "authorize_mutation": False,
        "production_registries_empty": registries_empty,
        "phase": 33,
        "verified": False,
    }
    if admission is not None:
        out["admission"] = admission
    if extra:
        out.update(extra)
    return out


def _fresh_observation(observed, *, now: float) -> bool:
    return (
        type(observed) in (int, float)
        and math.isfinite(observed)
        and type(now) in (int, float)
        and math.isfinite(now)
        and 0 <= now - float(observed) <= 15
    )


def _peer_bind_checks(
    peer_ev: dict,
    *,
    surviving_peer: str,
    expected_record: dict | None,
    topology_generation: int | None,
    now: float,
) -> dict[str, bool]:
    meta = TECHNITIUM_PEER_IDENTITY.get(surviving_peer) or {}
    expected_addr = TECHNITIUM_PEER_ADDRESSES.get(surviving_peer)
    expected = expected_record if isinstance(expected_record, dict) else {}
    return {
        "bind_peer_identity": peer_ev.get("identity") == meta.get("label"),
        "bind_peer_address": peer_ev.get("address") == expected_addr,
        "bind_observation_timestamp": _fresh_observation(peer_ev.get("observed"), now=now),
        "bind_udp_tcp_responses": peer_ev.get("udp_ok") is True and peer_ev.get("tcp_ok") is True,
        "bind_expected_record": (
            isinstance(expected.get("name"), str)
            and bool(expected.get("name"))
            and isinstance(expected.get("expected_a"), str)
            and bool(expected.get("expected_a"))
            and peer_ev.get("record_match") is True
        ),
        "bind_topology_generation": (
            type(topology_generation) is int
            and topology_generation >= 1
            and peer_ev.get("topology_generation") == topology_generation
        ),
        "bind_verifier_id": isinstance(peer_ev.get("verifier_id"), str) and bool(str(peer_ev.get("verifier_id")).strip()),
    }


def _collect_both_dns(
    *,
    probe: Callable | None,
    expected_record: dict | None,
    topology_generation: int | None,
    now: float | None,
) -> dict:
    """BUG-003: independently verify both DNS1 and DNS2 after mutation."""
    peers = {}
    for peer in ("dns1", "dns2"):
        peers[peer] = collect_technitium_peer(
            peer=peer,
            probe=probe,
            expected_record=expected_record,
            topology_generation=topology_generation,
            now=now,
        )
    ok = all(
        row.get("peer_healthy") is True and row.get("udp_ok") is True and row.get("tcp_ok") is True
        for row in peers.values()
    )
    return {"ok": ok, "dns1": peers["dns1"], "dns2": peers["dns2"], "both_peers": True}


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
    independent_peer_probe: Callable | None,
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
    reservation_database: str | None = None,
) -> dict:
    """Run Technitium start-only recovery through the 21-step safety sequence."""
    import time as _time

    steps: list[dict] = []
    stamp = _time.time() if now is None else float(now)
    registries_empty = PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}

    # BUG-001: never pad short dispatch — require exact 64-hex.
    if not isinstance(dispatch, str) or not DISPATCH_HEX.fullmatch(dispatch):
        _step(steps, "validate_claim_and_fence", ok=False, detail={"reason": "dispatch_pad_forbidden"})
        return _blocked(reason="dispatch_pad_forbidden", steps=steps, registries_empty=registries_empty)

    # BUG-006: start-only — reject restart/stop/zone_wipe before admission.
    act = (action or "").lower()
    if act == "zone_wipe":
        _step(steps, "forbid_zone_wipe", ok=False, detail={"reason": "technitium_zone_wipe_forbidden"})
        return _blocked(reason="technitium_zone_wipe_forbidden", steps=steps, registries_empty=registries_empty)
    _step(steps, "forbid_zone_wipe", ok=True)
    if act != "start":
        _step(steps, "validate_accepted_operation", ok=False, detail={"reason": "technitium_start_only", "action": act})
        return _blocked(reason="technitium_start_only", steps=steps, registries_empty=registries_empty)

    dual = technitium_dual_disruptive_guard(dns1_action=action, dns2_action=peer_action_other)
    if dual.get("allowed") is not True:
        _step(steps, "forbid_dual_disruptive", ok=False, detail=dual)
        return _blocked(reason=str(dual.get("reason") or "dual_technitium_disruptive_forbidden"), steps=steps, registries_empty=registries_empty)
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
        now=stamp,
    )
    peer_ev = admission.get("peer_evidence") if isinstance(admission.get("peer_evidence"), dict) else {}
    surviving = "dns2" if requested_peer == "dns1" else "dns1"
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

    # BUG-004/005: peer evidence bindings must match collector contract.
    bind_checks = _peer_bind_checks(
        peer_ev,
        surviving_peer=surviving,
        expected_record=expected_record,
        topology_generation=topology_generation,
        now=stamp,
    )
    for sid in (
        "bind_peer_identity",
        "bind_peer_address",
        "bind_observation_timestamp",
        "bind_udp_tcp_responses",
        "bind_expected_record",
        "bind_topology_generation",
    ):
        _step(steps, sid, ok=bool(bind_checks.get(sid)), detail={"peer_evidence_keys": sorted(peer_ev.keys())})

    if admission.get("allowed") is not True:
        _step(
            steps,
            "handle_orphaned_lock_fail_closed",
            ok=True,
            detail={"held_lock": bool(admission.get("lock")), "release_deferred": True},
        )
        return _blocked(
            reason=str(admission.get("reason") or "technitium_admission_denied"),
            steps=steps,
            registries_empty=registries_empty,
            admission=admission,
        )
    if not all(bind_checks.values()):
        return _blocked(
            reason="technitium_peer_evidence_incomplete",
            steps=steps,
            registries_empty=registries_empty,
            admission=admission,
            extra={"bind_checks": bind_checks},
        )

    # Authoritative DNS reservation (durable orchestration ledger) before mutation.
    reservation = None
    if reservation_database:
        from .recovery_orchestration import reserve_authoritative_dns_peer

        try:
            reservation = reserve_authoritative_dns_peer(
                reservation_database,
                peer=requested_peer,
                incident=incident,
                generation=generation,
                dispatch=dispatch,
                now=stamp,
            )
        except Exception as exc:
            reservation = type(exc).__name__
        if reservation != "claimed":
            return _blocked(
                reason="dns_reservation_denied",
                steps=steps,
                registries_empty=registries_empty,
                admission=admission,
                extra={"reservation": reservation},
            )

    # Step 9: execute via existing Mode 1 software engine (planner never authorizes).
    # Engine may finalize its own ledger markers; catalog verified waits for Step 10 (BUG-007).
    def _default_verifier(**_kwargs):
        evidence = collect_technitium_peer(
            peer=requested_peer,
            probe=independent_peer_probe,
            expected_record=expected_record,
            topology_generation=topology_generation,
            now=stamp,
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
        dispatch=dispatch,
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
    # BUG-002: ok ≠ verified — only explicit verified statuses count.
    engine_verified = execution.get("status") in VERIFIED_STATUSES
    engine_applied = execution.get("status") not in (None, "blocked")
    _step(
        steps,
        "execute_mutation",
        ok=engine_applied,
        detail={"execution_status": execution.get("status"), "reason": execution.get("reason"), "ok_is_not_verified": True},
    )

    # Step 10: independent BOTH-DNS verify (BUG-003) — required before resolve (BUG-007).
    verify = _collect_both_dns(
        probe=independent_peer_probe,
        expected_record=expected_record,
        topology_generation=topology_generation,
        now=stamp,
    )
    verify_ok = verify.get("ok") is True
    _step(
        steps,
        "independently_verify_dns",
        ok=verify_ok,
        detail={
            "both_peers": True,
            "dns1": {"peer_healthy": verify["dns1"].get("peer_healthy"), "status": verify["dns1"].get("status")},
            "dns2": {"peer_healthy": verify["dns2"].get("peer_healthy"), "status": verify["dns2"].get("status")},
        },
    )

    # Durable rollback ownership / quarantine when engine claimed verified but DNS proof failed.
    ledger_action = None
    if engine_verified and not verify_ok:
        try:
            from .software_recovery_ledger import quarantine as ledger_quarantine

            ledger_quarantine(
                ledger_database,
                dispatch=dispatch,
                reason="technitium_verify_before_resolve_failed",
                detail="both_dns_verify_failed_after_engine_verified",
                fence_database=fence_database,
            )
            ledger_action = "quarantined"
        except Exception as exc:
            ledger_action = type(exc).__name__

    # BUG-007: terminal verified only after both-DNS proof; engine "ok" never promotes.
    terminal_ok = engine_verified and verify_ok
    _step(
        steps,
        "persist_terminal_outcome",
        ok=terminal_ok,
        detail={
            "engine_status": execution.get("status"),
            "engine_verified": engine_verified,
            "both_dns_verified": verify_ok,
            "handoff": execution.get("handoff"),
            "ledger_action": ledger_action,
            "verify_before_resolve": True,
        },
    )

    # Step 12 + 21: release lock only when safe; otherwise fail closed / leave held.
    release = technitium_release_redundancy_lock(
        lock_database,
        peer=requested_peer,
        dispatch=dispatch,
        fence_token=fence_token,
        now=stamp,
        terminal_ok=terminal_ok,
    )
    _step(steps, "release_lock_when_safe", ok=release.get("released") is True or not terminal_ok, detail=release)
    _step(
        steps,
        "handle_orphaned_lock_fail_closed",
        ok=True,
        detail={"released": release.get("released"), "terminal_ok": terminal_ok},
    )

    if reservation_database and reservation == "claimed" and not terminal_ok:
        try:
            from .recovery_orchestration import settle_recovery_reservation
            import sqlite3
            from contextlib import closing

            with closing(sqlite3.connect(reservation_database)) as db, db:
                settle_recovery_reservation(db, incident, generation, "escalated", stamp)
        except Exception:
            pass

    status = "verified" if terminal_ok else ("blocked" if execution.get("status") == "blocked" else "uncertain")
    return {
        "status": status,
        "verified": terminal_ok,
        "reason": "ok" if terminal_ok else (execution.get("reason") or "technitium_recovery_incomplete"),
        "admission": admission,
        "execution": execution,
        "verification": verify,
        "lock_release": release,
        "reservation": reservation,
        "ledger_action": ledger_action,
        "steps": steps,
        "step_catalog": technitium_autonomous_step_catalog(),
        "authorize_mutation": False,
        "production_registries_empty": registries_empty,
        "contract_target": TECHNITIUM_CONTRACT_TARGET,
        "phase": 33,
        "ok_is_not_verified": True,
        "start_only": True,
        "both_dns_verify": True,
        "verify_before_resolve": True,
    }
