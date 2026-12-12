"""Technitium autonomous recovery — real verifier + atomic DNS gates.

Compatibility module retained for historical imports. New code should import
``resolver.technitium_recovery`` (canonical name).

Wires existing guard, Mode 1 software engine, DNS collectors, mandatory atomic
authoritative DNS reservation, deferred ledger-bound verified finalize, settle
before lock release. Not a new recovery engine or database; PRODUCTION_* stay empty.
No fabricated ActiveState / verified_repair synthetic evidence.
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
        "phase": 36,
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


def both_dns_health_contract(
    *,
    probe: Callable | None,
    expected_record: dict | None,
    topology_generation: int | None,
    now: float | None,
    not_before: float | None = None,
) -> dict:
    """Shared both-DNS health contract for .36/.23 (UDP+TCP+fresh+identity)."""
    peers = {}
    for peer in ("dns1", "dns2"):
        peers[peer] = collect_technitium_peer(
            peer=peer,
            probe=probe,
            expected_record=expected_record,
            topology_generation=topology_generation,
            now=now,
        )
    ok = True
    reasons = []
    for peer, row in peers.items():
        if row.get("peer_healthy") is not True or row.get("udp_ok") is not True or row.get("tcp_ok") is not True:
            ok = False
            reasons.append(f"{peer}:unhealthy")
            continue
        observed = row.get("observed")
        if not_before is not None:
            if type(observed) not in (int, float) or float(observed) < float(not_before):
                ok = False
                reasons.append(f"{peer}:stale_pre_mutation")
        elif not _fresh_observation(observed, now=float(now if now is not None else 0)):
            ok = False
            reasons.append(f"{peer}:stale")
    return {
        "ok": ok,
        "dns1": peers["dns1"],
        "dns2": peers["dns2"],
        "both_peers": True,
        "contract": "both_dns_health_v1",
        "reasons": reasons,
        "addresses": {"dns1": "192.168.7.36", "dns2": "192.168.7.23"},
    }


def _collect_both_dns(**kwargs) -> dict:
    return both_dns_health_contract(**kwargs)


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
    rollback_on_failure: bool = False,
    now: float | None = None,
    post_now: float | None = None,
    reservation_database: str | None = None,
) -> dict:
    """Run Technitium start-only recovery through the 21-step safety sequence."""
    import time as _time

    steps: list[dict] = []
    stamp = _time.time() if now is None else float(now)
    registries_empty = PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}
    # BUG-XXXIV-006: never arm generic Technitium stop rollback.
    rollback_on_failure = False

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

    # BUG-XXXIV-003: reservation DB is mandatory before admission/mutation.
    if not reservation_database:
        return _blocked(reason="dns_reservation_required", steps=steps, registries_empty=registries_empty)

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

    # BUG-XXXIV-003: claim authoritative DNS reservation + global redundancy exclusion.
    # Flatten-safe sibling import (same implementation SqliteReservationGateway wraps).
    from .recovery_orchestration import (
        require_durable_rollback_ownership,
        reserve_authoritative_dns_peer,
    )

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

    # BUG-XXXV-006: durable ledger ownership fail-closed before mutation.
    try:
        import sqlite3
        from contextlib import closing
        from pathlib import Path as _Path

        from .software_recovery_ledger import ensure_initialized

        fence_path = _Path(fence_database)
        if not fence_path.is_absolute():
            raise ValueError("fence_path_not_absolute")
        fence_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(str(fence_path))) as fdb, fdb:
            fdb.execute("CREATE TABLE IF NOT EXISTS platform_fences(token INTEGER)")
        ensure_initialized(ledger_database, fence_database=fence_database)
    except Exception as exc:
        return _blocked(
            reason="ledger_unavailable",
            steps=steps,
            registries_empty=registries_empty,
            admission=admission,
            extra={"reservation": reservation, "detail": type(exc).__name__},
        )
    ownership_pre = require_durable_rollback_ownership(
        ledger_database, dispatch=dispatch, fence_database=fence_database, now=stamp
    )
    if ownership_pre.get("allowed") is not True:
        return _blocked(
            reason=str(ownership_pre.get("reason") or "durable_ownership_required"),
            steps=steps,
            registries_empty=registries_empty,
            admission=admission,
            extra={"ownership": ownership_pre, "reservation": reservation},
        )

    # BUG-XXXV-007: real mutation timestamp boundaries (wall clock unless post_now injected).
    mutation_started = _time.time() if now is None else float(now)

    # Step 9: Mode 1 engine with deferred verified finalize; real DNS verifier (BUG-XXXV-001).
    def _default_verifier(phase=None, **_kwargs):
        from resolver.application.orchestration.runtime_integration import DNS_CONTRACT_EXPECTED_STATE

        observed_at = _time.time()
        evidence = collect_technitium_peer(
            peer=requested_peer,
            probe=independent_peer_probe,
            expected_record=expected_record,
            topology_generation=topology_generation,
            now=observed_at,
        )
        healthy = (
            evidence.get("peer_healthy") is True
            and evidence.get("udp_ok") is True
            and evidence.get("tcp_ok") is True
        )
        # DNS-shaped observed_state only — never fabricate ActiveState.
        observed_state = {
            "udp_ok": evidence.get("udp_ok") is True,
            "tcp_ok": evidence.get("tcp_ok") is True,
            "peer_healthy": healthy,
        }
        for key in DNS_CONTRACT_EXPECTED_STATE:
            observed_state.setdefault(key, False)
        return {
            "ok": healthy,
            "observed": observed_at,
            "observed_state": observed_state,
            "source": "trusted_probe",
            "phase": phase,
            "peer_evidence": evidence,
            "contract_expected_state": dict(DNS_CONTRACT_EXPECTED_STATE),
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
        rollback_on_failure=False,
        defer_verified_finalize=True,
    )
    # Engine must not durable-finalize verified before both-DNS (BUG-XXXIV-001).
    engine_verified_early = execution.get("status") in VERIFIED_STATUSES and execution.get("deferred_verified_finalize") is not True
    engine_applied = execution.get("status") in ("applied", "verified", "verified_automatic_repair") or (
        execution.get("deferred_verified_finalize") is True
    )
    _step(
        steps,
        "execute_mutation",
        ok=engine_applied and not engine_verified_early,
        detail={
            "execution_status": execution.get("status"),
            "reason": execution.get("reason"),
            "deferred_verified_finalize": execution.get("deferred_verified_finalize") is True,
            "ok_is_not_verified": True,
        },
    )
    if engine_verified_early:
        try:
            from .software_recovery_ledger import quarantine as ledger_quarantine

            ledger_quarantine(
                ledger_database,
                dispatch=dispatch,
                reason="technitium_finalize_before_dns_verify",
                detail="engine_verified_before_both_dns",
                fence_database=fence_database,
            )
        except Exception:
            pass
        return _blocked(
            reason="finalize_before_dns_verify",
            steps=steps,
            registries_empty=registries_empty,
            admission=admission,
            extra={"execution": execution, "reservation": reservation},
        )

    # BUG-XXXV-007: post-mutation stamp is wall clock or explicit post_now (never now+ε).
    mutation_completed = float(post_now) if post_now is not None else _time.time()
    if mutation_completed < mutation_started:
        return _blocked(
            reason="mutation_timestamp_boundary_invalid",
            steps=steps,
            registries_empty=registries_empty,
            admission=admission,
            extra={"execution": execution, "reservation": reservation},
        )
    verify = both_dns_health_contract(
        probe=independent_peer_probe,
        expected_record=expected_record,
        topology_generation=topology_generation,
        now=mutation_completed,
        not_before=mutation_started,
    )
    verify_ok = verify.get("ok") is True
    _step(
        steps,
        "independently_verify_dns",
        ok=verify_ok,
        detail={
            "both_peers": True,
            "post_mutation": True,
            "not_before": mutation_started,
            "dns1": {"peer_healthy": verify["dns1"].get("peer_healthy"), "status": verify["dns1"].get("status")},
            "dns2": {"peer_healthy": verify["dns2"].get("peer_healthy"), "status": verify["dns2"].get("status")},
            "reasons": verify.get("reasons"),
        },
    )

    ledger_action = None
    promote = None
    if engine_applied and verify_ok:
        from .software_rollback_contracts import promote_deferred_software_verified

        promote = promote_deferred_software_verified(
            ledger_database=ledger_database,
            fence_database=fence_database,
            dispatch=dispatch,
            fence_token=fence_token,
            incident=incident,
            generation=generation,
            target=resource_id,
            operation=TECHNITIUM_ENROLL_OPERATION,
            contract_sha256=execution.get("contract_sha256") or "",
            before_state=execution.get("before") if isinstance(execution.get("before"), dict) else {},
            after_state=verify,
            evidence={"both_dns": verify, "source": "independent_probe"},
        )
        ledger_action = "promoted_verified" if promote.get("verified") is True else promote.get("reason")
    elif engine_applied and not verify_ok:
        try:
            from .software_recovery_ledger import quarantine as ledger_quarantine

            ledger_quarantine(
                ledger_database,
                dispatch=dispatch,
                reason="technitium_verify_before_finalize_failed",
                detail="both_dns_verify_failed_while_applied",
                fence_database=fence_database,
            )
            ledger_action = "quarantined"
        except Exception as exc:
            ledger_action = type(exc).__name__

    # BUG-XXXIV-007: authoritative terminal only after durable verified promotion.
    terminal_ok = (
        engine_applied
        and verify_ok
        and isinstance(promote, dict)
        and promote.get("verified") is True
        and not engine_verified_early
    )
    _step(
        steps,
        "persist_terminal_outcome",
        ok=terminal_ok,
        detail={
            "engine_status": execution.get("status"),
            "both_dns_verified": verify_ok,
            "promote": promote,
            "handoff": execution.get("handoff"),
            "ledger_action": ledger_action,
            "verify_before_finalize": True,
            "lifecycle": "applied→verified" if terminal_ok else "applied→quarantine_or_hold",
        },
    )

    # BUG-XXXV-005/004: settle reservation from ledger verified BEFORE lock release.
    # Never invent verified_repair rows on the reservation DB.
    from .recovery_orchestration import settle_authoritative_dns_reservation

    reservation_lifecycle = None
    try:
        import sqlite3
        from contextlib import closing

        with closing(sqlite3.connect(reservation_database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            reservation_lifecycle = settle_authoritative_dns_reservation(
                db,
                incident=incident,
                generation=generation,
                dispatch=dispatch,
                now=mutation_completed,
                ledger_verified=terminal_ok,
            )
    except Exception as exc:
        reservation_lifecycle = type(exc).__name__

    ownership_post = require_durable_rollback_ownership(
        ledger_database,
        dispatch=dispatch,
        fence_database=fence_database,
        now=mutation_completed,
        require_phase="verified" if terminal_ok else None,
    )
    # Fail closed: do not release while ownership/settle incomplete on success path.
    settle_ok = reservation_lifecycle == "awaiting_executor_ack" if terminal_ok else True
    release_allowed = terminal_ok and settle_ok and ownership_post.get("allowed") is True

    release = technitium_release_redundancy_lock(
        lock_database,
        peer=requested_peer,
        dispatch=dispatch,
        fence_token=fence_token,
        now=mutation_completed,
        terminal_ok=release_allowed,
        ledger_database=ledger_database,
        fence_database=fence_database,
        both_dns_verified=verify_ok and release_allowed,
    )
    _step(
        steps,
        "release_lock_when_safe",
        ok=release.get("released") is True or not terminal_ok,
        detail={
            **(release if isinstance(release, dict) else {}),
            "settle_before_release": True,
            "reservation_lifecycle": reservation_lifecycle,
        },
    )
    _step(
        steps,
        "handle_orphaned_lock_fail_closed",
        ok=True,
        detail={"released": release.get("released"), "terminal_ok": terminal_ok, "settle_ok": settle_ok},
    )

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
        "reservation_lifecycle": reservation_lifecycle,
        "ownership": ownership_post,
        "ledger_action": ledger_action,
        "promote": promote,
        "mutation_started": mutation_started,
        "mutation_completed": mutation_completed,
        "steps": steps,
        "step_catalog": technitium_autonomous_step_catalog(),
        "authorize_mutation": False,
        "production_registries_empty": registries_empty,
        "contract_target": TECHNITIUM_CONTRACT_TARGET,
        "phase": 36,
        "ok_is_not_verified": True,
        "start_only": True,
        "both_dns_verify": True,
        "verify_before_finalize": True,
        "no_generic_rollback": True,
        "mandatory_dns_reservation": True,
        "atomic_dns_reservation": True,
        "no_synthetic_verified_repair": True,
        "settle_before_release": True,
    }
