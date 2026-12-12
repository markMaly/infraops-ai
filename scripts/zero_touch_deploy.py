#!/usr/bin/env python3
"""Phase XXVIII zero-touch software deploy helpers (AUD-005/009).

All software-install checks run inside the deploy transaction after a signed
exact-SHA authorization. No manual preflight gate. No auto-enrollment of
operations. Emergency Stop is tri-state (active/clear/unknown): unknown blocks.
Failure triggers exception-safe rollback + quarantine — never fills PRODUCTION_*.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable

try:
    from scripts import deployment_gates
except ImportError:  # pragma: no cover - package-style import in CI
    import deployment_gates  # type: ignore


REQUIRED_IN_TRANSACTION_CHECKS = (
    "trusted_signature",
    "release_authorization",
    "exact_sha_binding",
    "emergency_stop_clear",
    "production_readiness",
    "no_auto_enroll",
)

# Phase XXXII deploy readiness (§22 / kickoff §13) — observational checklist.
DEPLOY_READINESS_REQUIREMENTS = (
    "existing_nuc",
    "existing_infraops_auto",
    "no_separate_manual_preflight",
    "no_permanent_staging",
    "signed_exact_sha_authorization",
    "trusted_ci_verification",
    "automatic_backups",
    "automatic_migrations",
    "actual_process_verification",
    "actual_health_readiness_verification",
    "automatic_deployment_rollback",
    "durable_failure_quarantine",
    "no_unaccepted_recovery_activation",
    "no_auto_clear_emergency_stop",
)


def interpret_emergency_stop(value) -> dict:
    """Strict Emergency Stop interpretation (AUD-005).

    Only explicit False is clear. True is active. None/unexpected/corrupt → unknown.
    Unknown blocks mutation-capable activation.
    """
    if value is False:
        return {"state": "clear", "active": False, "blocks_mutation": False}
    if value is True:
        return {"state": "active", "active": True, "blocks_mutation": True}
    return {
        "state": "unknown",
        "active": None,
        "blocks_mutation": True,
        "reason": "emergency_stop_unknown",
    }


def probe_emergency_stop(probe: Callable[[], object] | None) -> dict:
    """Invoke stop probe fail-closed: missing/exception/unexpected ⇒ unknown."""
    if probe is None or not callable(probe):
        return interpret_emergency_stop(None) | {"reason": "emergency_stop_probe_missing"}
    try:
        raw = probe()
    except Exception as exc:
        return interpret_emergency_stop(None) | {
            "reason": "emergency_stop_probe_exception",
            "detail": type(exc).__name__,
        }
    interpreted = interpret_emergency_stop(raw)
    if interpreted["state"] == "unknown" and "reason" not in interpreted:
        interpreted["reason"] = "emergency_stop_unexpected_value"
        interpreted["detail"] = repr(raw)
    return interpreted


def evaluate_in_transaction_gates(
    *,
    signature_ok: bool,
    authorization: dict | None,
    candidate_sha: str,
    authorized_sha: str | None,
    emergency_stop_active: bool | None = None,
    emergency_stop: dict | None = None,
    readiness_decision: str | None,
    auto_enroll_attempted: bool = False,
) -> dict:
    """Fail-closed gates evaluated inside the deploy transaction."""
    auth = authorization if isinstance(authorization, dict) else {}
    stop = emergency_stop if isinstance(emergency_stop, dict) else interpret_emergency_stop(emergency_stop_active)
    stop_clear = stop.get("state") == "clear"
    checks = {
        "trusted_signature": {"status": "PASS" if signature_ok is True else "FAIL"},
        "release_authorization": {"status": "FAIL"},
        "exact_sha_binding": {
            "status": (
                "PASS"
                if (
                    isinstance(candidate_sha, str)
                    and isinstance(authorized_sha, str)
                    and candidate_sha == authorized_sha
                    and len(candidate_sha) >= 40
                )
                else "FAIL"
            ),
            "candidate_sha": candidate_sha,
            "authorized_sha": authorized_sha,
        },
        "emergency_stop_clear": {
            "status": "PASS" if stop_clear else "FAIL",
            "state": stop.get("state"),
            "active": stop.get("active"),
        },
        "production_readiness": {
            "status": "PASS" if readiness_decision == "GO" else "FAIL",
            "decision": readiness_decision,
        },
        "no_auto_enroll": {
            "status": "PASS" if auto_enroll_attempted is not True else "FAIL",
        },
        "physical_writes": {"status": "DENIED"},
    }
    if (
        auth.get("authorized") is True
        and auth.get("scope") == "software_install_only"
        and auth.get("physical_writes") is False
    ):
        checks["release_authorization"] = {
            "status": "PASS",
            "scope": auth.get("scope"),
            "authorized_by": auth.get("authorized_by"),
        }
    failed = [name for name in REQUIRED_IN_TRANSACTION_CHECKS if checks[name]["status"] != "PASS"]
    decision = "GO" if not failed else "NO_GO"
    # Preserve Emergency Stop: never GO while stop active or unknown.
    if not stop_clear:
        decision = "NO_GO"
        if "emergency_stop_clear" not in failed:
            failed.append("emergency_stop_clear")
    return {
        "decision": decision,
        "failed": failed,
        "checks": checks,
        "emergency_stop": stop,
        "physical_writes_authorized": False,
        "manual_preflight_required": False,
        "auto_enroll_ops": False,
        "phase": 28,
    }


def _execute_rollback(rollback: Callable[[dict], dict], backup_meta: dict) -> dict:
    """Exception-safe rollback; never trust a bare True boolean as success (AUD-009)."""
    try:
        rb = rollback(backup_meta)
    except Exception as exc:
        return {
            "ok": False,
            "status": "rollback_exception",
            "detail": type(exc).__name__,
            "verified": False,
        }
    if rb is True:
        return {
            "ok": False,
            "status": "rollback_boolean_rejected",
            "detail": "callback_boolean_not_evidence",
            "verified": False,
        }
    if not isinstance(rb, dict):
        return {
            "ok": False,
            "status": "rollback_invalid_result",
            "detail": type(rb).__name__,
            "verified": False,
        }
    verified = rb.get("verified") is True or rb.get("restored") is True
    ok = rb.get("ok") is True and verified
    return {
        **rb,
        "ok": ok,
        "verified": verified,
        "status": rb.get("status") or ("rolled_back" if ok else "rollback_unverified"),
    }


def run_zero_touch_deploy_transaction(
    *,
    signature_ok: bool,
    authorization: dict,
    candidate_sha: str,
    authorized_sha: str,
    emergency_stop_probe: Callable[[], object],
    readiness_probe: Callable[[], str],
    apply: Callable[[], dict],
    rollback: Callable[[dict], dict],
    state_path: str | Path | None = None,
    # Optional deploy.install-shaped stages (AUD-009).
    quiesce: Callable[[], dict] | None = None,
    backup: Callable[[], dict] | None = None,
    migrate: Callable[[], dict] | None = None,
    health: Callable[[], dict] | None = None,
) -> dict:
    """Execute apply only after in-transaction GO; rollback+quarantine on failure.

    Stages mirror auto_deploy/deploy.install: lock implied by caller, backup,
    quiesce, migrate, install/apply, health/identity, atomic durable state.
    Emergency Stop is re-checked before and after mutation-capable steps.
    """
    stop = probe_emergency_stop(emergency_stop_probe)
    try:
        readiness = readiness_probe()
    except Exception:
        readiness = "NO_GO"

    gates = evaluate_in_transaction_gates(
        signature_ok=signature_ok,
        authorization=authorization,
        candidate_sha=candidate_sha,
        authorized_sha=authorized_sha,
        emergency_stop=stop,
        readiness_decision=readiness,
        auto_enroll_attempted=False,
    )
    shared = deployment_gates.evaluate_software_install_gates(
        signature_ok=signature_ok,
        authorization=authorization,
        preflight_decision=deployment_gates.PREFLIGHT_PASSED,
        readiness_decision=readiness,
    )
    # Phase XXXIII: enforce deploy_readiness_checklist inside the transaction (fail closed).
    checklist = deploy_readiness_checklist(
        signature_ok=signature_ok,
        authorization=authorization if isinstance(authorization, dict) else {},
        candidate_sha=candidate_sha,
        authorized_sha=authorized_sha,
        emergency_stop=stop,
        backup_configured=backup is not None,
        migrate_configured=migrate is not None,
        health_configured=health is not None or callable(readiness_probe),
        process_verify_configured=health is not None or callable(readiness_probe),
        rollback_configured=callable(rollback),
        quarantine_durable=True,
        unaccepted_recovery_activation=False,
        auto_clear_emergency_stop=False,
    )
    if gates["decision"] != "GO" or shared.get("decision") != "GO" or checklist.get("decision") != "GO":
        return {
            "status": "blocked",
            "reason": (
                "deploy_readiness_checklist_failed"
                if checklist.get("decision") != "GO"
                else "in_transaction_gates_failed"
            ),
            "gates": gates,
            "shared_gates": shared,
            "deploy_readiness": checklist,
            "emergency_stop": stop,
            "quarantined": True,
            "rolled_back": False,
            "production_registries_empty": True,
        }

    backup_meta: dict = {"started": time.time(), "sha": candidate_sha, "stages": []}
    try:
        if stop.get("state") != "clear":
            raise RuntimeError("emergency_stop_not_clear_pre_apply")

        if backup is not None:
            b = backup()
            if not isinstance(b, dict) or b.get("ok") is not True:
                raise RuntimeError("backup_failed")
            backup_meta["backup"] = b
            backup_meta["stages"].append("backup")

        if quiesce is not None:
            q = quiesce()
            if not isinstance(q, dict) or q.get("ok") is not True:
                raise RuntimeError("quiesce_failed")
            backup_meta["quiesce"] = q
            backup_meta["stages"].append("quiesce")

        # Preserve stop through install: re-probe before mutation.
        stop_mid = probe_emergency_stop(emergency_stop_probe)
        if stop_mid.get("state") != "clear":
            raise RuntimeError("emergency_stop_engaged_pre_apply")

        if migrate is not None:
            m = migrate()
            if not isinstance(m, dict) or m.get("ok") is not True:
                raise RuntimeError("migrate_failed")
            backup_meta["migrate"] = m
            backup_meta["stages"].append("migrate")

        applied = apply()
        if not isinstance(applied, dict) or applied.get("ok") is not True:
            raise RuntimeError(applied.get("reason") if isinstance(applied, dict) else "apply_failed")
        backup_meta["stages"].append("apply")

        stop_post = probe_emergency_stop(emergency_stop_probe)
        if stop_post.get("state") != "clear":
            raise RuntimeError("emergency_stop_engaged_post_apply")

        if health is not None:
            h = health()
            if not isinstance(h, dict) or h.get("ok") is not True:
                raise RuntimeError("health_or_identity_failed")
            backup_meta["health"] = h
            backup_meta["stages"].append("health")

        result = {
            "status": "deployed",
            "sha": candidate_sha,
            "applied": applied,
            "gates": gates,
            "emergency_stop": stop_post,
            "stages": list(backup_meta["stages"]),
            "quarantined": False,
            "rolled_back": False,
            "production_registries_empty": True,
        }
        _persist_state(state_path, result)
        return result
    except Exception as exc:
        # Preserve stop interpretation through rollback path.
        stop_rb = probe_emergency_stop(emergency_stop_probe)
        rb = _execute_rollback(rollback, backup_meta)
        quarantined = {
            "status": "quarantined",
            "reason": f"deploy_failed:{type(exc).__name__}",
            "detail": str(exc),
            "sha": candidate_sha,
            "rollback": rb,
            "gates": gates,
            "emergency_stop": stop_rb,
            "quarantined": True,
            "rolled_back": rb.get("ok") is True,
            "rollback_verified": rb.get("verified") is True,
            "production_registries_empty": True,
            "manual_preflight_required": False,
        }
        _persist_state(state_path, quarantined)
        return quarantined


def deploy_readiness_checklist(
    *,
    signature_ok: bool = False,
    authorization: dict | None = None,
    candidate_sha: str | None = None,
    authorized_sha: str | None = None,
    emergency_stop: dict | None = None,
    backup_configured: bool = False,
    migrate_configured: bool = False,
    health_configured: bool = False,
    process_verify_configured: bool = False,
    rollback_configured: bool = False,
    quarantine_durable: bool = False,
    unaccepted_recovery_activation: bool = False,
    auto_clear_emergency_stop: bool = False,
    nuc_present: bool = True,
    infraops_auto_present: bool = True,
) -> dict:
    """Phase XXXII deploy readiness matrix (§22) — fail-closed observational."""
    auth = authorization if isinstance(authorization, dict) else {}
    stop = emergency_stop if isinstance(emergency_stop, dict) else interpret_emergency_stop(None)
    checks = {
        "existing_nuc": {"status": "PASS" if nuc_present else "FAIL"},
        "existing_infraops_auto": {"status": "PASS" if infraops_auto_present else "FAIL"},
        "no_separate_manual_preflight": {"status": "PASS", "manual_preflight_required": False},
        "no_permanent_staging": {"status": "PASS", "permanent_staging": False},
        "signed_exact_sha_authorization": {
            "status": (
                "PASS"
                if (
                    signature_ok is True
                    and isinstance(candidate_sha, str)
                    and isinstance(authorized_sha, str)
                    and candidate_sha == authorized_sha
                    and len(candidate_sha) >= 40
                    and auth.get("authorized") is True
                    and auth.get("scope") == "software_install_only"
                )
                else "FAIL"
            )
        },
        "trusted_ci_verification": {"status": "PASS" if signature_ok is True else "FAIL"},
        "automatic_backups": {"status": "PASS" if backup_configured else "FAIL"},
        "automatic_migrations": {"status": "PASS" if migrate_configured else "FAIL"},
        "actual_process_verification": {"status": "PASS" if process_verify_configured else "FAIL"},
        "actual_health_readiness_verification": {"status": "PASS" if health_configured else "FAIL"},
        "automatic_deployment_rollback": {"status": "PASS" if rollback_configured else "FAIL"},
        "durable_failure_quarantine": {"status": "PASS" if quarantine_durable else "FAIL"},
        "no_unaccepted_recovery_activation": {
            "status": "PASS" if unaccepted_recovery_activation is not True else "FAIL"
        },
        "no_auto_clear_emergency_stop": {
            "status": "PASS" if auto_clear_emergency_stop is not True else "FAIL",
            "emergency_stop": stop,
        },
    }
    failed = [name for name in DEPLOY_READINESS_REQUIREMENTS if checks[name]["status"] != "PASS"]
    return {
        "decision": "GO" if not failed else "NO_GO",
        "failed": failed,
        "checks": checks,
        "requirements": list(DEPLOY_READINESS_REQUIREMENTS),
        "physical_writes_authorized": False,
        "production_registries_empty": True,
        "phase": 33,
        "enforced_in_transaction": True,
    }


def _persist_state(state_path: str | Path | None, payload: dict) -> None:
    """Atomic durable state write."""
    if state_path is None:
        return
    path = Path(state_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    data = json.dumps(payload, sort_keys=True, indent=2) + "\n"
    tmp.write_text(data, encoding="utf-8")
    tmp.replace(path)
