#!/usr/bin/env python3
"""Phase XXVII zero-touch software deploy helpers (AUD-009).

All software-install checks run inside the deploy transaction after a signed
exact-SHA authorization. No manual preflight gate. No auto-enrollment of
operations. Emergency Stop is preserved. Failure triggers automatic rollback
marking + quarantine of the pending deploy — never fills PRODUCTION_*.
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


def evaluate_in_transaction_gates(
    *,
    signature_ok: bool,
    authorization: dict | None,
    candidate_sha: str,
    authorized_sha: str | None,
    emergency_stop_active: bool | None,
    readiness_decision: str | None,
    auto_enroll_attempted: bool = False,
) -> dict:
    """Fail-closed gates evaluated inside the deploy transaction."""
    auth = authorization if isinstance(authorization, dict) else {}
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
            "status": "PASS" if emergency_stop_active is False else "FAIL",
            "active": emergency_stop_active,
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
    # Preserve Emergency Stop: never GO while stop unknown/active.
    if emergency_stop_active is not False:
        decision = "NO_GO"
        if "emergency_stop_clear" not in failed:
            failed.append("emergency_stop_clear")
    return {
        "decision": decision,
        "failed": failed,
        "checks": checks,
        "physical_writes_authorized": False,
        "manual_preflight_required": False,
        "auto_enroll_ops": False,
        "phase": 27,
    }


def run_zero_touch_deploy_transaction(
    *,
    signature_ok: bool,
    authorization: dict,
    candidate_sha: str,
    authorized_sha: str,
    emergency_stop_probe: Callable[[], bool],
    readiness_probe: Callable[[], str],
    apply: Callable[[], dict],
    rollback: Callable[[dict], dict],
    state_path: str | Path | None = None,
) -> dict:
    """Execute apply only after in-transaction GO; rollback+quarantine on failure."""
    try:
        stop_active = emergency_stop_probe() is True
    except Exception:
        stop_active = True
    try:
        readiness = readiness_probe()
    except Exception:
        readiness = "NO_GO"

    gates = evaluate_in_transaction_gates(
        signature_ok=signature_ok,
        authorization=authorization,
        candidate_sha=candidate_sha,
        authorized_sha=authorized_sha,
        emergency_stop_active=stop_active,
        readiness_decision=readiness,
        auto_enroll_attempted=False,
    )
    # Also require the shared software-install gate surface.
    shared = deployment_gates.evaluate_software_install_gates(
        signature_ok=signature_ok,
        authorization=authorization,
        preflight_decision="GO",
        readiness_decision=readiness,
    )
    if gates["decision"] != "GO" or shared.get("decision") != "GO":
        return {
            "status": "blocked",
            "reason": "in_transaction_gates_failed",
            "gates": gates,
            "shared_gates": shared,
            "quarantined": True,
            "rolled_back": False,
            "production_registries_empty": True,
        }

    backup_meta: dict = {"started": time.time(), "sha": candidate_sha}
    try:
        applied = apply()
        if not isinstance(applied, dict) or applied.get("ok") is not True:
            raise RuntimeError(applied.get("reason") if isinstance(applied, dict) else "apply_failed")
        # Re-check Emergency Stop after apply before declaring success.
        if emergency_stop_probe() is True:
            raise RuntimeError("emergency_stop_engaged_post_apply")
        result = {
            "status": "deployed",
            "sha": candidate_sha,
            "applied": applied,
            "gates": gates,
            "quarantined": False,
            "rolled_back": False,
            "production_registries_empty": True,
        }
        _persist_state(state_path, result)
        return result
    except Exception as exc:
        rb = rollback(backup_meta)
        quarantined = {
            "status": "quarantined",
            "reason": f"deploy_failed:{type(exc).__name__}",
            "detail": str(exc),
            "sha": candidate_sha,
            "rollback": rb,
            "gates": gates,
            "quarantined": True,
            "rolled_back": rb.get("ok") is True if isinstance(rb, dict) else False,
            "production_registries_empty": True,
            "manual_preflight_required": False,
        }
        _persist_state(state_path, quarantined)
        return quarantined


def _persist_state(state_path: str | Path | None, payload: dict) -> None:
    if state_path is None:
        return
    path = Path(state_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")
