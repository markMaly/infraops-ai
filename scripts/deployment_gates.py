#!/usr/bin/env python3
"""Unified deployment gates shared by deploy / auto_deploy / readiness CLIs.

Software-install GO requires every gate below. Physical writes remain a
separate acceptance decision and are never authorized here.
"""
from __future__ import annotations

from pathlib import Path

REQUIRED_SOFTWARE_GATES = (
    "trusted_signature",
    "release_authorization",
    "deployment_preflight",
    "production_readiness",
)


def evaluate_software_install_gates(
    *,
    signature_ok: bool,
    authorization: dict | None,
    preflight_decision: str | None,
    readiness_decision: str | None = None,
) -> dict:
    """Return a single fail-closed decision for software installation."""
    checks = {
        "trusted_signature": {"status": "PASS" if signature_ok is True else "FAIL"},
        "release_authorization": {"status": "FAIL"},
        "deployment_preflight": {
            "status": "PASS" if preflight_decision == "GO" else "FAIL",
            "decision": preflight_decision,
        },
        "production_readiness": {
            "status": (
                "PASS"
                if readiness_decision == "GO"
                else ("NOT_RUN" if readiness_decision is None else "FAIL")
            ),
            "decision": readiness_decision,
        },
        "physical_writes": {"status": "DENIED"},
    }
    auth = authorization if isinstance(authorization, dict) else {}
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
    failed = [name for name in REQUIRED_SOFTWARE_GATES if checks[name]["status"] != "PASS"]
    # production_readiness may be NOT_RUN during preflight-only; that is not GO.
    if readiness_decision is None:
        failed = [name for name in failed if name != "production_readiness"]
        # Preflight-only path still cannot GO without later readiness.
        decision = "NO_GO" if failed else "PREFLIGHT_OK"
    else:
        decision = "GO" if not failed else "NO_GO"
    return {
        "decision": decision,
        "failed": failed,
        "checks": checks,
        "physical_writes_authorized": False,
        "release_authorized": checks["release_authorization"]["status"] == "PASS",
    }


def verify_signers_file(path: Path) -> Path:
    path = Path(path)
    if not path.is_absolute() or not path.is_file():
        raise ValueError("signers_file_required")
    return path
