#!/usr/bin/env python3
"""Unified deployment gates shared by deploy / auto_deploy / readiness CLIs.

Software-install GO requires every gate below. Physical writes remain a
separate acceptance decision and are never authorized here.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

REQUIRED_SOFTWARE_GATES = (
    "trusted_signature",
    "release_authorization",
    "deployment_preflight",
    "production_readiness",
)

# Distinct from readiness/install GO — callers must not pass readiness_decision='GO' here.
PREFLIGHT_PASSED = "PREFLIGHT_PASSED"
_PREFLIGHT_PASS_TOKENS = frozenset({PREFLIGHT_PASSED, "GO"})  # "GO" retained for older tests only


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
            "status": "PASS" if preflight_decision in _PREFLIGHT_PASS_TOKENS else "FAIL",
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
    """Fail-closed validation of an SSH allowedSignersFile (PR11-AUD-007)."""
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("signers_file_required")
    try:
        info = path.lstat()
    except OSError as exc:
        raise ValueError("signers_file_required") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("signers_symlink_forbidden")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("signers_not_regular_file")
    if info.st_nlink != 1:
        raise ValueError("signers_hardlink_forbidden")
    if info.st_size <= 0 or info.st_size > 1024 * 1024:
        raise ValueError("signers_invalid_size")
    if info.st_mode & 0o022:
        raise ValueError("signers_writable_by_others")
    uid = os.geteuid()
    if info.st_uid not in (0, uid):
        raise ValueError("signers_untrusted_owner")
    # Ancestors must not allow untrusted rename/replacement of the signers file.
    for parent in path.parents:
        try:
            parent_info = parent.lstat()
        except OSError as exc:
            raise ValueError("signers_untrusted_parent") from exc
        if stat.S_ISLNK(parent_info.st_mode):
            raise ValueError("signers_symlink_parent_forbidden")
        if not stat.S_ISDIR(parent_info.st_mode):
            raise ValueError("signers_untrusted_parent")
        if parent_info.st_uid not in (0, uid):
            raise ValueError("signers_untrusted_parent_owner")
        if parent_info.st_mode & 0o022 and not (
            parent_info.st_uid == 0 and parent_info.st_mode & stat.S_ISVTX
        ):
            raise ValueError("signers_writable_parent")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise ValueError("signers_file_required") from exc
    # Allow canonicalization of ancestor mount points (e.g. /tmp → /private/tmp),
    # but reject when resolution lands on a different inode (symlink file/traversal).
    resolved_info = resolved.lstat()
    if (resolved_info.st_dev, resolved_info.st_ino) != (info.st_dev, info.st_ino):
        raise ValueError("signers_symlink_traversal")
    # Stable identity while verification is performed.
    after = path.lstat()
    if (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size) != (
        after.st_dev,
        after.st_ino,
        after.st_mtime_ns,
        after.st_size,
    ):
        raise ValueError("signers_identity_changed")
    return resolved
