"""Deterministic staging-only crash checkpoints for Scenario H.

Checkpoints are advisory markers under INFRAOPS_STAGING=1. The acceptance
harness (not production) may terminate the process when a checkpoint file is
armed. Recovery must reconcile durable markers after restart — never treat a
function return of \"interrupted\" as sufficient crash coverage.
"""
from __future__ import annotations

import os
from pathlib import Path

CHECKPOINTS = (
    "before_reservation",
    "after_reservation",
    "after_admission",
    "after_execution_claim",
    "after_step_marker",
    "during_external_mutation",
    "after_external_mutation",
    "before_verification",
    "after_verification",
    "before_finalization",
    "after_finalization",
    "during_jira_dispatch",
)


def checkpoint_dir() -> Path:
    root = Path(os.environ.get("INFRAOPS_STAGING_DATA", "/var/lib/infraops"))
    return root / "crash_checkpoints"


def arm(name: str) -> Path:
    if os.environ.get("INFRAOPS_STAGING") != "1":
        raise PermissionError("crash_checkpoints_require_staging")
    if name not in CHECKPOINTS:
        raise ValueError("unknown_checkpoint")
    path = checkpoint_dir() / f"arm-{name}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("arm\n", encoding="utf-8")
    return path


def hit(name: str) -> bool:
    """Return True if this checkpoint is armed (caller should exit for kill tests)."""
    if os.environ.get("INFRAOPS_STAGING") != "1":
        return False
    if name not in CHECKPOINTS:
        return False
    path = checkpoint_dir() / f"arm-{name}"
    if not path.is_file():
        return False
    hit_path = checkpoint_dir() / f"hit-{name}"
    hit_path.write_text("hit\n", encoding="utf-8")
    try:
        path.unlink()
    except OSError:
        pass
    return True
