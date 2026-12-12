"""Persist structured A–J acceptance evidence artifacts (staging-only)."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path


def evidence_dir() -> Path:
    root = Path(os.environ.get("INFRAOPS_STAGING_DATA", "/var/lib/infraops"))
    path = root / "acceptance_evidence"
    path.mkdir(parents=True, exist_ok=True)
    return path


def record_scenario(
    *,
    scenario_id: str,
    environment: str,
    tested_sha: str,
    runtime_entrypoint: str,
    resource_identity: str,
    before_state,
    operation_identity: str,
    mutation_count,
    after_state,
    verification,
    ledger_evidence,
    expected_result: str,
    actual_result: str,
    status: str,
    duration_seconds: float,
    notes: str = "",
) -> Path:
    if status not in ("PASS", "FAIL", "BLOCKED", "SKIPPED"):
        raise ValueError("invalid_status")
    payload = {
        "scenario_id": scenario_id,
        "environment": environment,
        "tested_sha": tested_sha,
        "runtime_entrypoint": runtime_entrypoint,
        "resource_identity": resource_identity,
        "before_state": before_state,
        "operation_identity": operation_identity,
        "external_mutation_count": mutation_count,
        "after_state": after_state,
        "verification": verification,
        "ledger_evidence": ledger_evidence,
        "expected_result": expected_result,
        "actual_result": actual_result,
        "duration_seconds": duration_seconds,
        "status": status,
        "notes": notes,
        "recorded_at": time.time(),
    }
    path = evidence_dir() / f"{scenario_id}-{int(time.time())}.json"
    path.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return path
