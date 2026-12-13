#!/usr/bin/env python3
"""SEC-15 CI security gates for PR #19 tip HEAD.

Fail closed when:
  - unresolved Critical/High findings remain
  - source-security scan finds exposed secrets / incomplete scan
  - SEC-13 / SEC-14 regression suites fail
  - Medium/Low findings exist without explicit acceptance

Never prints secret values. Isolated CI / RC only.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ACCEPTANCE_PATH = ROOT / "deploy" / "sec15-medium-low-acceptances.json"
FINDINGS_PATH = ROOT / "deploy" / "sec15-findings-register.json"


def _run_unittest(patterns: list[str]) -> dict:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for pattern in patterns:
        suite.addTests(loader.discover(str(ROOT / "tests"), pattern=pattern))
    runner = unittest.TextTestRunner(verbosity=1, stream=sys.stderr)
    result = runner.run(suite)
    return {
        "ok": result.wasSuccessful(),
        "tests": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
    }


def _source_security() -> dict:
    from scripts import m610_source_security as security

    return security.review(ROOT)


def _load_json(path: Path) -> dict:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _unresolved_crit_high(findings: dict, acceptances: dict) -> list[dict]:
    accepted_ids = {
        str(row.get("id"))
        for row in (acceptances.get("accepted") or [])
        if isinstance(row, dict) and row.get("id")
    }
    unresolved = []
    for row in findings.get("findings") or []:
        if not isinstance(row, dict):
            continue
        severity = str(row.get("severity") or "").lower()
        if severity not in ("critical", "high", "crit"):
            continue
        fid = str(row.get("id") or "")
        # Crit/High must never be accepted via the medium/low register.
        if fid and fid in accepted_ids:
            unresolved.append({**row, "reason": "crit_high_cannot_be_accepted"})
            continue
        if row.get("status") in ("resolved", "fixed", "closed"):
            continue
        unresolved.append(row)
    return unresolved


def _unaccepted_medium_low(findings: dict, acceptances: dict) -> list[dict]:
    accepted_ids = {
        str(row.get("id"))
        for row in (acceptances.get("accepted") or [])
        if isinstance(row, dict) and row.get("id")
    }
    missing = []
    for row in findings.get("findings") or []:
        if not isinstance(row, dict):
            continue
        severity = str(row.get("severity") or "").lower()
        if severity not in ("medium", "low"):
            continue
        if row.get("status") in ("resolved", "fixed", "closed"):
            continue
        fid = str(row.get("id") or "")
        if not fid or fid not in accepted_ids:
            missing.append(row)
    return missing


def _acceptance_records_valid(acceptances: dict) -> list[str]:
    errors = []
    for row in acceptances.get("accepted") or []:
        if not isinstance(row, dict):
            errors.append("acceptance_row_not_object")
            continue
        sev = str(row.get("severity") or "").lower()
        if sev in ("critical", "high", "crit"):
            errors.append(f"crit_high_listed_as_accepted:{row.get('id')}")
        if not row.get("id"):
            errors.append("acceptance_missing_id")
        if not row.get("rationale"):
            errors.append(f"acceptance_missing_rationale:{row.get('id')}")
        if not row.get("accepted_by"):
            errors.append(f"acceptance_missing_accepted_by:{row.get('id')}")
    return errors


def evaluate(*, tip_sha: str | None = None) -> dict:
    tip = tip_sha or subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout.strip()

    findings = _load_json(FINDINGS_PATH)
    acceptances = _load_json(ACCEPTANCE_PATH)
    source = _source_security()
    sec13 = _run_unittest(["test_sec13_security_monitoring.py"])
    sec14 = _run_unittest(["test_sec14_mandatory_e2e.py"])

    unresolved = _unresolved_crit_high(findings, acceptances)
    unaccepted = _unaccepted_medium_low(findings, acceptances)
    acceptance_errors = _acceptance_records_valid(acceptances)

    secrets_exposed = bool(source.get("findings")) or bool(source.get("incomplete"))
    suites_green = sec13["ok"] and sec14["ok"]

    # Authn/authz bypass and unauthorized recovery are asserted by SEC-14 suite.
    auth_bypass = not sec14["ok"]
    unauthorized_recovery = not sec14["ok"]

    status = "PASS"
    blockers: list[str] = []
    if unresolved:
        status = "FAIL"
        blockers.append("unresolved_crit_high")
    if secrets_exposed:
        status = "FAIL"
        blockers.append("exposed_secrets_or_incomplete_scan")
    if not suites_green:
        status = "FAIL"
        blockers.append("sec13_sec14_regression_red")
    if unaccepted:
        status = "FAIL"
        blockers.append("medium_low_not_explicitly_accepted")
    if acceptance_errors:
        status = "FAIL"
        blockers.append("invalid_acceptance_register")

    return {
        "status": status,
        "tip_sha": tip,
        "blockers": blockers,
        "unresolved_crit_high": [
            {"id": r.get("id"), "severity": r.get("severity"), "title": r.get("title")}
            for r in unresolved
        ],
        "unaccepted_medium_low": [
            {"id": r.get("id"), "severity": r.get("severity"), "title": r.get("title")}
            for r in unaccepted
        ],
        "acceptance_errors": acceptance_errors,
        "source_security": {
            "status": source.get("status"),
            "finding_count": len(source.get("findings") or []),
            "incomplete_count": len(source.get("incomplete") or []),
            # Never echo secret material — categories only.
            "categories": sorted(
                {f.get("category") for f in (source.get("findings") or []) if f.get("category")}
            ),
        },
        "sec13": sec13,
        "sec14": sec14,
        "zero_authn_authz_bypass": not auth_bypass,
        "zero_unauthorized_recovery_paths": not unauthorized_recovery,
        "medium_low_explicitly_accepted": not unaccepted and not acceptance_errors,
        "release_authorized": False,
        "scope": "isolated_rc_ci_only",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tip-sha", default=None)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()
    result = evaluate(tip_sha=args.tip_sha)
    text = json.dumps(result, indent=2, sort_keys=True)
    print(text)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text + "\n", encoding="utf-8")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
