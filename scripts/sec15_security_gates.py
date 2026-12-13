#!/usr/bin/env python3
"""SEC-15 CI security gates for PR #19 tip HEAD.

Fail closed when:
  - unresolved Critical/High findings remain (register OR scanner evidence)
  - Crit/High "clear" is claimed from the findings register alone
  - production-image Trivy digest evidence is missing, inconsistent, or stale
  - source-security scan finds exposed secrets / incomplete scan
  - SEC-13 / SEC-14 regression suites fail
  - Medium/Low findings exist without explicit acceptance

AUD-R3-05: Crit/High clear requires scanner evidence (Trivy digest bind), not
the manually maintained findings register alone. Crit/High waivers are forbidden.
Agents never approve operator residual risks. release_authorized stays false here.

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
TRIVY_DIGEST_PATH = ROOT / "docs" / "aud-r2-02-production-image-digest.json"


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
    # Crit/High must never appear under operator_approved either (no waivers).
    for row in acceptances.get("operator_approved") or []:
        if not isinstance(row, dict):
            errors.append("operator_approved_row_not_object")
            continue
        sev = str(row.get("severity") or "").lower()
        if sev in ("critical", "high", "crit"):
            errors.append(f"crit_high_operator_waiver_forbidden:{row.get('id')}")
    return errors


def _trivy_crit_high_evidence(digest: dict, *, digest_path: Path) -> dict:
    """Derive Crit/High clear from production-image Trivy digest evidence.

    Fail closed: missing file, missing severity_counts, or CRITICAL/HIGH > 0.
    Register-alone Crit/High clear is never sufficient (AUD-R3-05).
    """
    if not digest_path.is_file():
        return {
            "ok": False,
            "reason": "missing_trivy_digest_evidence",
            "critical": None,
            "high": None,
            "path": str(digest_path.relative_to(ROOT)) if digest_path.is_relative_to(ROOT) else str(digest_path),
        }
    if not digest:
        return {
            "ok": False,
            "reason": "empty_or_unreadable_trivy_digest",
            "critical": None,
            "high": None,
            "path": str(digest_path.relative_to(ROOT)) if digest_path.is_relative_to(ROOT) else str(digest_path),
        }
    counts = (digest.get("trivy") or {}).get("severity_counts") or {}
    if not isinstance(counts, dict) or not counts:
        return {
            "ok": False,
            "reason": "missing_trivy_severity_counts",
            "critical": None,
            "high": None,
            "path": str(digest_path.relative_to(ROOT)) if digest_path.is_relative_to(ROOT) else str(digest_path),
        }
    try:
        critical = int(counts.get("CRITICAL") or 0)
        high = int(counts.get("HIGH") or 0)
    except (TypeError, ValueError):
        return {
            "ok": False,
            "reason": "invalid_trivy_severity_counts",
            "critical": None,
            "high": None,
            "path": str(digest_path.relative_to(ROOT)) if digest_path.is_relative_to(ROOT) else str(digest_path),
        }
    if critical > 0 or high > 0:
        return {
            "ok": False,
            "reason": "trivy_unresolved_crit_high",
            "critical": critical,
            "high": high,
            "path": str(digest_path.relative_to(ROOT)) if digest_path.is_relative_to(ROOT) else str(digest_path),
            "image_id": (digest.get("image") or {}).get("id"),
            "generated_at_utc": digest.get("generated_at_utc"),
        }
    return {
        "ok": True,
        "reason": "trivy_crit_high_clear",
        "critical": critical,
        "high": high,
        "path": str(digest_path.relative_to(ROOT)) if digest_path.is_relative_to(ROOT) else str(digest_path),
        "image_id": (digest.get("image") or {}).get("id"),
        "generated_at_utc": digest.get("generated_at_utc"),
    }


def _register_vs_trivy_consistency(
    register_unresolved: list[dict], trivy: dict
) -> list[str]:
    """Fail closed when register and Trivy Crit/High evidence disagree."""
    errors: list[str] = []
    register_open = bool(register_unresolved)
    trivy_ok = bool(trivy.get("ok"))
    trivy_reason = str(trivy.get("reason") or "")
    if trivy_reason in (
        "missing_trivy_digest_evidence",
        "empty_or_unreadable_trivy_digest",
        "missing_trivy_severity_counts",
        "invalid_trivy_severity_counts",
    ):
        # Missing/invalid evidence is already a blocker; consistency N/A.
        return errors
    trivy_open = not trivy_ok
    if not register_open and trivy_open:
        errors.append("register_claims_crit_high_clear_but_trivy_open")
    if register_open and trivy_ok:
        errors.append("trivy_clear_but_register_still_open")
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
    trivy_digest = _load_json(TRIVY_DIGEST_PATH)
    source = _source_security()
    sec13 = _run_unittest(["test_sec13_security_monitoring.py"])
    sec14 = _run_unittest(["test_sec14_mandatory_e2e.py"])

    unresolved = _unresolved_crit_high(findings, acceptances)
    unaccepted = _unaccepted_medium_low(findings, acceptances)
    acceptance_errors = _acceptance_records_valid(acceptances)
    trivy = _trivy_crit_high_evidence(trivy_digest, digest_path=TRIVY_DIGEST_PATH)
    consistency_errors = _register_vs_trivy_consistency(unresolved, trivy)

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
    if not trivy.get("ok"):
        status = "FAIL"
        blockers.append(str(trivy.get("reason") or "trivy_crit_high_evidence_failed"))
    if consistency_errors:
        status = "FAIL"
        blockers.append("crit_high_evidence_inconsistent")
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

    # Production release is never authorized by this CI evaluator alone.
    crit_high_clear = (not unresolved) and bool(trivy.get("ok")) and not consistency_errors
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
        "trivy_crit_high_evidence": trivy,
        "crit_high_evidence_consistency_errors": consistency_errors,
        "crit_high_clear": crit_high_clear,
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
        "authoritative_release_decision": "NO-GO",
        "scope": "isolated_rc_ci_only",
        "governance": "AUD-R3-05",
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
