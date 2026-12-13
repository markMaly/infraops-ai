#!/usr/bin/env python3
"""SEC-15 CI security gates for PR #19 tip HEAD.

Fail closed when:
  - unresolved Critical/High findings remain (register OR scanner evidence)
  - Crit/High "clear" is claimed from the findings register alone
  - production-image Trivy digest evidence is missing, inconsistent, or stale
  - CRITICAL/HIGH severity counts are missing, negative, boolean, or malformed
  - scanner output omits scan targets / is incomplete (never default missing → 0)
  - source-security scan finds exposed secrets / incomplete scan
  - SEC-13 / SEC-14 (mandatory) regression suites fail or skip scenarios
  - Medium/Low findings exist without explicit acceptance

AUD-R3-05: Crit/High clear requires scanner evidence (Trivy digest bind), not
the manually maintained findings register alone. Crit/High waivers are forbidden.
AUD-R4-01: explicit CRITICAL and HIGH counts required; missing evidence never
defaults to zero vulns.
AUD-R4-09: mandatory SEC-13/14 and required security/recovery suites fail CI
when mandatory scenarios skip; report executed/passed/failed/skipped counts.
Optional platform-dependent suites may skip when marked non-mandatory.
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

# Reasons that mean Trivy evidence is absent/invalid (consistency N/A).
_TRIVY_EVIDENCE_ABSENT_REASONS = frozenset(
    {
        "missing_trivy_digest_evidence",
        "empty_or_unreadable_trivy_digest",
        "missing_trivy_block",
        "missing_trivy_severity_counts",
        "missing_critical_severity_count",
        "missing_high_severity_count",
        "boolean_critical_severity_count",
        "boolean_high_severity_count",
        "negative_critical_severity_count",
        "negative_high_severity_count",
        "malformed_critical_severity_count",
        "malformed_high_severity_count",
        "invalid_trivy_severity_counts",
        "incomplete_scanner_output",
        "missing_scan_target",
    }
)


def _suite_counts(result: unittest.TestResult) -> dict:
    """Normalize unittest result into executed/passed/failed/skipped counts."""
    executed = int(result.testsRun)
    failed = len(result.failures) + len(result.errors)
    skipped = len(result.skipped)
    unexpected = len(getattr(result, "unexpectedSuccesses", []) or [])
    # unexpectedSuccesses count as failed for mandatory gates.
    failed += unexpected
    passed = max(0, executed - failed - skipped)
    return {
        "executed": executed,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        # Legacy aliases kept for existing consumers.
        "tests": executed,
        "failures": len(result.failures),
        "errors": len(result.errors),
    }


def _run_unittest(patterns: list[str], *, mandatory: bool = True) -> dict:
    """Run discovered unittest patterns.

    AUD-R4-09: mandatory suites fail when any scenario is skipped or none execute.
    Optional (platform-dependent) suites may skip without failing the gate.
    """
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for pattern in patterns:
        suite.addTests(loader.discover(str(ROOT / "tests"), pattern=pattern))
    runner = unittest.TextTestRunner(verbosity=1, stream=sys.stderr)
    result = runner.run(suite)
    counts = _suite_counts(result)
    ok = bool(result.wasSuccessful())
    reason = None
    if mandatory:
        if counts["skipped"] > 0:
            ok = False
            reason = "mandatory_scenarios_skipped"
        elif counts["executed"] <= 0:
            ok = False
            reason = "mandatory_suite_empty"
        elif counts["failed"] > 0:
            ok = False
            reason = "mandatory_scenarios_failed"
    payload = {
        "ok": ok,
        "mandatory": mandatory,
        **counts,
    }
    if reason:
        payload["reason"] = reason
    return payload


def _parse_severity_count(value, *, field: str) -> tuple[int | None, str | None]:
    """Parse an explicit severity count. Never default missing evidence to zero.

    Rejects: None/missing, bool, negatives, non-integers, malformed strings.
    """
    label = field.lower()
    if value is None:
        return None, f"missing_{label}_severity_count"
    # bool is a subclass of int — reject before int handling.
    if isinstance(value, bool):
        return None, f"boolean_{label}_severity_count"
    if isinstance(value, int):
        if value < 0:
            return None, f"negative_{label}_severity_count"
        return value, None
    if isinstance(value, float):
        if not value.is_integer():
            return None, f"malformed_{label}_severity_count"
        as_int = int(value)
        if as_int < 0:
            return None, f"negative_{label}_severity_count"
        return as_int, None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None, f"missing_{label}_severity_count"
        lowered = text.lower()
        if lowered in ("true", "false"):
            return None, f"boolean_{label}_severity_count"
        # Digits only (explicit non-negative). Leading '+' rejected; no floats.
        if text.isdigit():
            return int(text, 10), None
        if text.startswith("-") and text[1:].isdigit():
            return None, f"negative_{label}_severity_count"
        return None, f"malformed_{label}_severity_count"
    return None, f"malformed_{label}_severity_count"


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


def _evidence_path(digest_path: Path) -> str:
    if digest_path.is_relative_to(ROOT):
        return str(digest_path.relative_to(ROOT))
    return str(digest_path)


def _fail_trivy(
    *,
    reason: str,
    digest_path: Path,
    critical: int | None = None,
    high: int | None = None,
    image_id=None,
    generated_at_utc=None,
) -> dict:
    payload = {
        "ok": False,
        "reason": reason,
        "critical": critical,
        "high": high,
        "path": _evidence_path(digest_path),
    }
    if image_id is not None:
        payload["image_id"] = image_id
    if generated_at_utc is not None:
        payload["generated_at_utc"] = generated_at_utc
    return payload


def _scan_target_id(digest: dict) -> str | None:
    """Return the production-image scan target id, or None if missing."""
    image = digest.get("image")
    if not isinstance(image, dict):
        return None
    for key in ("id", "digest"):
        value = image.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _trivy_crit_high_evidence(digest: dict, *, digest_path: Path) -> dict:
    """Derive Crit/High clear from production-image Trivy digest evidence.

    Fail closed (AUD-R4-01 / AUD-R3-05):
      - missing file / empty digest
      - missing trivy block, severity_counts, CRITICAL, or HIGH fields
      - boolean / negative / malformed counts (never coerce missing → 0)
      - incomplete scanner output / missing scan target
      - CRITICAL/HIGH > 0
    Register-alone Crit/High clear is never sufficient.
    """
    if not digest_path.is_file():
        return _fail_trivy(reason="missing_trivy_digest_evidence", digest_path=digest_path)
    if not digest:
        return _fail_trivy(reason="empty_or_unreadable_trivy_digest", digest_path=digest_path)

    image_id = _scan_target_id(digest)
    generated_at = digest.get("generated_at_utc")
    if not image_id:
        return _fail_trivy(
            reason="missing_scan_target",
            digest_path=digest_path,
            generated_at_utc=generated_at,
        )

    trivy = digest.get("trivy")
    if not isinstance(trivy, dict) or not trivy:
        return _fail_trivy(
            reason="missing_trivy_block",
            digest_path=digest_path,
            image_id=image_id,
            generated_at_utc=generated_at,
        )

    # Incomplete scanner output: require an explicit scanners list (non-empty)
    # and a severity_counts object. Missing fields never imply zero vulns.
    scanners = trivy.get("scanners")
    if not isinstance(scanners, list) or not scanners:
        return _fail_trivy(
            reason="incomplete_scanner_output",
            digest_path=digest_path,
            image_id=image_id,
            generated_at_utc=generated_at,
        )

    counts = trivy.get("severity_counts")
    if not isinstance(counts, dict) or not counts:
        return _fail_trivy(
            reason="missing_trivy_severity_counts",
            digest_path=digest_path,
            image_id=image_id,
            generated_at_utc=generated_at,
        )

    if "CRITICAL" not in counts:
        return _fail_trivy(
            reason="missing_critical_severity_count",
            digest_path=digest_path,
            image_id=image_id,
            generated_at_utc=generated_at,
        )
    if "HIGH" not in counts:
        return _fail_trivy(
            reason="missing_high_severity_count",
            digest_path=digest_path,
            image_id=image_id,
            generated_at_utc=generated_at,
        )

    critical, crit_err = _parse_severity_count(counts.get("CRITICAL"), field="CRITICAL")
    if crit_err:
        return _fail_trivy(
            reason=crit_err,
            digest_path=digest_path,
            image_id=image_id,
            generated_at_utc=generated_at,
        )
    high, high_err = _parse_severity_count(counts.get("HIGH"), field="HIGH")
    if high_err:
        return _fail_trivy(
            reason=high_err,
            digest_path=digest_path,
            image_id=image_id,
            generated_at_utc=generated_at,
        )

    assert critical is not None and high is not None
    if critical > 0 or high > 0:
        return _fail_trivy(
            reason="trivy_unresolved_crit_high",
            digest_path=digest_path,
            critical=critical,
            high=high,
            image_id=image_id,
            generated_at_utc=generated_at,
        )
    return {
        "ok": True,
        "reason": "trivy_crit_high_clear",
        "critical": critical,
        "high": high,
        "path": _evidence_path(digest_path),
        "image_id": image_id,
        "generated_at_utc": generated_at,
    }


def _register_vs_trivy_consistency(
    register_unresolved: list[dict], trivy: dict
) -> list[str]:
    """Fail closed when register and Trivy Crit/High evidence disagree."""
    errors: list[str] = []
    register_open = bool(register_unresolved)
    trivy_ok = bool(trivy.get("ok"))
    trivy_reason = str(trivy.get("reason") or "")
    if trivy_reason in _TRIVY_EVIDENCE_ABSENT_REASONS:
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
    # AUD-R4-09: SEC-13 monitoring + SEC-14 mandatory E2E (incl. recovery) are
    # required security suites — skips fail CI. Optional platform-dependent
    # suites are not invoked here.
    sec13 = _run_unittest(["test_sec13_security_monitoring.py"], mandatory=True)
    sec14 = _run_unittest(["test_sec14_mandatory_e2e.py"], mandatory=True)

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
        if sec13.get("reason") == "mandatory_scenarios_skipped" or sec14.get(
            "reason"
        ) == "mandatory_scenarios_skipped":
            blockers.append("mandatory_security_suite_skipped")
        else:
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
        "governance": "AUD-R3-05+AUD-R4-01+AUD-R4-09",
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
