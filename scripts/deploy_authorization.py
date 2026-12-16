#!/usr/bin/env python3
"""Fail-closed deployment authorization gate.

Default posture: **DENY**. Production / NUC / Exact / physical writes stay
unauthorized unless every cryptographic and policy gate passes **and** an
explicit operator GO is present. This script never performs a deploy.

Inputs:
  - trusted_release_provenance_v1 (Ed25519)
  - independent_acceptance_evidence_v1 (Ed25519, separate key)
  - optional operator GO token (env INFRAOPS_OPERATOR_PRODUCTION_GO=1 alone is
    insufficient without matching signed provenance + acceptance PASS)

Exit codes:
  0 = authorized (software gate only; still no auto-deploy)
  1 = denied (fail-closed)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from trusted_release_provenance import (  # type: ignore  # noqa: E402
    verify_acceptance_document,
    verify_document,
)


def authorize(
    *,
    provenance: dict[str, Any],
    acceptance: dict[str, Any],
    expect_source_sha: str | None = None,
    expect_git_tree_sha: str | None = None,
    operator_go: bool = False,
    allow_production: bool = False,
) -> tuple[bool, str, dict[str, Any]]:
    """Return (authorized, reason, evidence). Fail closed on any doubt."""
    evidence: dict[str, Any] = {
        "deploy_authorized": False,
        "production_go": False,
        "physical_writes": False,
        "exact_overwrite": False,
        "reason": None,
    }

    ok_p, reason_p = verify_document(
        provenance,
        expect_source_sha=expect_source_sha,
        expect_git_tree_sha=expect_git_tree_sha,
        require_ci_identity=True,
        require_complete_gates=True,
    )
    evidence["provenance_ok"] = ok_p
    evidence["provenance_reason"] = reason_p
    if not ok_p:
        evidence["reason"] = f"provenance_denied:{reason_p}"
        return False, evidence["reason"], evidence

    ok_a, reason_a = verify_acceptance_document(
        acceptance,
        expect_source_sha=expect_source_sha or provenance.get("source_sha"),
        expect_provenance_content_sha256=provenance.get("content_sha256"),
    )
    evidence["acceptance_ok"] = ok_a
    evidence["acceptance_reason"] = reason_a
    if not ok_a:
        evidence["reason"] = f"acceptance_denied:{reason_a}"
        return False, evidence["reason"], evidence

    if acceptance.get("verdict") != "PASS":
        evidence["reason"] = f"acceptance_verdict_{acceptance.get('verdict')}"
        return False, evidence["reason"], evidence

    if provenance.get("production_go") is True or acceptance.get("production_go") is True:
        evidence["reason"] = "embedded_production_go_forbidden"
        return False, evidence["reason"], evidence

    if acceptance.get("deploy_authorized") is True and not operator_go:
        # Documents must not self-authorize deploy.
        evidence["reason"] = "self_authorized_deploy_forbidden"
        return False, evidence["reason"], evidence

    if not operator_go:
        evidence["reason"] = "operator_go_missing"
        return False, evidence["reason"], evidence

    if not allow_production:
        # Even with operator GO, this gate stays software-only unless an
        # additional explicit allow_production flag is passed by a human-run
        # tool invocation — never by CI defaults.
        evidence["reason"] = "production_not_allowed_by_policy"
        evidence["note"] = (
            "Operator GO seen, but allow_production=false (default). "
            "No NUC/Exact/physical authorization granted."
        )
        return False, evidence["reason"], evidence

    # Reachable only with explicit dual GO — still does not execute deploy.
    evidence["deploy_authorized"] = True
    evidence["production_go"] = True
    evidence["reason"] = "authorized_software_gate_only_no_auto_deploy"
    evidence["note"] = (
        "Software authorization PASS. This script does not merge, deploy, "
        "overwrite Exact, or perform physical writes."
    )
    return True, evidence["reason"], evidence


def cmd_check(args: argparse.Namespace) -> int:
    provenance = json.loads(Path(args.provenance).read_text(encoding="utf-8"))
    acceptance = json.loads(Path(args.acceptance).read_text(encoding="utf-8"))
    operator_go = bool(args.operator_go) or os.environ.get("INFRAOPS_OPERATOR_PRODUCTION_GO") == "1"
    allow_production = bool(args.allow_production)
    # CI must never flip allow_production via ambient env alone.
    if os.environ.get("GITHUB_ACTIONS") == "true" and allow_production and not args.allow_production:
        allow_production = False

    authorized, reason, evidence = authorize(
        provenance=provenance,
        acceptance=acceptance,
        expect_source_sha=args.expect_source_sha,
        expect_git_tree_sha=args.expect_git_tree_sha,
        operator_go=operator_go,
        allow_production=allow_production,
    )
    out = {
        "authorized": authorized,
        "reason": reason,
        "evidence": evidence,
        "fail_closed": True,
        "timezone_note": "Europe/Bratislava",
    }
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0 if authorized else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check", help="Fail-closed deploy authorization check (no deploy)")
    p.add_argument("--provenance", required=True)
    p.add_argument("--acceptance", required=True)
    p.add_argument("--expect-source-sha")
    p.add_argument("--expect-git-tree-sha")
    p.add_argument(
        "--operator-go",
        action="store_true",
        help="Explicit operator GO for this invocation (still needs --allow-production)",
    )
    p.add_argument(
        "--allow-production",
        action="store_true",
        help="Second explicit flag; never set by CI defaults",
    )
    p.add_argument("--out", help="Write JSON evidence path")
    p.set_defaults(func=cmd_check)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
