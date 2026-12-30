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
  - optional INFRAOPS_PROVENANCE_TRUSTED_PUBKEYS (comma/newline base64 raw
    Ed25519 pubs) — required for allow_production path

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
    load_pinned_trust_roots,
    resolve_production_trust_roots,
    trusted_pubkey_allowlist,
    verify_acceptance_document,
    verify_document,
    verify_signer_trust_root,
)


def authorize(**kwargs):
    """Standalone verification cannot authorize or consume in a detached installer."""
    ok, reason, evidence = verify_and_consume(**kwargs, consume=False)
    if ok:
        reason = "verified_inputs_installer_boundary_not_integrated"
        evidence["reason"] = reason
    return False, reason, evidence


def verify_and_consume(
    *,
    provenance: dict[str, Any],
    acceptance: dict[str, Any],
    expect_source_sha: str | None = None,
    expect_git_tree_sha: str | None = None,
    expect_image_id: str | None = None,
    operator_go: bool = False,
    allow_production: bool = False,
    trusted_pubkeys: set[str] | None = None,
    prior_authorization: dict[str, Any] | None = None,
    trusted_acceptance_pubkeys: set[str] | None = None,
    operator_approval: dict[str, Any] | None = None,
    trusted_operator_pubkeys: set[str] | None = None,
    target: str | None = None,
    archive_path: Path | None = None,
    trusted_workflow_sha: str | None = None,
    gh_binary: Path | None = None,
    ledger_path: Path | None = None,
    staging_root: Path | None = None,
    pinned_trust_roots: dict[str, Any] | None = None,
    consume: bool = True,
) -> tuple[bool, str, dict[str, Any]]:
    """Return (authorized, reason, evidence). Fail closed on any doubt."""
    evidence: dict[str, Any] = {
        "deploy_authorized": False,
        "production_go": False,
        "physical_writes": False,
        "exact_overwrite": False,
        "reason": None,
    }

    # Replay of a previous authorization artifact is never accepted as GO.
    if isinstance(prior_authorization, dict) and (
        prior_authorization.get("authorized") is True
        or (prior_authorization.get("evidence") or {}).get("deploy_authorized") is True
    ):
        evidence["reason"] = "replayed_authorization_rejected"
        return False, evidence["reason"], evidence

    ok_p, reason_p = verify_document(
        provenance,
        expect_source_sha=expect_source_sha,
        expect_git_tree_sha=expect_git_tree_sha,
        expect_image_id=expect_image_id,
        require_ci_identity=True,
        require_complete_gates=True,
        # Pin-file signer policy is applied below on the production path.
        # Empty pins stay fail-closed there; this keeps CI integrity separate.
        require_trusted_signer=False,
        pinned_trust_roots=pinned_trust_roots,
    )
    evidence["provenance_ok"] = ok_p
    evidence["provenance_reason"] = reason_p
    if not ok_p:
        evidence["reason"] = f"provenance_denied:{reason_p}"
        return False, evidence["reason"], evidence

    ambient = trusted_pubkeys if trusted_pubkeys is not None else trusted_pubkey_allowlist()
    if allow_production:
        allowlist, roots_reason = resolve_production_trust_roots(
            role="provenance", ambient=ambient or None, pinned=pinned_trust_roots
        )
        evidence["pinned_trust_roots_reason"] = roots_reason
        if allowlist is None:
            evidence["reason"] = roots_reason
            return False, evidence["reason"], evidence
    else:
        allowlist = ambient
    # Production path: ephemeral keys are never a trust root; pinned roots required.
    ok_s, reason_s = verify_signer_trust_root(
        provenance,
        trusted_pubkeys=allowlist if allow_production else (allowlist or None),
        allow_ephemeral=not allow_production,
    )
    evidence["provenance_signer_ok"] = ok_s
    evidence["provenance_signer_reason"] = reason_s
    if not ok_s:
        evidence["reason"] = f"signer_denied:{reason_s}"
        return False, evidence["reason"], evidence
    if allow_production and not allowlist:
        evidence["reason"] = "trusted_pubkey_allowlist_required"
        return False, evidence["reason"], evidence

    ok_a, reason_a = verify_acceptance_document(
        acceptance,
        expect_source_sha=expect_source_sha or provenance.get("source_sha"),
        expect_provenance_content_sha256=provenance.get("content_sha256"),
        expect_provenance_public_key=provenance.get("public_key_ed25519"),
    )
    evidence["acceptance_ok"] = ok_a
    evidence["acceptance_reason"] = reason_a
    if not ok_a:
        evidence["reason"] = f"acceptance_denied:{reason_a}"
        return False, evidence["reason"], evidence

    ambient_acceptance = (
        trusted_acceptance_pubkeys if trusted_acceptance_pubkeys is not None
        else trusted_pubkey_allowlist(env_var="INFRAOPS_ACCEPTANCE_TRUSTED_PUBKEYS")
    )
    if allow_production:
        acceptance_allowlist, acc_roots_reason = resolve_production_trust_roots(
            role="acceptance", ambient=ambient_acceptance or None, pinned=pinned_trust_roots
        )
        evidence["pinned_acceptance_roots_reason"] = acc_roots_reason
        if acceptance_allowlist is None:
            evidence["reason"] = acc_roots_reason
            return False, evidence["reason"], evidence
    else:
        acceptance_allowlist = ambient_acceptance
    ok_as, reason_as = verify_signer_trust_root(
        acceptance,
        trusted_pubkeys=acceptance_allowlist if allow_production else (acceptance_allowlist or None),
        allow_ephemeral=not allow_production,
    )
    evidence["acceptance_signer_ok"] = ok_as
    evidence["acceptance_signer_reason"] = reason_as
    if not ok_as:
        evidence["reason"] = f"acceptance_signer_denied:{reason_as}"
        return False, evidence["reason"], evidence

    # Independent keys required (defense in depth beyond acceptance verifier).
    if acceptance.get("public_key_ed25519") == provenance.get("public_key_ed25519"):
        evidence["reason"] = "acceptance_key_equals_provenance_key"
        return False, evidence["reason"], evidence

    # Workflow identity must remain bound for deploy.
    identity = provenance.get("workflow_identity") or {}
    if not identity.get("run_id"):
        evidence["reason"] = "workflow_run_id_missing_for_deploy"
        return False, evidence["reason"], evidence

    if acceptance.get("verdict") != "PASS":
        evidence["reason"] = f"acceptance_verdict_{acceptance.get('verdict')}"
        return False, evidence["reason"], evidence

    if provenance.get("production_go") is True or acceptance.get("production_go") is True:
        evidence["reason"] = "embedded_production_go_forbidden"
        return False, evidence["reason"], evidence

    if acceptance.get("deploy_authorized") is True:
        # Documents must not self-authorize deploy — even with operator_go.
        evidence["reason"] = "self_authorized_deploy_forbidden"
        return False, evidence["reason"], evidence

    if not operator_go:
        evidence["reason"] = "operator_go_missing"
        return False, evidence["reason"], evidence

    if not allow_production:
        evidence["reason"] = "production_not_allowed_by_policy"
        evidence["note"] = (
            "Operator GO seen, but allow_production=false (default). "
            "No NUC/Exact/physical authorization granted."
        )
        return False, evidence["reason"], evidence

    # Production authorization must bind to independently supplied expectations.
    if not all((expect_source_sha, expect_git_tree_sha, expect_image_id)):
        evidence["reason"] = "expected_release_identity_required"
        return False, evidence["reason"], evidence
    if not acceptance_allowlist or allowlist.intersection(acceptance_allowlist):
        evidence["reason"] = "disjoint_acceptance_trust_root_required"
        return False, evidence["reason"], evidence
    if any(acceptance.get(field) != provenance.get(field)
           for field in ("source_sha", "git_tree_sha", "image_id")):
        evidence["reason"] = "acceptance_release_identity_mismatch"
        return False, evidence["reason"], evidence

    # A caller-supplied previous JSON document is not a trusted replay ledger.
    # Until a protected persistent authorization store and independently
    # verified workflow attestation are wired, production must remain denied.
    if not all((operator_approval, trusted_operator_pubkeys, target, archive_path,
                trusted_workflow_sha, gh_binary, ledger_path)):
        evidence["reason"] = "independent_workflow_and_replay_verification_required"
        return False, evidence["reason"], evidence
    if allow_production:
        operator_allowlist, op_roots_reason = resolve_production_trust_roots(
            role="operator",
            ambient=trusted_operator_pubkeys or None,
            pinned=pinned_trust_roots,
        )
        evidence["pinned_operator_roots_reason"] = op_roots_reason
        if operator_allowlist is None:
            evidence["reason"] = op_roots_reason
            return False, evidence["reason"], evidence
        trusted_operator_pubkeys = operator_allowlist
    if trusted_operator_pubkeys.intersection(allowlist | acceptance_allowlist):
        evidence["reason"] = "operator_trust_root_not_independent"
        return False, evidence["reason"], evidence

    from operator_release_approval import verify_operator_approval
    from github_attestation_verifier import verify_archive_attestation
    from authorization_ledger import AuthorizationLedger
    from attested_archive_contract import validate_archive

    ok, reason = verify_operator_approval(
        operator_approval, provenance=provenance, acceptance=acceptance,
        operator_keys=trusted_operator_pubkeys, target=target,
    )
    if not ok:
        evidence["reason"] = f"operator_approval_denied:{reason}"
        return False, evidence["reason"], evidence
    approval_id = reason
    hashes = provenance.get("artifact_sha256")
    archive_digest = hashes.get("infraops-ai-2.38.1-remount.docker.tar.gz") if isinstance(hashes, dict) else None
    from protected_archive_staging import stage_archive
    if staging_root is None:
        evidence["reason"] = "protected_staging_required"
        return False, evidence["reason"], evidence
    try:
        with stage_archive(archive_path, staging_root=staging_root,
                           expected_sha256=archive_digest) as snapshot:
            ok, reason = verify_archive_attestation(
                snapshot, expected_sha256=archive_digest, source_sha=expect_source_sha,
                trusted_workflow_sha=trusted_workflow_sha, gh_binary=gh_binary,
            )
            evidence["attestation_verified"] = ok
            if not ok:
                evidence["reason"] = reason
                return False, reason, evidence
            ok, reason = validate_archive(
                snapshot, expected_sha256=archive_digest,
                expected_image_id=expect_image_id,
            )
            evidence["archive_contract_verified"] = ok
            if not ok:
                evidence["reason"] = reason
                return False, reason, evidence
    except (ValueError, OSError):
        evidence["reason"] = "protected_staging_failed"
        return False, evidence["reason"], evidence
    try:
        ledger = AuthorizationLedger(ledger_path)
        if not ledger.check_available():
            raise ValueError("invalid_ledger_schema")
    except (ValueError, OSError):
        evidence["reason"] = "authorization_ledger_unavailable"
        return False, evidence["reason"], evidence
    consumed, consumed_reason = ledger.is_consumed(
        approval_id=approval_id,
        provenance_sha256=str(provenance.get("content_sha256") or ""),
        acceptance_sha256=str(acceptance.get("content_sha256") or ""),
    )
    if consumed:
        evidence["reason"] = consumed_reason
        return False, evidence["reason"], evidence
    # Recheck expiry after potentially slow attestation verification.
    ok, reason = verify_operator_approval(
        operator_approval, provenance=provenance, acceptance=acceptance,
        operator_keys=trusted_operator_pubkeys, target=target,
    )
    if not ok or reason != approval_id:
        evidence["reason"] = "operator_approval_no_longer_valid"
        return False, evidence["reason"], evidence

    evidence["authorization_id"] = approval_id
    evidence["ledger_available"] = True
    evidence["ledger_consumed"] = False
    if not consume:
        evidence["reason"] = "verified_inputs_installer_boundary_not_integrated"
        return True, evidence["reason"], evidence

    # Only the in-process installer may use the result. Consume before import.
    consumed_ok, consume_reason = ledger.consume(
        approval_id=approval_id,
        provenance_sha256=str(provenance.get("content_sha256") or ""),
        acceptance_sha256=str(acceptance.get("content_sha256") or ""),
    )
    if not consumed_ok:
        evidence["reason"] = consume_reason
        return False, evidence["reason"], evidence
    evidence["ledger_consumed"] = True
    evidence["reason"] = "verified_single_use_inputs"
    return True, evidence["reason"], evidence



def cmd_check(args: argparse.Namespace) -> int:
    provenance = json.loads(Path(args.provenance).read_text(encoding="utf-8"))
    acceptance = json.loads(Path(args.acceptance).read_text(encoding="utf-8"))
    approval = json.loads(args.operator_approval.read_text(encoding="utf-8")) if args.operator_approval else None
    prior = None
    if args.prior_authorization:
        prior = json.loads(Path(args.prior_authorization).read_text(encoding="utf-8"))
    operator_go = bool(args.operator_go) or os.environ.get("INFRAOPS_OPERATOR_PRODUCTION_GO") == "1"
    allow_production = bool(args.allow_production)
    # CI must never flip allow_production via ambient env alone.
    if os.environ.get("GITHUB_ACTIONS") == "true" and not args.allow_production:
        allow_production = False

    authorized, reason, evidence = authorize(
        provenance=provenance,
        acceptance=acceptance,
        expect_source_sha=args.expect_source_sha,
        expect_git_tree_sha=args.expect_git_tree_sha,
        expect_image_id=args.expect_image_id,
        operator_go=operator_go,
        allow_production=allow_production,
        prior_authorization=prior,
        operator_approval=approval,
        trusted_operator_pubkeys=trusted_pubkey_allowlist(env_var="INFRAOPS_OPERATOR_TRUSTED_PUBKEYS"),
        pinned_trust_roots=None,
        target=args.target,
        archive_path=args.archive,
        trusted_workflow_sha=args.trusted_workflow_sha,
        gh_binary=args.gh_binary,
        ledger_path=args.ledger,
        staging_root=args.staging_root,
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
    p.add_argument("--expect-image-id")
    p.add_argument(
        "--prior-authorization",
        help="Previous deploy-authorization.json — replays are rejected",
    )
    p.add_argument(
        "--operator-go",
        action="store_true",
        help="Explicit operator GO for this invocation (still needs --allow-production)",
    )
    p.add_argument(
        "--allow-production",
        action="store_true",
        help="Second explicit flag; never set by CI defaults; requires trusted pubkeys",
    )
    p.add_argument("--operator-approval", type=Path)
    p.add_argument("--target")
    p.add_argument("--archive", type=Path)
    p.add_argument("--trusted-workflow-sha")
    p.add_argument("--gh-binary", type=Path)
    p.add_argument("--ledger", type=Path)
    p.add_argument("--staging-root", type=Path)
    p.add_argument("--out", help="Write JSON evidence path")
    p.set_defaults(func=cmd_check)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
