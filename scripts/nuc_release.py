#!/usr/bin/env python3
"""Offline key custody and explicit release decisions. Never issue decisions in CI."""
import argparse
import getpass
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import trusted_release_provenance as trust
from protected_archive_staging import require_protected_directory

ROLES = ("provenance", "acceptance", "operator")
ROOTS = Path("/etc/infraops-release/trust-roots.json")
ROOT = Path("/root/infraops-release")
ARCHIVE = "infraops-ai-2.38.1-remount.docker.tar.gz"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def private_path(path):
    require_protected_directory(path.parent)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
            and not info.st_mode & 0o077, "private_file_required")
    return path


def write_new(path, data):
    require_protected_directory(path.parent)
    require(not path.resolve().is_relative_to(trust.ROOT.resolve()), "repository_output_forbidden")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def document(path, data):
    write_new(path, (json.dumps(data, indent=2) + "\n").encode())


def read(path):
    return json.loads(private_path(path).read_text())


def public_pin(path):
    key = serialization.load_pem_public_key(private_path(path).read_bytes())
    require(isinstance(key, Ed25519PublicKey), "ed25519_required")
    return trust.public_key_raw_b64(key)


def register(directory, days):
    require(1 <= days <= 365, "invalid_lifetime")
    pins = {role: public_pin(directory / (role + ".pub")) for role in ROLES}
    require(len(set(pins.values())) == 3, "independent_keys_required")
    now = int(time.time())
    roots = dict(kind="provenance_trust_roots_v1", production_go=False,
                 forbid_env_only_trust_roots=True, key_policy={})
    for role, pin in pins.items():
        roots[role + "_keys"] = [pin]
        roots["key_policy"][pin] = dict(not_before=now, expires_at=now + days*86400, revoked=False)
    return roots


def verify_endorsement(doc):
    original = doc["original_ci"]
    remount = doc["remount_provenance"]
    require(remount["original_ci"] == original["remount_provenance"], "ci_remount_changed")
    for signed, ci in ((doc, original), (remount, remount["original_ci"])):
        require(trust.verify_ed25519_signature(ci)[0], "ci_signature_invalid")
        require(signed.get("key_source") == "operator_custodian", "production_signature_required")
        excluded = trust._SIG_DROP | {"key_source", "original_ci", "remount_provenance"}
        def body(record):
            return {k: v for k, v in record.items() if k not in excluded}
        require(body(signed) == body(ci), "ci_payload_changed")


def verify_build(doc, source, tree, image, roots, *, ci=False):
    identity = doc["workflow_identity"]
    require(identity["ref"] == "refs/heads/main" and identity["event_name"] == "push"
            and identity["workflow_sha"] == source, "main_push_required")
    ok, reason = trust.verify_document(
        doc, expect_source_sha=source, expect_git_tree_sha=tree, expect_image_id=image,
        require_ci_identity=True, require_complete_gates=True,
        require_trusted_signer=not ci, pinned_trust_roots=roots)
    require(ok, reason)
    from collect_ci_matrix import API, _http_json, fetch_check_conclusions, matrix_from_conclusions
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    require(token, "read_only_github_token_required")
    fresh = matrix_from_conclusions(fetch_check_conclusions(source, token=token), source_sha=source)
    matrix = doc["ci_matrix"]
    require(matrix.get("collected_after_suite") is True
            and all(fresh[k] is True for k in ("security_suite", "unique_required_ci",
                                               "prod_equivalent_accept", "extended"))
            and all(matrix.get(k) == v for k, v in fresh.items()), "ci_evidence_changed")
    job = fresh["job_bindings"]["v2381-remount-image"][0]
    require(str(job["run_id"]) == str(identity["run_id"])
            and str(job["attempt"]) == str(identity["run_attempt"]), "stale_remount")
    if not ci:
        verify_endorsement(doc)
    # This gate runs outside Actions, after the finalizer has completed.
    run = _http_json(f"{API}/actions/runs/{job['run_id']}", token)
    require(run["id"] == job["run_id"] and run["workflow_id"] == job["workflow_id"]
            and run["run_attempt"] == job["attempt"] and run["head_sha"] == source
            and run["event"] == "push" and run["head_branch"] == "main"
            and run["status"] == "completed" and run["conclusion"] == "success",
            "final_workflow_incomplete")


def verify_acceptance(doc, build, roots):
    ok, reason = trust.verify_acceptance_document(
        doc, expect_source_sha=build["source_sha"],
        expect_provenance_content_sha256=build["content_sha256"],
        expect_provenance_public_key=build["public_key_ed25519"])
    require(ok, reason)
    require(doc["public_key_ed25519"] in roots["acceptance"]
            and doc.get("key_source") == "operator_custodian" and doc.get("verdict") == "PASS"
            and doc.get("deploy_authorized") is False
            and all(doc.get(k) == build[k] for k in ("image_id", "git_tree_sha")), "acceptance_denied")


def approve(build, acceptance, key, target):
    now = int(time.time())
    return trust.sign_document(dict(
        kind="operator_release_approval_v1", scope="software_install_only", target=target,
        issued_at=now, expires_at=now+1800, nonce=secrets.token_hex(32),
        provenance_sha256=build["content_sha256"], acceptance_sha256=acceptance["content_sha256"],
        source_sha=build["source_sha"], git_tree_sha=build["git_tree_sha"], image_id=build["image_id"],
        physical_writes=False), key, key_source="operator_custodian")


def decide(args):
    roots = trust.load_pinned_trust_roots(private_path(args.roots))
    directory = args.directory
    role = args.action
    original = role == "provenance"
    build = read(directory / ("trusted-release-provenance.json" if original else "build.json"))
    verify_build(build, args.source, args.tree, args.image, roots, ci=original)
    if original:
        from github_attestation_verifier import verify_archive_attestation
        from attested_archive_contract import validate_archive
        digest = build["artifact_sha256"][ARCHIVE]
        archive = private_path(directory / ARCHIVE)
        ok, reason = verify_archive_attestation(
            archive, expected_sha256=digest, source_sha=args.source,
            trusted_workflow_sha=args.source, gh_binary=Path("/usr/bin/gh"))
        require(ok, reason)
        ok, reason = validate_archive(archive, expected_sha256=digest, expected_image_id=args.image)
        require(ok, reason)
    if role == "operator":
        acceptance = read(directory / "acceptance.json")
        verify_acceptance(acceptance, build, roots)
    key = serialization.load_pem_private_key(private_path(args.key).read_bytes(),
                                             password=getpass.getpass("Encrypted key passphrase: ").encode())
    require(isinstance(key, Ed25519PrivateKey) and trust.public_key_raw_b64(key) in roots[role],
            "wrong_signing_role")
    phrase = f"{role} {args.source} {args.image}"
    if role == "operator":
        phrase += " " + args.target
    require(input("Independent decision required. Type " + phrase + "\n") == phrase, "not_confirmed")
    if original:
        # Keep both CI signatures intact inside the custodian's countersignatures.
        remount = build["remount_provenance"]
        endorsed = trust.sign_document(dict(remount, original_ci=remount), key,
                                        key_source="operator_custodian")
        signed = trust.sign_document(dict(build, original_ci=build, remount_provenance=endorsed),
                                      key, key_source="operator_custodian")
        document(directory / "build.json", signed)
    elif role == "acceptance":
        signed = trust.assemble_independent_acceptance(
            provenance=build, private_key=key, key_source="operator_custodian", verdict="PASS",
            notes=args.review)
        document(directory / "acceptance.json", signed)
    else:
        document(directory / "approval.json", approve(build, acceptance, key, args.target))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    enroll = subs.add_parser("register")
    enroll.add_argument("directory", type=Path)
    enroll.add_argument("--days", type=int, default=90)
    for role in ROLES:
        cmd = subs.add_parser(role)
        cmd.add_argument("--directory", type=Path, default=ROOT)
        cmd.add_argument("--roots", type=Path, default=ROOTS)
        cmd.add_argument("--key", type=Path, required=True)
        for field in ("source", "tree", "image"):
            cmd.add_argument("--" + field, required=True)
        if role == "operator":
            cmd.add_argument("--target", required=True)
        if role == "acceptance":
            cmd.add_argument("--review", required=True)
    args = parser.parse_args()
    require(sys.stdin.isatty() and not os.getenv("CI") and not os.getenv("GITHUB_ACTIONS"),
            "interactive_custodian_required")
    if args.action == "register":
        roots = register(args.directory, args.days)
        for role in ROLES:
            print(role, roots[role + "_keys"][0])
        require(input("Compare all three keys out of band. Type REGISTER: ") == "REGISTER",
                "registration_cancelled")
        document(ROOTS, roots)
    else:
        decide(args)


if __name__ == "__main__":
    main()
