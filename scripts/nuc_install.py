"""In-process admission for the existing installer. No detached GO artifact."""
import hashlib
import os
from pathlib import Path
import socket
import time

from deploy_authorization import verify_and_consume
from nuc_release import (ARCHIVE, ROOT, ROOTS, private_path, read, require,
                         trust, verify_acceptance, verify_build)
from protected_archive_staging import stage_archive
from scripts import runtime_dependencies


def require_manual_release(config, plan, *, interactive):
    require(interactive and os.geteuid() == 0 and not os.getenv("CI")
            and not os.getenv("GITHUB_ACTIONS"), "interactive_root_install_required")
    require(os.getenv("INFRAOPS_ALLOW_PRODUCTION_DEPLOY") == "1", "deployment_frozen")
    require(plan["route"] and config["process_identity"]["agent"]["kind"] == "docker",
            "package_native_docker_route_required")
    require(not any(os.getenv(k) for k in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG")),
            "local_docker_only")


def prepare(config, plan, sources, *, tree, run):
    """Called under ApplyLock after preflight, signed Git, and interactive GO."""
    roots = trust.load_pinned_trust_roots(private_path(ROOTS))
    build = read(ROOT / "build.json")
    acceptance = read(ROOT / "acceptance.json")
    approval = read(ROOT / "approval.json")
    expected = read(ROOT / "expected.json")
    sha = plan["commit"]
    image = expected["image_id"]
    target = socket.gethostname()
    require(expected["source_sha"] == sha and expected["git_tree_sha"] == tree
            and expected["target"] == target, "operator_expectations_mismatch")
    for field in ("agent", "executor"):
        require(hashlib.sha256(sources[field + "_path"]).hexdigest() == build[field + "_sha256"],
                "candidate_source_digest_mismatch")
    verify_build(build, sha, tree, image, roots)
    verify_acceptance(acceptance, build, roots)
    archive = private_path(ROOT / ARCHIVE)
    staging = ROOT / "staging"
    ok, reason, _ = verify_and_consume(
        provenance=build, acceptance=acceptance, operator_approval=approval,
        expect_source_sha=sha, expect_git_tree_sha=tree, expect_image_id=image,
        target=target, allow_production=True, operator_go=True,
        trusted_operator_pubkeys=roots["operator"], pinned_trust_roots=roots,
        archive_path=archive, trusted_workflow_sha=sha, gh_binary=Path("/usr/bin/gh"),
        ledger_path=ROOT / "ledger.sqlite", staging_root=staging)
    require(ok, reason)
    # A new protected copy must match the attested digest even if the original
    # pathname changed after verification. Never install from a mutable tag.
    with stage_archive(archive, staging_root=staging,
                       expected_sha256=build["artifact_sha256"][ARCHIVE]) as snapshot:
        require(time.time() < approval["expires_at"], "approval_expired_before_import")
        require(roots == trust.load_pinned_trust_roots(private_path(ROOTS)), "trust_roots_changed")
        run([runtime_dependencies.DOCKER, "image", "load", "--input", str(snapshot)], timeout=600)
    prepared = runtime_dependencies.prepare_imported_package_agent(
        config, sources, image_id=image, run=run)
    require(time.time() < approval["expires_at"], "approval_expired_before_install")
    require(roots == trust.load_pinned_trust_roots(private_path(ROOTS)), "trust_roots_changed")
    return prepared
