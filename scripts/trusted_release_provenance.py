#!/usr/bin/env python3
"""Trusted release provenance — cryptographic signing beyond unkeyed SHA-256.

BUILD-003 v1 used ``sha256-content-addressed`` as a self-hash. That proves
document integrity against itself but is **not** a cryptographic signature:
anyone can recompute the hash after rewriting the payload.

This module emits ``trusted_release_provenance_v1`` attestations that require:

* Ed25519 signature over a canonical payload (stdlib ``cryptography``)
* GitHub workflow identity claims (repo / workflow_ref / run_id / sha)
* Exact source SHA + git tree SHA bind
* Immutable container digest (``sha256:<64 hex>``) ≠ Exact frozen image
* Real CycloneDX SBOM structural validation + digest bind
* Cross-artifact digest consistency across remount/E2E/bind docs
* Independent acceptance evidence (separate Ed25519 document)
* Fail-closed deploy authorization input (see ``deploy_authorization.py``)

Unkeyed SHA-256 may still appear as an integrity helper; it never satisfies
``signature_verified``.

Verify::

    python3 -B scripts/trusted_release_provenance.py verify \\
      --provenance PATH --expect-source-sha SHA --expect-git-tree-sha TREE
"""
from __future__ import annotations

import argparse
import base64
import time
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ROOT = Path(__file__).resolve().parents[1]
EXACT_FROZEN = "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca"
KIND = "trusted_release_provenance_v1"
ACCEPT_KIND = "independent_acceptance_evidence_v1"
PROVENANCE_NAME = "trusted-release-provenance.json"
ACCEPT_NAME = "independent-acceptance-evidence.json"
ALGORITHM = "ed25519"

# Signature / materialization fields excluded from the signed canonical body.
_SIG_DROP = frozenset(
    {
        "signature_ed25519",
        "public_key_ed25519",
        "signed_at_utc",
        "algorithm",
        "content_sha256",  # derived helper; never the trust root
    }
)

_REJECTED_IMAGE_PREFIXES = (
    "sha256:8797ed4ffa51f222562e8bfa054fdc7bdb54d6137af00b9497cee6c5528b4d12",
    "sha256:6b934510a7dbd8430726d7eb5cd0cf51c8332ca3743c754b3a0f0246ecfaa734",
    "sha256:ab1afc7d",
    "sha256:29343e7c",
)

_TRUSTED_REPOSITORIES = frozenset({"markMaly/infraops-ai"})
_TRUSTED_WORKFLOW_NAMES = frozenset(
    {
        "Resolver tests",
        "Staging acceptance",
        "Release security audit",
        "M6.9 Stability",
    }
)

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical_payload(doc: dict[str, Any]) -> bytes:
    body = {k: v for k, v in doc.items() if k not in _SIG_DROP}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def load_or_generate_signing_key(
    *, pem_path: str | None = None, pem_env: str = "INFRAOPS_PROVENANCE_SIGNING_KEY_PEM"
) -> tuple[Ed25519PrivateKey, str]:
    """Return (private_key, key_source).

    Prefer operator/CI secret PEM when present. Otherwise generate an ephemeral
    per-run key — signature still proves assembly integrity + workflow claims,
    with honest ``key_source=ephemeral_ci``.
    """
    pem = (os.environ.get(pem_env) or "").strip()
    if not pem and pem_path:
        path = Path(pem_path)
        if path.is_file():
            pem = path.read_text(encoding="utf-8").strip()
    if pem:
        key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise SystemExit("provenance_signing_key_not_ed25519")
        return key, "secret_pem"
    return Ed25519PrivateKey.generate(), "ephemeral_ci"


def public_key_raw_b64(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    if isinstance(key, Ed25519PrivateKey):
        pub = key.public_key()
    else:
        pub = key
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64(raw)


def sign_document(
    doc: dict[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    key_source: str,
) -> dict[str, Any]:
    out = dict(doc)
    out["key_source"] = key_source
    # Materialize signature fields after dropping them from the canonical body.
    payload = _canonical_payload(out)
    signature = private_key.sign(payload)
    out["algorithm"] = ALGORITHM
    out["signed_at_utc"] = datetime.now(timezone.utc).isoformat()
    out["public_key_ed25519"] = public_key_raw_b64(private_key)
    out["signature_ed25519"] = _b64(signature)
    out["content_sha256"] = _sha256_bytes(payload)
    return out


def verify_ed25519_signature(doc: dict[str, Any]) -> tuple[bool, str]:
    if doc.get("algorithm") != ALGORITHM:
        return False, "algorithm_not_ed25519"
    sig_b64 = str(doc.get("signature_ed25519") or "")
    pub_b64 = str(doc.get("public_key_ed25519") or "")
    if not sig_b64 or not pub_b64:
        return False, "missing_ed25519_material"
    # Unkeyed self-hash alone is explicitly insufficient.
    if doc.get("algorithm") == "sha256-content-addressed":
        return False, "unkeyed_sha256_not_trusted"
    try:
        pub = Ed25519PublicKey.from_public_bytes(_b64d(pub_b64))
        pub.verify(_b64d(sig_b64), _canonical_payload(doc))
    except (InvalidSignature, ValueError, TypeError):
        return False, "ed25519_signature_invalid"
    # Acceptance and operator approval bind this canonical digest.
    # Omitting it must never disable the evidence-binding check.
    helper = doc.get("content_sha256")
    if not isinstance(helper, str) or helper != _sha256_bytes(_canonical_payload(doc)):
        return False, "content_sha256_mismatch"
    return True, "ok"


def resolve_source_sha(*, explicit: str | None = None) -> str:
    if explicit and _HEX40.fullmatch(explicit):
        return explicit
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if event_path and Path(event_path).is_file():
        try:
            event = json.loads(Path(event_path).read_text(encoding="utf-8"))
            head = ((event.get("pull_request") or {}).get("head") or {}).get("sha")
            if isinstance(head, str) and _HEX40.fullmatch(head):
                return head
        except Exception:
            pass
    env_sha = (os.environ.get("GITHUB_SHA") or "").strip()
    if _HEX40.fullmatch(env_sha):
        return env_sha
    tip = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    if _HEX40.fullmatch(tip):
        return tip
    raise SystemExit("source_sha_unresolved")


def _git_rev_parse(rev: str) -> str | None:
    tip = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", rev],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    return tip if tip and not tip.startswith("fatal:") else None


def _git_tree_of(rev: str) -> str | None:
    tip = _git_rev_parse(f"{rev}^{{tree}}")
    return tip if tip and _HEX40.fullmatch(tip) else None


def resolve_git_tree_sha(*, explicit: str | None = None, source_sha: str | None = None) -> str:
    """Bind Exact source tree — never invent a tree for a missing commit.

    Shallow ``pull_request`` merge checkouts often omit the PR-head object while
    still exposing it as ``HEAD^2``. Prefer an explicit tree, then the named
    source commit, then (only when it matches ``source_sha``) ``HEAD^2``, then
    a depth-1 fetch of ``source_sha``. Do not silently bind ``HEAD`` (merge
    commit) tree to a different ``source_sha``.
    """
    if explicit and _HEX40.fullmatch(explicit):
        return explicit

    if source_sha and _HEX40.fullmatch(source_sha):
        tree = _git_tree_of(source_sha)
        if tree:
            return tree

        # Merge-ref checkout: second parent is the PR head when present.
        head2 = _git_rev_parse("HEAD^2")
        if head2 and _HEX40.fullmatch(head2) and head2 == source_sha:
            tree = _git_tree_of("HEAD^2")
            if tree:
                return tree

        # Fetch the Exact source commit (no trust bypass — same SHA).
        fetch = subprocess.run(
            ["git", "-C", str(ROOT), "fetch", "--depth=1", "origin", source_sha],
            capture_output=True,
            text=True,
            check=False,
        )
        if fetch.returncode == 0:
            tree = _git_tree_of(source_sha)
            if tree:
                return tree

        raise SystemExit("git_tree_sha_unresolved")

    tree = _git_tree_of("HEAD")
    if tree:
        return tree
    raise SystemExit("git_tree_sha_unresolved")


def collect_workflow_identity() -> dict[str, Any]:
    """Capture GitHub Actions identity claims for verification."""
    repo = (os.environ.get("GITHUB_REPOSITORY") or "").strip()
    workflow = (os.environ.get("GITHUB_WORKFLOW") or "").strip()
    return {
        "repository": repo or None,
        "workflow": workflow or None,
        "workflow_ref": (os.environ.get("GITHUB_WORKFLOW_REF") or "").strip() or None,
        "workflow_sha": (os.environ.get("GITHUB_WORKFLOW_SHA") or "").strip() or None,
        "run_id": (os.environ.get("GITHUB_RUN_ID") or "").strip() or None,
        "run_attempt": (os.environ.get("GITHUB_RUN_ATTEMPT") or "").strip() or None,
        "job": (os.environ.get("GITHUB_JOB") or "").strip() or None,
        "event_name": (os.environ.get("GITHUB_EVENT_NAME") or "").strip() or None,
        "ref": (os.environ.get("GITHUB_REF") or "").strip() or None,
        "sha": (os.environ.get("GITHUB_SHA") or "").strip() or None,
        "actor": (os.environ.get("GITHUB_ACTOR") or "").strip() or None,
        "server_url": (os.environ.get("GITHUB_SERVER_URL") or "https://github.com").strip(),
        "trusted_repositories": sorted(_TRUSTED_REPOSITORIES),
        "trusted_workflow_names": sorted(_TRUSTED_WORKFLOW_NAMES),
    }


def verify_workflow_identity(
    identity: dict[str, Any],
    *,
    require_ci: bool = False,
    expect_source_sha: str | None = None,
) -> tuple[bool, str]:
    if not isinstance(identity, dict):
        return False, "workflow_identity_missing"
    repo = str(identity.get("repository") or "")
    workflow = str(identity.get("workflow") or "")
    run_id = str(identity.get("run_id") or "")
    if require_ci:
        if not repo:
            return False, "workflow_repository_missing"
        if repo not in _TRUSTED_REPOSITORIES:
            return False, "workflow_repository_untrusted"
        if not workflow:
            return False, "workflow_name_missing"
        if workflow not in _TRUSTED_WORKFLOW_NAMES:
            return False, "workflow_name_untrusted"
        if not run_id:
            return False, "workflow_run_id_missing"
        wf_sha = str(identity.get("workflow_sha") or "")
        if wf_sha and not (_HEX40.fullmatch(wf_sha) or _HEX64.fullmatch(wf_sha)):
            return False, "workflow_sha_invalid"
        binding = str(identity.get("independent_binding") or "")
        if binding not in {"github_oidc+actions_api", "github_attestation"}:
            return False, "workflow_identity_not_independently_bound"
        if identity.get("oidc_issuer") not in (
            None,
            "",
            "https://token.actions.githubusercontent.com",
        ) and binding == "github_oidc+actions_api":
            return False, "workflow_oidc_issuer_mismatch"
        if binding == "github_oidc+actions_api" and identity.get("oidc_issuer") != (
            "https://token.actions.githubusercontent.com"
        ):
            return False, "workflow_oidc_issuer_missing"
        if binding == "github_attestation":
            return False, "workflow_attestation_fields_required"
        # Signed claim strings are not proof — re-query GitHub Actions.
        from github_oidc_identity import verify_actions_run

        # Compare the live Actions run to the bound provenance source SHA
        # (PR head). Never use OIDC/GITHUB_SHA merge-ref as the expected SHA.
        source = str(expect_source_sha or "")
        if not source or not _HEX40.fullmatch(source):
            return False, "workflow_identity_source_sha_required"
        ok_run, run_reason, run = verify_actions_run(
            repository=repo,
            run_id=run_id,
            expect_workflow=workflow,
            expect_sha=source,
        )
        if not ok_run:
            return False, f"workflow_identity_reproof_failed:{run_reason}"
        api_head = str((run or {}).get("head_sha") or "")
        if api_head != source:
            return False, "workflow_identity_reproof_failed:github_actions_sha_mismatch"
    else:
        # Local/unit assemblies may omit CI env; still reject wrong repo if set.
        if repo and repo not in _TRUSTED_REPOSITORIES:
            return False, "workflow_repository_untrusted"
        if workflow and workflow not in _TRUSTED_WORKFLOW_NAMES:
            return False, "workflow_name_untrusted"
    return True, "ok"


def validate_cyclonedx_sbom(path: Path) -> tuple[bool, str, dict[str, Any]]:
    """Real SBOM validation — not mere file presence."""
    if not path.is_file():
        return False, "sbom_missing", {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False, "sbom_unreadable", {}
    if not isinstance(data, dict):
        return False, "sbom_not_object", {}
    bom_format = str(data.get("bomFormat") or "")
    spec = str(data.get("specVersion") or "")
    if "Results" in data and "bomFormat" not in data:
        return False, "sbom_is_trivy_vuln_report_not_cyclonedx", {}
    if bom_format != "CycloneDX":
        return False, "sbom_not_cyclonedx", {}
    if spec not in {"1.4", "1.5", "1.6", "1.7"}:
        return False, "sbom_spec_version_unsupported", {}
    if type(data.get("version")) is not int or data["version"] < 1:
        return False, "sbom_version_invalid", {}
    components = data.get("components")
    if components is None:
        # Some CycloneDX docs omit empty components; require key or metadata.component.
        metadata = data.get("metadata")
        meta_comp = metadata.get("component") if isinstance(metadata, dict) else None
        if not isinstance(meta_comp, dict):
            return False, "sbom_components_missing", {}
        components = []
    if not isinstance(components, list):
        return False, "sbom_components_not_list", {}
    for component in components:
        if not isinstance(component, dict) or not all(
            isinstance(component.get(field), str) and component[field].strip()
            for field in ("type", "name")
        ):
            return False, "sbom_component_invalid", {}
    digest = _sha256_file(path)
    meta = {
        "path": str(path),
        "sha256": digest,
        "bom_format": bom_format,
        "spec_version": spec or None,
        "component_count": len(components),
    }
    return True, "ok", meta


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def cross_artifact_digest_consistency(
    evidence_dir: Path,
    *,
    image_id: str,
    agent_sha256: str,
    executor_sha256: str,
) -> tuple[bool, str, dict[str, Any]]:
    """Ensure remount / tested-bind / E2E / archive digests agree."""
    tested = _load_json(evidence_dir / "v2381-tested-image-bind.json")
    remount = _load_json(evidence_dir / "v2381-remount-image-evidence.json")
    e2e = _load_json(evidence_dir / "v2381-prod-container-e2e-evidence.json")
    manifest = _load_json(evidence_dir / "remount-manifest.json")
    build003 = _load_json(evidence_dir / "build-003-release-evidence.json")

    images = []
    for label, value in (
        ("tested", tested.get("image_id")),
        ("remount", (remount.get("docker") or {}).get("image_id")),
        ("e2e", e2e.get("image_id")),
        ("build003", build003.get("image_id")),
        ("declared", image_id),
    ):
        if value:
            images.append((label, str(value)))
    if not images:
        return False, "image_id_unbound", {}
    canonical = images[0][1]
    for label, value in images:
        if value != canonical:
            return False, f"image_id_inconsistent:{label}", {"expected": canonical, "got": value}
    if not _DIGEST.fullmatch(canonical):
        return False, "image_id_not_immutable_digest", {"image_id": canonical}
    if canonical == EXACT_FROZEN:
        return False, "exact_collision", {}
    if any(canonical == p or canonical.startswith(p) for p in _REJECTED_IMAGE_PREFIXES):
        return False, "stale_rejected_image_id", {}

    agents = []
    executors = []
    bundle = manifest.get("runtime_bundle") or {}
    for label, value in (
        ("tested", tested.get("agent_sha256")),
        ("bundle", bundle.get("agent_sha256")),
        ("build003", build003.get("agent_sha256")),
        ("declared", agent_sha256),
    ):
        if value:
            agents.append((label, str(value)))
    for label, value in (
        ("tested", tested.get("executor_sha256")),
        ("bundle", bundle.get("executor_sha256")),
        ("build003", build003.get("executor_sha256")),
        ("declared", executor_sha256),
    ):
        if value:
            executors.append((label, str(value)))
    if agents:
        a0 = agents[0][1]
        if not _HEX64.fullmatch(a0):
            return False, "agent_sha256_invalid", {}
        for label, value in agents:
            if value != a0:
                return False, f"agent_sha256_inconsistent:{label}", {}
    if executors:
        e0 = executors[0][1]
        if not _HEX64.fullmatch(e0):
            return False, "executor_sha256_invalid", {}
        for label, value in executors:
            if value != e0:
                return False, f"executor_sha256_inconsistent:{label}", {}

    archive_sha_file = evidence_dir / "infraops-ai-2.38.1-remount.docker.tar.gz.sha256"
    archive = evidence_dir / "infraops-ai-2.38.1-remount.docker.tar.gz"
    archive_meta: dict[str, Any] = {}
    if archive_sha_file.is_file():
        text = archive_sha_file.read_text(encoding="utf-8").strip().split()[0]
        archive_meta["declared_sha256"] = text
        if archive.is_file():
            actual = _sha256_file(archive)
            archive_meta["actual_sha256"] = actual
            if actual != text:
                return False, "archive_sha256_mismatch", archive_meta

    return (
        True,
        "ok",
        {
            "image_id": canonical,
            "agent_sha256": agents[0][1] if agents else None,
            "executor_sha256": executors[0][1] if executors else None,
            "archive": archive_meta or None,
        },
    )


def verify_remount_envelope(doc: dict[str, Any]) -> tuple[bool, str]:
    """Require the original remount signature when a post-suite matrix is attached."""
    matrix = doc.get("ci_matrix") if isinstance(doc.get("ci_matrix"), dict) else None
    if not matrix:
        return True, "ok"
    remount = doc.get("remount_provenance")
    if not isinstance(remount, dict):
        return False, "remount_signature_required"
    if remount.get("remount_provenance") is not None:
        return False, "remount_provenance_nested"
    ok, reason = verify_ed25519_signature(remount)
    if not ok:
        return False, f"remount_signature_invalid:{reason}"
    for field in ("source_sha", "git_tree_sha", "image_id"):
        if remount.get(field) != doc.get(field):
            return False, f"remount_{field}_mismatch"
    remount_identity = remount.get("workflow_identity") if isinstance(remount.get("workflow_identity"), dict) else {}
    outer_identity = doc.get("workflow_identity") if isinstance(doc.get("workflow_identity"), dict) else {}
    if remount_identity.get("run_id") != outer_identity.get("run_id"):
        return False, "remount_run_id_mismatch"
    if remount.get("kind") != KIND:
        return False, "remount_kind_mismatch"
    return True, "ok"


def verify_document(
    doc: dict[str, Any],
    *,
    expect_source_sha: str | None = None,
    expect_git_tree_sha: str | None = None,
    expect_image_id: str | None = None,
    require_ci_identity: bool = False,
    require_complete_gates: bool = False,
    require_trusted_signer: bool | None = None,
    pinned_trust_roots: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    if doc.get("kind") != KIND:
        return False, "kind_mismatch"
    if doc.get("build_003_trust") != "CRYPTOGRAPHIC_ED25519":
        return False, "build_003_trust_not_cryptographic"
    if doc.get("forbid_tip_sha_chore_commits") is not True:
        return False, "forbid_tip_sha_chore_commits_required"
    if doc.get("unkeyed_sha256_insufficient") is not True:
        return False, "must_declare_unkeyed_sha256_insufficient"

    ok, reason = verify_ed25519_signature(doc)
    if not ok:
        return False, reason

    ok, reason = verify_remount_envelope(doc)
    if not ok:
        return False, reason

    source = str(doc.get("source_sha") or "")
    identity = doc.get("workflow_identity") if isinstance(doc.get("workflow_identity"), dict) else {}
    ok, reason = verify_workflow_identity(
        identity,
        require_ci=require_ci_identity,
        expect_source_sha=source if require_ci_identity else None,
    )
    if not ok:
        return False, reason

    # Actions reproof binds the public CI run, not the Ed25519 signer.
    # require_ci_identity therefore also requires the pin-policy signer.
    if require_trusted_signer is None:
        require_trusted_signer = require_ci_identity
    if require_trusted_signer:
        ok, reason = verify_ci_signer_policy(doc, pinned=pinned_trust_roots)
        if not ok:
            return False, reason

    if not _HEX40.fullmatch(source):
        return False, "source_sha_invalid"
    if expect_source_sha and source != expect_source_sha:
        return False, "source_sha_mismatch"

    tree = str(doc.get("git_tree_sha") or "")
    if not _HEX40.fullmatch(tree):
        return False, "git_tree_sha_invalid"
    if expect_git_tree_sha and tree != expect_git_tree_sha:
        return False, "git_tree_sha_mismatch"

    image_id = str(doc.get("image_id") or "")
    if not _DIGEST.fullmatch(image_id):
        return False, "image_id_not_immutable_digest"
    if image_id == EXACT_FROZEN or doc.get("overwrites_f98a2ed9") is True:
        return False, "exact_collision"
    if any(image_id == p or image_id.startswith(p) for p in _REJECTED_IMAGE_PREFIXES):
        return False, "stale_rejected_image_id"
    if expect_image_id and image_id != expect_image_id:
        return False, "image_id_mismatch"

    sbom = doc.get("sbom") if isinstance(doc.get("sbom"), dict) else {}
    if sbom.get("validated") is not True:
        return False, "sbom_not_validated"
    if not _HEX64.fullmatch(str(sbom.get("sha256") or "")):
        return False, "sbom_sha256_invalid"
    sbom_image = str(sbom.get("image_id") or "")
    if not sbom_image:
        return False, "sbom_image_id_missing"
    if sbom_image != image_id:
        return False, "sbom_image_id_mismatch"
    if sbom_image == EXACT_FROZEN:
        return False, "sbom_is_exact_frozen_not_remount"

    cross = doc.get("cross_artifact") if isinstance(doc.get("cross_artifact"), dict) else {}
    if cross.get("consistent") is not True:
        return False, "cross_artifact_inconsistent"

    if doc.get("production_go") is True:
        return False, "production_go_must_remain_false_in_provenance"

    gates = doc.get("gates") if isinstance(doc.get("gates"), dict) else {}
    for name in ("remount_image", "container_digest", "sbom_cyclonedx", "cross_artifact"):
        if gates.get(name) != "PASS":
            return False, f"gate_incomplete:{name}"
    if require_complete_gates:
        # Independent acceptance is verified separately against this immutable build.
        if gates.get("independent_acceptance") not in ("PENDING", "PASS"):
            return False, "gate_incomplete:independent_acceptance"
        for name in (
            "remount_image",
            "container_digest",
            "sbom_cyclonedx",
            "cross_artifact",
            "workflow_identity",
            "trusted_ci_security",
        ):
            if gates.get(name) != "PASS":
                return False, f"gate_incomplete:{name}"
    return True, "ok"


def verify_acceptance_document(
    doc: dict[str, Any],
    *,
    expect_source_sha: str | None = None,
    expect_provenance_content_sha256: str | None = None,
    expect_provenance_public_key: str | None = None,
) -> tuple[bool, str]:
    if doc.get("kind") != ACCEPT_KIND:
        return False, "acceptance_kind_mismatch"
    if doc.get("independent_of_build_evidence") is not True:
        return False, "acceptance_not_independent"
    ok, reason = verify_ed25519_signature(doc)
    if not ok:
        return False, f"acceptance_{reason}"
    source = str(doc.get("source_sha") or "")
    if not _HEX40.fullmatch(source):
        return False, "acceptance_source_sha_invalid"
    if expect_source_sha and source != expect_source_sha:
        return False, "acceptance_source_sha_mismatch"
    # Must reference provenance by content hash, not embed the same signature.
    ref = str(doc.get("provenance_content_sha256") or "")
    if not _HEX64.fullmatch(ref):
        return False, "acceptance_provenance_ref_invalid"
    if expect_provenance_content_sha256 and ref != expect_provenance_content_sha256:
        return False, "acceptance_provenance_ref_mismatch"
    # Signer independence: acceptance key must not equal provenance key.
    accept_pub = str(doc.get("public_key_ed25519") or "")
    prov_pub = str(doc.get("provenance_public_key_ed25519") or "")
    if not accept_pub or not prov_pub:
        return False, "acceptance_signer_identity_missing"
    if accept_pub == prov_pub:
        return False, "acceptance_signer_not_independent"
    if expect_provenance_public_key and prov_pub != expect_provenance_public_key:
        return False, "acceptance_provenance_pubkey_mismatch"
    if doc.get("verdict") not in ("PASS", "FAIL", "HOLD"):
        return False, "acceptance_verdict_invalid"
    if doc.get("production_go") is True:
        return False, "acceptance_production_go_forbidden"
    return True, "ok"


TRUST_ROOTS_PATH = ROOT / "docs" / "v2381" / "provenance-trust-roots.json"
_PINNED_KEY_FIELDS = {
    "provenance": "provenance_keys",
    "acceptance": "acceptance_keys",
    "operator": "operator_keys",
}


def load_pinned_trust_roots(path: Path | None = None) -> dict[str, Any]:
    """Load independently pinned trust roots from the in-repo pin file."""
    roots_path = Path(path) if path is not None else TRUST_ROOTS_PATH
    if not roots_path.is_file():
        raise ValueError("pinned_trust_roots_missing")
    data = json.loads(roots_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("kind") != "provenance_trust_roots_v1":
        raise ValueError("pinned_trust_roots_invalid")
    if data.get("forbid_env_only_trust_roots") is not True:
        raise ValueError("pinned_trust_roots_must_forbid_env_only")
    if data.get("production_go") is True:
        raise ValueError("pinned_trust_roots_production_go_forbidden")
    out: dict[str, Any] = {"path": str(roots_path)}
    policy = data.get("key_policy", {})
    if not isinstance(policy, dict):
        raise ValueError("pinned_key_policy_invalid")
    seen = set()
    now = time.time()
    for role, field in _PINNED_KEY_FIELDS.items():
        keys = data.get(field) or []
        if not isinstance(keys, list) or any(not isinstance(k, str) or not k.strip() for k in keys):
            raise ValueError(f"pinned_trust_roots_{role}_invalid")
        for key in keys:
            raw = _b64d(key)
            if len(raw) != 32 or _b64(raw) != key or key in seen:
                raise ValueError("pinned_key_invalid_or_reused")
            seen.add(key)
            entry = policy.get(key)
            if not isinstance(entry, dict) or entry.get("revoked") is not False:
                raise ValueError("pinned_key_revoked_or_missing_policy")
            start, end = entry.get("not_before"), entry.get("expires_at")
            if type(start) is not int or type(end) is not int or not start <= now < end:
                raise ValueError("pinned_key_outside_validity")
        out[role] = set(keys)
    return out


def trusted_pubkey_allowlist(
    *,
    env_var: str = "INFRAOPS_PROVENANCE_TRUSTED_PUBKEYS",
    explicit: list[str] | None = None,
) -> set[str]:
    """Return ambient allowlisted Ed25519 public keys (raw base64). Empty = unset.

    Ambient env keys are **not** an independent trust root. Production deploy
    must intersect them with ``load_pinned_trust_roots()``.
    """
    keys: set[str] = set()
    if explicit:
        keys.update(k.strip() for k in explicit if k and k.strip())
    raw = (os.environ.get(env_var) or "").strip()
    if raw:
        for part in raw.replace("\n", ",").split(","):
            part = part.strip()
            if part:
                keys.add(part)
    return keys


def resolve_production_trust_roots(
    *,
    role: str,
    ambient: set[str] | None,
    pinned: dict[str, Any] | None = None,
) -> tuple[set[str] | None, str]:
    """Production roots = pinned file. Ambient/env may only narrow, never invent."""
    try:
        roots = pinned if pinned is not None else load_pinned_trust_roots()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return None, str(exc) if str(exc).startswith("pinned_") else "pinned_trust_roots_unreadable"
    pinned_keys = set(roots.get(role) or [])
    if not pinned_keys:
        return None, "pinned_trust_roots_unprovisioned"
    if ambient:
        extra = set(ambient) - pinned_keys
        if extra:
            return None, "trust_roots_not_independently_pinned"
        return set(ambient), "ok"
    return pinned_keys, "ok"


def verify_ci_signer_policy(
    doc: dict[str, Any],
    *,
    pinned: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Bind Actions-identity verification to the signer the pin policy allows.

    Empty pin lists fail closed. Ambient env keys cannot invent roots and
    cannot authorize a signer the pin file does not list.
    """
    try:
        roots = pinned if pinned is not None else load_pinned_trust_roots()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        reason = str(exc) if str(exc).startswith("pinned_") else "pinned_trust_roots_unreadable"
        return False, reason
    pinned_keys = set(roots.get("provenance") or [])
    if not pinned_keys:
        return False, "pinned_trust_roots_unprovisioned"
    pub = str(doc.get("public_key_ed25519") or "")
    if not pub:
        return False, "signer_public_key_missing"
    if pub not in pinned_keys:
        return False, "unauthorized_signing_key"
    remount = doc.get("remount_provenance")
    if isinstance(remount, dict):
        remount_pub = str(remount.get("public_key_ed25519") or "")
        if not remount_pub:
            return False, "signer_public_key_missing"
        if remount_pub not in pinned_keys:
            return False, "unauthorized_signing_key"
    return True, "ok"


def verify_signer_trust_root(
    doc: dict[str, Any],
    *,
    trusted_pubkeys: set[str] | None = None,
    allow_ephemeral: bool = True,
) -> tuple[bool, str]:
    """Cryptographic trust-root / signer-identity gate.

    Ephemeral CI keys are honest for assemble/verify of CI artifacts, but must
    not authorize production deploy. When ``trusted_pubkeys`` is non-empty, the
    document public key must be a member — unauthorized keys fail closed.
    """
    pub = str(doc.get("public_key_ed25519") or "")
    if not pub:
        return False, "signer_public_key_missing"
    key_source = str(doc.get("key_source") or "")
    if not allow_ephemeral and key_source.startswith("ephemeral"):
        return False, "ephemeral_signer_untrusted_for_deploy"
    if trusted_pubkeys:
        if pub not in trusted_pubkeys:
            return False, "unauthorized_signing_key"
    return True, "ok"


def _gate(ok: bool | None) -> str:
    if ok is True:
        return "PASS"
    if ok is False:
        return "FAIL"
    return "PENDING"


def sbom_subject_image_id(path: Path) -> str | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    component = ((data.get("metadata") or {}).get("component") or {}) if isinstance(data, dict) else {}
    if not isinstance(component, dict):
        return None
    for field in ("name", "bom-ref", "version"):
        value = str(component.get(field) or "")
        if "sha256:" in value:
            start = value.find("sha256:")
            digest = value[start : start + 71]
            if _DIGEST.fullmatch(digest):
                return digest
        if _HEX64.fullmatch(value):
            return "sha256:" + value
    return None


def _find_sbom(evidence_dir: Path, *, expect_image_id: str | None = None) -> Path | None:
    """Only evidence-dir SBOMs. Never fall back to Exact frozen in-repo SBOMs."""
    candidates = [
        evidence_dir / "sbom-cyclonedx.json",
        evidence_dir / "sbom-v2381-remount-image.json",
        evidence_dir / "sbom-production-image.json",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        ok, _, _ = validate_cyclonedx_sbom(path)
        if not ok:
            continue
        subject = sbom_subject_image_id(path)
        if expect_image_id:
            if subject != expect_image_id:
                continue
            if subject == EXACT_FROZEN:
                continue
        return path
    return None


def assemble_from_evidence_dir(
    evidence_dir: Path,
    *,
    source_sha: str | None = None,
    git_tree_sha: str | None = None,
    private_key: Ed25519PrivateKey | None = None,
    key_source: str | None = None,
    ci_matrix: dict[str, Any] | None = None,
    require_ci_identity: bool = False,
) -> dict[str, Any]:
    evidence_dir = evidence_dir.resolve()
    if private_key is None:
        private_key, key_source = load_or_generate_signing_key()
    elif key_source is None:
        key_source = "provided"

    tested = _load_json(evidence_dir / "v2381-tested-image-bind.json")
    remount = _load_json(evidence_dir / "v2381-remount-image-evidence.json")
    e2e = _load_json(evidence_dir / "v2381-prod-container-e2e-evidence.json")
    build003 = _load_json(evidence_dir / "build-003-release-evidence.json")

    source = resolve_source_sha(
        explicit=source_sha or tested.get("source_commit") or build003.get("source_sha")
    )
    tree = resolve_git_tree_sha(explicit=git_tree_sha, source_sha=source)

    image_id = str(
        tested.get("image_id")
        or (remount.get("docker") or {}).get("image_id")
        or e2e.get("image_id")
        or build003.get("image_id")
        or ""
    )
    agent = str(tested.get("agent_sha256") or build003.get("agent_sha256") or "")
    executor = str(tested.get("executor_sha256") or build003.get("executor_sha256") or "")

    cross_ok, cross_reason, cross_meta = cross_artifact_digest_consistency(
        evidence_dir,
        image_id=image_id,
        agent_sha256=agent,
        executor_sha256=executor,
    )
    if cross_ok:
        image_id = str(cross_meta.get("image_id") or image_id)
        agent = str(cross_meta.get("agent_sha256") or agent)
        executor = str(cross_meta.get("executor_sha256") or executor)

    sbom_path = _find_sbom(evidence_dir, expect_image_id=image_id or None)
    if sbom_path is None:
        sbom_ok, sbom_reason, sbom_meta = False, "sbom_missing_or_not_bound_to_remount_image", {}
    else:
        sbom_ok, sbom_reason, sbom_meta = validate_cyclonedx_sbom(sbom_path)
        subject = sbom_subject_image_id(sbom_path)
        sbom_meta["image_id"] = subject
        if image_id and subject != image_id:
            sbom_ok, sbom_reason = False, "sbom_image_id_mismatch"
        if subject == EXACT_FROZEN:
            sbom_ok, sbom_reason = False, "sbom_is_exact_frozen_not_remount"

    identity = collect_workflow_identity()
    if require_ci_identity:
        # Self-asserted GITHUB_* is insufficient — bind OIDC + Actions API.
        from github_oidc_identity import bind_ci_workflow_identity

        try:
            identity = bind_ci_workflow_identity(identity, expect_source_sha=source)
        except Exception as exc:
            raise SystemExit(f"workflow_identity_independent_bind_failed:{exc}") from exc
    # Local assemble: allow missing CI; CI assemble should set require_ci_identity.
    id_ok, id_reason = verify_workflow_identity(
        identity,
        require_ci=require_ci_identity,
        expect_source_sha=source if require_ci_identity else None,
    )

    remount_ok = bool(image_id) and (
        bool((remount.get("docker") or {}).get("built"))
        or bool(tested.get("image_id"))
        or bool(build003.get("image_id"))
    )
    digest_ok = bool(_DIGEST.fullmatch(image_id)) and image_id != EXACT_FROZEN

    matrix = ci_matrix if isinstance(ci_matrix, dict) else {}
    trusted_ci = None
    if matrix:
        trusted_ci = all(
            matrix.get(k) is True
            for k in ("security_suite", "unique_required_ci", "prod_equivalent_accept", "extended")
        )

    artifact_hashes = {
        name: _sha256_file(evidence_dir / name)
        for name in (
            "v2381-remount-image-evidence.json",
            "v2381-tested-image-bind.json",
            "v2381-prod-container-e2e-evidence.json",
            "trivy-v2381-remount-image.json",
            "remount-manifest.json",
            "build-003-release-evidence.json",
            "infraops-ai-2.38.1-remount.docker.tar.gz",
        )
    }

    gates = {
        "remount_image": _gate(remount_ok),
        "container_digest": _gate(digest_ok and cross_ok),
        "sbom_cyclonedx": _gate(sbom_ok),
        "cross_artifact": _gate(cross_ok),
        "workflow_identity": _gate(id_ok if (require_ci_identity or identity.get("run_id")) else None),
        "independent_acceptance": "PENDING",
        "trusted_ci_security": _gate(trusted_ci),
    }

    # Honesty: BUILD-003 v1 content-hash is not cryptographic trust.
    build003_note = {
        "v1_algorithm": build003.get("algorithm"),
        "v1_signature_sha256_present": bool(build003.get("signature_sha256")),
        "v1_insufficient_alone": True,
        "upgrade": "CRYPTOGRAPHIC_ED25519 required for authentic BUILD-003 provenance",
    }

    doc: dict[str, Any] = {
        "kind": KIND,
        "build_003_trust": "CRYPTOGRAPHIC_ED25519",
        "unkeyed_sha256_insufficient": True,
        "forbid_tip_sha_chore_commits": True,
        "timezone_note": "Europe/Bratislava",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_sha": source,
        "git_tree_sha": tree,
        "image_id": image_id,
        "image_tag": tested.get("image_tag")
        or remount.get("new_image_tag")
        or build003.get("image_tag")
        or "infraops-ai:2.38.1-remount",
        "agent_sha256": agent or None,
        "executor_sha256": executor or None,
        "exact_image_frozen": EXACT_FROZEN,
        "overwrites_f98a2ed9": False,
        "production_go": False,
        "workflow_identity": identity,
        "sbom": {
            "validated": sbom_ok,
            "reason": sbom_reason,
            **sbom_meta,
        },
        "cross_artifact": {
            "consistent": cross_ok,
            "reason": cross_reason,
            **cross_meta,
        },
        "build003_v1": build003_note,
        "gates": gates,
        "ci_matrix": matrix or None,
        "artifact_sha256": artifact_hashes,
        "evidence_dir": str(evidence_dir),
        "note": (
            "Authentic BUILD-003 provenance requires Ed25519 + workflow identity + "
            "source/tree bind + immutable digest + validated SBOM + cross-artifact "
            "consistency. Unkeyed SHA-256 alone is insufficient."
        ),
    }
    return sign_document(doc, private_key, key_source=key_source or "ephemeral_ci")


def assemble_independent_acceptance(
    *,
    provenance: dict[str, Any],
    private_key: Ed25519PrivateKey,
    key_source: str,
    verdict: str = "HOLD",
    notes: str | None = None,
) -> dict[str, Any]:
    """Second, independently signed acceptance document (not the provenance itself)."""
    content_sha = str(provenance.get("content_sha256") or _sha256_bytes(_canonical_payload(provenance)))
    doc: dict[str, Any] = {
        "kind": ACCEPT_KIND,
        "independent_of_build_evidence": True,
        "timezone_note": "Europe/Bratislava",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_sha": provenance.get("source_sha"),
        "git_tree_sha": provenance.get("git_tree_sha"),
        "image_id": provenance.get("image_id"),
        "provenance_content_sha256": content_sha,
        "provenance_public_key_ed25519": provenance.get("public_key_ed25519"),
        "verdict": verdict,
        "production_go": False,
        "deploy_authorized": False,
        "notes": notes
        or (
            "Independent acceptance evidence. Does not authorize production deploy. "
            "Fail-closed until operator GO + deploy_authorization.py PASS."
        ),
    }
    return sign_document(doc, private_key, key_source=key_source)


def write_json(path: Path, doc: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path


def cmd_assemble(args: argparse.Namespace) -> int:
    matrix = None
    if args.ci_matrix:
        matrix = json.loads(Path(args.ci_matrix).read_text(encoding="utf-8"))
    key, key_source = load_or_generate_signing_key(pem_path=args.signing_key)
    require_ci = bool(args.require_ci_identity or os.environ.get("GITHUB_ACTIONS") == "true")
    provenance = assemble_from_evidence_dir(
        Path(args.evidence_dir),
        source_sha=args.source_sha,
        git_tree_sha=args.git_tree_sha,
        private_key=key,
        key_source=key_source,
        ci_matrix=matrix,
        require_ci_identity=require_ci,
    )
    # Independent acceptance uses a *separate* key so one compromised ephemeral
    # assembly key cannot forge both documents in the same ceremony without
    # explicit dual materialization — here we still use the same ceremony but
    # distinct keypair for independence.
    accept_key, accept_source = load_or_generate_signing_key(
        pem_path=args.acceptance_signing_key,
        pem_env="INFRAOPS_ACCEPTANCE_SIGNING_KEY_PEM",
    )
    # If both would be ephemeral from empty env, force a fresh second key.
    if accept_source == "ephemeral_ci" and key_source == "ephemeral_ci":
        accept_key = Ed25519PrivateKey.generate()
        accept_source = "ephemeral_ci_independent"
    # A build ceremony cannot issue independent PASS evidence.
    # Preserve the original signed build document; external acceptance binds
    # its canonical digest without rewriting it.
    verdict = "FAIL" if args.acceptance_verdict == "FAIL" else "HOLD"
    acceptance = assemble_independent_acceptance(
        provenance=provenance,
        private_key=accept_key,
        key_source=accept_source,
        verdict=verdict,
    )

    out_dir = Path(args.evidence_dir)
    p_path = write_json(out_dir / PROVENANCE_NAME, provenance)
    a_path = write_json(out_dir / ACCEPT_NAME, acceptance)

    ok_p, reason_p = verify_document(
        provenance,
        require_ci_identity=require_ci,
        # Assemble is CI integrity. Trusted verify binds the pin-file signer.
        require_trusted_signer=False,
        expect_source_sha=args.source_sha,
        expect_git_tree_sha=args.git_tree_sha,
    )
    ok_a, reason_a = verify_acceptance_document(
        acceptance,
        expect_source_sha=provenance.get("source_sha"),
        expect_provenance_content_sha256=provenance.get("content_sha256"),
    )
    print(
        json.dumps(
            {
                "provenance_path": str(p_path),
                "acceptance_path": str(a_path),
                "provenance_ok": ok_p,
                "provenance_reason": reason_p,
                "acceptance_ok": ok_a,
                "acceptance_reason": reason_a,
                "key_source": key_source,
                "acceptance_key_source": accept_source,
                "source_sha": provenance.get("source_sha"),
                "git_tree_sha": provenance.get("git_tree_sha"),
                "image_id": provenance.get("image_id"),
            },
            indent=2,
        )
    )
    return 0 if ok_p and ok_a else 1


def verify_original_remount_provenance(
    doc: dict[str, Any],
    *,
    expect_source_sha: str | None = None,
    expect_git_tree_sha: str | None = None,
) -> tuple[bool, str]:
    """Refuse finalize/attach unless the original remount signature verifies."""
    if not isinstance(doc, dict):
        return False, "original_remount_missing"
    ok, reason = verify_ed25519_signature(doc)
    if not ok:
        return False, f"original_remount_signature_invalid:{reason}"
    # Re-attach of an already-finalized document must keep the remount envelope.
    if isinstance(doc.get("ci_matrix"), dict):
        ok, reason = verify_remount_envelope(doc)
        if not ok:
            return False, f"original_remount_verify_failed:{reason}"
        original = doc.get("remount_provenance")
        if not isinstance(original, dict):
            return False, "original_remount_missing"
        ok, reason = verify_ed25519_signature(original)
        if not ok:
            return False, f"original_remount_signature_invalid:{reason}"
    ok, reason = verify_document(
        doc,
        require_ci_identity=True,
        require_complete_gates=False,
        require_trusted_signer=False,
        expect_source_sha=expect_source_sha,
        expect_git_tree_sha=expect_git_tree_sha,
    )
    if not ok:
        return False, f"original_remount_verify_failed:{reason}"
    return True, "ok"


def attach_ci_matrix(
    doc: dict[str, Any],
    matrix: dict[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    key_source: str,
) -> dict[str, Any]:
    """Re-sign provenance with a post-suite CI matrix. Incomplete ≠ PASS.

    The original remount signature is verified first and preserved in
    ``remount_provenance`` so finalize cannot launder a tampered remount.
    """
    ok, reason = verify_original_remount_provenance(doc)
    if not ok:
        raise ValueError(reason)
    original = doc.get("remount_provenance") if isinstance(doc.get("ci_matrix"), dict) else doc
    if not isinstance(original, dict):
        raise ValueError("original_remount_missing")
    body = {k: v for k, v in doc.items() if k not in _SIG_DROP}
    body.pop("remount_provenance", None)
    body["remount_provenance"] = original
    body["ci_matrix"] = matrix
    trusted_ci = all(
        matrix.get(k) is True
        for k in ("security_suite", "unique_required_ci", "prod_equivalent_accept", "extended")
    )
    gates = dict(body.get("gates") or {})
    gates["trusted_ci_security"] = _gate(True if trusted_ci else False)
    body["gates"] = gates
    body["generated_at_utc"] = datetime.now(timezone.utc).isoformat()
    return sign_document(body, private_key, key_source=key_source)


def cmd_attach_matrix(args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.provenance).read_text(encoding="utf-8"))
    matrix = json.loads(Path(args.ci_matrix).read_text(encoding="utf-8"))
    if matrix.get("collected_after_suite") is not True:
        print(json.dumps({"ok": False, "reason": "ci_matrix_not_collected_after_suite"}))
        return 1
    ok, reason = verify_original_remount_provenance(
        doc,
        expect_source_sha=args.expect_source_sha,
        expect_git_tree_sha=args.expect_git_tree_sha,
    )
    if not ok:
        print(json.dumps({"ok": False, "reason": reason}, indent=2))
        return 1
    key, key_source = load_or_generate_signing_key(pem_path=args.signing_key)
    try:
        out = attach_ci_matrix(doc, matrix, key, key_source=key_source)
    except ValueError as exc:
        print(json.dumps({"ok": False, "reason": str(exc)}, indent=2))
        return 1
    dest = Path(args.out or args.provenance)
    dest.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    ok, reason = verify_document(
        out,
        require_ci_identity=True,
        require_complete_gates=True,
        require_trusted_signer=False,
        expect_source_sha=args.expect_source_sha,
        expect_git_tree_sha=args.expect_git_tree_sha,
    )
    print(json.dumps({"ok": ok, "reason": reason, "gates": out.get("gates")}, indent=2))
    return 0 if ok else 1


def cmd_verify(args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.provenance).read_text(encoding="utf-8"))
    require_ci = bool(args.require_ci_identity)
    require_trusted = require_ci and not bool(args.ci_integrity)
    ok, reason = verify_document(
        doc,
        require_ci_identity=require_ci,
        require_complete_gates=bool(args.require_complete_gates),
        require_trusted_signer=require_trusted,
        expect_source_sha=args.expect_source_sha,
        expect_git_tree_sha=args.expect_git_tree_sha,
        expect_image_id=args.expect_image_id,
    )
    result: dict[str, Any] = {
        "ok": ok,
        "reason": reason,
        "source_sha": doc.get("source_sha"),
        "git_tree_sha": doc.get("git_tree_sha"),
        "image_id": doc.get("image_id"),
        "gates": doc.get("gates"),
        "algorithm": doc.get("algorithm"),
        "key_source": doc.get("key_source"),
    }
    if args.acceptance:
        acc = json.loads(Path(args.acceptance).read_text(encoding="utf-8"))
        ok_a, reason_a = verify_acceptance_document(
            acc,
            expect_source_sha=args.expect_source_sha or doc.get("source_sha"),
            expect_provenance_content_sha256=doc.get("content_sha256"),
            expect_provenance_public_key=doc.get("public_key_ed25519"),
        )
        result["acceptance_ok"] = ok_a
        result["acceptance_reason"] = reason_a
        ok = ok and ok_a
        result["ok"] = ok
    print(json.dumps(result, indent=2))
    return 0 if ok else 1


def cmd_verify_sbom(args: argparse.Namespace) -> int:
    ok, reason, meta = validate_cyclonedx_sbom(Path(args.sbom))
    print(json.dumps({"ok": ok, "reason": reason, "meta": meta}, indent=2))
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_a = sub.add_parser("assemble", help="Assemble+Ed25519-sign provenance + independent acceptance")
    p_a.add_argument("--evidence-dir", required=True)
    p_a.add_argument("--source-sha")
    p_a.add_argument("--git-tree-sha")
    p_a.add_argument("--ci-matrix")
    p_a.add_argument("--signing-key", help="Ed25519 PEM path (else env/ephemeral)")
    p_a.add_argument("--acceptance-signing-key", help="Separate Ed25519 PEM for acceptance")
    p_a.add_argument(
        "--acceptance-verdict",
        choices=("PASS", "FAIL", "HOLD"),
        default="HOLD",
    )
    p_a.add_argument("--require-ci-identity", action="store_true")
    p_a.set_defaults(func=cmd_assemble)

    p_v = sub.add_parser("verify", help="Verify Ed25519 provenance (+ optional acceptance)")
    p_v.add_argument("--provenance", required=True)
    p_v.add_argument("--acceptance")
    p_v.add_argument("--expect-source-sha")
    p_v.add_argument("--expect-git-tree-sha")
    p_v.add_argument("--expect-image-id")
    p_v.add_argument("--require-ci-identity", action="store_true")
    p_v.add_argument("--require-complete-gates", action="store_true")
    p_v.add_argument(
        "--ci-integrity",
        action="store_true",
        help=(
            "CI artifact integrity: signature + Actions reproof. "
            "Does not bind the pin-file signer. Empty pins still fail-closed "
            "on trusted --require-ci-identity verify."
        ),
    )
    p_v.set_defaults(func=cmd_verify)

    p_s = sub.add_parser("verify-sbom", help="Validate CycloneDX SBOM structure + digest")
    p_s.add_argument("--sbom", required=True)
    p_s.set_defaults(func=cmd_verify_sbom)

    p_m = sub.add_parser(
        "attach-ci-matrix",
        help="Re-sign provenance with a post-suite CI matrix (incomplete ≠ PASS)",
    )
    p_m.add_argument("--provenance", required=True)
    p_m.add_argument("--ci-matrix", required=True)
    p_m.add_argument("--out")
    p_m.add_argument("--signing-key")
    p_m.add_argument("--expect-source-sha")
    p_m.add_argument("--expect-git-tree-sha")
    p_m.set_defaults(func=cmd_attach_matrix)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
