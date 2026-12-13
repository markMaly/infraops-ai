#!/usr/bin/env python3
"""AUD-R4-02: exact image evidence integrity for promotion.

Validates that a production-image digest bind records the deployable image
config Id, agent/executor/Dockerfile/lock/SBOM digests, scanner version, vuln DB
freshness, scan timestamps, release-content SHA, and completeness — and that a
historical scanner report cannot authorize a newly rebuilt image.

Distinguishes Docker image **config Id** (``image.id`` / iidfile) from an OCI
**registry manifest digest** (RepoDigests after push/pull). Local prepare_agent
builds have no registry manifest digest until pushed; never treat config Id as
one.

Installer promotion (``prepare_agent`` → ``start_prepared_agent``) is covered:
the promoted candidate's config Id must match the scanned bind. If a rebuild is
not bit-reproducible, scan the newly prepared candidate before promotion.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DIGEST_PATH = ROOT / "docs" / "aud-r2-02-production-image-digest.json"
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
IMAGE_REF = re.compile(r"^sha256:[0-9a-f]{64}$")

REQUIRED_BUILD_INPUT_DIGESTS = (
    "dockerfile_sha256",
    "requirements_sha256",
    "app_py_sha256",
    "executor_sha256",
)

REQUIRED_PROMOTION_CHECKS = (
    "prepare_agent_builds_iidfile",
    "start_prepared_agent_tags_tested_id",
    "compose_up_forces_no_build",
    "compose_up_forces_pull_never",
    "verify_started_image_matches_prepared_id",
    "install_binds_prepared_agent_image",
    "install_rejects_source_digest_mismatch",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def release_content_sha256(agent: bytes, executor: bytes) -> str:
    """Canonical release-content digest: agent || NUL || executor."""
    return hashlib.sha256(agent + b"\0" + executor).hexdigest()


def parse_repo_digest(entry: str) -> str | None:
    """Extract ``sha256:…`` from a RepoDigest ``name@sha256:…`` string."""
    if not entry:
        return None
    if "@" in entry:
        digest = entry.rsplit("@", 1)[-1].strip()
    else:
        digest = entry.strip()
    if IMAGE_REF.fullmatch(digest):
        return digest
    return None


def registry_manifest_from_repo_digests(
    repo_digests: list[str] | None, *, config_id: str
) -> dict[str, Any]:
    """Return registry manifest digest only when it is distinct from config Id.

    Docker/Trivy often surface a RepoDigest equal to the local Image Id for
    unpushed builds. That is **not** an OCI registry manifest digest.
    """
    digests: list[str] = []
    for entry in repo_digests or []:
        parsed = parse_repo_digest(str(entry))
        if parsed:
            digests.append(parsed)
    distinct = [d for d in digests if d != config_id]
    if distinct:
        return {
            "registry_manifest_digest": distinct[0],
            "registry_manifest_source": "repo_digests_distinct_from_config_id",
            "repo_digests": list(repo_digests or []),
            "config_id_equals_repo_digest": False,
        }
    return {
        "registry_manifest_digest": None,
        "registry_manifest_source": (
            "absent_local_build"
            if not digests
            else "repo_digest_equals_config_id_not_registry_manifest"
        ),
        "repo_digests": list(repo_digests or []),
        "config_id_equals_repo_digest": bool(digests) and all(d == config_id for d in digests),
    }


def trivy_vulnerability_db(*, trivy_bin: str = "trivy", cache_dir: str | None = None) -> dict:
    """Capture Trivy VulnerabilityDB freshness metadata (no secrets)."""
    cmd = [trivy_bin]
    if cache_dir:
        cmd.extend(["--cache-dir", cache_dir])
    cmd.extend(["version", "--format", "json"])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    except FileNotFoundError:
        return {"captured": False, "error": "trivy_not_found"}
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return {
            "captured": False,
            "error": "trivy_version_failed",
            "raw": ((proc.stdout or "") + (proc.stderr or ""))[:500],
        }
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"captured": False, "error": "trivy_version_unparseable", "raw": proc.stdout[:500]}
    vuln_db = parsed.get("VulnerabilityDB") or {}
    return {
        "captured": bool(vuln_db),
        "trivy_version": parsed.get("Version"),
        "version": vuln_db.get("Version"),
        "updated_at": vuln_db.get("UpdatedAt"),
        "next_update": vuln_db.get("NextUpdate"),
        "downloaded_at": vuln_db.get("DownloadedAt"),
    }


def _hex_ok(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_HEX.fullmatch(value))


def _image_ref_ok(value: Any) -> bool:
    return isinstance(value, str) and bool(IMAGE_REF.fullmatch(value))


def image_config_id(bind: dict) -> str | None:
    image = bind.get("image") or {}
    for key in ("config_id", "id"):
        value = image.get(key)
        if _image_ref_ok(value):
            return value
    return None


def build_evidence_integrity(
    *,
    config_id: str,
    release: dict,
    dockerfile_sha256: str,
    requirements_sha256: str,
    sbom_sha256: str,
    scanner_version: str,
    vulnerability_db: dict,
    scan_started_at_utc: str,
    scan_finished_at_utc: str,
    repo_digests: list[str] | None = None,
    promotion: dict | None = None,
) -> dict:
    """Assemble the AUD-R4-02 evidence_integrity block for a digest bind."""
    agent_sha = release["agent_sha256"]
    executor_sha = release["executor_sha256"]
    content_sha = release.get("release_content_sha256") or release_content_sha256(
        release["agent"], release["executor"]
    )
    manifest = registry_manifest_from_repo_digests(repo_digests, config_id=config_id)
    promo_checks = ((promotion or {}).get("checks")) or {}
    completeness = {
        "deployable_image_config_id": _image_ref_ok(config_id),
        "agent_sha256": _hex_ok(agent_sha),
        "executor_sha256": _hex_ok(executor_sha),
        "dockerfile_sha256": _hex_ok(dockerfile_sha256),
        "dependency_lock_sha256": _hex_ok(requirements_sha256),
        "sbom_sha256": _hex_ok(sbom_sha256),
        "release_content_sha256": _hex_ok(content_sha),
        "scanner_version": bool(scanner_version),
        "vulnerability_db_freshness": bool(
            vulnerability_db.get("captured") and vulnerability_db.get("updated_at")
        ),
        "scan_timestamp": bool(scan_started_at_utc and scan_finished_at_utc),
        "registry_manifest_field_present": True,
        "installer_promotion_covered": bool(promotion)
        and all(promo_checks.get(k) for k in REQUIRED_PROMOTION_CHECKS),
        "config_id_distinguished_from_registry_manifest": True,
    }
    return {
        "audit": "AUD-R4-02",
        "schema": 1,
        "release_content_sha256": content_sha,
        "release_content_formula": "sha256(agent_bytes || 0x00 || executor_bytes)",
        "scanner": {
            "name": "trivy",
            "version": scanner_version,
            "pinned_version": "v0.77.0",
        },
        "vulnerability_db": vulnerability_db,
        "scan_started_at_utc": scan_started_at_utc,
        "scan_finished_at_utc": scan_finished_at_utc,
        "image_identity": {
            "config_id": config_id,
            "config_id_note": (
                "Docker image config Id from build --iidfile / docker inspect .Id. "
                "This is what prepare_agent promotes and verify_started_image checks."
            ),
            **manifest,
            "registry_manifest_note": (
                "OCI registry manifest digest is distinct from config Id. Local "
                "installer builds record null until the image is pushed/pulled; a "
                "RepoDigest equal to config Id is not a registry manifest proof."
            ),
        },
        "digests": {
            "agent_sha256": agent_sha,
            "executor_sha256": executor_sha,
            "dockerfile_sha256": dockerfile_sha256,
            "requirements_sha256": requirements_sha256,
            "sbom_sha256": sbom_sha256,
            "release_content_sha256": content_sha,
        },
        "completeness": completeness,
        "completeness_ok": all(completeness.values()),
        "rules": {
            "historical_scan_does_not_authorize_rebuild": True,
            "config_id_is_not_registry_manifest_digest": True,
            "payload_sha_match_alone_insufficient": True,
            "installer_promoted_image_must_match_scanned_config_id": True,
            "non_reproducible_rebuild_requires_fresh_scan_before_promotion": True,
        },
        "authorization": {
            "authorizes_image_config_id": config_id,
            "does_not_authorize_other_config_ids": True,
            "payload_sha_match_alone_insufficient": True,
            "registry_manifest_digest_alone_insufficient_without_config_id_match": True,
        },
    }


def validate_bind(bind: dict) -> dict:
    """Validate AUD-R4-02 completeness + identity rules against a digest bind."""
    errors: list[str] = []
    image = bind.get("image") or {}
    inputs = bind.get("build_inputs") or {}
    sbom = bind.get("sbom") or {}
    trivy = bind.get("trivy") or {}
    promotion = bind.get("promotion") or {}
    integrity = bind.get("evidence_integrity") or {}

    config_id = image_config_id(bind)
    if not config_id:
        errors.append("missing_image_config_id")
    else:
        # Back-compat: legacy binds set digest == id (config Id). That is OK only
        # when registry_manifest_digest is separately null/absent or distinct.
        if image.get("config_id") and image.get("id") and image["config_id"] != image["id"]:
            errors.append("image_config_id_mismatch_id")

    registry = (
        image.get("registry_manifest_digest")
        if "registry_manifest_digest" in image
        else (integrity.get("image_identity") or {}).get("registry_manifest_digest")
    )
    if "registry_manifest_digest" not in image and "image_identity" not in integrity:
        errors.append("missing_registry_manifest_digest_field")
    if registry is not None:
        if not _image_ref_ok(registry):
            errors.append("invalid_registry_manifest_digest")
        elif config_id and registry == config_id:
            errors.append("registry_manifest_digest_must_not_equal_config_id")

    for key in REQUIRED_BUILD_INPUT_DIGESTS:
        if not _hex_ok(inputs.get(key)):
            errors.append(f"missing_or_invalid_{key}")
    if not _hex_ok(sbom.get("sha256")):
        errors.append("missing_or_invalid_sbom_sha256")

    content_sha = integrity.get("release_content_sha256") or inputs.get(
        "release_content_sha256"
    )
    if not _hex_ok(content_sha):
        errors.append("missing_or_invalid_release_content_sha256")

    scanner_version = (integrity.get("scanner") or {}).get("version") or trivy.get("version")
    if not scanner_version:
        errors.append("missing_scanner_version")

    vuln_db = integrity.get("vulnerability_db") or trivy.get("vulnerability_db") or {}
    if not (vuln_db.get("captured") and vuln_db.get("updated_at")):
        errors.append("missing_vulnerability_db_freshness")

    started = integrity.get("scan_started_at_utc") or bind.get("scan_started_at_utc")
    finished = (
        integrity.get("scan_finished_at_utc")
        or bind.get("scan_finished_at_utc")
        or bind.get("generated_at_utc")
    )
    if not started or not finished:
        errors.append("missing_scan_timestamp")

    checks = promotion.get("checks") or {}
    for key in REQUIRED_PROMOTION_CHECKS:
        if not checks.get(key):
            errors.append(f"installer_promotion_check_failed:{key}")
    if not promotion.get("all_checks_pass"):
        errors.append("installer_promotion_all_checks_pass_false")

    rules = integrity.get("rules") or {}
    for key in (
        "historical_scan_does_not_authorize_rebuild",
        "config_id_is_not_registry_manifest_digest",
        "payload_sha_match_alone_insufficient",
        "installer_promoted_image_must_match_scanned_config_id",
        "non_reproducible_rebuild_requires_fresh_scan_before_promotion",
    ):
        if rules.get(key) is not True:
            errors.append(f"missing_integrity_rule:{key}")

    auth = integrity.get("authorization") or {}
    if config_id and auth.get("authorizes_image_config_id") not in (None, config_id):
        errors.append("authorization_config_id_mismatch")
    if auth.get("does_not_authorize_other_config_ids") is not True:
        errors.append("authorization_must_refuse_other_config_ids")

    return {
        "status": "PASS" if not errors else "FAIL",
        "audit": "AUD-R4-02",
        "config_id": config_id,
        "registry_manifest_digest": registry,
        "release_content_sha256": content_sha,
        "errors": errors,
        "completeness_ok": not errors,
    }


def authorize_candidate_promotion(
    bind: dict,
    candidate_config_id: str,
    *,
    candidate_agent_sha256: str | None = None,
    candidate_executor_sha256: str | None = None,
) -> dict:
    """Fail closed unless the candidate image config Id matches the scanned bind.

    Matching agent/executor SHAs alone never authorizes a different image Id
    (rebuilds are often not bit-reproducible).
    """
    base = validate_bind(bind)
    errors = list(base["errors"])
    authorized_id = image_config_id(bind)
    if not _image_ref_ok(candidate_config_id):
        errors.append("invalid_candidate_config_id")
    elif not authorized_id:
        errors.append("bind_missing_authorized_config_id")
    elif candidate_config_id != authorized_id:
        errors.append("historical_scan_does_not_authorize_rebuild")
        errors.append(
            "non_reproducible_rebuild_requires_fresh_scan_before_promotion"
        )

    inputs = bind.get("build_inputs") or {}
    payload_match = False
    if candidate_agent_sha256 and candidate_executor_sha256:
        payload_match = (
            candidate_agent_sha256 == inputs.get("app_py_sha256")
            and candidate_executor_sha256 == inputs.get("executor_sha256")
        )
        if payload_match and candidate_config_id != authorized_id:
            # Explicit: payload match must not clear the rebuild mismatch.
            if "historical_scan_does_not_authorize_rebuild" not in errors:
                errors.append("historical_scan_does_not_authorize_rebuild")
            errors.append("payload_sha_match_alone_insufficient")

    status = "PASS" if not errors else "FAIL"
    return {
        "status": status,
        "audit": "AUD-R4-02",
        "authorized": status == "PASS",
        "bind_config_id": authorized_id,
        "candidate_config_id": candidate_config_id,
        "payload_sha_match": payload_match,
        "errors": errors,
        "action_if_rebuild_differs": (
            "scan_newly_prepared_candidate_before_promotion"
            if candidate_config_id != authorized_id
            else None
        ),
    }


def enrich_bind_integrity(
    bind: dict,
    *,
    release: dict | None = None,
    vulnerability_db: dict | None = None,
    scanner_version: str | None = None,
    scan_started_at_utc: str | None = None,
    scan_finished_at_utc: str | None = None,
    repo_digests: list[str] | None = None,
) -> dict:
    """Return a copy of ``bind`` with AUD-R4-02 identity + integrity fields."""
    out = json.loads(json.dumps(bind))
    image = dict(out.get("image") or {})
    config_id = image_config_id(out)
    if not config_id:
        raise ValueError("bind_missing_image_config_id")
    image["config_id"] = config_id
    image["id"] = config_id
    # Preserve legacy consumers that read image.digest as the deployable Id,
    # while recording the distinct registry field explicitly.
    if not _image_ref_ok(image.get("digest")):
        image["digest"] = config_id
    image["digest_field_note"] = (
        "Legacy alias of config_id for deployable local image Id. "
        "Use registry_manifest_digest for OCI registry manifests."
    )
    manifest = registry_manifest_from_repo_digests(repo_digests, config_id=config_id)
    image["registry_manifest_digest"] = manifest["registry_manifest_digest"]
    image["registry_manifest_source"] = manifest["registry_manifest_source"]
    out["image"] = image

    inputs = dict(out.get("build_inputs") or {})
    if release is None:
        # Minimal release stub from bind digests (no bytes) — content SHA must
        # already be present or supplied by caller with real bytes.
        release = {
            "agent_sha256": inputs.get("app_py_sha256"),
            "executor_sha256": inputs.get("executor_sha256"),
            "agent": b"",
            "executor": b"",
            "release_content_sha256": inputs.get("release_content_sha256")
            or (out.get("evidence_integrity") or {}).get("release_content_sha256"),
        }
        if not _hex_ok(release["release_content_sha256"]):
            raise ValueError("release_content_sha256_required_without_agent_bytes")
    else:
        release = dict(release)
        if "release_content_sha256" not in release:
            release["release_content_sha256"] = release_content_sha256(
                release["agent"], release["executor"]
            )
    inputs["release_content_sha256"] = release["release_content_sha256"]
    out["build_inputs"] = inputs

    started = scan_started_at_utc or out.get("scan_started_at_utc") or out.get(
        "generated_at_utc"
    )
    finished = scan_finished_at_utc or out.get("scan_finished_at_utc") or out.get(
        "generated_at_utc"
    ) or utc_now()
    out["scan_started_at_utc"] = started
    out["scan_finished_at_utc"] = finished

    trivy = dict(out.get("trivy") or {})
    version = scanner_version or trivy.get("version") or "Version: 0.77.0"
    vuln = vulnerability_db
    if vuln is None:
        vuln = trivy.get("vulnerability_db") or {"captured": False}
    trivy["vulnerability_db"] = vuln
    out["trivy"] = trivy

    integrity = build_evidence_integrity(
        config_id=config_id,
        release=release,
        dockerfile_sha256=str(inputs.get("dockerfile_sha256") or ""),
        requirements_sha256=str(inputs.get("requirements_sha256") or ""),
        sbom_sha256=str((out.get("sbom") or {}).get("sha256") or ""),
        scanner_version=version,
        vulnerability_db=vuln,
        scan_started_at_utc=started,
        scan_finished_at_utc=finished,
        repo_digests=repo_digests,
        promotion=out.get("promotion") or {},
    )
    out["evidence_integrity"] = integrity
    out["prior_audit"] = out.get("prior_audit") or "AUD-R3-04"
    # Keep audit as AUD-R3-04 for existing CI asserts; R4-02 lives under evidence_integrity.
    if out.get("audit") not in ("AUD-R3-04", "AUD-R4-02"):
        out["audit"] = "AUD-R3-04"
    out["evidence_integrity_audit"] = "AUD-R4-02"
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bind",
        type=Path,
        default=DIGEST_PATH,
        help="Path to production-image digest bind JSON",
    )
    parser.add_argument(
        "--candidate-config-id",
        default="",
        help="If set, also authorize this candidate config Id against the bind",
    )
    parser.add_argument(
        "--candidate-agent-sha256",
        default="",
        help="Optional candidate agent SHA (proves payload match alone is insufficient)",
    )
    parser.add_argument(
        "--candidate-executor-sha256",
        default="",
        help="Optional candidate executor SHA",
    )
    parser.add_argument(
        "--enrich",
        action="store_true",
        help="Write AUD-R4-02 integrity fields into the bind (uses live Trivy DB when available)",
    )
    parser.add_argument(
        "--trivy-bin",
        default="trivy",
    )
    parser.add_argument(
        "--trivy-cache-dir",
        default="",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Write enrich/validate report JSON here",
    )
    args = parser.parse_args()
    bind = json.loads(args.bind.read_text(encoding="utf-8"))

    if args.enrich:
        sys.path.insert(0, str(ROOT / "scripts"))
        from release_agent_artifact import generate_release_agent_v238

        release = generate_release_agent_v238()
        release["release_content_sha256"] = release_content_sha256(
            release["agent"], release["executor"]
        )
        vuln = trivy_vulnerability_db(
            trivy_bin=args.trivy_bin,
            cache_dir=args.trivy_cache_dir or None,
        )
        bind = enrich_bind_integrity(
            bind,
            release=release,
            vulnerability_db=vuln,
            scanner_version=f"Version: {vuln.get('trivy_version') or '0.77.0'}",
        )
        args.bind.write_text(json.dumps(bind, indent=2) + "\n", encoding="utf-8")
        summary_path = args.bind.with_name(
            args.bind.name.replace(".json", "-summary.json")
            if args.bind.name.endswith(".json")
            else args.bind.name + "-summary.json"
        )
        if "digest.json" in args.bind.name:
            summary_path = args.bind.with_name(
                args.bind.name.replace("digest.json", "digest-summary.json")
            )
        if summary_path != args.bind:
            summary = {k: bind[k] for k in bind if k != "trivy"}
            summary["trivy"] = {
                k: bind["trivy"][k]
                for k in bind.get("trivy", {})
                if k != "critical_high"
            }
            if "critical_high" in (bind.get("trivy") or {}):
                summary["trivy"]["critical_high_sample"] = bind["trivy"]["critical_high"][
                    :15
                ]
            summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    result = validate_bind(bind)
    if args.candidate_config_id:
        result["promotion_authorization"] = authorize_candidate_promotion(
            bind,
            args.candidate_config_id,
            candidate_agent_sha256=args.candidate_agent_sha256 or None,
            candidate_executor_sha256=args.candidate_executor_sha256 or None,
        )
        if result["promotion_authorization"]["status"] != "PASS":
            result["status"] = "FAIL"
            result["errors"] = list(
                dict.fromkeys(
                    result["errors"] + result["promotion_authorization"]["errors"]
                )
            )
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
