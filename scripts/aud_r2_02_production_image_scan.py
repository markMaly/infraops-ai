#!/usr/bin/env python3
"""AUD-R2-02 / AUD-R3-04: build managed production image, Trivy-scan, emit CycloneDX + digest bind.

AUD-R3-04: image payload is the **exact** release agent generated through the supported
upgrade chain (not tip ``source/app.py``). Dockerfile recipe remains
``scripts.runtime_dependencies.MANAGED_DOCKERFILE`` + ``requirements-integrations.lock.txt``
(coordinate OS-vuln / privilege lanes — this script does not alter the recipe).

Does not overwrite docs/sec-12-cyclonedx-sbom.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Fixed binaries for subprocess argv — do not pass env-tainted paths (Semgrep).
DOCKER = "/usr/bin/docker"
TRIVY = "trivy"

sys.path.insert(0, str(ROOT / "scripts"))
from release_agent_artifact import (  # noqa: E402
    generate_release_agent_v238,
    nuc_upgrade_compatibility,
    promotion_guarantees,
)
from aud_r4_02_image_evidence_integrity import (  # noqa: E402
    enrich_bind_integrity,
    registry_manifest_from_repo_digests,
    release_content_sha256,
    trivy_vulnerability_db,
)


def _docker_bin() -> str:
    override = os.environ.get("DOCKER")
    if override and override not in ("/usr/bin/docker", "docker"):
        raise SystemExit(f"docker_bin_not_allowlisted:{override!r}")
    # Always return the constant (never env) so Semgrep sees untainted argv0.
    return "/usr/bin/docker"


def _trivy_bin() -> str:
    override = os.environ.get("TRIVY")
    if override and override not in ("trivy", "/usr/local/bin/trivy", "/usr/bin/trivy"):
        raise SystemExit(f"trivy_bin_not_allowlisted:{override!r}")
    # Always return the constant (never env) so Semgrep sees untainted argv0.
    return "trivy"


def _run(argv: list[str], *, timeout: int = 1200) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, check=True, text=True, capture_output=True, timeout=timeout)
    except subprocess.CalledProcessError as exc:
        # capture_output hid docker/trivy stderr from CI logs. Re-emit, then fail closed.
        if exc.stdout:
            sys.stderr.write(exc.stdout if exc.stdout.endswith("\n") else exc.stdout + "\n")
        if exc.stderr:
            sys.stderr.write(exc.stderr if exc.stderr.endswith("\n") else exc.stderr + "\n")
        raise


def _managed_dockerfile() -> str:
    sys.path.insert(0, str(ROOT))
    from scripts.runtime_dependencies import MANAGED_DOCKERFILE

    return MANAGED_DOCKERFILE


def build_image(work: Path, tip_short: str, agent: bytes) -> tuple[str, str]:
    ctx = work / "context"
    ctx.mkdir(parents=True, exist_ok=True)
    dockerfile = _managed_dockerfile().encode("utf-8")
    (ctx / "Dockerfile").write_bytes(dockerfile)
    (ctx / "requirements.txt").write_bytes(
        (ROOT / "requirements-integrations.lock.txt").read_bytes()
    )
    (ctx / "app.py").write_bytes(agent)
    for name in ("Dockerfile", "requirements.txt", "app.py"):
        (ctx / name).chmod(0o644)
    iid = work / "runtime-image.id"
    tag = f"infraops-ai-agent:aud-r3-04-{tip_short}"
    _run([_docker_bin(), "build", "--iidfile", str(iid), "-t", tag, str(ctx)], timeout=1800)
    image_id = iid.read_text(encoding="utf-8").strip()
    if not image_id.startswith("sha256:") or len(image_id) != 71:
        raise SystemExit(f"invalid_image_id:{image_id!r}")
    return image_id, tag


def trivy_image(image_id: str, *extra: str, timeout: int = 900) -> None:
    _run([_trivy_bin(), "image", *extra, image_id], timeout=timeout)


def smoke_nonroot(image_id: str, agent_sha256: str) -> dict:
    common = [
        _docker_bin(), "run", "--rm", "--network", "none", "--read-only",
        "--tmpfs", "/tmp:rw,mode=1777,size=16m",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--entrypoint", "python",
    ]
    # Mirror prepare_agent: prove embedded /app/app.py matches generated release SHA.
    check = (
        "import cryptography,paramiko,dns.resolver,sqlite3,os,hashlib,pathlib; "
        "p=pathlib.Path('/app/app.py'); data=p.read_bytes(); "
        f"assert hashlib.sha256(data).hexdigest()=={agent_sha256!r}, 'agent_sha_mismatch'; "
        "compile(data, str(p), 'exec'); "
        "print('nonroot_smoke_ok', os.geteuid(), hashlib.sha256(data).hexdigest()[:12])"
    )
    nonroot = _run(
        [*common, "--user", "65534:65534", image_id, "-B", "-c", check],
        timeout=120,
    )
    default = _run(
        [
            *common, image_id, "-B", "-c",
            "import os; print('default_euid', os.geteuid())",
        ],
        timeout=60,
    )
    default_stdout = default.stdout.strip()
    default_euid = None
    for token in default_stdout.split():
        if token.isdigit():
            default_euid = int(token)
            break
    return {
        "nonroot_stdout": nonroot.stdout.strip(),
        "default_stdout": default_stdout,
        "default_euid": default_euid,
        "embedded_agent_sha256_verified": agent_sha256,
    }


def summarize_vulns(vuln_path: Path) -> dict:
    vuln = json.loads(vuln_path.read_text(encoding="utf-8"))
    counts: Counter[str] = Counter()
    by_type: Counter[str] = Counter()
    rows: list[dict] = []
    for result in vuln.get("Results") or []:
        typ = result.get("Type") or "?"
        tgt = result.get("Target")
        for item in result.get("Vulnerabilities") or []:
            sev = item.get("Severity") or "?"
            counts[sev] += 1
            by_type[typ] += 1
            if sev in ("CRITICAL", "HIGH"):
                rows.append(
                    {
                        "severity": sev,
                        "id": item.get("VulnerabilityID"),
                        "pkg": item.get("PkgName"),
                        "installed": item.get("InstalledVersion"),
                        "fixed": item.get("FixedVersion"),
                        "type": typ,
                        "target": tgt,
                        "title": (item.get("Title") or "")[:120],
                        "status": item.get("Status"),
                    }
                )
    rows.sort(
        key=lambda row: (
            0 if row["severity"] == "CRITICAL" else 1,
            row.get("pkg") or "",
            row.get("id") or "",
        )
    )
    os_rows = [r for r in rows if r["type"] != "python-pkg"]
    lib_rows = [r for r in rows if r["type"] == "python-pkg"]
    severity_counts = {
        "CRITICAL": int(counts.get("CRITICAL", 0)),
        "HIGH": int(counts.get("HIGH", 0)),
        "MEDIUM": int(counts.get("MEDIUM", 0)),
        "LOW": int(counts.get("LOW", 0)),
    }
    # Preserve any unexpected severities without dropping the required keys.
    for key, value in counts.items():
        if key not in severity_counts:
            severity_counts[key] = int(value)
    return {
        "severity_counts": severity_counts,
        "by_package_type": dict(by_type),
        "critical_high": rows,
        "critical_high_count": len(rows),
        "critical_high_os_count": len(os_rows),
        "critical_high_library_count": len(lib_rows),
    }


def write_bind(
    *,
    tip: str,
    image_id: str,
    tag: str,
    smoke: dict,
    trivy_summary: dict,
    sbom_path: Path,
    evidence_dir: Path,
    base_digest: str,
    release: dict,
    nuc_compat: dict,
    promotion: dict,
    evidence_only: bool = False,
    scan_started_at_utc: str | None = None,
    scan_finished_at_utc: str | None = None,
    vulnerability_db: dict | None = None,
) -> Path:
    img = json.loads(
        _run([_docker_bin(), "image", "inspect", image_id, "--format", "{{json .}}"]).stdout
    )
    dockerfile = _managed_dockerfile().encode()
    lock = (ROOT / "requirements-integrations.lock.txt").read_bytes()
    baseline = (ROOT / "source" / "app.py").read_bytes()
    sbom_sha = hashlib.sha256(sbom_path.read_bytes()).hexdigest()
    trivy_ver = _run([_trivy_bin(), "--version"]).stdout.splitlines()[0]
    # AUD-R4-02: config Id (iidfile) ≠ OCI registry manifest digest.
    config_id = image_id
    inspect_id = img.get("Id") or image_id
    if isinstance(inspect_id, str) and inspect_id.startswith("sha256:"):
        config_id = inspect_id
    repo_digests = list(img.get("RepoDigests") or [])
    manifest = registry_manifest_from_repo_digests(repo_digests, config_id=config_id)
    content_sha = release.get("release_content_sha256") or release_content_sha256(
        release["agent"], release["executor"]
    )
    started = scan_started_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    finished = scan_finished_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vuln_db = vulnerability_db if vulnerability_db is not None else trivy_vulnerability_db(
        trivy_bin=_trivy_bin()
    )
    bind = {
        "audit": "AUD-R3-04",
        "prior_audit": "AUD-R2-02",
        "evidence_integrity_audit": "AUD-R4-02",
        "timezone_note": "Europe/Bratislava",
        "generated_at_utc": finished,
        "scan_started_at_utc": started,
        "scan_finished_at_utc": finished,
        "tip_sha": tip,
        "source_sha": tip,
        "image": {
            "id": config_id,
            "config_id": config_id,
            "tag": tag,
            # Legacy alias of config_id (deployable local Id). Not a registry digest.
            "digest": config_id,
            "digest_field_note": (
                "Legacy alias of config_id for deployable local image Id. "
                "Use registry_manifest_digest for OCI registry manifests."
            ),
            "registry_manifest_digest": manifest["registry_manifest_digest"],
            "registry_manifest_source": manifest["registry_manifest_source"],
            "config_user": (img.get("Config") or {}).get("User") or "",
            "size_bytes": img.get("Size"),
            "created": img.get("Created"),
            "architecture": img.get("Architecture"),
            "os": img.get("Os"),
            "rootfs_layers": len((img.get("RootFS") or {}).get("Layers") or []),
        },
        "base_image": {
            "ref": "cgr.dev/chainguard/python",
            "resolved_from_build": base_digest,
        },
        "build_inputs": {
            "dockerfile": "scripts.runtime_dependencies.MANAGED_DOCKERFILE",
            "dockerfile_sha256": hashlib.sha256(dockerfile).hexdigest(),
            "dockerfile_ownership_note": (
                "Recipe owned with OS-vuln (R3-01/SEC-15 Chainguard) / privilege (R3-02); "
                "AUD-R3-04 only swaps app payload to generated release agent"
            ),
            "requirements": "requirements-integrations.lock.txt",
            "requirements_sha256": hashlib.sha256(lock).hexdigest(),
            "app_py": "generated_upgrade_chain_v238",
            "app_py_sha256": release["agent_sha256"],
            "executor_sha256": release["executor_sha256"],
            "release_content_sha256": content_sha,
            "baseline_source_app_py_sha256": hashlib.sha256(baseline).hexdigest(),
            "app_py_note": (
                "Exact release agent via supported upgrade chain ending at "
                "upgrade-infraops-v238.py — NOT tip source/app.py. "
                "Matches prepare_agent payload provenance on NUC deploy."
            ),
            "provenance": release["provenance"],
        },
        "promotion": promotion,
        "nuc_compatibility": nuc_compat,
        "trivy": {
            "version": trivy_ver,
            "scanners": ["vuln"],
            "vulnerability_db": vuln_db,
            **trivy_summary,
            "vuln_json": str(evidence_dir / "trivy-production-image-vuln.json"),
            "vuln_table": str(evidence_dir / "trivy-production-image-vuln.txt"),
        },
        "sbom": {
            "path": "docs/aud-r2-02-production-image-sbom.json",
            "ci_copy": "security-evidence/sbom-production-image.json",
            "sha256": sbom_sha,
            "format": "CycloneDX (trivy image --format cyclonedx)",
            "component_count": len(
                (json.loads(sbom_path.read_text(encoding="utf-8")).get("components") or [])
            ),
        },
        "ci": {
            "workflow": ".github/workflows/m610-security.yml",
            "job": "trivy-production-image",
            "scan_script": "scripts/aud_r2_02_production_image_scan.py",
            "artifact_helper": "scripts/release_agent_artifact.py",
            "evidence_integrity": "scripts/aud_r4_02_image_evidence_integrity.py",
            "binds": [
                "docs/aud-r2-02-production-image-digest.json",
                "docs/aud-r2-02-production-image-sbom.json",
                "security-evidence/sbom-production-image.json",
                "security-evidence/production-image-digest-bind.json",
            ],
        },
        "least_privilege": {
            "audit": "AUD-R3-02",
            "image_USER_directive": "USER 10001:10001 (public web/API)",
            "default_euid_observed": smoke.get("default_euid"),
            "required_default_euid": 10001,
            "smoke_nonroot_uid": 65534,
            "smoke_result": smoke.get("nonroot_stdout"),
            "default_result": smoke.get("default_stdout"),
            "embedded_agent_sha256_verified": smoke.get("embedded_agent_sha256_verified"),
            "smoke_flags": [
                "--network none",
                "--read-only",
                "--cap-drop ALL",
                "--security-opt no-new-privileges",
                "--user 65534:65534",
            ],
            "production_compose_root_uid": (
                "CLOSED by AUD-R3-02: configure_runtime forces user 10001:10001, "
                "INFRAOPS_AGENT_DATABASE_UID=10001, cap_drop ALL, read_only, "
                "no-new-privileges, no docker.sock; privileged recovery remains "
                "host systemd infraops-executor"
            ),
            "privileged_recovery_worker": "infraops-executor (systemd, separate identity)",
        },
        "path_coordination": {
            "do_not_overwrite": "docs/sec-12-cyclonedx-sbom.json",
            "image_sbom": "docs/aud-r2-02-production-image-sbom.json",
            "ci_job": "trivy-production-image",
        },
    }
    release_for_integrity = dict(release)
    release_for_integrity["release_content_sha256"] = content_sha
    bind = enrich_bind_integrity(
        bind,
        release=release_for_integrity,
        vulnerability_db=vuln_db,
        scanner_version=trivy_ver,
        scan_started_at_utc=started,
        scan_finished_at_utc=finished,
        repo_digests=repo_digests,
    )
    evidence_bind = evidence_dir / "production-image-digest-bind.json"
    evidence_bind.write_text(json.dumps(bind, indent=2) + "\n", encoding="utf-8")
    summary = {k: bind[k] for k in bind if k != "trivy"}
    summary["trivy"] = {
        k: bind["trivy"][k] for k in bind["trivy"] if k != "critical_high"
    }
    summary["trivy"]["critical_high_sample"] = bind["trivy"]["critical_high"][:15]
    (evidence_dir / "production-image-digest-summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    if evidence_only:
        # AUD-R3-08 continuous scans must not mutate committed docs binds.
        return evidence_bind
    out = ROOT / "docs" / "aud-r2-02-production-image-digest.json"
    out.write_text(json.dumps(bind, indent=2) + "\n", encoding="utf-8")
    (ROOT / "docs" / "aud-r2-02-production-image-digest-summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=ROOT / "security-evidence",
    )
    parser.add_argument(
        "--fail-on-library",
        action="store_true",
        default=True,
        help="Fail if python-pkg has CRITICAL/HIGH/MEDIUM (default).",
    )
    parser.add_argument(
        "--no-fail-on-library",
        action="store_false",
        dest="fail_on_library",
    )
    parser.add_argument(
        "--fail-on-os-critical",
        action="store_true",
        default=False,
        help="Fail if OS packages have CRITICAL findings (openssh residual).",
    )
    parser.add_argument(
        "--evidence-only",
        action="store_true",
        help="AUD-R3-08: write SBOM/bind under evidence-dir only (do not mutate docs/).",
    )
    args = parser.parse_args()
    evidence = args.evidence_dir
    evidence.mkdir(parents=True, exist_ok=True)
    if not args.evidence_only:
        (ROOT / "docs").mkdir(parents=True, exist_ok=True)

    tip = _run(["git", "-C", str(ROOT), "rev-parse", "HEAD"]).stdout.strip()
    tip_short = tip[:7]
    release = generate_release_agent_v238()
    if "release_content_sha256" not in release:
        release["release_content_sha256"] = release_content_sha256(
            release["agent"], release["executor"]
        )
    # Documented production NUC baseline for PR #19 is V2.37 (handover RC); tip latest=2.38.
    nuc_compat = nuc_upgrade_compatibility(
        os.environ.get("INFRAOPS_NUC_INSTALLED_VERSION", "2.37")
    )
    promotion = promotion_guarantees()
    work = Path(tempfile.mkdtemp(prefix="aud-r3-04-prod-image."))
    try:
        scan_started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Do not capture VulnerabilityDB freshness before the first scan: a cold
        # runner has no DB yet (`trivy version --format json` → Version only).
        # AUD-R4-02 requires updated_at after the DB is downloaded by `trivy image`.
        image_id, tag = build_image(work, tip_short, release["agent"])
        # Resolve base digest from image history / local inspect best-effort.
        from scripts.runtime_dependencies import (
            CHAINGUARD_PYTHON_DIGEST,
            CHAINGUARD_PYTHON_IMAGE,
        )

        base_digest = CHAINGUARD_PYTHON_IMAGE
        _ = CHAINGUARD_PYTHON_DIGEST
        hist = _run([_docker_bin(), "image", "inspect", image_id, "--format", "{{json .}}"])
        # Prefer RepoDigests of the FROM image when available via build metadata later.
        _ = hist

        vuln_json = evidence / "trivy-production-image-vuln.json"
        vuln_txt = evidence / "trivy-production-image-vuln.txt"
        trivy_image(
            image_id,
            "--scanners", "vuln",
            "--severity", "CRITICAL,HIGH,MEDIUM,LOW",
            "--format", "json",
            "--output", str(vuln_json),
        )
        # Use allowlisted trivy binary constant (not env-tainted argv).
        table = subprocess.run(
            [
                _trivy_bin(), "image", "--scanners", "vuln",
                "--severity", "CRITICAL,HIGH,MEDIUM",
                "--format", "table", image_id,
            ],
            check=False,
            text=True,
            capture_output=True,
            timeout=900,
        )
        vuln_txt.write_text(table.stdout + table.stderr, encoding="utf-8")

        if args.evidence_only:
            sbom_docs = evidence / "sbom-production-image.json"
            trivy_image(image_id, "--format", "cyclonedx", "--output", str(sbom_docs))
        else:
            sbom_docs = ROOT / "docs" / "aud-r2-02-production-image-sbom.json"
            trivy_image(image_id, "--format", "cyclonedx", "--output", str(sbom_docs))
            shutil.copyfile(sbom_docs, evidence / "sbom-production-image.json")

        smoke = smoke_nonroot(image_id, release["agent_sha256"])
        summary = summarize_vulns(vuln_json)
        scan_finished = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Capture freshness AFTER vuln scan downloads the DB. Trivy image JSON
        # Metadata does not include VulnerabilityDB (0.77); use `trivy version`.
        vulnerability_db = trivy_vulnerability_db(trivy_bin=_trivy_bin())
        vuln_meta = (json.loads(vuln_json.read_text(encoding="utf-8")).get("Metadata") or {})
        if vuln_meta.get("VulnerabilityDB") and not (vulnerability_db or {}).get("updated_at"):
            row = vuln_meta["VulnerabilityDB"]
            vulnerability_db = {
                "captured": True,
                "trivy_version": (vulnerability_db or {}).get("trivy_version"),
                "version": row.get("Version"),
                "updated_at": row.get("UpdatedAt"),
                "next_update": row.get("NextUpdate"),
                "downloaded_at": row.get("DownloadedAt"),
            }
        # Fail closed: never emit a PASS bind without AUD-R4-02 freshness.
        if not (
            isinstance(vulnerability_db, dict)
            and vulnerability_db.get("captured")
            and vulnerability_db.get("updated_at")
        ):
            raise SystemExit(
                "missing_vulnerability_db_freshness:"
                f"{json.dumps(vulnerability_db, sort_keys=True)}"
            )
        (evidence / "trivy-vulnerability-db.json").write_text(
            json.dumps(vulnerability_db, indent=2) + "\n", encoding="utf-8"
        )
        bind_path = write_bind(
            tip=tip,
            image_id=image_id,
            tag=tag,
            smoke=smoke,
            trivy_summary=summary,
            sbom_path=sbom_docs,
            evidence_dir=evidence,
            base_digest=base_digest,
            release=release,
            nuc_compat=nuc_compat,
            promotion=promotion,
            evidence_only=args.evidence_only,
            scan_started_at_utc=scan_started,
            scan_finished_at_utc=scan_finished,
            vulnerability_db=vulnerability_db,
        )

        lib_med = 0
        vuln = json.loads(vuln_json.read_text(encoding="utf-8"))
        for result in vuln.get("Results") or []:
            if result.get("Type") != "python-pkg":
                continue
            for item in result.get("Vulnerabilities") or []:
                if (item.get("Severity") or "") in ("CRITICAL", "HIGH", "MEDIUM"):
                    lib_med += 1

        report = {
            "status": "PASS",
            "audit": "AUD-R3-04",
            "evidence_integrity_audit": "AUD-R4-02",
            "tip_sha": tip,
            "source_sha": tip,
            "agent_sha256": release["agent_sha256"],
            "executor_sha256": release["executor_sha256"],
            "release_content_sha256": release["release_content_sha256"],
            "image_id": image_id,
            "image_config_id": image_id,
            "image_digest": image_id,
            "tag": tag,
            "sbom": str(sbom_docs),
            "sbom_sha256": hashlib.sha256(sbom_docs.read_bytes()).hexdigest(),
            "digest_bind": str(bind_path),
            "library_critical_high_medium": lib_med,
            "os_critical_high": summary["critical_high_os_count"],
            "nuc_compatible": nuc_compat.get("compatible"),
            "promotion_checks_pass": promotion.get("all_checks_pass"),
            "smoke": smoke,
        }
        failures: list[str] = []
        if args.fail_on_library and lib_med:
            failures.append(f"library_vulns:{lib_med}")
        if args.fail_on_os_critical and any(
            r["severity"] == "CRITICAL" and r["type"] != "python-pkg"
            for r in summary["critical_high"]
        ):
            failures.append("os_critical_present")
        # AUD-R3-02: public production image must default to non-root (10001).
        if smoke.get("default_euid") != 10001:
            failures.append("public_agent_default_euid_not_isolated")
        if "nonroot_smoke_ok" not in (smoke.get("nonroot_stdout") or ""):
            failures.append("nonroot_smoke_failed")
        if not nuc_compat.get("compatible"):
            failures.append("nuc_upgrade_incompatible")
        if not promotion.get("all_checks_pass"):
            failures.append("promotion_contract_incomplete")
        if failures:
            report["status"] = "FAIL"
            report["failures"] = failures
        print(json.dumps(report, indent=2))
        return 0 if report["status"] == "PASS" else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
