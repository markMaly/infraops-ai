#!/usr/bin/env python3
"""Build NEW immutable V2.38.1 remount image evidence (never overwrites Exact f98a2ed9).

Materializes package-remount context, ``docker build``, optional ``--check-import-safe``
smoke, and Trivy. Real production HTTP E2E is **not** substituted here — see
``scripts/v2381_prod_container_e2e.py`` (mandatory CI path that launches agent_main).

Does not NUC-apply, auto-deploy, clear E-Stop, or enable physical writes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXACT_FROZEN = "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca"
IMAGE_TAG = "infraops-ai:2.38.1-remount"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--skip-docker", action="store_true")
    parser.add_argument("--skip-trivy", action="store_true")
    parser.add_argument(
        "--skip-import-safe-smoke",
        action="store_true",
        help="Skip optional --check-import-safe smoke (does not satisfy prod E2E).",
    )
    args = parser.parse_args(argv)

    evidence_dir = Path(args.evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)

    sys.path.insert(0, str(ROOT))
    from scripts import v2381_package_remount as remount

    with tempfile.TemporaryDirectory(prefix="v2381-remount-ev-") as tmp:
        ctx = Path(tmp) / "ctx"
        meta = remount.materialize(ctx, lock=ROOT / "requirements-integrations.lock.txt")
        (evidence_dir / "remount-manifest.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8"
        )
        dockerfile_sha = _sha256_file(ctx / "Dockerfile")
        report = {
            "audit": "V2381-P0.7",
            "version": "2.38.1",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "exact_image_frozen": EXACT_FROZEN,
            "overwrites_f98a2ed9": False,
            "new_image_tag": IMAGE_TAG,
            "context_sha256": meta["context_sha256"],
            "dockerfile_sha256": dockerfile_sha,
            "physical_writes": False,
            "auto_deploy": False,
            "nuc_apply": False,
            "docker": {"available": False, "built": False, "image_id": None},
            "import_safe_smoke_only": True,
            "satisfies_prod_container_e2e": False,
            "prod_container_e2e_script": "scripts/v2381_prod_container_e2e.py",
            "trivy": {"ran": False, "path": None},
            "operator_signoff_required": True,
            "production_go": False,
        }

        docker_ok = (
            not args.skip_docker
            and shutil.which("docker") is not None
            and subprocess.call(
                ["docker", "info"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            == 0
        )
        report["docker"]["available"] = docker_ok
        if docker_ok:
            build = subprocess.run(
                ["docker", "build", "-t", IMAGE_TAG, str(ctx)],
                capture_output=True,
                text=True,
                timeout=900,
            )
            (evidence_dir / "docker-build.log").write_text(
                build.stdout + "\n" + build.stderr, encoding="utf-8"
            )
            if build.returncode != 0:
                report["docker"]["error"] = "build_failed"
                (evidence_dir / "v2381-remount-image-evidence.json").write_text(
                    json.dumps(report, indent=2) + "\n", encoding="utf-8"
                )
                print(json.dumps(report, indent=2))
                return 1
            inspect = subprocess.run(
                ["docker", "image", "inspect", IMAGE_TAG, "--format", "{{.Id}}"],
                capture_output=True,
                text=True,
                check=True,
            )
            image_id = inspect.stdout.strip()
            report["docker"]["built"] = True
            report["docker"]["image_id"] = image_id
            assert image_id.startswith("sha256:")
            assert image_id != EXACT_FROZEN

            # Optional smoke only — does NOT satisfy operator P0 production-container E2E.
            if not args.skip_import_safe_smoke:
                # Prove UID 10001 can read /app/runtime (0600 host materialize).
                readable = subprocess.run(
                    [
                        "docker",
                        "run",
                        "--rm",
                        "--entrypoint",
                        "python",
                        "--user",
                        "10001:10001",
                        IMAGE_TAG,
                        "-c",
                        "import os, pathlib; p=pathlib.Path('/app/runtime/app.py'); "
                        "assert p.is_file() and os.access(p, os.R_OK); "
                        "print('runtime_readable_ok')",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                report["docker"]["runtime_readable_as_agent"] = {
                    "returncode": readable.returncode,
                    "stdout": (readable.stdout or "")[-300:],
                    "stderr": (readable.stderr or "")[-300:],
                }
                if readable.returncode != 0 or "runtime_readable_ok" not in (readable.stdout or ""):
                    report["docker"]["error"] = "runtime_not_readable_as_uid_10001"
                    (evidence_dir / "v2381-remount-image-evidence.json").write_text(
                        json.dumps(report, indent=2) + "\n", encoding="utf-8"
                    )
                    print(json.dumps(report, indent=2))
                    return 1
                run = subprocess.run(
                    [
                        "docker",
                        "run",
                        "--rm",
                        "--user",
                        "10001:10001",
                        "-e",
                        "INFRAOPS_ALLOW_PHYSICAL_WRITES=0",
                        "-e",
                        "INFRAOPS_OPERATING_MODE=shadow",
                        "-e",
                        "JARVIS_HTTP_BIND=127.0.0.1",
                        "-e",
                        "OPENAI_MODEL=gpt-test",
                        IMAGE_TAG,
                        "-m",
                        "resolver.bootstrap.agent_main",
                        "--check-import-safe",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                report["docker"]["import_safe_smoke"] = {
                    "returncode": run.returncode,
                    "stdout": run.stdout[-500:],
                    "stderr": run.stderr[-500:],
                    "satisfies_prod_container_e2e": False,
                }
                if run.returncode != 0:
                    report["docker"]["error"] = "import_safe_smoke_failed"
                    (evidence_dir / "v2381-remount-image-evidence.json").write_text(
                        json.dumps(report, indent=2) + "\n", encoding="utf-8"
                    )
                    print(json.dumps(report, indent=2))
                    return 1

            if not args.skip_trivy and shutil.which("trivy"):
                vuln_path = evidence_dir / "trivy-v2381-remount-image.json"
                trivy = subprocess.run(
                    [
                        "trivy",
                        "image",
                        "--scanners",
                        "vuln",
                        "--pkg-types",
                        "library",
                        "--format",
                        "json",
                        "-o",
                        str(vuln_path),
                        IMAGE_TAG,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=600,
                )
                (evidence_dir / "trivy-v2381-remount-image.log").write_text(
                    trivy.stdout + "\n" + trivy.stderr, encoding="utf-8"
                )
                report["trivy"] = {
                    "ran": trivy.returncode == 0 and vuln_path.is_file(),
                    "returncode": trivy.returncode,
                    "path": str(vuln_path.name),
                    "sha256": _sha256_file(vuln_path) if vuln_path.is_file() else None,
                }

        rollback_doc = ROOT / "docs" / "v2381-migration-rollback.md"
        report["deploy_rollback_docs"] = {
            "path": str(rollback_doc.relative_to(ROOT)),
            "present": rollback_doc.is_file(),
            "nuc_apply_executed": False,
        }

        out = evidence_dir / "v2381-remount-image-evidence.json"
        payload = json.dumps(report, indent=2) + "\n"
        out.write_text(payload, encoding="utf-8")
        sig = hashlib.sha256(payload.encode()).hexdigest()
        (evidence_dir / "v2381-remount-image-evidence.sha256").write_text(
            f"{sig}  {out.name}\n", encoding="utf-8"
        )
        print(json.dumps(report, indent=2))
        return 0 if (not docker_ok or report["docker"]["built"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
