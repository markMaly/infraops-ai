#!/usr/bin/env python3
"""Emit reproducible security-scan metadata (AUD-R2-06).

Records scanner versions, vulnerability DB metadata, and scan timestamps.
Never prints secrets. Does not merge, deploy, or mutate production.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS_PATH = ROOT / "deploy" / "security-scanner-pins.json"
SHA256_RE = re.compile(r"sha256:[0-9a-f]{64}")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_pins() -> dict:
    return json.loads(PINS_PATH.read_text(encoding="utf-8"))


def run_capture(cmd: list[str], *, timeout: int = 120) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return 127, ""
    except subprocess.TimeoutExpired:
        return 124, ""
    out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
    return proc.returncode, out.strip()


def trivy_db_metadata() -> dict:
    code, out = run_capture(["trivy", "version", "--format", "json"])
    if code != 0 or not out:
        code2, out2 = run_capture(["trivy", "--version"])
        return {
            "available": code == 0 or code2 == 0,
            "raw": out or out2,
            "parsed": None,
        }
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        return {"available": True, "raw": out, "parsed": None}
    return {"available": True, "raw": None, "parsed": parsed}


def pip_tool_versions(python: str) -> dict:
    versions: dict[str, str | None] = {}
    for mod, flag in (("pip_audit", "--version"), ("cyclonedx", "--version")):
        code, out = run_capture([python, "-m", mod, flag] if mod == "pip_audit" else [python, "-m", "cyclonedx", "--version"])
        if code != 0:
            # Fallback CLI names used in CI venvs.
            alt = "pip-audit" if mod == "pip_audit" else "cyclonedx-py"
            code, out = run_capture([alt, "--version"])
        versions[mod] = out.splitlines()[0] if code == 0 and out else None
    return versions


def assert_pins_policy(pins: dict) -> list[str]:
    errors: list[str] = []
    policy = pins.get("policy") or {}
    if policy.get("auto_merge_dependency_updates") is not False:
        errors.append("policy_auto_merge_must_be_false")
    if policy.get("auto_deploy_on_scan") is not False:
        errors.append("policy_auto_deploy_must_be_false")
    if policy.get("mutable_remote_install_scripts_forbidden") is not True:
        errors.append("policy_mutable_remote_install_scripts_must_be_forbidden")
    scanners = pins.get("scanners") or {}
    for key in ("pip-audit", "cyclonedx-bom", "trivy", "semgrep", "zap"):
        if key not in scanners:
            errors.append(f"missing_scanner_pin:{key}")
    trivy = scanners.get("trivy") or {}
    artifact = trivy.get("linux_amd64_tar") or {}
    sha = str(artifact.get("sha256") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        errors.append("trivy_artifact_sha256_missing")
    url = str(artifact.get("url") or "")
    if "contrib/install.sh" in url or "/main/" in url:
        errors.append("trivy_mutable_install_url_forbidden")
    zap = scanners.get("zap") or {}
    image = str(zap.get("image") or "")
    if ":stable" in image or ":weekly" in image or ":latest" in image:
        errors.append("zap_mutable_tag_forbidden")
    if "@sha256:" not in image:
        errors.append("zap_missing_digest_pin")
    semgrep = scanners.get("semgrep") or {}
    simage = str(semgrep.get("image") or "")
    if "@sha256:" not in simage:
        errors.append("semgrep_missing_digest_pin")
    images = pins.get("images") or {}
    for name, row in images.items():
        ref = str((row or {}).get("ref") or "")
        if "@sha256:" not in ref or not SHA256_RE.search(ref):
            errors.append(f"image_missing_digest:{name}")
    build_tools = pins.get("build_tools") or {}
    for tool in ("pip", "setuptools", "wheel"):
        row = build_tools.get(tool) or {}
        if not row.get("version") or not re.fullmatch(r"[0-9a-f]{64}", str(row.get("sha256") or "")):
            errors.append(f"build_tool_pin_incomplete:{tool}")
    if not pins.get("update_procedure"):
        errors.append("missing_deliberate_update_procedure")
    return errors


def build_metadata(*, python: str, workflow: str, job: str) -> dict:
    pins = load_pins()
    pin_errors = assert_pins_policy(pins)
    tip = subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        text=True,
        timeout=30,
    ).strip()
    return {
        "schema": 1,
        "purpose": "reproducible_security_scan_metadata",
        "workflow": workflow,
        "job": job,
        "git_sha": tip,
        "scan_started_at": utc_now(),
        "timezone": "UTC",
        "runner": {
            "github_run_id": os.environ.get("GITHUB_RUN_ID"),
            "github_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "github_sha": os.environ.get("GITHUB_SHA"),
            "github_ref": os.environ.get("GITHUB_REF"),
            "github_workflow": os.environ.get("GITHUB_WORKFLOW"),
            "runner_os": os.environ.get("RUNNER_OS"),
        },
        "pins_file": "deploy/security-scanner-pins.json",
        "pins_policy": pins.get("policy"),
        "pinned_scanners": pins.get("scanners"),
        "pinned_images": pins.get("images"),
        "tool_versions": pip_tool_versions(python),
        "trivy": trivy_db_metadata(),
        "pin_policy_errors": pin_errors,
        "auto_merge": False,
        "auto_deploy": False,
    }


def finalize(meta: dict, *, out: Path) -> dict:
    meta = dict(meta)
    meta["scan_finished_at"] = utc_now()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--workflow", default=os.environ.get("GITHUB_WORKFLOW", "local"))
    parser.add_argument("--job", default=os.environ.get("GITHUB_JOB", "local"))
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "security-evidence" / "scan-repro-metadata.json",
    )
    parser.add_argument(
        "--check-pins-only",
        action="store_true",
        help="Validate deploy/security-scanner-pins.json and exit",
    )
    args = parser.parse_args()
    if args.check_pins_only:
        errors = assert_pins_policy(load_pins())
        print(json.dumps({"status": "FAIL" if errors else "PASS", "errors": errors}, indent=2))
        return 1 if errors else 0
    meta = build_metadata(python=args.python, workflow=args.workflow, job=args.job)
    finalize(meta, out=args.out)
    print(json.dumps({"status": "PASS" if not meta["pin_policy_errors"] else "FAIL", "out": str(args.out), "errors": meta["pin_policy_errors"]}, indent=2))
    return 1 if meta["pin_policy_errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
