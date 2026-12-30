#!/usr/bin/env python3
"""Collect redacted, fail-safe CI diagnostics after acceptance job failures."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
from pathlib import Path


def command_output(command: list[str]) -> str:
	try:
		result = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
		return (result.stdout or result.stderr or "").strip()[:2000]
	except Exception as exc:  # diagnostics must never mask the primary failure
		return f"unavailable:{type(exc).__name__}"


def digest(path: Path) -> str | None:
	try:
		if path.is_file() and path.stat().st_size <= 16 * 1024 * 1024:
			return hashlib.sha256(path.read_bytes()).hexdigest()
	except OSError:
		return None
	return None


def safe_json(path: Path) -> dict | None:
	try:
		if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
			return None
		value = json.loads(path.read_text(encoding="utf-8"))
		if not isinstance(value, dict):
			return None
		allowed = {
			key: value[key]
			for key in (
				"status", "lane", "failed_stage", "root_cause", "ci_stage_bucket",
				"executed_count", "failed_count", "skipped_count", "production_go",
				"accept_marked_successful", "overwrites_f98a2ed9", "exact_image_frozen",
				"satisfies_prod_container_e2e", "tip_local_only", "docker", "checks",
				"security_profile", "build_fingerprints",
			)
			if key in value
		}
		return allowed
	except (OSError, json.JSONDecodeError, TypeError):
		return None


def main() -> int:
	parser = argparse.ArgumentParser()
	parser.add_argument("--output", type=Path, required=True)
	parser.add_argument("--job", required=True)
	args = parser.parse_args()
	root = Path.cwd()
	evidence_paths = sorted(
		path for base in (root / "docs", root / "security-evidence") if base.exists()
		for path in base.rglob("*.json")
		if path.is_file()
	)
	evidence = {}
	for path in evidence_paths:
		relative = str(path.relative_to(root)).replace("\\", "/")
		entry = {"bytes": path.stat().st_size, "sha256": digest(path)}
		parsed = safe_json(path)
		if parsed is not None:
			entry["summary"] = parsed
		evidence[relative] = entry
	report = {
		"schema": 1,
		"job": args.job,
		"github_run_id": os.environ.get("GITHUB_RUN_ID", ""),
		"github_job": os.environ.get("GITHUB_JOB", ""),
		"github_sha": os.environ.get("GITHUB_SHA", ""),
		"repository": os.environ.get("GITHUB_REPOSITORY", ""),
		"platform": platform.platform(),
		"python": command_output(["python", "--version"]),
		"docker": command_output(["docker", "version", "--format", "{{.Server.Version}}"]),
		"git_status": command_output(["git", "status", "--short"]),
		"git_head": command_output(["git", "rev-parse", "HEAD"]),
		"evidence": evidence,
		"redaction": "Only bounded metadata, hashes and allowlisted JSON fields are recorded; secrets and raw logs are excluded.",
	}
	args.output.parent.mkdir(parents=True, exist_ok=True)
	args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
	print(json.dumps({"job": args.job, "evidence_files": len(evidence), "output": str(args.output)}))
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
