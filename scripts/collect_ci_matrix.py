#!/usr/bin/env python3
"""Collect a trusted CI/security matrix from GitHub Checks — never invent PASS.

Incomplete or unavailable checks stay false. Remount assemble must consume this
file via --ci-matrix. Deploy authorization remains fail-closed until every
required gate is independently true.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPOSITORY = "markMaly/infraops-ai"

SECURITY_CHECKS = (
    "trivy",
    "trivy-production-image",
    "sec15-security-gates",
    "gitleaks",
    "semgrep",
    "zap-authenticated-dast",
    "zap-isolated-rc",
    "dependency-audit",
    "source-security",
)
UNIQUE_CHECKS = (
    "phase3-digital-twin",
    "isolated-lab",
    "isolated-scenarios",
    "staging",
    "smoke",
    "monitoring-rules",
    "tests",
    "v2381-remount-image",
    "v2381-remount-playwright",
    "v237-artifact-acceptance",
    "v237-generated-runtime-recovery",
    "grafana-webhook-generated-runtime-e2e",
    "sandbox-integration",
    "aud-r2-03-generated-agent-runtime",
    "ui-playwright-e2e",
    "ui-acceptance-gallery",
)


def _http_json(url: str, token: str) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "infraops-ai-provenance",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_check_conclusions(sha: str, *, token: str, repository: str = REPOSITORY) -> dict[str, str]:
    if repository != REPOSITORY:
        raise ValueError("unexpected_repository")
    conclusions: dict[str, str] = {}
    page = 1
    while True:
        url = (
            f"https://api.github.com/repos/{repository}/commits/{sha}/check-runs"
            f"?per_page=100&page={page}&filter=latest"
        )
        data = _http_json(url, token)
        runs = data.get("check_runs") if isinstance(data, dict) else None
        if not isinstance(runs, list):
            raise ValueError("invalid_check_runs_response")
        if not runs:
            break
        for run in runs:
            if not isinstance(run, dict):
                continue
            name = str(run.get("name") or "")
            if not name:
                continue
            app = run.get("app") or {}
            if name in conclusions:
                conclusions[name] = "ambiguous"
            elif (run.get("head_sha") != sha or app.get("slug") != "github-actions"
                  or app.get("id") != 15368):
                conclusions[name] = "untrusted_identity"
            else:
                conclusions[name] = (str(run.get("conclusion") or "")
                                     if run.get("status") == "completed" else "incomplete")
        if len(runs) < 100:
            break
        page += 1
    return conclusions


def matrix_from_conclusions(conclusions: dict[str, str], *, source_sha: str) -> dict[str, Any]:
    def passed(name: str) -> bool:
        return conclusions.get(name) == "success"

    security = {name: passed(name) for name in SECURITY_CHECKS}
    unique = {name: passed(name) for name in UNIQUE_CHECKS}
    return {
        "source_sha": source_sha,
        "prod_equivalent_accept": passed("prod-equivalent-accept"),
        "extended": passed("extended"),
        "security_suite": all(security.values()) if conclusions else False,
        "unique_required_ci": all(unique.values()) if conclusions else False,
        "security_jobs": security,
        "unique_jobs": unique,
        "observed_conclusions": conclusions,
        "incomplete_is_not_pass": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY") or REPOSITORY)
    parser.add_argument(
        "--wait-for-complete",
        action="store_true",
        help="Poll until required checks are terminal success; incomplete stays fail",
    )
    parser.add_argument("--timeout-seconds", type=int, default=5400)
    parser.add_argument("--poll-seconds", type=int, default=30)
    args = parser.parse_args(argv)
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not token:
        print(json.dumps({"ok": False, "reason": "github_actions_token_unavailable"}))
        return 1
    deadline = __import__("time").time() + max(1, int(args.timeout_seconds))
    matrix: dict[str, Any] = {}
    while True:
        try:
            conclusions = fetch_check_conclusions(args.sha, token=token, repository=args.repository)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
            print(json.dumps({"ok": False, "reason": "github_checks_unavailable", "error": str(exc)}))
            return 1
        matrix = matrix_from_conclusions(conclusions, source_sha=args.sha)
        complete = all(
            matrix.get(k) is True
            for k in ("security_suite", "unique_required_ci", "prod_equivalent_accept", "extended")
        )
        if complete or not args.wait_for_complete:
            break
        if __import__("time").time() >= deadline:
            matrix["wait_timed_out"] = True
            break
        __import__("time").sleep(max(5, int(args.poll_seconds)))
    matrix["collected_after_suite"] = bool(args.wait_for_complete)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"ok": complete, "path": str(out), "matrix": {
        k: matrix[k] for k in (
            "prod_equivalent_accept", "extended", "security_suite", "unique_required_ci"
        )
    }}, indent=2))
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
