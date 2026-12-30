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
import re
import time
import http.client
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


class CheckEvidence(dict):
    """Keep the signing summary and its job identities together."""

    def __init__(self):
        super().__init__()
        self.bindings = {}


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


WORKFLOWS = {
    "resolver-tests": (440077529, set(UNIQUE_CHECKS) - {
        "isolated-lab", "isolated-scenarios", "staging", "smoke", "monitoring-rules"}),
    "isolated-lab": (462913386, {"isolated-lab"}),
    "isolated-scenarios": (465927834, {"isolated-scenarios"}),
    "m610-security": (444422785, set(SECURITY_CHECKS)),
    "m69-stability": (444200009, {"monitoring-rules", "smoke", "extended"}),
    "staging-acceptance": (445284144, {"staging", "prod-equivalent-accept"}),
}
API = f"https://api.github.com/repos/{REPOSITORY}"
# A workflow status/attempt/updated_at change between the opening and closing
# snapshots is transient: discard the whole observation and collect again.
# Identity, provenance and conclusion mismatches stay terminal.
TRANSIENT_SNAPSHOT_REASONS = frozenset({"runs_changed_during_collection"})


def _positive_id(value):
    if type(value) is not int or value <= 0:
        raise ValueError("invalid_identity")
    return value


def _pages(path, field, token):
    total = None
    rows = []
    for page in range(1, 11):
        data = _http_json(f"{API}/{path}&per_page=100&page={page}", token)
        if not isinstance(data, dict) or not isinstance(data.get(field), list):
            raise ValueError("invalid_page")
        count = data.get("total_count")
        if type(count) is not int or not 0 <= count <= 1000 or total not in (None, count):
            raise ValueError("invalid_count")
        total = count
        batch = data[field]
        if len(batch) != min(100, total - len(rows)):
            raise ValueError("truncated_page")
        for item in batch:
            if not isinstance(item, dict):
                raise ValueError("invalid_item")
            _positive_id(item.get("id"))
        rows.extend(batch)
        if len(rows) == total:
            if len({item["id"] for item in rows}) != total:
                raise ValueError("duplicate_page_identity")
            return rows
    raise ValueError("pagination_limit")


def _authoritative_runs(runs: list[dict[str, Any]], sha: str) -> dict[str, dict[str, Any]]:
    """Select the latest run per workflow without treating a previous pass as current."""
    candidates: dict[str, list[dict[str, Any]]] = {stem: [] for stem in WORKFLOWS}
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("invalid_item")
        for stem, (workflow_id, _) in WORKFLOWS.items():
            filename = f".github/workflows/{stem}.yml"
            by_path = run.get("path") == filename
            by_id = run.get("workflow_id") == workflow_id
            if not by_path and not by_id:
                continue
            if not by_path or not by_id or run.get("head_sha") != sha:
                raise ValueError("ambiguous_or_untrusted_workflow")
            if run.get("event") not in ("push", "pull_request"):
                raise ValueError("ambiguous_or_untrusted_workflow")
            for key in ("repository", "head_repository"):
                repo = run.get(key)
                if (not isinstance(repo, dict) or repo.get("full_name") != REPOSITORY
                        or _positive_id(repo.get("id")) != 1481354243):
                    raise ValueError("unexpected_repository")
            _positive_id(run.get("id"))
            candidates[stem].append(run)
            break
    selected = {}
    for stem, rows in candidates.items():
        if not rows:
            continue
        run_ids = {}
        run_numbers = {}
        attempts = set()
        for run in rows:
            number = _positive_id(run.get("run_number"))
            attempt = _positive_id(run.get("run_attempt"))
            run_id = run["id"]
            if (run_ids.get(run_id, number) != number
                    or run_numbers.get(number, run_id) != run_id
                    or (run_id, attempt) in attempts):
                raise ValueError("ambiguous_or_untrusted_workflow")
            run_ids[run_id] = number
            run_numbers[number] = run_id
            attempts.add((run_id, attempt))
        selected[stem] = max(rows, key=lambda run: (run["run_number"], run["run_attempt"]))
    return selected


def fetch_check_conclusions(sha: str, *, token: str, repository: str = REPOSITORY) -> dict[str, str]:
    if repository != REPOSITORY or not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("unexpected_source")
    path = f"actions/runs?head_sha={sha}"
    runs = _pages(path, "workflow_runs", token)
    selected = _authoritative_runs(runs, sha)
    conclusions = CheckEvidence()
    for stem, run in selected.items():
        workflow_id, names = WORKFLOWS[stem]
        filename = f".github/workflows/{stem}.yml"
        if run.get("head_sha") != sha:
            raise ValueError("ambiguous_or_untrusted_workflow")
        rid = run["id"]
        attempt = _positive_id(run.get("run_attempt"))
        jobs = _pages(f"actions/runs/{rid}/attempts/{attempt}/jobs?", "jobs", token)
        for job in jobs:
            name = job.get("name")
            if not isinstance(name, str) or not name:
                raise ValueError("invalid_job")
            if name not in names:
                continue
            url = f"{API}/check-runs/{job['id']}"
            if (_positive_id(job.get("run_id")) != rid or job.get("head_sha") != sha
                    or _positive_id(job.get("run_attempt")) != attempt
                    or job.get("check_run_url") != url):
                raise ValueError("invalid_job_binding")
            conclusions.bindings.setdefault(name, []).append({
                "repository_id": 1481354243, "workflow_id": workflow_id,
                "path": filename, "run_id": rid, "attempt": attempt, "job_id": job["id"],
            })
            check = _http_json(url, token)
            if not isinstance(check, dict):
                raise ValueError("invalid_check")
            app = check.get("app")
            if name in conclusions:
                conclusions[name] = "ambiguous"
            elif (not isinstance(app, dict) or app.get("slug") != "github-actions"
                  or _positive_id(app.get("id")) != 15368 or check.get("head_sha") != sha
                  or check.get("name") != name or _positive_id(check.get("id")) != job["id"]
                  or check.get("details_url") != f"https://github.com/{repository}/actions/runs/{rid}/job/{job['id']}"):
                conclusions[name] = "untrusted_identity"
            elif job.get("status") != "completed" or check.get("status") != "completed":
                conclusions[name] = "incomplete"
            elif job.get("conclusion") != check.get("conclusion") or not isinstance(job.get("conclusion"), str):
                raise ValueError("inconsistent_conclusion")
            else:
                conclusions[name] = job["conclusion"]
    def fingerprint(items):
        return [(r.get("id"), r.get("run_attempt"), r.get("status"), r.get("conclusion"), r.get("updated_at")) for r in items]
    if fingerprint(runs) != fingerprint(_pages(path, "workflow_runs", token)):
        raise ValueError("runs_changed_during_collection")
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
        "job_bindings": getattr(conclusions, "bindings", {}),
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
    parser.add_argument("--poll-seconds", type=int, default=180)
    args = parser.parse_args(argv)
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)

    matrix: dict[str, Any] = {}

    def fail(reason):
        diagnostic = matrix_from_conclusions({}, source_sha=args.sha)
        diagnostic.update(ok=False, reason=reason, last_observation=matrix)
        if reason == "wait_timed_out":
            diagnostic["wait_timed_out"] = True
        out.write_text(json.dumps(diagnostic, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"ok": False, "reason": reason}))
        return 1

    if not token:
        return fail("github_actions_token_unavailable")
    deadline = time.monotonic() + max(1, int(args.timeout_seconds))
    out.write_text(json.dumps(matrix_from_conclusions({}, source_sha=args.sha)) + "\n")
    while True:
        if time.monotonic() >= deadline:
            return fail("wait_timed_out")
        try:
            conclusions = fetch_check_conclusions(args.sha, token=token, repository=args.repository)
        except ValueError as exc:
            reason = str(exc)
            if reason in TRANSIENT_SNAPSHOT_REASONS:
                # Never reuse jobs or conclusions from an inconsistent snapshot.
                matrix = {}
                if time.monotonic() >= deadline:
                    return fail("wait_timed_out")
                time.sleep(min(max(5, args.poll_seconds), max(0, deadline - time.monotonic())))
                continue
            return fail(reason)
        except (OSError, http.client.HTTPException) as exc:
            return fail(type(exc).__name__)
        matrix = matrix_from_conclusions(conclusions, source_sha=args.sha)
        complete = all(
            matrix.get(k) is True
            for k in ("security_suite", "unique_required_ci", "prod_equivalent_accept", "extended")
        )
        if time.monotonic() >= deadline:
            return fail("wait_timed_out")
        if complete or not args.wait_for_complete:
            break
        time.sleep(min(max(5, args.poll_seconds), max(0, deadline - time.monotonic())))
    matrix["collected_after_suite"] = bool(args.wait_for_complete and complete)
    out.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"ok": complete, "path": str(out), "matrix": {
        k: matrix[k] for k in (
            "prod_equivalent_accept", "extended", "security_suite", "unique_required_ci"
        )
    }}, indent=2))
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
