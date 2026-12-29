"""OIDC JWT verification and honest CI matrix collection."""
from __future__ import annotations

import base64
import json
import sys
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import collect_ci_matrix  # type: ignore  # noqa: E402
import github_oidc_identity as oidc  # type: ignore  # noqa: E402


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class GithubOidcAndCiMatrixTests(unittest.TestCase):
    def _sign_jwt(self, claims: dict, key, kid: str = "test-kid") -> tuple[str, dict]:
        header = {"alg": "RS256", "kid": kid, "typ": "JWT"}
        h = _b64url(json.dumps(header, separators=(",", ":")).encode())
        p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
        sig = key.sign(f"{h}.{p}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        token = f"{h}.{p}.{_b64url(sig)}"
        pub = key.public_key().public_numbers()
        jwks = {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": kid,
                    "n": _b64url(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")),
                    "e": _b64url(pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big")),
                }
            ]
        }
        return token, jwks

    def test_valid_oidc_jwt_accepted(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = int(time.time())
        token, jwks = self._sign_jwt(
            {
                "iss": oidc.ISSUER,
                "aud": oidc.AUDIENCE,
                "exp": now + 300,
                "nbf": now - 10,
                "repository": oidc.REPOSITORY,
                "workflow": "Resolver tests",
                "run_id": "99",
                "sha": "a" * 40,
            },
            key,
        )
        claims = oidc.verify_oidc_jwt(token, jwks=jwks, now=now)
        self.assertEqual(claims["run_id"], "99")

    def test_forged_oidc_signature_rejected(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = int(time.time())
        token, _ = self._sign_jwt(
            {
                "iss": oidc.ISSUER,
                "aud": oidc.AUDIENCE,
                "exp": now + 300,
                "repository": oidc.REPOSITORY,
            },
            key,
        )
        _, wrong_jwks = self._sign_jwt({"iss": oidc.ISSUER}, other)
        with self.assertRaises(RuntimeError) as ctx:
            oidc.verify_oidc_jwt(token, jwks=wrong_jwks, now=now)
        self.assertIn(
            str(ctx.exception),
            {"github_oidc_signature_invalid", "github_oidc_kid_unknown"},
        )

    def test_wrong_oidc_audience_rejected(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = int(time.time())
        token, jwks = self._sign_jwt(
            {
                "iss": oidc.ISSUER,
                "aud": "someone-else",
                "exp": now + 300,
                "repository": oidc.REPOSITORY,
            },
            key,
        )
        with self.assertRaises(RuntimeError) as ctx:
            oidc.verify_oidc_jwt(token, jwks=jwks, now=now)
        self.assertEqual(str(ctx.exception), "github_oidc_audience_mismatch")

    def test_pr_reproof_uses_actions_head_not_merge_sha(self):
        from unittest.mock import patch

        pr_head = "b" * 40
        merge_sha = "c" * 40
        run = {
            "id": 99,
            "name": "Resolver tests",
            "event": "pull_request",
            "head_sha": pr_head,
            "repository": {"full_name": oidc.REPOSITORY},
            "pull_requests": [{"head": {"sha": pr_head}}],
        }
        with patch.object(oidc, "_http_json", return_value=run):
            ok, reason, _ = oidc.verify_actions_run(
                repository=oidc.REPOSITORY,
                run_id="99",
                expect_workflow="Resolver tests",
                expect_sha=pr_head,
                token="fixture-token",
            )
            self.assertTrue(ok, reason)
            bad, bad_reason, _ = oidc.verify_actions_run(
                repository=oidc.REPOSITORY,
                run_id="99",
                expect_workflow="Resolver tests",
                expect_sha=merge_sha,
                token="fixture-token",
            )
            self.assertFalse(bad)
            self.assertEqual(bad_reason, "github_actions_sha_mismatch")

    def test_release_matrix_requires_integrated_rc_jobs(self):
        jobs = {name: "success" for name in collect_ci_matrix.UNIQUE_CHECKS}
        def complete(results):
            return collect_ci_matrix.matrix_from_conclusions(
                results, source_sha="a" * 40
            )["unique_required_ci"]

        self.assertTrue(complete(jobs))
        for name in ("phase3-digital-twin", "isolated-lab", "isolated-scenarios",
                     "staging", "smoke", "monitoring-rules"):
            with self.subTest(job=name):
                self.assertFalse(complete({k: v for k, v in jobs.items() if k != name}))
                for state in ("skipped", "failure", "in_progress", "cancelled"):
                    self.assertFalse(complete({**jobs, name: state}))

    def test_incomplete_checks_are_not_pass(self):
        matrix = collect_ci_matrix.matrix_from_conclusions(
            {"prod-equivalent-accept": "success", "extended": "in_progress"},
            source_sha="a" * 40,
        )
        self.assertTrue(matrix["prod_equivalent_accept"])
        self.assertFalse(matrix["extended"])
        self.assertFalse(matrix["security_suite"])
        self.assertFalse(matrix["unique_required_ci"])
        self.assertTrue(matrix["incomplete_is_not_pass"])


    def test_check_identity_and_duplicates_fail_closed(self):
        from unittest.mock import patch

        sha = "a" * 40
        valid = {"name": "tests", "head_sha": sha,
                 "app": {"slug": "github-actions", "id": 15368},
                 "status": "completed", "conclusion": "success"}
        cases = [
            ([valid], "success"),
            ([valid, valid], "ambiguous"),
            ([{**valid, "head_sha": "b" * 40}], "untrusted_identity"),
            ([{**valid, "app": {"slug": "other", "id": 1}}], "untrusted_identity"),
            ([{**valid, "status": "in_progress"}], "incomplete"),
        ]
        for runs, expected in cases:
            with self.subTest(expected=expected):
                repo = {"id": 1481354243, "full_name": collect_ci_matrix.REPOSITORY}
                workflow = {"id": 7, "workflow_id": 440077529, "head_sha": sha,
                            "path": ".github/workflows/resolver-tests.yml", "run_attempt": 2,
                            "run_number": 1, "event": "pull_request", "repository": repo, "head_repository": repo}
                page = {"total_count": 1, "workflow_runs": [workflow]}
                jobs = [dict(valid, id=i, run_id=7, run_attempt=2,
                             check_run_url=f"{collect_ci_matrix.API}/check-runs/{i}")
                        for i in range(1, len(runs)+1)]
                checks = [dict(row, id=i, details_url=(
                    f"https://github.com/{collect_ci_matrix.REPOSITORY}/actions/runs/7/job/{i}"))
                    for i, row in enumerate(runs, 1)]
                responses = [page, {"total_count": len(jobs), "jobs": jobs}, *checks, page]
                with patch.object(collect_ci_matrix, "_http_json", side_effect=responses):
                    result = collect_ci_matrix.fetch_check_conclusions(sha, token="fixture")
                self.assertEqual(result["tests"], expected)

    def test_failed_latest_attempt_cannot_reuse_successful_job(self):
        from unittest.mock import patch

        sha = "a" * 40
        repo = {"id": 1481354243, "full_name": collect_ci_matrix.REPOSITORY}
        run = {"id": 7, "workflow_id": 440077529, "head_sha": sha,
               "path": ".github/workflows/resolver-tests.yml", "run_number": 1,
               "run_attempt": 2, "event": "push", "repository": repo,
               "head_repository": repo, "status": "completed", "conclusion": "failure"}
        page = {"total_count": 1, "workflow_runs": [run]}
        job = {"id": 20, "name": "tests", "run_id": 7, "run_attempt": 2,
               "head_sha": sha, "status": "completed", "conclusion": "failure",
               "check_run_url": f"{collect_ci_matrix.API}/check-runs/20"}
        check = {"id": 20, "name": "tests", "head_sha": sha,
                 "status": "completed", "conclusion": "failure",
                 "app": {"slug": "github-actions", "id": 15368},
                 "details_url": f"https://github.com/{collect_ci_matrix.REPOSITORY}/actions/runs/7/job/20"}
        responses = [page, {"total_count": 1, "jobs": [job]}, check, page]
        with patch.object(collect_ci_matrix, "_http_json", side_effect=responses) as http:
            result = collect_ci_matrix.fetch_check_conclusions(sha, token="fixture")
        self.assertEqual(result["tests"], "failure")
        self.assertIn("/runs/7/attempts/2/jobs?", http.call_args_list[1].args[0])
        self.assertFalse(collect_ci_matrix.matrix_from_conclusions(result, source_sha=sha)["unique_required_ci"])

    def test_invalid_workflow_or_page_rejected(self):
        from unittest.mock import patch
        for data in (
            {}, {"total_count": 101, "workflow_runs": []},
            {"total_count": 1, "workflow_runs": [None]},
            {"total_count": 1, "workflow_runs": [{"id": 3, "workflow_id": 440077529,
                                                "path": ".github/workflows/other.yml"}]},
            {"total_count": 2, "workflow_runs": [{"id": 1}, {"id": 1}]},
        ):
            with self.subTest(data=data), patch.object(
                collect_ci_matrix, "_http_json", return_value=data
            ), self.assertRaises(ValueError):
                collect_ci_matrix.fetch_check_conclusions("a"*40, token="fixture")

    def test_timeout_or_api_error_replaces_previous_pass(self):
        import tempfile
        from unittest.mock import patch
        for error in (TimeoutError(), ValueError("invalid_job_binding")):
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "matrix.json"
                output.write_text('{"security_suite":true}')
                with patch.dict("os.environ", {"GITHUB_TOKEN": "fixture"}), patch.object(
                    collect_ci_matrix, "fetch_check_conclusions", side_effect=error
                ):
                    self.assertEqual(collect_ci_matrix.main(
                        ["--sha", "a" * 40, "--out", str(output)]), 1)
                result = json.loads(output.read_text())
                self.assertFalse(result["security_suite"])
                self.assertFalse(result["ok"])

    def test_paginated_jobs_must_be_complete(self):
        from unittest.mock import patch
        rows = [{"id": i} for i in range(1, 102)]
        first = {"total_count": 101, "jobs": rows[:100]}
        with patch.object(collect_ci_matrix, "_http_json", side_effect=[
            first, {"total_count": 101, "jobs": rows[100:]}
        ]):
            self.assertEqual(collect_ci_matrix._pages("jobs?", "jobs", "fixture"), rows)
        with patch.object(collect_ci_matrix, "_http_json", side_effect=[
            first, {"total_count": 101, "jobs": []}
        ]), self.assertRaises(ValueError):
            collect_ci_matrix._pages("jobs?", "jobs", "fixture")

    def test_incomplete_cli_returns_failure_and_preserves_evidence(self):
        import tempfile
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "matrix.json"
            with patch.dict("os.environ", {"GITHUB_TOKEN": "fixture"}), patch.object(
                collect_ci_matrix, "fetch_check_conclusions", return_value={}
            ):
                result = collect_ci_matrix.main(
                    ["--sha", "a" * 40, "--out", str(output)]
                )
            self.assertEqual(result, 1)
            self.assertFalse(json.loads(output.read_text())["unique_required_ci"])

    def test_authoritative_run_selection_prefers_latest_run_not_latest_pass(self):
        repo = {"id": 1481354243, "full_name": collect_ci_matrix.REPOSITORY}
        def run(run_id, number, event, conclusion, updated, attempt=1):
            return {
                "id": run_id, "workflow_id": 440077529,
                "path": ".github/workflows/resolver-tests.yml",
                "head_sha": "a" * 40, "event": event,
                "run_number": number, "run_attempt": attempt,
                "updated_at": updated, "repository": repo, "head_repository": repo,
                "conclusion": conclusion,
            }

        selected = collect_ci_matrix._authoritative_runs([
            run(10, 100, "push", "success", "2026-12-24T01:00:00Z"),
            run(11, 101, "pull_request", "failure", "2026-12-24T02:00:00Z"),
        ], "a" * 40)
        self.assertEqual(selected["resolver-tests"]["id"], 11)

    def test_authoritative_run_selection_prefers_newer_rerun_attempt(self):
        repo = {"id": 1481354243, "full_name": collect_ci_matrix.REPOSITORY}
        base = {
            "workflow_id": 440077529,
            "path": ".github/workflows/resolver-tests.yml",
            "head_sha": "a" * 40, "event": "push", "run_number": 100,
            "repository": repo, "head_repository": repo,
        }
        first = {**base, "id": 10, "run_attempt": 1, "updated_at": "2026-12-24T01:00:00Z"}
        rerun = {**base, "id": 10, "run_attempt": 2, "updated_at": "2026-12-24T02:00:00Z"}
        selected = collect_ci_matrix._authoritative_runs([first, rerun], "a" * 40)
        self.assertEqual(selected["resolver-tests"]["run_attempt"], 2)

    def test_missing_or_conflicting_run_identities_fail_closed(self):
        repo = {"id": 1481354243, "full_name": collect_ci_matrix.REPOSITORY}
        run = {
            "id": 10, "workflow_id": 440077529,
            "path": ".github/workflows/resolver-tests.yml",
            "head_sha": "a" * 40, "event": "push", "run_number": 100,
            "run_attempt": 1, "repository": repo, "head_repository": repo,
        }
        cases = (
            [{**run, "run_number": None}],
            [{**run, "run_number": 0}],
            [{**run, "run_attempt": None}],
            [{**run, "run_attempt": 0}],
            [run, {**run, "id": 11, "updated_at": "later"}],
            [run, {**run, "run_number": 101, "run_attempt": 2}],
            [run, dict(run)],
        )
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                collect_ci_matrix._authoritative_runs(rows, "a" * 40)


_SHA = "a" * 40
_REPO = {"id": 1481354243, "full_name": collect_ci_matrix.REPOSITORY}


def _workflow_run(stem, run_id, *, attempt=1, number=1, status="completed",
                  conclusion="success", updated_at="2026-12-28T00:00:00Z"):
    workflow_id, _ = collect_ci_matrix.WORKFLOWS[stem]
    return {
        "id": run_id,
        "workflow_id": workflow_id,
        "path": f".github/workflows/{stem}.yml",
        "head_sha": _SHA,
        "event": "pull_request",
        "run_number": number,
        "run_attempt": attempt,
        "status": status,
        "conclusion": conclusion,
        "updated_at": updated_at,
        "repository": _REPO,
        "head_repository": _REPO,
    }


def _job(name, job_id, run_id, attempt, *, conclusion="success", status="completed"):
    return {
        "id": job_id,
        "name": name,
        "run_id": run_id,
        "run_attempt": attempt,
        "head_sha": _SHA,
        "status": status,
        "conclusion": conclusion,
        "check_run_url": f"{collect_ci_matrix.API}/check-runs/{job_id}",
    }


def _check(name, job_id, run_id, *, conclusion="success", status="completed", **overrides):
    row = {
        "id": job_id,
        "name": name,
        "head_sha": _SHA,
        "status": status,
        "conclusion": conclusion,
        "app": {"slug": "github-actions", "id": 15368},
        "details_url": (
            f"https://github.com/{collect_ci_matrix.REPOSITORY}/actions/runs/{run_id}/job/{job_id}"
        ),
    }
    row.update(overrides)
    return row


def _runs_page(runs):
    return {"total_count": len(runs), "workflow_runs": list(runs)}


def _jobs_page(jobs):
    return {"total_count": len(jobs), "jobs": list(jobs)}


def _complete_suite(*, attempt=1, conclusion="success", status="completed",
                    updated_at="2026-12-28T00:00:00Z", job_status=None, job_conclusion=None):
    """Stable six-workflow observation with every required check present."""
    stems = list(collect_ci_matrix.WORKFLOWS)
    runs = [
        _workflow_run(stem, 10 + index, attempt=attempt, status=status,
                      conclusion=conclusion, updated_at=updated_at)
        for index, stem in enumerate(stems)
    ]
    responses = [_runs_page(runs)]
    job_id = 100
    observed_status = job_status or status
    observed_conclusion = job_conclusion if job_conclusion is not None else conclusion
    for run in runs:
        _, names = collect_ci_matrix.WORKFLOWS[
            next(stem for stem in stems if collect_ci_matrix.WORKFLOWS[stem][0] == run["workflow_id"])
        ]
        jobs = []
        checks = []
        for name in sorted(names):
            jobs.append(_job(name, job_id, run["id"], run["run_attempt"],
                             conclusion=observed_conclusion, status=observed_status))
            checks.append(_check(name, job_id, run["id"],
                                 conclusion=observed_conclusion, status=observed_status))
            job_id += 1
        responses.append(_jobs_page(jobs))
        responses.extend(checks)
    responses.append(_runs_page(runs))
    return responses, runs


def _complete_conclusions():
    names = set(collect_ci_matrix.SECURITY_CHECKS) | set(collect_ci_matrix.UNIQUE_CHECKS)
    names.update({"prod-equivalent-accept", "extended"})
    return {name: "success" for name in names}


class CiMatrixCollectionRaceTests(unittest.TestCase):
    def test_running_to_completed_transition_during_collection_retries_fresh(self):
        import tempfile
        from unittest.mock import patch

        running, _ = _complete_suite(
            status="in_progress", conclusion=None, updated_at="2026-12-28T00:00:00Z",
            job_status="in_progress", job_conclusion=None,
        )
        # Opening snapshot is running; closing snapshot is completed.
        completed, _ = _complete_suite(
            status="completed", conclusion="success", updated_at="2026-12-28T00:10:00Z",
        )
        racing = list(running)
        racing[-1] = completed[-1]
        responses = racing + completed
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "matrix.json"
            with patch.dict("os.environ", {"GITHUB_TOKEN": "fixture"}), patch.object(
                collect_ci_matrix, "_http_json", side_effect=responses
            ), patch.object(collect_ci_matrix.time, "sleep"):
                result = collect_ci_matrix.main([
                    "--sha", _SHA, "--out", str(output),
                    "--wait-for-complete", "--timeout-seconds", "30", "--poll-seconds", "5",
                ])
            matrix = json.loads(output.read_text())
        self.assertEqual(result, 0)
        self.assertTrue(matrix["security_suite"])
        self.assertTrue(matrix["unique_required_ci"])
        self.assertTrue(matrix["collected_after_suite"])
        self.assertEqual(matrix["observed_conclusions"]["tests"], "success")

    def test_replaced_rerun_attempt_discards_prior_success(self):
        from unittest.mock import patch

        first = _workflow_run("resolver-tests", 7, attempt=1, conclusion="success")
        rerun = _workflow_run(
            "resolver-tests", 7, attempt=2, status="completed", conclusion="failure",
            updated_at="2026-12-28T00:20:00Z",
        )
        job_ok = _job("tests", 20, 7, 1, conclusion="success")
        check_ok = _check("tests", 20, 7, conclusion="success")
        opening = _runs_page([first])
        closing = _runs_page([rerun])
        with patch.object(collect_ci_matrix, "_http_json", side_effect=[
            opening, _jobs_page([job_ok]), check_ok, closing,
        ]), self.assertRaises(ValueError) as ctx:
            collect_ci_matrix.fetch_check_conclusions(_SHA, token="fixture")
        self.assertEqual(str(ctx.exception), "runs_changed_during_collection")

        job_fail = _job("tests", 21, 7, 2, conclusion="failure")
        check_fail = _check("tests", 21, 7, conclusion="failure")
        fresh = _runs_page([rerun])
        with patch.object(collect_ci_matrix, "_http_json", side_effect=[
            fresh, _jobs_page([job_fail]), check_fail, fresh,
        ]) as http:
            result = collect_ci_matrix.fetch_check_conclusions(_SHA, token="fixture")
        self.assertEqual(result["tests"], "failure")
        self.assertIn("/runs/7/attempts/2/jobs?", http.call_args_list[1].args[0])
        self.assertFalse(
            collect_ci_matrix.matrix_from_conclusions(result, source_sha=_SHA)["unique_required_ci"]
        )

    def test_main_rerun_requires_fresh_failed_evidence(self):
        import tempfile
        from unittest.mock import patch

        failed = _complete_conclusions()
        failed["tests"] = "failure"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "matrix.json"
            with patch.dict("os.environ", {"GITHUB_TOKEN": "fixture"}), patch.object(
                collect_ci_matrix, "fetch_check_conclusions",
                side_effect=[
                    ValueError("runs_changed_during_collection"),
                    failed,
                ],
            ), patch.object(collect_ci_matrix.time, "sleep"):
                result = collect_ci_matrix.main([
                    "--sha", _SHA, "--out", str(output),
                    "--timeout-seconds", "30", "--poll-seconds", "5",
                ])
            matrix = json.loads(output.read_text())
        self.assertEqual(result, 1)
        self.assertFalse(matrix["unique_required_ci"])
        self.assertEqual(matrix["observed_conclusions"]["tests"], "failure")
        self.assertFalse(matrix.get("ok") is True)

    def test_continuously_changing_snapshots_timeout(self):
        import tempfile
        from unittest.mock import patch

        clock = {"now": 1000.0}

        def monotonic():
            return clock["now"]

        def sleeper(seconds):
            clock["now"] += max(float(seconds), 1.0)

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "matrix.json"
            with patch.dict("os.environ", {"GITHUB_TOKEN": "fixture"}), patch.object(
                collect_ci_matrix, "fetch_check_conclusions",
                side_effect=ValueError("runs_changed_during_collection"),
            ), patch.object(collect_ci_matrix.time, "monotonic", side_effect=monotonic), patch.object(
                collect_ci_matrix.time, "sleep", side_effect=sleeper
            ):
                result = collect_ci_matrix.main([
                    "--sha", _SHA, "--out", str(output),
                    "--wait-for-complete", "--timeout-seconds", "12", "--poll-seconds", "5",
                ])
            matrix = json.loads(output.read_text())
        self.assertEqual(result, 1)
        self.assertEqual(matrix["reason"], "wait_timed_out")
        self.assertTrue(matrix["wait_timed_out"])
        self.assertFalse(matrix["security_suite"])
        self.assertFalse(matrix["unique_required_ci"])
        self.assertEqual(matrix.get("last_observation"), {})

    def test_identity_duplicates_inconsistent_and_missing_stay_fail_closed(self):
        from unittest.mock import patch

        run = _workflow_run("resolver-tests", 7, attempt=2)
        page = _runs_page([run])
        valid_job = _job("tests", 20, 7, 2)
        valid_check = _check("tests", 20, 7)

        with self.subTest(case="invalid_identity"):
            bad = _check("tests", 20, 7, head_sha="b" * 40)
            with patch.object(collect_ci_matrix, "_http_json", side_effect=[
                page, _jobs_page([valid_job]), bad, page,
            ]):
                result = collect_ci_matrix.fetch_check_conclusions(_SHA, token="fixture")
            self.assertEqual(result["tests"], "untrusted_identity")
            self.assertFalse(
                collect_ci_matrix.matrix_from_conclusions(result, source_sha=_SHA)["unique_required_ci"]
            )

        with self.subTest(case="duplicate_jobs"):
            jobs = [_job("tests", 20, 7, 2), _job("tests", 21, 7, 2)]
            checks = [_check("tests", 20, 7), _check("tests", 21, 7)]
            with patch.object(collect_ci_matrix, "_http_json", side_effect=[
                page, _jobs_page(jobs), *checks, page,
            ]):
                result = collect_ci_matrix.fetch_check_conclusions(_SHA, token="fixture")
            self.assertEqual(result["tests"], "ambiguous")
            self.assertFalse(
                collect_ci_matrix.matrix_from_conclusions(result, source_sha=_SHA)["unique_required_ci"]
            )

        with self.subTest(case="inconsistent_conclusions"):
            mismatched = _check("tests", 20, 7, conclusion="failure")
            with patch.object(collect_ci_matrix, "_http_json", side_effect=[
                page, _jobs_page([valid_job]), mismatched, page,
            ]), self.assertRaises(ValueError) as ctx:
                collect_ci_matrix.fetch_check_conclusions(_SHA, token="fixture")
            self.assertEqual(str(ctx.exception), "inconsistent_conclusion")

        with self.subTest(case="missing_checks"):
            with patch.object(collect_ci_matrix, "_http_json", side_effect=[
                page, _jobs_page([]), page,
            ]):
                result = collect_ci_matrix.fetch_check_conclusions(_SHA, token="fixture")
            self.assertNotIn("tests", result)
            self.assertFalse(
                collect_ci_matrix.matrix_from_conclusions(result, source_sha=_SHA)["unique_required_ci"]
            )

        with self.subTest(case="terminal_identity_not_retried"):
            import tempfile
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "matrix.json"
                with patch.dict("os.environ", {"GITHUB_TOKEN": "fixture"}), patch.object(
                    collect_ci_matrix, "fetch_check_conclusions",
                    side_effect=ValueError("invalid_job_binding"),
                ):
                    self.assertEqual(collect_ci_matrix.main(
                        ["--sha", _SHA, "--out", str(output), "--wait-for-complete"]
                    ), 1)
                matrix = json.loads(output.read_text())
                self.assertEqual(matrix["reason"], "invalid_job_binding")
                self.assertFalse(matrix["unique_required_ci"])

    def test_successful_stable_complete_collection(self):
        from unittest.mock import patch

        responses, runs = _complete_suite()
        with patch.object(collect_ci_matrix, "_http_json", side_effect=responses):
            conclusions = collect_ci_matrix.fetch_check_conclusions(_SHA, token="fixture")
        matrix = collect_ci_matrix.matrix_from_conclusions(conclusions, source_sha=_SHA)
        self.assertTrue(matrix["security_suite"])
        self.assertTrue(matrix["unique_required_ci"])
        self.assertTrue(matrix["prod_equivalent_accept"])
        self.assertTrue(matrix["extended"])
        self.assertEqual(conclusions["tests"], "success")
        self.assertEqual(len(runs), 6)

        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "matrix.json"
            with patch.dict("os.environ", {"GITHUB_TOKEN": "fixture"}), patch.object(
                collect_ci_matrix, "_http_json", side_effect=list(responses)
            ):
                result = collect_ci_matrix.main([
                    "--sha", _SHA, "--out", str(output), "--wait-for-complete",
                ])
            written = json.loads(output.read_text())
        self.assertEqual(result, 0)
        self.assertTrue(written["collected_after_suite"])
        self.assertTrue(written["incomplete_is_not_pass"])


if __name__ == "__main__":
    unittest.main()
