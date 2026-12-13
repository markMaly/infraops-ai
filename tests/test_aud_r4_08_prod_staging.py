"""AUD-R4-08 / AUD-R5-03: Debian staging kept; prod-equivalent accept + fail diagnostics."""
from __future__ import annotations

import json
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXPECTED = (
    "sha256:3da85b89535162ad486444a98093c995ece3b86e16d68a5a0e335369ab88d7fc"
)
BIND_AGENT = "be6e5bdfd66ee049298a34d0820bb3075ae18c9eda7c7fc714cc732590416da2"
BIND_EXECUTOR = "bcc3459222b7abeddd7a46f68e7fe7bd1048a23963d222925b7377ce2613ab99"


class AudR408ProdStagingTests(unittest.TestCase):
    def test_debian_staging_dockerfile_preserved(self):
        text = (ROOT / "staging" / "Dockerfile.agent").read_text(encoding="utf-8")
        self.assertIn("python:3.12-slim@", text)
        self.assertIn("AUD-R4-08", text)
        self.assertIn("USER 10001:10001", text)
        self.assertNotIn("cgr.dev/chainguard", text)

    def test_managed_recipe_is_chainguard(self):
        text = (ROOT / "scripts" / "runtime_dependencies.py").read_text(encoding="utf-8")
        self.assertIn("CHAINGUARD_PYTHON_IMAGE", text)
        self.assertIn("cgr.dev/chainguard/python@", text)
        self.assertIn("MANAGED_DOCKERFILE", text)

    def test_accept_script_and_authoritative_digest(self):
        script = ROOT / "scripts" / "aud_r4_08_prod_staging_accept.py"
        self.assertTrue(script.is_file())
        text = script.read_text(encoding="utf-8")
        self.assertIn(EXPECTED.removeprefix("sha256:"), text)
        self.assertIn("tip_rebind", text)
        self.assertIn("INFRAOPS_REQUIRE_AUD_R4_08_CI", text)
        self.assertIn("AUD-R5-03", text)
        self.assertIn("_failure_report", text)
        self.assertIn("accept_marked_successful", text)

    def test_digest_bind_matches_expected_payload(self):
        bind = json.loads(
            (ROOT / "docs" / "aud-r2-02-production-image-digest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(bind.get("image", {}).get("id"), EXPECTED)
        inputs = bind.get("build_inputs") or {}
        self.assertEqual(inputs.get("app_py_sha256"), BIND_AGENT)
        self.assertEqual(inputs.get("executor_sha256"), BIND_EXECUTOR)

    def test_ci_job_wired(self):
        text = (ROOT / ".github" / "workflows" / "staging-acceptance.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("prod-equivalent-accept:", text)
        self.assertIn("aud_r4_08_prod_staging_accept.py", text)
        self.assertIn("INFRAOPS_REQUIRE_AUD_R4_08_CI", text)
        self.assertIn("if-no-files-found: error", text)
        self.assertIn("AUD-R5-03", text)
        self.assertIn("Ensure accept diagnostics present", text)
        # Debian staging compose job remains (separate from prod-equivalent).
        self.assertIn("\n  staging:\n", text)
        self.assertIn("staging/docker-compose.yml", text)
        self.assertIn("docker compose -f staging/docker-compose.yml build", text)

    def test_sec_1012_includes_aud_r4_08(self):
        from scripts import sec_1012_contracts as contracts

        result = contracts.review()
        self.assertEqual(result["status"], "PASS", msg=result.get("findings"))
        codes = contracts.check_aud_r4_08_prod_staging()
        self.assertEqual(codes, [])

    def test_failure_report_always_writes_json_and_never_pass(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            stages = accept.StageTracker()
            stages.begin("verify_agent_executor_shas")
            report = accept._failure_report(
                evidence_dir=evidence_dir,
                stages=stages,
                root_cause="agent_sha_drift:generated=aaa bind=bbb",
                failed_stage="verify_agent_executor_shas",
                tip_sha="deadbeef" * 5,
                expected_image_id=EXPECTED,
                actual_image_id="",
                expected_agent_sha256=BIND_AGENT,
                actual_agent_sha256="a" * 64,
                expected_executor_sha256=BIND_EXECUTOR,
                actual_executor_sha256=BIND_EXECUTOR,
                build_fingerprints={"dockerfile_sha256": "c" * 64},
                redacted_logs="Authorization: Bearer super-secret-token-value-here",
            )
            path = evidence_dir / accept.EVIDENCE_NAME
            self.assertTrue(path.is_file())
            loaded = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["status"], "FAIL")
            self.assertEqual(report["status"], "FAIL")
            self.assertFalse(loaded["accept_marked_successful"])
            self.assertEqual(loaded["failed_stage"], "verify_agent_executor_shas")
            self.assertIn("agent_sha_drift", loaded["root_cause"])
            self.assertEqual(loaded["expected_image_id"], EXPECTED)
            self.assertEqual(loaded["expected_agent_sha256"], BIND_AGENT)
            self.assertEqual(loaded["actual_agent_sha256"], "a" * 64)
            self.assertIn("dockerfile_sha256", loaded["build_fingerprints"])
            self.assertEqual(loaded["checkout_sha"], "deadbeef" * 5)
            self.assertGreaterEqual(loaded["failed_count"], 1)
            self.assertGreaterEqual(loaded["skipped_count"], 1)
            self.assertNotIn("super-secret-token-value-here", loaded["redacted_logs"])
            log_path = evidence_dir / accept.LOG_NAME
            self.assertTrue(log_path.is_file())

    def test_write_evidence_demotes_pass_when_stages_failed(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            stages = accept.StageTracker()
            stages.begin("probe_image_runtime")
            stages.fail(note="euid_not_10001")
            stages.skip_remaining()
            bad = {
                "audit": "AUD-R4-08",
                "status": "PASS",
                "stages": stages.as_dict(),
                "accept_marked_successful": True,
            }
            accept._write_evidence(evidence_dir, bad)
            loaded = json.loads((evidence_dir / accept.EVIDENCE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(loaded["status"], "FAIL")

    def test_agent_sha_drift_publishes_fail_evidence(self):
        import sys

        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            fake_release = {
                "agent": b"fake-agent",
                "agent_sha256": "1" * 64,
                "executor_sha256": BIND_EXECUTOR,
            }
            mod = mock.MagicMock()
            mod.generate_release_agent_v238.return_value = fake_release
            with mock.patch.dict(sys.modules, {"release_agent_artifact": mod}):
                with mock.patch.object(
                    accept,
                    "_assert_debian_staging_preserved",
                    return_value={"debian_staging_preserved": True},
                ):
                    with mock.patch.object(accept, "_git_checkout_sha", return_value="c" * 40):
                        with mock.patch.object(
                            accept,
                            "_load_bind",
                            return_value={
                                "image": {"id": EXPECTED},
                                "build_inputs": {
                                    "app_py_sha256": BIND_AGENT,
                                    "executor_sha256": BIND_EXECUTOR,
                                    "dockerfile_sha256": "d" * 64,
                                    "requirements_sha256": "e" * 64,
                                    "release_content_sha256": "f" * 64,
                                },
                                "tip_sha": "c" * 40,
                            },
                        ):
                            report = accept.run_acceptance(
                                evidence_dir=evidence_dir, allow_tip_rebind=True
                            )
            self.assertEqual(report["status"], "FAIL")
            self.assertFalse(report["accept_marked_successful"])
            self.assertEqual(report["failed_stage"], "verify_agent_executor_shas")
            self.assertIn("agent_sha_drift", report["root_cause"])
            loaded = json.loads((evidence_dir / accept.EVIDENCE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(loaded["status"], "FAIL")
            self.assertEqual(loaded["expected_agent_sha256"], BIND_AGENT)
            self.assertEqual(loaded["actual_agent_sha256"], "1" * 64)
            self.assertGreaterEqual(loaded["executed_count"], 1)
            self.assertGreaterEqual(loaded["failed_count"], 1)
            self.assertGreaterEqual(loaded["skipped_count"], 1)


if __name__ == "__main__":
    unittest.main()
