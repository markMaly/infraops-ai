"""AUD-R2-01 harness contracts — separate authenticated DAST, public /health untouched."""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ZapAuthenticatedDastHarnessTests(unittest.TestCase):
    def test_script_and_plan_exist(self):
        script = ROOT / "scripts" / "zap_authenticated_dast.py"
        plan = ROOT / "deploy" / "zap" / "authenticated-dast.yaml"
        self.assertTrue(script.is_file(), script)
        self.assertTrue(plan.is_file(), plan)
        text = script.read_text(encoding="utf-8")
        self.assertIn("AUD-R2-01", text)
        self.assertIn("_chain_v238", text)
        self.assertIn("physical_mutations", text)
        self.assertIn("viewer_cannot_admin_write", text)
        self.assertIn("webhook_no_token_denied", text)
        self.assertIn("public_health_zap_job_untouched", text)
        self.assertNotIn("zap-agent:8090/health", text)
        self.assertIn("zaproxy:2.16.1@sha256:", text)
        self.assertNotRegex(text, r"zaproxy/zaproxy:(stable|weekly|latest)\b")

    def test_plan_targets_loopback_not_production(self):
        plan = (ROOT / "deploy" / "zap" / "authenticated-dast.yaml").read_text(encoding="utf-8")
        self.assertIn("http://127.0.0.1:8090", plan)
        self.assertIn("/auth/session", plan)
        self.assertIn("/grafana-webhook", plan)
        self.assertIn("privileged-budget-no-auth", plan)
        self.assertIn("never production", plan.lower())
        self.assertNotIn("https://", plan)

    def test_workflow_keeps_jobs_separate(self):
        wf = (ROOT / ".github" / "workflows" / "m610-security.yml").read_text(encoding="utf-8")
        self.assertIn("zap-isolated-rc:", wf)
        self.assertIn("zap-authenticated-dast:", wf)
        self.assertIn("AUD-R2-01", wf)
        # Public baseline target unchanged.
        self.assertIn("zap-baseline.py -t http://zap-agent:8090/health", wf)
        # Authenticated job uses generated RC script, not staging Dockerfile alone.
        auth_job = wf.split("zap-authenticated-dast:", 1)[1].split("\n  sec15-security-gates:", 1)[0]
        self.assertIn("zap_authenticated_dast.py", auth_job)
        self.assertIn("deploy/zap/authenticated-dast.yaml", auth_job)
        self.assertNotIn("Dockerfile.agent", auth_job)
        # Public job still owns staging Dockerfile + /health baseline.
        public_job = wf.split("zap-isolated-rc:", 1)[1].split("\n  zap-authenticated-dast:", 1)[0]
        self.assertIn("Dockerfile.agent", public_job)
        self.assertIn("zap-baseline.py -t http://zap-agent:8090/health", public_job)


if __name__ == "__main__":
    unittest.main()
