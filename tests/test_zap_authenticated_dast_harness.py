"""AUD-R3-07 / AUD-R2-01 harness contracts — active authenticated DAST, public /health untouched."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


class ZapAuthenticatedDastHarnessTests(unittest.TestCase):
    def test_script_and_plan_exist(self):
        script = ROOT / "scripts" / "zap_authenticated_dast.py"
        plan = ROOT / "deploy" / "zap" / "authenticated-dast.yaml"
        self.assertTrue(script.is_file(), script)
        self.assertTrue(plan.is_file(), plan)
        text = script.read_text(encoding="utf-8")
        self.assertIn("AUD-R3-07", text)
        self.assertIn("AUD-R2-01", text)
        self.assertIn("_chain_v2381", text)
        self.assertIn("generate_release_agent_v2381", text)
        self.assertNotIn("_chain_v238()", text)
        self.assertIn("physical_mutations", text)
        self.assertIn("viewer_cannot_admin_write", text)
        self.assertIn("webhook_no_token_denied", text)
        self.assertIn("public_health_zap_job_untouched", text)
        self.assertIn("parse_zap_alerts", text)
        self.assertIn("unresolved_crit_high", text)
        self.assertIn("auth_throughout", text)
        self.assertIn("admin_get_budget_functional", text)
        self.assertIn("admin-budget-authenticated", text)
        self.assertIn("/budget", text)
        # Phase 10 operational surfaces must be on the authenticated ZAP route list.
        self.assertIn("/api/premium-ux/operations", text)
        self.assertIn("/wan-health", text)
        self.assertIn("/recovery-readiness", text)
        self.assertIn("unauth_get_api_premium_ux_operations", text)
        self.assertIn("unauth_post_api_premium_ux_go_nogo", text)
        self.assertIn("admin_cookie_wan_health", text)
        self.assertIn("admin_cookie_recovery_readiness", text)
        self.assertIn("admin_cookie_premium_ux_operations", text)
        self.assertIn("admin_post_premium_ux_go_nogo_refused", text)
        self.assertIn("admin_post_premium_ux_accepted_refused", text)
        self.assertIn("final_acceptance_refused", text)
        self.assertIn("false_accepted_refused", text)
        # v2381 cookie-probes WAN/recovery; 404 on premium-ux is coverage failure.
        session_idx = text.index("admin_session_paths = (")
        session_block = text[session_idx : session_idx + 550]
        self.assertIn('"/wan-health"', session_block)
        self.assertIn('"/recovery-readiness"', session_block)
        self.assertIn('"/api/premium-ux/operations"', session_block)
        self.assertIn("surface_ok = code == 200", text)
        self.assertIn("login_no_user_enumeration", text)
        self.assertIn("unauth_post_auth_password", text)
        self.assertIn("access_jwt_missing_interactive_denied", text)
        self.assertIn("access_jwt_forged_spoof_denied", text)
        self.assertIn("access_proxy_ip_spoof_ignored", text)
        self.assertIn("access_direct_origin_bypass_denied", text)
        self.assertIn("access_webhook_bypasses_jwt", text)
        self.assertIn("run_access_sso_probes", text)
        self.assertIn("ACCESS_DAST_TEAM", text)
        self.assertIn("Cf-Access-Jwt-Assertion", text)
        # P0 supersession: do not extend public recovery/MFA forgot-reset DAST.
        self.assertNotIn("RECOVERY_AUTH_PATHS", text)
        self.assertNotIn("unauth_post_auth_recovery", text)
        self.assertNotIn("unauth_post_auth_mfa", text)
        self.assertNotIn("/auth/recovery", text)
        self.assertNotIn("/auth/mfa", text)
        # Must not reintroduce post-embed datetime unshadow (R3-03 owns flatten rewrite).
        self.assertIn('if "import datetime  # restore" in agent_src', text)
        self.assertNotRegex(text, r"(?m)^import datetime  # restore")
        self.assertNotIn("zap-agent:8090/health", text)
        self.assertIn("zaproxy:2.16.1@sha256:", text)
        self.assertNotRegex(text, r"zaproxy/zaproxy:(stable|weekly|latest)\b")
        # CI failure 151089730335: host --user → Java home "?" → /zap/?/.ZAP/
        self.assertNotIn('f"{os.getuid()}', text)
        self.assertNotIn("os.getuid()", text)
        self.assertIn("HOME=/home/zap", text)
        self.assertIn("/home/zap:rw", text)
        self.assertNotIn("HOME=/zap/wrk", text)
        # Must not trip m610_source_security openai_key (sk-… ≥32).
        self.assertNotRegex(text, r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b")
        self.assertIn("ci-fixture", text)
        # AUD-R3-07: never soft-accept on report existence alone.
        self.assertNotIn("still accept if reports land", text)
        self.assertIn("execution_ok", text)
        # PR #35: GHCR mid-layer reset flake — pre-pull with retry + --pull never.
        self.assertIn("_docker_pull_with_retry", text)
        self.assertIn("_is_transient_docker_pull_error", text)
        self.assertIn("connection reset by peer", text)
        self.assertIn('"--pull", "never"', text)

    def test_plan_is_active_fail_closed(self):
        plan = (ROOT / "deploy" / "zap" / "authenticated-dast.yaml").read_text(encoding="utf-8")
        self.assertIn("http://127.0.0.1:8090", plan)
        self.assertIn("/auth/session", plan)
        self.assertIn("/grafana-webhook", plan)
        self.assertIn("privileged-budget-no-auth", plan)
        self.assertIn("auth-password-no-auth", plan)
        self.assertIn("access-spoof-headers-no-auth", plan)
        self.assertIn("logout-no-auth", plan)
        self.assertIn("Cf-Access-Jwt-Assertion", plan)
        self.assertNotIn("auth-recovery-no-auth", plan)
        self.assertNotIn("auth-mfa-no-auth", plan)
        self.assertNotIn("/auth/recovery", plan)
        self.assertNotIn("/auth/mfa", plan)
        self.assertIn("never production", plan.lower())
        self.assertNotIn("https://", plan)
        self.assertIn("failOnError: true", plan)
        self.assertNotIn("failOnError: false", plan)
        self.assertIn("type: activeScan", plan)
        self.assertIn("type: exitStatus", plan)
        self.assertIn("errorLevel: High", plan)
        self.assertIn("AUTH_REPLACER_INJECTED_BY_SCRIPT", plan)
        self.assertIn("AUTH_REQUESTS_INJECTED_BY_SCRIPT", plan)

    def test_workflow_hermetic_openai_avoids_sk_literal(self):
        wf = (ROOT / ".github" / "workflows" / "m610-security.yml").read_text(encoding="utf-8")
        auth_job = wf.split("zap-authenticated-dast:", 1)[1].split("\n  sec15-security-gates:", 1)[0]
        self.assertIn("ci-fixture", auth_job)
        self.assertNotRegex(auth_job, r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b")
        self.assertIn("HOME=/home/zap", (ROOT / "scripts" / "zap_authenticated_dast.py").read_text(encoding="utf-8"))
        self.assertIn("aud-r3-07-evidence.json", auth_job)

    def test_workflow_keeps_jobs_separate(self):
        wf = (ROOT / ".github" / "workflows" / "m610-security.yml").read_text(encoding="utf-8")
        self.assertIn("zap-isolated-rc:", wf)
        self.assertIn("zap-authenticated-dast:", wf)
        self.assertIn("AUD-R3-07", wf)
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

    def test_trivy_production_image_job_avoids_false_as_target(self):
        """Tip 6227ae0: bare `false` after --ignore-unfixed made Trivy see two targets."""
        wf = (ROOT / ".github" / "workflows" / "m610-security.yml").read_text(encoding="utf-8")
        prod = wf.split("trivy-production-image:", 1)[1].split("\n  zap-isolated-rc:", 1)[0]
        cmd_lines = [
            ln.strip()
            for ln in prod.splitlines()
            if "trivy image" in ln or ln.strip().startswith("--")
        ]
        joined = " ".join(cmd_lines)
        self.assertIn("trivy image --scanners vuln --pkg-types library", joined)
        self.assertIn("--ignore-unfixed=false", joined)
        self.assertNotIn("--ignore-unfixed false", joined)

    def test_ci_scanner_harnesses_omitted_from_coverage_source(self):
        """AUD-R2 scanner/capture scripts are static-contracted; keep gate ≥70%."""
        toml = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        block = toml.split("[tool.coverage.run]", 1)[1].split("[tool.", 1)[0]
        for path in (
            "scripts/zap_authenticated_dast.py",
            "scripts/aud_r2_02_production_image_scan.py",
            "scripts/security_scan_repro.py",
            "scripts/release_agent_artifact.py",
            "scripts/v2381_architecture_gates.py",
            "scripts/v2381_remount_image_evidence.py",
            "scripts/capture_ui_acceptance_gallery.py",
            "scripts/aud_r4_08_prod_staging_accept.py",
        ):
            self.assertIn(path, block)

    def _load_harness(self):
        import importlib.util
        import sys

        path = ROOT / "scripts" / "zap_authenticated_dast.py"
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        spec = importlib.util.spec_from_file_location("zap_authenticated_dast_under_test", path)
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        return mod

    def test_parse_zap_alerts_fail_closed_on_high(self):
        harness = self._load_harness()
        payload = {
            "site": [
                {
                    "alerts": [
                        {
                            "alert": "CSP",
                            "riskdesc": "Medium (Medium)",
                            "riskcode": "2",
                            "pluginid": "10055",
                            "count": "1",
                        },
                        {
                            "alert": "SQL Injection",
                            "riskdesc": "High (High)",
                            "riskcode": "3",
                            "pluginid": "40018",
                            "count": "2",
                        },
                    ]
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "zap.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            alerts = harness.parse_zap_alerts(path)
            summary = harness.summarize_alerts(alerts)
        self.assertEqual(summary["counts"]["high"], 1)
        self.assertEqual(summary["counts"]["medium"], 1)
        self.assertEqual(len(summary["unresolved_crit_high"]), 1)
        self.assertEqual(summary["unresolved_crit_high"][0]["name"], "SQL Injection")

    def test_execution_gate_rejects_report_only_pass(self):
        """Reports alone must not mark ok when exit_code nonzero or Crit/High present."""
        harness = self._load_harness()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "zap-authenticated-dast.html").write_text("<html>ok</html>", encoding="utf-8")
            (out / "zap-authenticated-dast.json").write_text(
                json.dumps(
                    {
                        "site": [
                            {
                                "alerts": [
                                    {
                                        "alert": "Remote OS Command Injection",
                                        "riskdesc": "High (High)",
                                        "riskcode": "3",
                                        "pluginid": "90020",
                                        "count": "1",
                                    }
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            class _Result:
                returncode = 2
                stdout = "Automation plan succeeded!\n"
                stderr = ""

            with mock.patch.object(
                harness,
                "_docker_pull_with_retry",
                return_value={"ok": True, "attempts": 1, "transient": False, "detail": "pulled"},
            ), mock.patch.object(harness.subprocess, "run", return_value=_Result()):
                meta = harness.run_zap(out, session="sess", csrf="csrf")
        self.assertTrue(meta["reports_ok"])
        self.assertFalse(meta["execution_ok"])
        self.assertFalse(meta["findings_ok"])
        self.assertFalse(meta["ok"])
        self.assertTrue((meta.get("docker_pull") or {}).get("ok"))

    def test_transient_docker_pull_error_detection(self):
        harness = self._load_harness()
        self.assertTrue(
            harness._is_transient_docker_pull_error(
                "docker: failed to copy: read tcp 10.0.0.1:1->185.199.108.154:443: "
                "read: connection reset by peer"
            )
        )
        self.assertFalse(
            harness._is_transient_docker_pull_error("manifest unknown: not found")
        )

    def test_docker_pull_retries_transient_then_succeeds(self):
        harness = self._load_harness()
        sleeps: list[float] = []
        calls = {"n": 0}

        class _PullResult:
            def __init__(self, code: int, stderr: str = "", stdout: str = ""):
                self.returncode = code
                self.stderr = stderr
                self.stdout = stdout

        def _runner(cmd, **kwargs):
            calls["n"] += 1
            self.assertEqual(cmd[:2], ["docker", "pull"])
            if calls["n"] < 3:
                return _PullResult(
                    1,
                    stderr="failed to copy: connection reset by peer",
                )
            return _PullResult(0, stdout="Digest: sha256:abc\nStatus: Downloaded")

        meta = harness._docker_pull_with_retry(
            "ghcr.io/zaproxy/zaproxy:2.16.1@sha256:deadbeef",
            attempts=4,
            base_delay_seconds=0.01,
            sleeper=sleeps.append,
            runner=_runner,
        )
        self.assertTrue(meta["ok"])
        self.assertEqual(meta["attempts"], 3)
        self.assertEqual(calls["n"], 3)
        self.assertEqual(len(sleeps), 2)

    def test_docker_pull_fail_closed_on_non_transient(self):
        harness = self._load_harness()

        class _PullResult:
            returncode = 1
            stderr = "Error response from daemon: manifest unknown"
            stdout = ""

        meta = harness._docker_pull_with_retry(
            "ghcr.io/zaproxy/zaproxy:2.16.1@sha256:deadbeef",
            attempts=4,
            base_delay_seconds=0.01,
            sleeper=lambda _d: None,
            runner=lambda *a, **k: _PullResult(),
        )
        self.assertFalse(meta["ok"])
        self.assertEqual(meta["attempts"], 1)
        self.assertFalse(meta["transient"])


if __name__ == "__main__":
    unittest.main()
