"""SEC-10/11/12 + SEC-16 F-03 hardening contracts (secret-free assertions)."""
from __future__ import annotations

import json
import pathlib
import re
import unittest

from scripts import sec_1012_contracts as contracts

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Sec1012ContractTests(unittest.TestCase):
    def test_contracts_pass_on_tip(self):
        result = contracts.review()
        self.assertEqual(
            result["status"],
            "PASS",
            msg=result.get("findings"),
        )
        if (ROOT / "ui" / "package.json").is_file() or (ROOT / "package.json").is_file():
            self.assertEqual(result["npm_audit"], "pass")
        else:
            self.assertEqual(result["npm_audit"], "not_applicable_no_package_json")

    def test_dockerfile_non_root_and_loopback_default(self):
        text = (ROOT / "staging" / "Dockerfile.agent").read_text(encoding="utf-8")
        self.assertIn("USER 10001:10001", text)
        self.assertIn("INFRAOPS_STAGING_BIND=127.0.0.1", text)
        self.assertNotIn("INFRAOPS_STAGING_BIND=0.0.0.0", text)

    def test_entrypoint_defaults_loopback(self):
        agent = (ROOT / "staging" / "agent_entrypoint.py").read_text(encoding="utf-8")
        recovery = (ROOT / "staging" / "recovery_target.py").read_text(encoding="utf-8")
        self.assertIn('os.environ.get("INFRAOPS_STAGING_BIND", "127.0.0.1")', agent)
        self.assertIn('os.environ.get("INFRAOPS_RECOVERY_TARGET_BIND", "127.0.0.1")', recovery)
        self.assertNotIn('os.environ.get("INFRAOPS_STAGING_BIND", "0.0.0.0")', agent)
        self.assertNotIn('os.environ.get("INFRAOPS_RECOVERY_TARGET_BIND", "0.0.0.0")', recovery)

    def test_compose_isolates_recovery_and_hardens(self):
        text = (ROOT / "staging" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("cap_drop:", text)
        self.assertIn("no-new-privileges", text)
        self.assertIn('user: "10001:10001"', text)
        self.assertIsNone(re.search(r"(?i)(/var)?/run/docker\.sock|docker\.sock:", text))
        self.assertNotRegex(text, r"(?m)^\s*privileged:\s*true\b")
        recovery = contracts._service_block(text, "recovery-target")
        self.assertIsNone(re.search(r"(?m)^\s*ports:\s*$", recovery))
        agent = contracts._service_block(text, "agent")
        self.assertIn("127.0.0.1:8090:8090", agent)
        # AUD-01: nginx entrypoint chown fails under cap_drop ALL; stay non-root.
        app_target = contracts._service_block(text, "app-target")
        self.assertIn('user: "101:101"', app_target)
        self.assertIn('entrypoint: ["nginx", "-g", "daemon off;"]', app_target)
        self.assertIn("NET_BIND_SERVICE", app_target)
        self.assertIn("uid=101,gid=101", app_target)

    def test_security_workflow_wires_scanners(self):
        text = (ROOT / ".github" / "workflows" / "m610-security.yml").read_text(encoding="utf-8")
        for needle in (
            "gitleaks",
            "semgrep",
            "trivy",
            "trivy-production-image",
            "aud_r2_02_production_image_scan.py",
            "aud-r2-02-production-image-sbom.json",
            "zap",
            "pip-audit",
            "cyclonedx",
            "sec_1012_contracts",
        ):
            self.assertIn(needle, text.lower())
        # AUD-R2-01: public /health ZAP and authenticated DAST stay separate jobs.
        self.assertIn("zap-isolated-rc:", text)
        self.assertIn("zap-baseline.py -t http://zap-agent:8090/health", text)
        self.assertIn("zap-authenticated-dast:", text)
        self.assertIn("scripts/zap_authenticated_dast.py", text)
        # SHA-pinned actions
        self.assertRegex(text, r"actions/checkout@[0-9a-f]{40}")
        self.assertRegex(text, r"gitleaks/gitleaks-action@[0-9a-f]{40}")
        self.assertRegex(text, r"aquasecurity/trivy-action@[0-9a-f]{40}")
        # AUD-R2-06 / AUD-R3-06 digest / version / integrity pins
        self.assertIn("requirements-audit-tools.lock.txt", text)
        self.assertIn("requirements-build-tools.lock.txt", text)
        self.assertIn("install_trivy_pinned.py", text)
        self.assertIn("version: v0.77.0", text)
        self.assertIn("semgrep/semgrep:1.110.0@sha256:", text)
        self.assertIn("zaproxy/zaproxy:2.17.1@sha256:", text)
        self.assertNotRegex(text, r"zaproxy/zaproxy:(stable|weekly|latest)\b")
        self.assertNotRegex(text, r"aquasecurity/trivy/.*/contrib/install\.sh")
        # AUD-R2-02 must not collide with SEC-12 requirements SBOM path.
        self.assertIn("docs/aud-r2-02-production-image-sbom.json", text)
        # Library gate must use --flag=value so "false" is not a second image target.
        prod = text.split("trivy-production-image:", 1)[1]
        self.assertIn("--ignore-unfixed=false", prod)
        self.assertNotIn("--ignore-unfixed false", prod)

    def test_aud_r2_02_image_sbom_artifacts_exist(self):
        sbom = ROOT / "docs" / "aud-r2-02-production-image-sbom.json"
        digest = ROOT / "docs" / "aud-r2-02-production-image-digest.json"
        self.assertTrue(sbom.is_file(), "missing image CycloneDX SBOM")
        self.assertTrue(digest.is_file(), "missing image digest bind")
        payload = json.loads(digest.read_text(encoding="utf-8"))
        # AUD-R3-04 supersedes baseline source/app.py scan; keep path coordination.
        self.assertEqual(payload.get("audit"), "AUD-R3-04")
        self.assertEqual(
            payload.get("build_inputs", {}).get("app_py"),
            "generated_upgrade_chain_v238",
        )
        self.assertTrue(str(payload.get("image", {}).get("id", "")).startswith("sha256:"))
        self.assertEqual(
            payload.get("path_coordination", {}).get("do_not_overwrite"),
            "docs/sec-12-cyclonedx-sbom.json",
        )

    def test_continuous_security_scan_scheduled(self):
        path = ROOT / ".github" / "workflows" / "continuous-security-scan.yml"
        self.assertTrue(path.is_file())
        text = path.read_text(encoding="utf-8")
        self.assertIn("schedule:", text)
        self.assertIn("cron:", text)
        self.assertIn("pip-audit", text.lower())
        self.assertIn("scan-type: image", text)
        self.assertIn('"auto_merge": False', text)
        self.assertIn("Never auto-merge", text)
        self.assertNotRegex(text, r"(?i)automerge:\s*true")
        # AUD-R3-08: production digest lane + aggregate + briefing feed + independence.
        self.assertIn("production-digest-scan:", text)
        self.assertIn("aggregate-security-findings:", text)
        self.assertIn("continuous_security_aggregate.py", text)
        self.assertIn("jarvis-daily-briefing-security.json", text)
        self.assertIn("install_trivy_pinned.py", text)
        self.assertIn("continue-on-error: true", text)
        self.assertIn("production-deployed-digest.json", text)
        self.assertNotRegex(text, r"aquasecurity/trivy/.*/contrib/install\.sh")

    def test_scanner_pins_manifest(self):
        pins = (ROOT / "deploy" / "security-scanner-pins.json").read_text(encoding="utf-8")
        self.assertIn('"auto_merge_dependency_updates": false', pins)
        self.assertIn('"auto_deploy_on_scan": false', pins)
        self.assertIn('"mutable_remote_install_scripts_forbidden": true', pins)
        self.assertIn("sha256:", pins)
        self.assertIn("linux_amd64_tar", pins)
        self.assertIn("update_procedure", pins)
        self.assertIn("build_tools", pins)
        dockerfile = (ROOT / "staging" / "Dockerfile.agent").read_text(encoding="utf-8")
        # P2-H multi-stage: each FROM must be digest-pinned; optional AS <stage>.
        self.assertRegex(
            dockerfile,
            r"(?m)^FROM\s+\S+@sha256:[0-9a-f]{64}(?:\s+AS\s+[A-Za-z0-9_-]+)?\s*$",
        )
        from_lines = [
            line for line in dockerfile.splitlines() if line.startswith("FROM ")
        ]
        self.assertGreaterEqual(len(from_lines), 2, msg="multi-stage Dockerfile expected")
        for line in from_lines:
            self.assertRegex(
                line,
                r"^FROM\s+\S+@sha256:[0-9a-f]{64}(?:\s+AS\s+[A-Za-z0-9_-]+)?\s*$",
            )
        runtime = (ROOT / "scripts" / "runtime_dependencies.py").read_text(encoding="utf-8")
        self.assertIn("PYTHON_SLIM_DIGEST", runtime)
        self.assertIn("pip==26.2.0", runtime)
        self.assertTrue((ROOT / "requirements-build-tools.lock.txt").is_file())
        self.assertTrue((ROOT / "requirements-audit-tools.lock.txt").is_file())
        self.assertIn("--hash=sha256:", (ROOT / "requirements-build-tools.lock.txt").read_text())

    def test_f03_jarvis_http_bind_defaults_loopback(self):
        agent_env = (ROOT / "deploy" / "agent.env.example").read_text(encoding="utf-8")
        self.assertRegex(agent_env, r"(?m)^JARVIS_HTTP_BIND=127\.0\.0\.1\s*$")
        v237 = (ROOT / "upgrades" / "upgrade-infraops-v237.py").read_text(encoding="utf-8")
        self.assertIn("or '127.0.0.1'", v237)
        self.assertNotIn("get('JARVIS_HTTP_BIND') or '0.0.0.0'", v237)
        runtime = (ROOT / "scripts" / "runtime_dependencies.py").read_text(encoding="utf-8")
        self.assertIn('"JARVIS_HTTP_BIND": "127.0.0.1"', runtime)


class Phase39DockerfileLockRegression(unittest.TestCase):
    def test_staging_dockerfile_still_pins_lockfile(self):
        dockerfile = (ROOT / "staging" / "Dockerfile.agent").read_text(encoding="utf-8")
        self.assertIn("requirements-integrations.lock.txt", dockerfile)
        self.assertIn("pip install --no-cache-dir -r /app/requirements-integrations.lock.txt", dockerfile)


if __name__ == "__main__":
    unittest.main()
