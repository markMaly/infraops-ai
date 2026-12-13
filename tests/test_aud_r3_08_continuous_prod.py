"""AUD-R3-08 continuous production security — unit contracts (no Crit/High waive)."""
from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from resolver.application.use_cases.daily_briefing import homepage_daily_brief
from scripts import continuous_security_aggregate as agg
from scripts import sec_1012_contracts as contracts

ROOT = pathlib.Path(__file__).resolve().parents[1]


class AudR308ContractTests(unittest.TestCase):
    def test_continuous_workflow_has_r3_08_legs(self):
        text = (ROOT / ".github/workflows/continuous-security-scan.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("production-digest-scan:", text)
        self.assertIn("container-vuln-scan:", text)
        self.assertIn("aggregate-security-findings:", text)
        self.assertIn("continuous_security_aggregate.py", text)
        self.assertIn("jarvis-daily-briefing-security.json", text)
        self.assertIn("continue-on-error: true", text)
        self.assertIn("production-deployed-digest.json", text)
        self.assertIn("Never auto-merge", text)
        self.assertIn("install_trivy_pinned.py", text)
        self.assertNotRegex(text, r"(?i)automerge:\s*true")
        self.assertNotRegex(text, r"aquasecurity/trivy/.*/contrib/install\.sh")

    def test_sec_1012_contracts_include_r3_08(self):
        errors = contracts.check_continuous_scan_workflow()
        self.assertEqual(errors, [], msg=errors)

    def test_aggregate_emits_notifications_and_no_automerge(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "dependency-findings-summary.json").write_text(
                json.dumps(
                    {
                        "finding_count": 1,
                        "findings": [{"package": "demo", "id": "CVE-DEMO"}],
                        "auto_merge": False,
                    }
                ),
                encoding="utf-8",
            )
            (root / "container-findings-summary.json").write_text(
                json.dumps(
                    {
                        "auto_merge": False,
                        "lane": "staging_container_scan",
                        "finding_count": 0,
                    }
                ),
                encoding="utf-8",
            )
            (root / "production-digest-findings-summary.json").write_text(
                json.dumps(
                    {
                        "lane": "production_digest_scan",
                        "bound_image_id": "sha256:" + ("a" * 64),
                        "scanned_image_id": "sha256:" + ("a" * 64),
                        "matches_committed_bind": True,
                        "severity_counts": {"CRITICAL": 1, "HIGH": 2},
                        "finding_count": 3,
                        "auto_merge": False,
                        "auto_deploy": False,
                        "waived_critical_high": False,
                    }
                ),
                encoding="utf-8",
            )
            (root / "trivy-production-image-vuln.json").write_text(
                json.dumps(
                    {
                        "Results": [
                            {
                                "Type": "debian",
                                "Vulnerabilities": [
                                    {"Severity": "CRITICAL", "VulnerabilityID": "CVE-OS"},
                                    {"Severity": "HIGH", "VulnerabilityID": "CVE-OS-2"},
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            payload = agg.aggregate(root)
            self.assertFalse(payload["auto_merge"])
            self.assertFalse(payload["auto_deploy"])
            self.assertFalse(payload["waived_critical_high"])
            self.assertTrue(payload["failed_lane_does_not_block_siblings"])
            briefing = agg.briefing_panel(payload)
            self.assertEqual(briefing["feature"], "AUD-R3-08")
            self.assertFalse(briefing["auto_merge"])
            self.assertFalse(briefing["waived_critical_high"])
            self.assertGreaterEqual(briefing["actionable_count"], 1)

    def test_daily_briefing_security_posture_integration(self):
        posture = {
            "headline": "Security scans need review",
            "actionable_count": 1,
            "actionable": [{"lane": "production_digest_scan", "critical_high": 1}],
            "production_image_id": "sha256:" + ("b" * 64),
            "auto_merge": False,
            "auto_deploy": False,
        }
        brief = homepage_daily_brief(security_posture=posture)
        self.assertTrue(brief["ok"])
        security = brief["structured"]["security_posture"]
        self.assertEqual(security["status"], "present")
        self.assertEqual(security["actionable_count"], 1)
        self.assertFalse(security["auto_merge"])
        self.assertFalse(security["waived_critical_high"])
        self.assertIn("AUD-R3-08", brief["features_extended"])

    def test_daily_briefing_security_unavailable_is_honest(self):
        brief = homepage_daily_brief(
            security_posture_path="/nonexistent/aud-r3-08-feed.json"
        )
        security = brief["structured"]["security_posture"]
        self.assertEqual(security["status"], "unavailable")
        self.assertFalse(security["invented_data"])
        self.assertFalse(security["auto_merge"])

    def test_deployed_digest_example_schema(self):
        path = ROOT / "deploy" / "production-deployed-digest.example.json"
        self.assertTrue(path.is_file())
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertFalse(data.get("auto_merge"))
        self.assertFalse(data.get("auto_deploy"))
        self.assertIn("image", data)


if __name__ == "__main__":
    unittest.main()
