"""Unit tests for AUD-R2-02 scan helpers (no Docker/Trivy required)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


class AudR202SummarizeVulnsTests(unittest.TestCase):
    def test_summarize_splits_os_and_library_critical_high(self):
        from scripts.aud_r2_02_production_image_scan import summarize_vulns

        payload = {
            "Results": [
                {
                    "Target": "debian",
                    "Type": "debian",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-60002",
                            "PkgName": "openssh-client",
                            "InstalledVersion": "1:10.0p1-7+deb13u4",
                            "Severity": "CRITICAL",
                            "Title": "openssh",
                            "Status": "affected",
                        },
                        {
                            "VulnerabilityID": "CVE-OS-HIGH",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.0.0",
                            "FixedVersion": "3.0.1",
                            "Severity": "HIGH",
                            "Title": "openssl",
                        },
                    ],
                },
                {
                    "Target": "Python",
                    "Type": "python-pkg",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-LIB-MED",
                            "PkgName": "pip",
                            "InstalledVersion": "24.0",
                            "Severity": "MEDIUM",
                            "Title": "pip",
                        },
                        {
                            "VulnerabilityID": "CVE-LIB-HIGH",
                            "PkgName": "setuptools",
                            "InstalledVersion": "70.3.0",
                            "Severity": "HIGH",
                            "Title": "setuptools",
                        },
                    ],
                },
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vuln.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            summary = summarize_vulns(path)
        self.assertEqual(summary["severity_counts"]["CRITICAL"], 1)
        self.assertEqual(summary["severity_counts"]["HIGH"], 2)
        self.assertEqual(summary["severity_counts"]["MEDIUM"], 1)
        self.assertEqual(summary["critical_high_os_count"], 2)
        self.assertEqual(summary["critical_high_library_count"], 1)
        self.assertEqual(summary["critical_high"][0]["id"], "CVE-2026-60002")

    def test_summarize_empty_results(self):
        from scripts.aud_r2_02_production_image_scan import summarize_vulns

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vuln.json"
            path.write_text(json.dumps({"Results": []}), encoding="utf-8")
            summary = summarize_vulns(path)
        self.assertEqual(summary["critical_high_count"], 0)
        self.assertEqual(summary["critical_high_os_count"], 0)
        self.assertEqual(summary["critical_high_library_count"], 0)


class AudR202BinAllowlistTests(unittest.TestCase):
    def test_docker_bin_rejects_non_allowlisted_override(self):
        from scripts import aud_r2_02_production_image_scan as scan

        with mock.patch.dict(os.environ, {"DOCKER": "/tmp/evil-docker"}, clear=False):
            with self.assertRaises(SystemExit) as ctx:
                scan._docker_bin()
        self.assertIn("docker_bin_not_allowlisted", str(ctx.exception))

    def test_docker_bin_returns_constant(self):
        from scripts import aud_r2_02_production_image_scan as scan

        with mock.patch.dict(os.environ, {"DOCKER": "/usr/bin/docker"}, clear=False):
            self.assertEqual(scan._docker_bin(), "/usr/bin/docker")

    def test_trivy_bin_rejects_non_allowlisted_override(self):
        from scripts import aud_r2_02_production_image_scan as scan

        with mock.patch.dict(os.environ, {"TRIVY": "/tmp/evil-trivy"}, clear=False):
            with self.assertRaises(SystemExit) as ctx:
                scan._trivy_bin()
        self.assertIn("trivy_bin_not_allowlisted", str(ctx.exception))


class AudR202WorkflowLibraryGateTests(unittest.TestCase):
    def test_workflow_uses_equals_form_for_ignore_unfixed(self):
        text = (ROOT / ".github" / "workflows" / "m610-security.yml").read_text(
            encoding="utf-8"
        )
        job = text.split("trivy-production-image:", 1)[1].split("\n  sec15-", 1)[0]
        self.assertIn("--ignore-unfixed=false", job)
        self.assertNotIn("--ignore-unfixed false", job)
        self.assertIn("--pkg-types library", job)


if __name__ == "__main__":
    unittest.main()
