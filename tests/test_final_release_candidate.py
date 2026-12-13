"""Hermetic final release candidate regression (no browser runtime required)."""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
OVERHAUL = (ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8")
MOCK = (ROOT / "scripts" / "ui_mock_server.py").read_text(encoding="utf-8")
PW = (ROOT / "tests" / "test_final_release_candidate_playwright.py").read_text(encoding="utf-8")


class FinalReleaseCandidateRegressionTests(unittest.TestCase):
    def test_workspaces_and_deploy_center_present(self):
        for label in (
            "Domov",
            "Infra",
            "Opravy",
            "JARVIS",
            "Overview",
            "Infrastructure",
            "Incidents",
            "JARVIS AI",
            "Automations",
            "Integrations",
            "Deployment",
            "Settings",
            "Deployment Center",
        ):
            self.assertIn(label, UI)

    def test_six_ai_modes_and_emergency_stop(self):
        for mode in (
            "local_first",
            "local_only",
            "cloud_first",
            "cloud_only",
            "hybrid",
            "offline",
        ):
            self.assertIn(mode, UI)
        self.assertIn("Emergency Stop", UI)

    def test_playwright_suite_and_mock_server_shipped(self):
        self.assertIn("sync_playwright", PW)
        self.assertIn("Deployment Center", PW)
        self.assertIn("start_mock_server", MOCK)
        self.assertIn("SIDEBAR_NAV", OVERHAUL)

    def test_transport_and_sw_contracts_hold(self):
        self.assertIn("url.origin!==location.origin", UI)
        self.assertIn("redirect:'error'", UI)
        sw = (ROOT / "ui" / "sw.js").read_text(encoding="utf-8")
        self.assertIn("offline.html", sw)
        self.assertIn("jarvis-shell-", sw)

    def test_freeze_docs_present(self):
        status = (ROOT / "docs" / "production-readiness" / "FINAL_RELEASE_CANDIDATE_STATUS.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("FINAL_RELEASE_CANDIDATE_READY", status)
        self.assertIn("NO-GO", status)


if __name__ == "__main__":
    unittest.main()
