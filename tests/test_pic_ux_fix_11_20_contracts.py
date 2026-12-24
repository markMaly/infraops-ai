"""UX-FIX-11…20 / debt tip 760f431 — PIC shell contracts without closing RC-05."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
UI = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
MODULES = (ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8")
CSS = (ROOT / "ui" / "modules" / "ux-overhaul.css").read_text(encoding="utf-8")


class PicUxFix1120ContractTests(unittest.TestCase):
    def test_fr011_hero_lede_and_infra_health_hooks(self):
        self.assertIn("heroLede", UI)
        self.assertIn("infraHealth", UI)
        self.assertIn("heroLede", MODULES)

    def test_no_html_injection_sinks_in_built_ui(self):
        for banned in (".innerHTML", "insertAdjacentHTML", "eval(", "document.write("):
            self.assertNotIn(banned, UI)

    def test_desktop_and_ipad_layout_hooks(self):
        for needle in ("pic-layout", "pic-col-main", "pic-col-rail", "pic-col-detail", "pic-priority-"):
            self.assertIn(needle, MODULES)
        self.assertIn("min-width:1200px", CSS)
        self.assertIn("min-width:768px", CSS)
        self.assertIn("safe-area-inset-bottom", CSS)

    def test_i18n_dictionary_extension(self):
        self.assertIn("extendPicI18n", MODULES)
        self.assertIn("overviewLede", MODULES)
        self.assertIn("askPlaceholder", MODULES)

    def test_profile_never_hardcodes_operator_name(self):
        self.assertIn("greetingName()", MODULES)
        self.assertNotRegex(MODULES, r"greetingName\([^)]*['\"]JZ['\"]")
        self.assertIn("prefs.workspace", MODULES)
        self.assertIn("prefs.favorites", MODULES)

    def test_provenance_behind_tech_details(self):
        self.assertIn("techProvenance", MODULES)
        self.assertIn("pic-tech-details", MODULES)


class PicPrimaryNavApiSmokeTests(unittest.TestCase):
    """FIX-19: primary surfaces consume real mock APIs (not screenshot-only)."""

    @classmethod
    def setUpClass(cls):
        import sys

        sys.path.insert(0, str(ROOT / "scripts"))
        from ui_mock_server import start_mock_server

        cls.server, cls.base = start_mock_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path: str):
        # Mock sensitive reads fail closed without a session cookie or Bearer.
        req = Request(self.base + path, headers={"Cookie": "jarvis_session=mock-admin"})
        with urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode())

    def test_primary_nav_backing_apis(self):
        # Domov
        brief = self._get("/homepage-incident-brief")
        self.assertIn("banner", brief)
        daily = self._get("/daily-briefing")
        self.assertTrue(daily.get("ok", True) or "answer" in daily or "headline_sk" in daily)
        ctx = self._get("/unified-infrastructure-context")
        self.assertIn("sites", ctx)
        # Infra
        topo = self._get("/topology")
        self.assertIn("nodes", topo)
        # Opravy
        center = self._get("/incident-center")
        self.assertIn("summary", center)
        # JARVIS / hybrid
        hybrid = self._get("/hybrid-ai")
        self.assertTrue(isinstance(hybrid, dict))
        health = self._get("/health")
        self.assertEqual(health.get("status"), "ok")


if __name__ == "__main__":
    unittest.main()
