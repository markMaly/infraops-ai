"""V2.38 F10 Infrastructure Command Center UI contracts."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = (
    (ROOT / "ui" / "src" / "app" / "App.tsx").read_text(encoding="utf-8")
    + "\n"
    + (ROOT / "ui" / "src" / "styles.css").read_text(encoding="utf-8")
    + "\n"
    + (ROOT / "ui" / "console.html").read_text(encoding="utf-8")
)
MODULES_JS = (
    (ROOT / "ui" / "modules" / "infrastructure-map.js").read_text(encoding="utf-8")
    + "\n"
    + (ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8")
)


class CommandCenterV238Tests(unittest.TestCase):
    def test_command_center_sections_present(self):
        # UX-FIX-01: primary PIC nav + secondary under Viac (PIC_MORE_LINKS).
        for label in ("Domov", "Opravy", "Infra", "JARVIS", "Viac"):
            self.assertIn(label, MODULES_JS)
            self.assertIn(label, UI)
        for label in (
            "Topológia",
            "Automatic Recovery",
            "Monitoring",
            "Smart Home",
            "Network",
            "Deployment",
            "Settings",
            "PIC_MORE_LINKS",
            "pic-shell",
        ):
            self.assertIn(label, MODULES_JS)
        # Static contract aliases retained for palette / legacy strings.
        for label in ("Overview", "Incidents", "AI Assistant", "Infrastructure"):
            self.assertTrue(label in MODULES_JS or label in UI, label)

    def test_global_search_palette_mode_stop_themes(self):
        self.assertIn("command-palette", UI)
        self.assertIn("global-search", UI)
        self.assertIn("Emergency Stop", UI)
        self.assertIn("emergency_stop", UI)
        for mode in (
            "local_first",
            "local_only",
            "cloud_first",
            "cloud_only",
            "hybrid",
            "offline",
        ):
            self.assertIn(mode, UI)
        for theme in ("system", "light", "dark", "oled"):
            self.assertIn(theme, UI)

    def test_mobile_first_nav_and_loading_error_helpers(self):
        self.assertTrue("MOBILE_NAV" in UI or "bottom-nav" in UI)
        self.assertIn("bottom-nav", UI)
        self.assertIn("skeletonBlock", MODULES_JS)
        self.assertIn("errorState", MODULES_JS)
        self.assertIn("emptyState", MODULES_JS)
        self.assertTrue("@media(max-width:430px)" in UI or "@media (max-width: 430px)" in UI)

    def test_discovery_fleet_labels_in_device_catalog(self):
        for name in (
            "Docker",
            "Loki",
            "Philips Hue",
            "Nanoleaf",
            "Netatmo",
            "Tapo",
            "Nuki",
            "Samsung TV",
            "Plex",
            "HDHomeRun",
        ):
            self.assertIn(name, MODULES_JS)

    def test_no_todo_markers(self):
        self.assertIsNone(re.search(r"\bTODO\b|\bFIXME\b", MODULES_JS))

    def test_command_center_pages_are_strict_safe_declarations(self):
        # ui/index.html enables 'use strict'; undeclared assignments empty #navigation.
        for name in (
            "topologyCommandPage",
            "monitoringCommandPage",
            "smarthomeCommandPage",
            "networkCommandPage",
            "jarvisControlPage",
            "deploymentPage",
        ):
            self.assertIn(f"async function {name}", MODULES_JS)
            self.assertNotIn(f"{name}=async function {name}", MODULES_JS)

    def test_overview_locked_pic_homepage_consumes_brief_apis(self):
        # Operator-locked PIC homepage — JI + UX-19 brief APIs stay distinct (no invented overnight wins).
        for needle in (
            "pic-home",
            "Personal Intelligence Center",
            "JARVIS Intelligence",
            "Denný briefing",
            "/homepage-incident-brief",
            "/daily-briefing",
            "/unified-infrastructure-context",
            "/capacity-predictions",
            "/hybrid-ai",
            "Infrastructure health",
            "Capacity forecasts",
            "JI /daily-briefing",
            "UX-19 /homepage-incident-brief",
            "counts_trusted",
            "nuly ≠ healthy all-clear",
        ):
            self.assertIn(needle, MODULES_JS)

    def test_guided_integration_wizard_and_incident_explanations(self):
        self.assertIn("Guided integration setup", MODULES_JS)
        self.assertIn("connectionStatusLabel", MODULES_JS)
        self.assertIn("explainIncidentClaims", MODULES_JS)
        self.assertIn("Why JARVIS decided this", MODULES_JS)
        self.assertIn("Test connection", MODULES_JS)


if __name__ == "__main__":
    unittest.main()
