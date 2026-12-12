"""V2.38 F10 Infrastructure Command Center UI contracts."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
MODULES_JS = (ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8")


class CommandCenterV238Tests(unittest.TestCase):
    def test_command_center_sections_present(self):
        for label in (
            "Overview",
            "Incidents",
            "Infrastructure",
            "Topology",
            "AI Assistant",
            "Automatic Recovery",
            "Monitoring",
            "Smart Home",
            "Network",
            "Deployment",
            "Settings",
        ):
            self.assertIn(label, MODULES_JS)
            self.assertIn(label, UI)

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
        self.assertIn("MOBILE_NAV", UI)
        self.assertIn("bottom-nav", UI)
        self.assertIn("skeletonBlock", MODULES_JS)
        self.assertIn("errorState", MODULES_JS)
        self.assertIn("emptyState", MODULES_JS)
        self.assertIn("@media(max-width:430px)", UI)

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

    def test_overview_answers_five_operational_questions(self):
        for question in (
            "Is my infrastructure healthy?",
            "What is currently broken?",
            "What is JARVIS doing?",
            "What problems are likely to occur?",
            "What requires my attention?",
        ):
            self.assertIn(question, MODULES_JS)
        self.assertIn("ops-briefing", MODULES_JS)
        self.assertIn("Live incident timeline", MODULES_JS)
        self.assertIn("/capacity-predictions", MODULES_JS)
        self.assertIn("/hybrid-ai", MODULES_JS)

    def test_guided_integration_wizard_and_incident_explanations(self):
        self.assertIn("Guided integration setup", MODULES_JS)
        self.assertIn("connectionStatusLabel", MODULES_JS)
        self.assertIn("explainIncidentClaims", MODULES_JS)
        self.assertIn("Why JARVIS decided this", MODULES_JS)
        self.assertIn("Test connection", MODULES_JS)


if __name__ == "__main__":
    unittest.main()
