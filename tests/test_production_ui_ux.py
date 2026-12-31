"""Hermetic + interaction-oriented acceptance for production UI/UX overhaul."""
from __future__ import annotations

import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
SW = (ROOT / "ui" / "sw.js").read_text(encoding="utf-8")
MODULES_JS = (ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8")
MODULES_CSS = (ROOT / "ui" / "modules" / "ux-overhaul.css").read_text(encoding="utf-8")


class ProductionUiUxTests(unittest.TestCase):
    def test_primary_workspaces_present(self):
        for label in ("Domov", "Infra", "Opravy", "JARVIS", "Viac"):
            self.assertIn(label, UI)
        for label in ("Automatic Recovery", "Integrations", "Deployment", "Settings"):
            self.assertIn(label, UI)
        # Legacy contract strings still embedded for palette / aliases.
        for label in ("Overview", "Incidents", "JARVIS AI", "Automations", "Infrastructure"):
            self.assertIn(label, UI)

    def test_mobile_and_desktop_nav_contracts(self):
        self.assertIn("SIDEBAR_NAV", UI)
        self.assertIn("MOBILE_NAV", UI)
        self.assertIn("bottom-nav", UI)
        self.assertIn("@media(max-width:430px)", UI)
        self.assertIn("@media(max-width:900px)", UI)
        self.assertIn("viewport-fit=cover", UI)

    def test_command_palette_and_search(self):
        self.assertIn("command-palette", UI)
        self.assertIn("global-search", UI)
        self.assertIn("fuzzyIncludes", UI)
        self.assertIn("searchCatalog", UI)
        self.assertIn("DEVICE_CATALOG", UI)

    def test_device_inventory_covers_required_fleet(self):
        for name in (
            "MikroTik CCR2004",
            "MikroTik CRS310",
            "MikroTik CRS328",
            "Starlink",
            "Teltonika 5G",
            "Technitium DNS",
            "Zyxel access points",
            "QNAP",
            "Ubuntu NUC",
            "Raspberry Pi",
            "Fibaro HC3",
            "Cloudflare",
            "Grafana",
            "Prometheus",
        ):
            self.assertIn(name, UI)

    def test_incident_phases_and_deployment_center(self):
        for phase in (
            "detected",
            "diagnosing",
            "planning",
            "resolving",
            "verifying",
            "rolling_back",
            "resolved",
            "requires_attention",
        ):
            self.assertIn(phase, UI)
        self.assertIn("Deployment Center", UI)
        self.assertIn("deploy/install.sh", UI)
        self.assertIn("signed release authorization", UI.lower())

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
        self.assertIn("emergency_stop", UI)

    def test_themes_and_preferences_persist_key(self):
        self.assertIn("infraops.workspace.v1", UI)
        for theme in ("system", "light", "dark", "oled"):
            self.assertIn(theme, UI)

    def test_service_worker_does_not_cache_secrets_or_api(self):
        self.assertIn("jarvis-shell-", SW)
        self.assertNotIn("cache.put('/'", SW.replace(" ", ""))
        self.assertIn("offline.html", SW)
        # Authenticated APIs must remain network-only.
        self.assertNotRegex(SW, r"cache\.put\([^\)]*/(resolver|integrations|budget)")

    def test_transport_contract_still_embedded(self):
        self.assertIn("url.origin!==location.origin", UI)
        self.assertIn("redirect:'error'", UI)
        self.assertIn("credentials:'same-origin'", UI)
        self.assertIn("X-Jarvis-CSRF", UI)
        self.assertIn("/auth/session", UI)
        self.assertNotIn("if(publicPath)token=''", UI)

    def test_adaptive_model_admin_controls_use_authenticated_registry_contract(self):
        for marker in (
            "adaptiveModelRegistrySettings",
            "Reload registry evidence",
            "Check eligible model",
            "This check does not change the active selection",
            "action:'lifecycle'",
            "operator_enabled",
            "operator_disabled",
            "operator_retired",
            "Retired models cannot be reactivated",
            "Current active/validated models",
            "Promotion and rollback are available in the existing model registry controls",
            "request('/model-registry'",
        ):
            self.assertIn(marker, MODULES_JS)
        self.assertIn("X-Jarvis-CSRF", UI)

    def test_adaptive_panel_does_not_shadow_legacy_registry_controls(self):
        self.assertIn("function modelRegistrySettings(root)", UI)
        self.assertIn("async function adaptiveModelRegistrySettings(parent)", MODULES_JS)
        self.assertIn("adaptiveModelRegistrySettings(controlPane)", MODULES_JS)
        self.assertNotIn("function modelRegistrySettings(", MODULES_JS)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for JavaScript interaction tests")
    def test_adaptive_registry_eligibility_interaction(self):
        subprocess.run(
            [shutil.which("node"), str(ROOT / "tests" / "adaptive_model_registry_ui_test.cjs")],
            check=True, timeout=30, cwd=ROOT,
        )

    def test_modules_are_source_of_overhaul(self):
        self.assertIn("SIDEBAR_NAV", MODULES_JS)
        self.assertIn("device-card", MODULES_CSS)
        self.assertIn("/* __UX_OVERHAUL_JS__ */", UI)
        self.assertIn("/* __UX_OVERHAUL_CSS__ */", UI)
        self.assertIn("/* __UX_OVERHAUL_JS_END__ */", UI)
        self.assertIn("/* __UX_OVERHAUL_CSS_END__ */", UI)

    def test_build_ui_markers_embed_module_bodies(self):
        """R2: index.html overhaul block must match modules; build_ui is sole sync path."""
        def _between(text: str, start: str, end: str) -> str:
            _, rest = text.split(start, 1)
            body, _ = rest.split(end, 1)
            return body

        # Re-read after possible prior build_ui mutations in this process.
        ui = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        modules_js = (
            (ROOT / "ui" / "modules" / "infrastructure-map.js").read_text(encoding="utf-8").strip()
            + "\n"
            + (ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8")
            + "\n"
            + (ROOT / "ui" / "modules" / "operations-workspace.js").read_text(encoding="utf-8").strip("\n")
            + "\n"
            + (ROOT / "ui" / "modules" / "integration-management.js").read_text(encoding="utf-8").strip("\n")
        )
        modules_css = (
            (ROOT / "ui" / "modules" / "ux-overhaul.css").read_text(encoding="utf-8").strip()
            + "\n"
            + (ROOT / "ui" / "modules" / "operations-workspace.css").read_text(encoding="utf-8").strip("\n")
            + "\n"
            + (ROOT / "ui" / "modules" / "integration-management.css").read_text(encoding="utf-8").strip("\n")
        )
        embedded_js = _between(ui, "/* __UX_OVERHAUL_JS__ */", "/* __UX_OVERHAUL_JS_END__ */")
        embedded_css = _between(ui, "/* __UX_OVERHAUL_CSS__ */", "/* __UX_OVERHAUL_CSS_END__ */")
        self.assertEqual(embedded_js.strip(), modules_js.strip())
        self.assertEqual(embedded_css.strip(), modules_css.strip())
        self.assertIn("/* __UX_SEARCH_REBIND__ */", ui)
        self.assertIn("/* __UX_SEARCH_REBIND_END__ */", ui)
        self.assertIn("dataset.bound='1'", embedded_js)
        self.assertIn("const PRIMARY_NAV=SIDEBAR_NAV;", ui)
        # R8: legacy boot must not stack page-only search on overhaul enhanceSearch.
        self.assertIn("if(!window.__jarvisChromeEnhanced)", ui)

    def test_build_ui_roundtrip_is_idempotent(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "build_ui", ROOT / "scripts" / "build_ui.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        # Stabilize once, then assert a second rebuild is byte-identical (R2).
        mod.build()
        once = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        mod.build()
        twice = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertEqual(once, twice)
        self.assertEqual(once.count("/* __UX_OVERHAUL_JS__ */"), 1)
        self.assertEqual(once.count("/* __UX_OVERHAUL_CSS__ */"), 1)

    def test_settings_categories(self):
        for section in (
            "General",
            "Notifications",
            "Network and devices",
            "AI providers",
            "AI budgets",
            "Jira",
            "Automatic resolving",
            "Safety",
            "Deployment",
            "Security",
            "Appearance",
        ):
            self.assertIn(section, UI)

    def test_no_placeholder_todo_markers_in_overhaul(self):
        self.assertIsNone(re.search(r"\bTODO\b|\bFIXME\b|lorem ipsum", MODULES_JS, flags=re.I))


if __name__ == "__main__":
    unittest.main()
