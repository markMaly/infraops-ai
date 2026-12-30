"""Playwright E2E for final release candidate — usability, deploy center, regression."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

ENABLED = os.environ.get("INFRAOPS_PLAYWRIGHT") == "1"
SHOT_DIR = Path(
    os.environ.get(
        "INFRAOPS_PLAYWRIGHT_SHOTS",
        "/opt/cursor/artifacts/final-rc-playwright",
    )
)

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:  # pragma: no cover - optional until CI job installs
    sync_playwright = None
    expect = None

from ui_mock_server import start_mock_server  # noqa: E402


@unittest.skipUnless(
    ENABLED and sync_playwright is not None,
    "set INFRAOPS_PLAYWRIGHT=1 and install requirements-ui-e2e.txt",
)
class FinalReleaseCandidatePlaywrightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = start_mock_server()
        SHOT_DIR.mkdir(parents=True, exist_ok=True)
        cls._pw = sync_playwright().start()
        cls.browser = cls._pw.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls._pw.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.context = self.browser.new_context(
            viewport={"width": 1280, "height": 900},
            color_scheme="light",
        )
        self.page = self.context.new_page()

    def tearDown(self):
        self.context.close()

    def _goto(self, hash_name: str = "home"):
        self.page.goto(f"{self.base}/#{hash_name}", wait_until="domcontentloaded")
        self.page.wait_for_selector("#main", state="visible", timeout=15000)
        # SPA finishes first navigate + overhaul chrome.
        self.page.wait_for_timeout(600)

    def _shot(self, name: str):
        path = SHOT_DIR / f"{name}.png"
        self.page.screenshot(path=str(path), full_page=False)
        self.assertGreater(path.stat().st_size, 1000)

    def test_01_overview_and_sidebar_workspaces(self):
        self._goto("home")
        # Phase C lock: Domov primary + Domov/Infra/JARVIS/Opravy/Viac (+ desktop secondary).
        # UX-FIX-01: primary PIC nav only (secondary under Viac).
        expect(self.page.locator("#navigation")).to_contain_text("Domov")
        for label in ("Infra", "Opravy", "JARVIS", "Viac"):
            expect(self.page.locator("#navigation")).to_contain_text(label)
        # BUG-FR-006/011: mock fixtures include critical open incidents, so the hero
        # must NOT claim Operational — agent reachability ≠ infrastructure health.
        expect(self.page.locator("#main")).to_contain_text("infrastructure unhealthy")
        expect(self.page.locator("#main")).to_contain_text("Infrastructure health")
        # R4: capacity forecasts surface status/freshness honestly on Overview/PIC home.
        expect(self.page.locator("#main")).to_contain_text("Capacity forecasts")
        expect(self.page.locator("#main")).to_contain_text("QNAP volume growth")
        expect(self.page.locator("#main")).to_contain_text("Personal Intelligence Center")
        self._shot("desktop-overview")

    def test_02_find_device_in_infrastructure(self):
        self._goto("infrastructure")
        # Topology is primary; inventory is the secondary tab for device catalog.
        self.page.get_by_role("button", name="Inventár").click()
        expect(self.page.locator("#main")).to_contain_text("MikroTik CCR2004")
        self.page.locator("#main .filter-bar input[type=search]").fill("Technitium")
        expect(self.page.locator("#main")).to_contain_text("Technitium DNS")
        self.page.locator("#main").get_by_role("button", name="Technitium DNS").first.click()
        expect(self.page.locator("#main")).to_contain_text("Single device workspace")
        self._shot("desktop-infrastructure-device")

    def test_03_find_incident_and_phase_rail(self):
        self._goto("incidents")
        # UX-19 Incident Center (not legacy English phase-rail chrome).
        expect(self.page.locator("#main")).to_contain_text("Incident Center")
        expect(self.page.locator("#main")).to_contain_text("WANLatencyHigh")
        expect(self.page.locator("#main")).to_contain_text("V riešení")
        expect(self.page.locator("#main")).to_contain_text("Remediácia")
        # Alert vs remediation stay separated in copy.
        expect(self.page.locator("#main")).to_contain_text("Grafana")
        self._shot("desktop-incidents")

    def test_04_jarvis_ai_control_modes(self):
        self._goto("jarvis")
        self.page.get_by_role("button", name="AI control").click()
        expect(self.page.locator("#main")).to_contain_text("AI routing mode")
        body = self.page.locator("#main").inner_text().lower()
        for token in ("local first", "local only", "cloud first", "cloud only", "hybrid", "offline"):
            self.assertIn(token, body)
        self._shot("desktop-jarvis-control")

    def test_05_automations_emergency_stop(self):
        self._goto("automations")
        expect(self.page.locator("#main")).to_contain_text("Emergency Stop")
        expect(self.page.locator("#main")).to_contain_text("Automatic resolving")
        self.page.locator("#stop-button").click()
        self.page.wait_for_timeout(500)
        expect(self.page.locator("#main")).to_contain_text("Emergency")
        self._shot("desktop-automations")

    def test_05a_monitoring_capacity_freshness(self):
        self._goto("monitoring")
        expect(self.page.locator("#main")).to_contain_text("Capacity forecasts")
        expect(self.page.locator("#main")).to_contain_text("QNAP volume growth")
        expect(self.page.locator("#main")).to_contain_text("freshness fresh")
        self._shot("desktop-monitoring-capacity")

    def test_05b_infrastructure_topology_tab(self):
        self._goto("infrastructure")
        # Prefer the in-page Topology tab; nav also has a Topology button.
        self.page.locator("#main").get_by_role("button", name="Topology").click()
        self.page.wait_for_timeout(500)
        body = self.page.locator("#main").inner_text().lower()
        self.assertTrue(
            "undiscovered" in body or "topology" in body or "observed" in body,
            body[:400],
        )
        self._shot("desktop-infrastructure-topology")

    def test_05c_auth_login_gate_when_session_denied(self):
        self.context.close()
        self.context = self.browser.new_context(
            viewport={"width": 1280, "height": 900},
            color_scheme="light",
        )
        self.page = self.context.new_page()

        def deny_session(route):
            # Hermetic Access SSO deny (no live CF): matches access_sso_session_payload.
            route.fulfill(
                status=401,
                content_type="application/json",
                body=(
                    '{"authenticated":false,"sso":true,'
                    '"identity_provider":"cloudflare_access",'
                    '"error":"cloudflare_access_required"}'
                ),
            )

        self.page.route("**/auth/session", deny_session)
        self.page.goto(f"{self.base}/#home", wait_until="domcontentloaded")
        self.page.wait_for_selector("#login-gate", state="visible", timeout=15000)
        # PIC defaults to SK; Access SSO copy is language-stable via "Cloudflare Access".
        # Do not assert English password "Sign in" (Prihlásiť sa / SSO supersession).
        gate = self.page.locator("#login-gate")
        expect(gate).to_contain_text("Cloudflare Access")
        expect(self.page.locator("#login-sso-note")).to_be_visible()
        expect(self.page.locator("#login-submit")).to_be_disabled()
        expect(self.page.locator("#login-user")).to_be_disabled()
        expect(self.page.locator("#login-pass")).to_be_disabled()
        self._shot("desktop-login-gate")
        self.page.unroute("**/auth/session")

    def test_06_integrations_wizard(self):
        self._goto("integrations")
        expect(self.page.locator("#main")).to_contain_text("Connection wizard")
        expect(self.page.locator("#main")).to_contain_text("Integrations")
        expect(self.page.locator("#main")).to_contain_text("Test connection")
        expect(self.page.locator("#main")).to_contain_text("Guided integration setup")
        self._shot("desktop-integrations")

    def test_07_deployment_center_authorized_path(self):
        self._goto("deployment")
        expect(self.page.locator("#main")).to_contain_text("Deployment Center")
        expect(self.page.locator("#main")).to_contain_text("Validation")
        expect(self.page.locator("#main")).to_contain_text("signed")
        expect(self.page.locator("#main")).to_contain_text("install.sh")
        self.page.fill('input[placeholder*="release SHA"]', "df11bbaaeef407bd74aadb07c68f49fd725c6898")
        self._shot("desktop-deployment")

    def test_08_settings_categories_and_search(self):
        self._goto("settings")
        expect(self.page.locator("#main")).to_contain_text("Appearance")
        expect(self.page.locator("#main")).to_contain_text("Safety")
        self.page.fill('input[placeholder="Search settings…"]', "budget")
        expect(self.page.locator(".settings-nav button", has_text="AI budgets")).to_be_visible()
        self._shot("desktop-settings")

    def test_09_global_search_and_command_palette(self):
        self._goto("home")
        search = self.page.locator("#global-search")
        search.fill("MikroTik")
        expect(self.page.locator("#search-results")).to_contain_text("MikroTik")
        self.page.keyboard.press("Control+k")
        expect(self.page.locator("#command-palette")).to_be_visible()
        self.page.locator("#command-input").fill("deploy")
        listing = self.page.locator("#command-list").inner_text().lower()
        self.assertIn("deploy", listing)
        self.page.keyboard.press("Escape")
        self._shot("desktop-search-palette")

    def test_10_mobile_viewport_no_horizontal_page_scroll(self):
        self.context.close()
        self.context = self.browser.new_context(
            viewport={"width": 375, "height": 812},
            is_mobile=True,
            has_touch=True,
            color_scheme="light",
        )
        self.page = self.context.new_page()
        self._goto("home")
        expect(self.page.locator("#bottom-nav")).to_be_visible()
        overflow = self.page.evaluate(
            "() => ({doc: document.documentElement.scrollWidth, win: window.innerWidth})"
        )
        self.assertLessEqual(overflow["doc"], overflow["win"] + 2)
        self.page.locator('#bottom-nav [data-page="infrastructure"]').click()
        self.page.wait_for_timeout(500)
        expect(self.page.locator("#main")).to_contain_text("Infrastructure")
        self._shot("mobile-375-infrastructure")
        self.page.locator('#bottom-nav [data-page="more"]').click()
        self.page.wait_for_timeout(500)
        expect(self.page.locator("#main")).to_contain_text("Deployment")
        self._shot("mobile-375-more")
        self.page.goto(f"{self.base}/#premiumuxops", wait_until="domcontentloaded")
        self.page.wait_for_selector("#main", state="visible", timeout=15000)
        self.page.wait_for_timeout(600)
        expect(self.page.locator("#main")).to_contain_text("Premium UX operations")
        overflow = self.page.evaluate(
            "() => ({doc: document.documentElement.scrollWidth, win: window.innerWidth})"
        )
        self.assertLessEqual(overflow["doc"], overflow["win"] + 2)
        self._shot("mobile-375-premiumuxops")

    def test_11_premium_ux_honesty_page(self):
        self._goto("premiumux")
        expect(self.page.locator("#main")).to_contain_text("Premium UX acceptance")
        expect(self.page.locator("#main")).to_contain_text("NO-GO")
        expect(self.page.locator("#main")).to_contain_text("production_go=false")
        expect(self.page.locator("#main")).to_contain_text("final_acceptance=false")
        body = self.page.locator("#main").inner_text()
        self.assertNotIn("Final Acceptance declared", body)
        self._shot("desktop-premiumux")

    def test_12_premium_ux_operations_authorized(self):
        self._goto("premiumuxops")
        expect(self.page.locator("#main")).to_contain_text("Premium UX operations")
        expect(self.page.locator("#main")).to_contain_text("authZ required")
        expect(self.page.locator("#main")).to_contain_text("Digital Twin")
        expect(self.page.locator("#main")).to_contain_text("Network health")
        expect(self.page.locator("#main")).to_contain_text("Backup status")
        self._shot("desktop-premiumuxops")

    def test_13_premium_ux_operations_unauth_lock(self):
        def deny_ops(route):
            route.fulfill(
                status=403,
                content_type="application/json",
                body=(
                    '{"ok":false,"error":"administrator_authorization_required",'
                    '"error_id":"administrator_authorization_required","authority":"none",'
                    '"physical_writes":false,"production_go":false,"final_acceptance":false}'
                ),
            )

        self.page.route("**/api/premium-ux/operations**", deny_ops)
        self.page.route("**/premium-ux/operations**", deny_ops)
        self._goto("premiumuxops")
        expect(self.page.locator("#main")).to_contain_text("administrator_authorization_required")
        expect(self.page.locator("#main")).to_contain_text("No sensitive rows shown")
        body = self.page.locator("#main").inner_text()
        self.assertNotIn("TOPOLOGY-SECRET", body)
        # Fail closed: unauth compose must not hydrate live JI cards.
        self.assertNotIn("3 claim(s)", body)
        self.assertNotIn("Active 1", body)
        self.assertNotIn("1 forecast(s)", body)
        self.assertNotIn("1 WAN probe", body)
        self.assertNotIn("1 recovery check", body)
        self._shot("desktop-premiumuxops-unauth")
        self.page.unroute("**/api/premium-ux/operations**")
        self.page.unroute("**/premium-ux/operations**")

    def test_14_network_wan_cookie_session(self):
        self._goto("network")
        expect(self.page.locator("#main")).to_contain_text("WAN health")
        expect(self.page.locator("#main")).to_contain_text("starlink")
        self._shot("desktop-network-wan")


if __name__ == "__main__":
    unittest.main()
