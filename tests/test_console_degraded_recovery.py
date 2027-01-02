"""Console recovers degraded honesty copy after the gallery skeleton wipe."""
from pathlib import Path
import os
import unittest

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - unit job has no Playwright
    sync_playwright = None

from scripts.ui_gallery_honesty import assert_degraded_honesty
from scripts.ui_mock_server import start_mock_server

ROOT = Path(__file__).resolve().parents[1]
ENABLED = os.environ.get("INFRAOPS_PLAYWRIGHT") == "1"


@unittest.skipUnless(
    ENABLED and sync_playwright is not None,
    "set INFRAOPS_PLAYWRIGHT=1 and install requirements-ui-e2e.txt",
)
class ConsoleDegradedRecoveryTests(unittest.TestCase):
    def test_phone_degraded_home_keeps_honesty_copy_after_skeleton_wipe(self):
        if not (ROOT / "ui" / "dist" / "index.html").is_file():
            self.skipTest("ui/dist missing")
        server, base = start_mock_server()
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True, args=["--no-sandbox"])
                page = browser.new_page(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
                page.goto(base + "/#home", wait_until="networkidle")
                page.wait_for_selector("#main")
                errors = []
                page.on("pageerror", lambda err: errors.append(str(err)))
                page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
                page.evaluate("() => window.__jarvisGallerySkeleton()")
                page.wait_for_selector("#main .skeleton-page", state="attached", timeout=5000)
                page.evaluate("(route) => { if (typeof navigate === 'function') return navigate(route); location.hash = route; }", "settings")
                page.wait_for_timeout(900)
                page.evaluate("(route) => { if (typeof navigate === 'function') return navigate(route); location.hash = route; }", "home")
                page.wait_for_selector("[data-hero-lede]", timeout=8000)
                self.assertFalse(any("removeChild" in item for item in errors), errors)
                text = page.evaluate(
                    """() => {
                      const main = document.querySelector('#main');
                      const body = document.body;
                      const hero = Array.from(document.querySelectorAll('[data-hero-lede]'))
                        .map((el) => (el.textContent || '') + ' ' + (el.dataset.infraHealth || ''))
                        .join(' ');
                      return ((main && main.innerText) || '') + '\\n' + ((body && body.innerText) || '') + '\\n' + hero;
                    }"""
                )
                assert_degraded_honesty(text, "phone390/degraded-health")
                self.assertIn("degraded", text.lower())
                browser.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
