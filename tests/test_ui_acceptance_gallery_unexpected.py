"""Harness: Chromium network console noise must not fail generated-app gallery."""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path


def _load_capture_module():
    # scripts/capture_ui_acceptance_gallery.py imports playwright at module level.
    if "playwright" not in sys.modules:
        pw = types.ModuleType("playwright")
        sync = types.ModuleType("playwright.sync_api")
        sync.sync_playwright = lambda: None  # type: ignore[attr-defined]
        sys.modules["playwright"] = pw
        sys.modules["playwright.sync_api"] = sync
    path = Path(__file__).resolve().parents[1] / "scripts" / "capture_ui_acceptance_gallery.py"
    spec = importlib.util.spec_from_file_location("capture_ui_acceptance_gallery", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class UnexpectedConsoleFilterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_capture_module()

    def test_err_empty_response_dropped_keep_js_exception(self):
        out = self.mod._unexpected(
            {
                "failed_requests": [],
                "api_guard_remaps": [{"url": "/topology", "status": 401}],
                "console_errors": [
                    {
                        "text": "Failed to load resource: net::ERR_EMPTY_RESPONSE",
                        "viewport": "phone390",
                    },
                    {
                        "text": "Failed to load resource: net::ERR_CONNECTION_RESET",
                        "viewport": "tablet768",
                    },
                    {
                        "text": "Failed to load resource: net::ERR_ABORTED",
                        "viewport": "desktop1440",
                    },
                    {
                        "text": "Failed to load resource: the server responded with a status of 404 ()",
                        "viewport": "desktop1440",
                    },
                    {
                        "text": "Failed to load resource: the server responded with a status of 429 (Too Many Requests)",
                        "viewport": "ultrawide1920",
                    },
                    {"text": "TypeError: boom", "viewport": "phone390"},
                ],
            }
        )
        self.assertEqual(out["failed_requests"], [])
        self.assertEqual(
            out["console_errors"],
            [{"text": "TypeError: boom", "viewport": "phone390"}],
        )

    def test_rate_limit_429_dropped(self):
        out = self.mod._unexpected(
            {
                "failed_requests": [
                    {"url": "http://127.0.0.1:8090/hybrid-ai", "status": 429, "viewport": "ultrawide1920"},
                    {"url": "http://127.0.0.1:8090/daily-briefing", "status": 429, "viewport": "ultrawide1920"},
                    {"url": "http://127.0.0.1:8090/auth/session", "status": 500, "viewport": "ultrawide1920"},
                ],
                "console_errors": [],
            }
        )
        self.assertEqual(
            out["failed_requests"],
            [{"url": "http://127.0.0.1:8090/auth/session", "status": 500, "viewport": "ultrawide1920"}],
        )

    def test_v237_legacy_main_prebumps_dual_ready_spaced_versions(self):
        """Tip SEC dual /ready must not trip main's once_if_present Ambiguous upgrade."""
        src = (
            '"version": "2.37"\n'
            '"installed_version": "2.37"\n'
            '"version": "2.37"\n'
            '"installed_version": "2.37"\n'
            '"version":"2.37"\n'
        )
        out = self.mod._v237_for_legacy_main_v238(src)
        self.assertEqual(out.count('"version": "2.37"'), 0)
        self.assertGreaterEqual(out.count('"version": "2.38"'), 2)
        self.assertIn('"version":"2.37"', out)  # compact left for main once bump
        # Single spaced occurrence stays for main to bump itself.
        single = self.mod._v237_for_legacy_main_v238('"version": "2.37"\n')
        self.assertEqual(single, '"version": "2.37"\n')


if __name__ == "__main__":
    unittest.main()
