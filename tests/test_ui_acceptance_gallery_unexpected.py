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
                    {"text": "TypeError: boom", "viewport": "phone390"},
                ],
            }
        )
        self.assertEqual(out["failed_requests"], [])
        self.assertEqual(
            out["console_errors"],
            [{"text": "TypeError: boom", "viewport": "phone390"}],
        )


if __name__ == "__main__":
    unittest.main()
