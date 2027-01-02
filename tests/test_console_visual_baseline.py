"""Committed visual baselines for the React console."""
from pathlib import Path
import unittest

from scripts.console_visual_baseline import BASELINES, ROUTES, compare, capture


ROOT = Path(__file__).resolve().parents[1]


class ConsoleVisualBaselineTests(unittest.TestCase):
    def test_committed_baselines_exist_for_each_route(self):
        for name, *_rest in ROUTES:
            path = BASELINES / f"{name}.png"
            self.assertTrue(path.is_file(), path)
            self.assertGreater(path.stat().st_size, 1000)

    def test_live_console_matches_committed_baselines(self):
        if not (ROOT / "ui" / "dist" / "index.html").is_file():
            self.skipTest("ui/dist missing")
        out = ROOT / "artifacts" / "console-visual"
        capture(out)
        self.assertEqual(compare(out), [])


if __name__ == "__main__":
    unittest.main()
