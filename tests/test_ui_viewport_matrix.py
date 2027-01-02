"""BUG-234: hermetic viewport / narrow-layout CSS contract for ui/index.html."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = (ROOT / "ui" / "src" / "styles.css").read_text(encoding="utf-8") + "\n" + (ROOT / "ui" / "console.html").read_text(encoding="utf-8")


class UiViewportMatrixTests(unittest.TestCase):
    def test_viewport_meta_and_narrow_search_override(self):
        self.assertRegex(
            UI,
            r'<meta\s+name="viewport"\s+content="[^"]*width=device-width[^"]*"',
        )
        # Cover phone / tablet / desktop breakpoints (320 via <=430, 900, 901).
        self.assertIn("@media (max-width: 430px)", UI)
        self.assertIn("@media (max-width: 900px)", UI)
        self.assertIn("@media (min-width: 901px)", UI)
        narrow = re.search(
            r"@media \(max-width: 430px\) \{(?P<body>.*?)\n\}",
            UI,
            flags=re.S,
        )
        self.assertIsNotNone(narrow, "missing max-width:430px media query")
        body = narrow.group("body")
        self.assertIn(".search-wrap", body)
        self.assertTrue(
            re.search(r"\.search-wrap\s*\{[^}]*min-width:\s*0", body),
            "search-wrap must drop fixed min-width on narrow screens",
        )
        self.assertTrue(
            re.search(r"\.bottom-nav\{[^}]*minmax\(0,\s*1fr\)", body)
            or re.search(r"minmax\(0, 1fr\)", body)
            or re.search(r"\.tab-button\{[^}]*min-width:\s*0", body),
            "bottom nav must be able to shrink/wrap near 320px",
        )


if __name__ == "__main__":
    unittest.main()
