"""AUD-RC-12/13/14 contracts — generated-app gates + gallery label separation."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from pic_gallery_quality_gates import (  # noqa: E402
    GALLERY_LABELS,
    MIN_PNG_BYTES,
    assert_not_login_collapse,
    assert_png_quality,
    write_generated_app_preview,
)

# Minimal valid 1x1 PNG
_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    b"\x00\x00\x00\x0cIDATx\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _fat_png(path: Path, n: int = MIN_PNG_BYTES + 100) -> None:
    # Pad after valid PNG header so size clears the gate (decoder not required for size/hash gates).
    path.write_bytes(_PNG + b"\x00" * max(0, n - len(_PNG)))


class AudRcQualityGateTests(unittest.TestCase):
    def test_gallery_labels_separate_generated_from_mock(self):
        self.assertIn("GENERATED-APP", GALLERY_LABELS["generated_app"])
        self.assertIn("SYNTHETIC", GALLERY_LABELS["synthetic_mock"])
        self.assertNotEqual(GALLERY_LABELS["generated_app"], GALLERY_LABELS["synthetic_mock"])

    def test_png_quality_rejects_tiny(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.png"
            p.write_bytes(_PNG)
            with self.assertRaises(AssertionError):
                assert_png_quality(p)

    def test_login_collapse_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            _fat_png(dest / "login-gate.png")
            blob = (dest / "login-gate.png").read_bytes()
            for name in ("home", "infrastructure", "incidents", "jarvis", "more"):
                (dest / f"{name}.png").write_bytes(blob)
            with self.assertRaises(AssertionError) as ctx:
                assert_not_login_collapse(dest)
            self.assertIn("login-gate", str(ctx.exception))

    def test_unique_routes_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            _fat_png(dest / "login-gate.png", MIN_PNG_BYTES + 50)
            for i, name in enumerate(("home", "infrastructure", "incidents", "jarvis", "more")):
                _fat_png(dest / f"{name}.png", MIN_PNG_BYTES + 80 + i * 17)
            proof = assert_not_login_collapse(dest)
            self.assertGreaterEqual(proof["unique_digests"], 3)

    def test_generated_preview_writes_and_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vp = root / "iphone"
            vp.mkdir()
            _fat_png(vp / "login-gate.png")
            _fat_png(vp / "home.png", MIN_PNG_BYTES + 200)
            path = write_generated_app_preview(
                root, tip="deadbeef", viewports=["iphone"], routes=["home"]
            )
            html = path.read_text(encoding="utf-8")
            self.assertIn("GENERATED-APP", html)
            self.assertIn("SYNTHETIC mock", html)
            self.assertIn("RC-05 REOPENED", html)
            self.assertIn("pic-ux-fix-20-gallery", html)
            self.assertEqual(path.name, "generated-app-interactive-preview.html")


class AudRcCaptureScriptContracts(unittest.TestCase):
    def test_capture_script_ships(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "scripts" / "capture_pic_aud_rc_generated_gallery.py"
        text = script.read_text(encoding="utf-8")
        self.assertIn("AUD-RC-12", text)
        self.assertIn('"mock_server": False', text)
        self.assertIn("pic-ux-fix-20-gallery", text)
        self.assertIn("generated-app-interactive-preview.html", text)
        gates = (root / "scripts" / "pic_gallery_quality_gates.py").read_text(encoding="utf-8")
        self.assertIn("AUD-RC-13", gates)
        self.assertIn("AUD-RC-14", gates)


if __name__ == "__main__":
    unittest.main()
