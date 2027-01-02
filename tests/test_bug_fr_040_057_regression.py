"""BUG-FR-040…057 regression contracts.

040…052 already have behavioral coverage in collectors / generated-runtime /
gallery harness tests. This module:
  * pins the dual-source UI honesty contracts for 053…055
  * unit-tests BUG-FR-056 gallery honesty helpers
  * records 057 as residual P2 (no release-blocking code change)
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
OVERHAUL = (ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8")
INDEX = (
    (ROOT / "ui" / "src" / "app" / "App.tsx").read_text(encoding="utf-8")
    + "\n"
    + (ROOT / "ui" / "legacy" / "index.html").read_text(encoding="utf-8")
)


def _both_sources() -> tuple[str, str]:
    return OVERHAUL, INDEX


class BugFr040057ExistingSuitePins(unittest.TestCase):
    """Inventory pins — these IDs already have dedicated tests elsewhere."""

    def test_named_regression_modules_exist(self):
        for rel in (
            "tests/test_network_collectors.py",
            "tests/test_bug_fr_028_039_generated_runtime.py",
            "tests/test_upgrade_v238_admin_auth.py",
            "tests/test_intelligent_discovery_v238.py",
            "scripts/capture_ui_acceptance_gallery.py",
        ):
            self.assertTrue((ROOT / rel).is_file(), rel)


class BugFr053EmptyIncidentsNotHealthy(unittest.TestCase):
    def test_healthy_requires_infra_evidence(self):
        for source, label in zip(_both_sources(), ("ux-overhaul.js", "index.html")):
            with self.subTest(source=label):
                self.assertIn("hasInfraEvidence", source)
                self.assertIn("agentReachable&&hasInfraEvidence?'healthy'", source)
                self.assertNotIn(
                    "agentReachable&&openCount===0?'healthy'",
                    source.replace(" ", ""),
                )


class BugFr054WanEvidenceNotAlwaysLoaded(unittest.TestCase):
    def test_no_dual_evidence_loaded_ternary(self):
        for source, label in zip(_both_sources(), ("ux-overhaul.js", "index.html")):
            with self.subTest(source=label):
                self.assertNotIn("'Evidence loaded'", source)
                self.assertNotIn('"Evidence loaded"', source)
                self.assertIn("wanEvidence", source)


class BugFr055StaticCatalogNotRemediationEligible(unittest.TestCase):
    def test_catalog_only_never_badges_eligible(self):
        for source, label in zip(_both_sources(), ("ux-overhaul.js", "index.html")):
            with self.subTest(source=label):
                self.assertIn("remediation:'catalog_only'", source)
                self.assertIn("Catalog only", source)
                self.assertIn(
                    "d.source==='live'&&d.remediation==='enrolled'",
                    source.replace(" ", ""),
                )


class BugFr056GalleryHonestyHelpers(unittest.TestCase):
    def test_skeleton_requires_chrome(self):
        from scripts.ui_gallery_honesty import assert_skeleton_honesty

        assert_skeleton_honesty('<div class="skeleton-page"><div class="skeleton-card"></div></div>', "ok")
        with self.assertRaisesRegex(RuntimeError, "BUG-FR-056"):
            assert_skeleton_honesty("<div>empty main</div>", "bad")
        with self.assertRaisesRegex(RuntimeError, "login gate"):
            assert_skeleton_honesty("Session expired Sign in again", "login")

    def test_degraded_requires_honest_copy(self):
        from scripts.ui_gallery_honesty import assert_degraded_honesty

        assert_degraded_honesty("Agent reachable; infrastructure degraded.", "ok")
        assert_degraded_honesty("Application status unavailable.", "ok-unavail")
        assert_degraded_honesty("Stav neznámy — Grafana nedostupná", "ok-sk")
        with self.assertRaisesRegex(RuntimeError, "BUG-FR-056"):
            assert_degraded_honesty("All under control Healthy", "false-green")
        capture = (ROOT / "scripts" / "capture_ui_acceptance_gallery.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("data-hero-lede", capture)
        self.assertIn('label == "main"', capture)

    def test_offline_requires_offline_url(self):
        from scripts.ui_gallery_honesty import assert_offline_static_shell

        assert_offline_static_shell("http://127.0.0.1:9/offline.html", "Offline", "ok")
        with self.assertRaisesRegex(RuntimeError, "offline"):
            assert_offline_static_shell("http://127.0.0.1:9/", "home", "bad")
        capture = (ROOT / "scripts" / "capture_ui_acceptance_gallery.py").read_text(encoding="utf-8")
        self.assertIn("assert_skeleton_honesty", capture)
        self.assertIn("assert_degraded_honesty", capture)
        self.assertIn("assert_offline_static_shell", capture)
        self.assertIn("degrade_health", capture)
        self.assertIn('path == "/health"', capture)
        self.assertNotIn("page.unroute", capture)
        self.assertIn("_visible_honesty_text", capture)


class BugFr057ResidualPolish(unittest.TestCase):
    def test_documented_as_non_blocking(self):
        # P2 chrome polish — residual, not a release-blocking defect on this pass.
        self.assertIn("login-gate", INDEX)


if __name__ == "__main__":
    unittest.main()
