"""Unit tests for populated gallery scenario overlays (UX-FIX-10/20)."""
from __future__ import annotations

import copy
import unittest

from ui_gallery_scenarios import (
    FIX20_SCENARIO_NAMES,
    FIX20_VIEWPORTS,
    HEALTHY_FALSE_POSITIVES,
    POPULATED_VIEWPORTS,
    SCENARIO_NAMES,
    apply_scenario,
    resolve_scenario,
)
from ui_mock_server import FIXTURES


class GalleryScenarioTests(unittest.TestCase):
    def test_fix20_matrix_shape(self):
        self.assertEqual(
            set(FIX20_SCENARIO_NAMES),
            {"healthy", "degraded", "critical", "recovering", "verified"},
        )
        for vp in ("phone390", "tablet768", "ipadLand1024", "desktop1440", "ultrawide1920"):
            self.assertIn(vp, POPULATED_VIEWPORTS)
        for key in ("iphone", "ipad-portrait", "ipad-landscape", "desktop1440", "desktop1920"):
            self.assertIn(key, FIX20_VIEWPORTS)
        self.assertEqual(resolve_scenario("critical"), "active")
        self.assertEqual(resolve_scenario("recovering"), "remediating")

    def test_all_scenarios_apply(self):
        for name in SCENARIO_NAMES:
            fx = apply_scenario(FIXTURES, name)
            self.assertIsInstance(fx, dict)
            self.assertIn("/health", fx)
            self.assertIsNot(fx, FIXTURES)

    def test_fix20_aliases_and_viewports(self):
        for name in FIX20_SCENARIO_NAMES:
            fx = apply_scenario(FIXTURES, name)
            self.assertIn("/homepage-incident-brief", fx)
            label = fx["/homepage-incident-brief"].get("synthetic_label", "")
            self.assertIn(f"scenario={name}", label)

    def test_grafana_unavailable_not_healthy_zeros(self):
        fx = apply_scenario(FIXTURES, "grafana_unavailable")
        brief = fx["/homepage-incident-brief"]
        self.assertEqual(brief["grafana_health"]["status"], "integration_unavailable")
        self.assertEqual(brief["grafana_health"]["infra_implication"], "unknown_not_healthy")
        self.assertNotEqual(brief["banner"]["tone"], "healthy")
        summary = brief["summary"]
        self.assertIs(summary.get("counts_trusted"), False)
        self.assertTrue(
            all(summary.get(k) is None for k in ("active", "in_resolution", "resolved_today"))
        )
        gh = fx["/grafana-incident-health"]
        self.assertEqual(gh["status"], "integration_unavailable")
        ctx = fx["/unified-infrastructure-context"]
        self.assertIs(ctx.get("grafana_unavailable_means_healthy"), False)
        blob = (brief["banner"]["headline_sk"] + " " + brief["banner"]["detail_sk"]).lower()
        for bad in HEALTHY_FALSE_POSITIVES:
            self.assertNotIn(bad, blob)

    def test_active_populated_incidents(self):
        for name in ("critical", "active"):
            fx = apply_scenario(FIXTURES, name)
            active = fx["/incident-center"]["active_incidents"]
            self.assertGreaterEqual(len(active), 3)
            titles = " ".join(i["title"] for i in active).lower()
            self.assertIn("dns", titles)

    def test_base_fixtures_untouched(self):
        before = copy.deepcopy(FIXTURES["/homepage-incident-brief"])
        apply_scenario(FIXTURES, "grafana_unavailable")
        self.assertEqual(FIXTURES["/homepage-incident-brief"], before)


if __name__ == "__main__":
    unittest.main()
