from __future__ import annotations

import unittest

from resolver.application.use_cases.digital_twin_brief import twin_brief


class DigitalTwinBriefTests(unittest.TestCase):
    def test_unavailable_surfaces(self):
        out = twin_brief()
        self.assertTrue(out["ok"])
        self.assertFalse(out["invented_data"])
        self.assertEqual(out["authority"], "none")
        kinds = {c["kind"] for c in out["claims"]}
        self.assertIn("unknown", kinds)

    def test_observed_desired_impact(self):
        out = twin_brief(
            observed={"nodes": ["a", "b"]},
            desired={"drift": ["dns"]},
            impact={"blast_radius": ["app", "dns"]},
        )
        self.assertTrue(out["requires_simulation_before_apply"])
        texts = " ".join(c["text"] for c in out["claims"])
        self.assertIn("2 resource", texts)
        self.assertIn("blast radius", texts.lower())


if __name__ == "__main__":
    unittest.main()
