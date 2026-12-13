from __future__ import annotations

import unittest

from resolver.application.use_cases.digital_twin_brief import twin_brief


class DigitalTwinBriefTests(unittest.TestCase):
    def test_unavailable_surfaces(self):
        out = twin_brief()
        self.assertTrue(out["ok"])
        self.assertFalse(out["invented_data"])
        self.assertEqual(out["authority"], "none")
        self.assertIs(out["full_twin_platform"], False)
        kinds = {c["kind"] for c in out["claims"]}
        self.assertIn("unknown", kinds)
        self.assertTrue(
            any("simulation" in c["text"].lower() or "twin" in c["text"].lower() for c in out["claims"])
        )

    def test_observed_desired_impact(self):
        out = twin_brief(
            observed={"nodes": ["a", "b"]},
            desired={"drift": ["dns"]},
            impact={"blast_radius": ["app", "dns"]},
            allow_caller_observed=True,
        )
        self.assertTrue(out["requires_simulation_before_apply"])
        texts = " ".join(c["text"] for c in out["claims"])
        self.assertIn("2 resource", texts)
        self.assertIn("blast radius", texts.lower())
        # Caller-supplied observed stays hypothesis without digital_twin_snapshot.
        kinds = {c["kind"] for c in out["claims"] if c.get("source") == "observed"}
        self.assertNotIn("confirmed", kinds)

    def test_caller_observed_untrusted_without_flag(self):
        out = twin_brief(observed={"nodes": ["a", "b"]})
        texts = " ".join(c["text"] for c in out["claims"])
        self.assertIn("untrusted", texts.lower())
        self.assertTrue(any(c["kind"] == "unknown" for c in out["claims"]))


if __name__ == "__main__":
    unittest.main()
