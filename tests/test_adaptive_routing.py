import unittest
from resolver.adaptive_routing import AI_MODES, adaptive_route, adaptive_report_valid


class RoutingTests(unittest.TestCase):
    def test_hybrid_routing(self):
        self.assertEqual(
            adaptive_route("hybrid", "analysis", False, False, True, True)["backends"],
            ["cloud", "local"],
        )
        self.assertEqual(
            adaptive_route("hybrid", "analysis", True, True, True, True)["backends"],
            ["local", "cloud"],
        )
        self.assertEqual(
            adaptive_route("hybrid", "verification", False, False, True, True)["backends"],
            ["local", "cloud"],
        )

    def test_cloud_only_and_offline(self):
        self.assertEqual(
            adaptive_route("cloud_only", "analysis", True, True, True, True)["backends"],
            ["cloud"],
        )
        self.assertEqual(
            adaptive_route("offline", "analysis", True, True, True, True)["backends"],
            [],
        )
        self.assertEqual(set(AI_MODES), {
            "local_first",
            "local_only",
            "cloud_first",
            "cloud_only",
            "hybrid",
            "offline",
        })

    def test_privacy_and_availability(self):
        self.assertEqual(adaptive_route("local_only", "analysis", False, False, False, True)["backends"], [])
        self.assertEqual(adaptive_route("cloud_first", "analysis", True, True, True, False)["backends"], ["local"])
        with self.assertRaises(ValueError):
            adaptive_route("bad", "analysis", True, True, True, True)

    def test_minimum_report_validation(self):
        self.assertFalse(adaptive_report_valid(""))
        self.assertFalse(adaptive_report_valid("Diagnostika nedokončená: unavailable"))
        self.assertTrue(adaptive_report_valid("Evidence is incomplete; further checks needed."))
