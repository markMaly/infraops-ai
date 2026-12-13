from __future__ import annotations

import unittest

from resolver.application.use_cases.control_plane_healing import plan_control_plane_repairs


class ControlPlaneHealingTests(unittest.TestCase):
    def test_emergency_stop_blocks(self):
        out = plan_control_plane_repairs(
            resolver={"workers": {"resolver": {"status": "failed"}}, "settings": {"emergency_stop": True}}
        )
        self.assertEqual(out["actions"], [])
        self.assertFalse(out["autonomous_execution"])
        self.assertEqual(out["cluster_control_plane"], "not_configured")

    def test_restart_loop_guard(self):
        out = plan_control_plane_repairs(
            resolver={
                "workers": {"resolver": {"status": "failed", "restart_count": 5}},
                "settings": {"emergency_stop": False},
            }
        )
        self.assertTrue(any(a["action"] == "suppress_restart" for a in out["actions"]))
        self.assertTrue(out["prevent_restart_loops"])
        self.assertFalse(out["physical_writes"])

    def test_supervised_restart_proposal(self):
        out = plan_control_plane_repairs(
            resolver={"workers": {"resolver": {"status": "unhealthy", "restart_count": 1}}}
        )
        self.assertTrue(any(a.get("requires_operator") for a in out["actions"]))
        self.assertFalse(out["autonomous_execution"])


if __name__ == "__main__":
    unittest.main()
