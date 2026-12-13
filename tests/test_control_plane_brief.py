from __future__ import annotations

import unittest

from resolver.application.use_cases.control_plane_brief import control_plane_brief


class ControlPlaneBriefTests(unittest.TestCase):
    def test_ready_and_workers(self):
        out = control_plane_brief(
            ready={"agent_version": "2.38", "unresolved_claims": 0, "unified_stop_active": False},
            resolver={"workers": {"resolver": {"status": "ok", "age_seconds": 12}}, "settings": {"emergency_stop": False}},
            platform={"ok": True},
            allow_caller_platform=True,
        )
        self.assertTrue(out["prevent_restart_loops"])
        texts = " ".join(c["text"] for c in out["claims"])
        self.assertIn("Agent version 2.38", texts)
        self.assertIn("Worker resolver: ok", texts)

    def test_missing_surfaces(self):
        out = control_plane_brief()
        self.assertFalse(out["invented_data"])
        self.assertEqual(out["authority"], "none")
        self.assertEqual(out["cluster_control_plane"], "not_configured")
        self.assertTrue(any("not_configured" in c["text"] for c in out["claims"]))

    def test_caller_platform_untrusted_without_flag(self):
        out = control_plane_brief(platform={"ok": True})
        self.assertTrue(any("untrusted" in c["text"].lower() for c in out["claims"]))
        self.assertFalse(out["engine_platform"])


if __name__ == "__main__":
    unittest.main()
