from __future__ import annotations

import unittest

from resolver.application.use_cases.daily_briefing import daily_infrastructure_briefing


class DailyBriefingTests(unittest.TestCase):
    def test_composes_evidence_packs(self):
        out = daily_infrastructure_briefing(
            incidents=[
                {
                    "id": "inc-1",
                    "state": "open",
                    "event": {"labels": {"alertname": "WANLatencyHigh"}},
                    "root_cause_candidates": [{"id": "starlink", "score": 0.6}],
                }
            ],
            wan={"probes": [{"name": "starlink", "ok": True}]},
            ready={"agent_version": "2.38", "unresolved_claims": 0, "unified_stop_active": False},
            resolver={"workers": {"resolver": {"status": "ok", "age_seconds": 5}}, "settings": {"emergency_stop": False}},
            platform={"ok": True},
        )
        self.assertTrue(out["ok"])
        self.assertFalse(out["invented_data"])
        self.assertEqual(out["authority"], "none")
        self.assertIn("incidents explained", out["answer"].lower())
        self.assertTrue(out["incidents"]["ok"])
        self.assertTrue(out["wan"]["ok"])
        self.assertTrue(out["control_plane"]["ok"])
        self.assertEqual(out["timezone"], "Europe/Bratislava")
        self.assertIn("window", out)

    def test_missing_surfaces_stay_honest(self):
        out = daily_infrastructure_briefing()
        self.assertTrue(out["ok"])
        self.assertFalse(out["invented_data"])
        answer = out["answer"].lower()
        self.assertTrue(
            "unknown" in answer or "unavailable" in answer,
            msg=answer,
        )


if __name__ == "__main__":
    unittest.main()
