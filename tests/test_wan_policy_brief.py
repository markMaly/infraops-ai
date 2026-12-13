from __future__ import annotations

import unittest

from resolver.application.use_cases.wan_policy_brief import wan_policy_brief


class WanPolicyBriefTests(unittest.TestCase):
    def test_unavailable_probes(self):
        out = wan_policy_brief(probes=None)
        self.assertEqual(out["feature"], "JI-06")
        self.assertIs(out["execution_authorization"], False)
        self.assertFalse(out["overwrites_multiwan_v10"])
        # Without enrollment/snapshot, documented defaults are hypotheses only.
        self.assertTrue(out["invented_data"])
        self.assertEqual(out["preferred_wan"], "starlink")
        self.assertEqual(out["policy_source"], "documented_default")

    def test_probe_rows(self):
        out = wan_policy_brief(probes={"probes": [{"name": "starlink", "ok": True, "latency": 42}]})
        texts = " ".join(c["text"] for c in out["claims"])
        self.assertIn("starlink: probe OK", texts)
        self.assertIn("latency=42", texts)

    def test_enrollment_authority(self):
        out = wan_policy_brief(
            enrollment=[
                {
                    "id": "starlink_primary",
                    "role": "primary",
                    "wan_health_id": "starlink",
                    "interface": "ether1",
                    "marks": ["0x1"],
                },
                {
                    "id": "teltonika_backup",
                    "role": "backup",
                    "wan_health_id": "teltonika",
                    "interface": "ether2",
                    "marks": ["0x2"],
                },
            ]
        )
        self.assertEqual(out["preferred_wan"], "starlink_primary")
        self.assertEqual(out["failover_wan"], "teltonika_backup")
        self.assertFalse(out["invented_data"])
        self.assertEqual(out["policy_source"], "enrollment")


if __name__ == "__main__":
    unittest.main()
