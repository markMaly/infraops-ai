from __future__ import annotations

import unittest

from resolver.application.use_cases.wan_policy_brief import wan_policy_brief


class WanPolicyBriefTests(unittest.TestCase):
    def test_unavailable_probes(self):
        out = wan_policy_brief(probes=None)
        self.assertFalse(out["overwrites_multiwan_v10"])
        self.assertFalse(out["invented_data"])
        self.assertEqual(out["preferred_wan"], "starlink")

    def test_probe_rows(self):
        out = wan_policy_brief(probes={"probes": [{"name": "starlink", "ok": True, "latency": 42}]})
        texts = " ".join(c["text"] for c in out["claims"])
        self.assertIn("starlink: probe OK", texts)
        self.assertIn("latency=42", texts)


if __name__ == "__main__":
    unittest.main()
