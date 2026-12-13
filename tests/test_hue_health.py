from __future__ import annotations

import unittest

from resolver.hue_health import (
    hue_health_enrollment,
    hue_health_observe,
    hue_health_project,
)
from resolver.production_adapter_runtime import collect_hue, run_real_adapter_collection


class HueHealthTests(unittest.TestCase):
    def test_enrollment_rejects_bad_origin(self):
        with self.assertRaises(ValueError):
            hue_health_enrollment(
                [{"device": "bridge1", "endpoint": "http://192.168.1.2", "username": "abcdefgh"}]
            )
        with self.assertRaises(ValueError):
            hue_health_enrollment(
                [
                    {
                        "device": "bridge1",
                        "endpoint": "https://user:pass@bridge.local/",
                        "username": "abcdefgh",
                    }
                ]
            )

    def test_project_and_observe_with_mock_reader(self):
        lights = [
            {"id": "1", "reachable": True, "on": True, "name": "Kitchen"},
            {"id": "2", "reachable": False, "on": False, "name": "Hall"},
        ]
        projected = hue_health_project(lights)
        self.assertEqual(projected["reachable_count"], 1)
        self.assertEqual(projected["unreachable_count"], 1)
        self.assertFalse(projected["automatic_write"])
        self.assertFalse(projected["physical_writes"])

        def reader(spec):
            self.assertEqual(spec["device"], "bridge1")
            return lights

        out = hue_health_observe(
            [
                {
                    "device": "bridge1",
                    "endpoint": "https://192.168.1.2",
                    "username": "abcdefghij",
                }
            ],
            reader=reader,
        )
        self.assertEqual(out["status"], "ok")
        self.assertTrue(out["live_adapter"])
        self.assertEqual(out["adapter_status"], "observe_adapter")
        self.assertFalse(out["automatic_write"])
        self.assertTrue(out["writes_disabled"])

    def test_unenrolled_collect_is_honest_stub(self):
        stub = collect_hue(enrollment=None)
        self.assertEqual(stub["status"], "Not configured")
        self.assertEqual(stub["reason"], "live_collector_not_configured")
        self.assertFalse(stub["automatic_write"])
        self.assertFalse(stub["live_adapter"])
        via_dispatch = run_real_adapter_collection("philips_hue", {})
        self.assertEqual(via_dispatch["status"], "Not configured")
        self.assertEqual(via_dispatch["adapter_id"], "hue")

    def test_enrolled_collect_never_enables_writes(self):
        def reader(_spec):
            return [{"id": "1", "reachable": True, "on": False, "name": "Desk"}]

        out = run_real_adapter_collection(
            "hue",
            {
                "enrollment": [
                    {
                        "device": "bridge1",
                        "endpoint": "https://hue.local",
                        "username": "tokenvalue1",
                    }
                ],
                "reader": reader,
            },
        )
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["collector"], "hue_health")
        self.assertFalse(out["automatic_write"])
        self.assertFalse(out["physical_writes"])
        self.assertTrue(out["observe_only"])


if __name__ == "__main__":
    unittest.main()
