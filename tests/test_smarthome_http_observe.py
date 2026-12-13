from __future__ import annotations

import unittest

from resolver.production_adapter_runtime import (
    collect_smarthome_http_family,
    run_real_adapter_collection,
)
from resolver.smarthome_http_observe import (
    smarthome_http_enrollment,
    smarthome_http_observe,
    smarthome_http_project,
)


class SmartHomeHttpObserveTests(unittest.TestCase):
    def test_enrollment_rejects_http_and_bad_token(self):
        with self.assertRaises(ValueError):
            smarthome_http_enrollment(
                "nanoleaf",
                [{"device": "p1", "endpoint": "http://192.168.1.5", "token": "abcdefgh"}],
            )
        with self.assertRaises(ValueError):
            smarthome_http_enrollment(
                "nuki",
                [{"device": "lock1", "endpoint": "https://nuki.local", "token": "short"}],
            )

    def test_project_shapes_for_families(self):
        nano = smarthome_http_project(
            "nanoleaf", {"panels": [{"id": 1, "reachable": True}, {"id": 2, "reachable": False}]}
        )
        self.assertEqual(nano["reachable_count"], 1)
        self.assertFalse(nano["automatic_write"])
        tapo = smarthome_http_project(
            "tapo", {"devices": [{"id": "plug1", "reachable": True, "kind": "plug"}]}
        )
        self.assertEqual(tapo["reachable_count"], 1)
        nuki = smarthome_http_project(
            "nuki", [{"nukiId": 9, "reachable": False, "batteryCritical": False}]
        )
        self.assertEqual(nuki["unreachable_count"], 1)

    def test_observe_and_collect_paths(self):
        def reader(spec):
            family = spec["family"]
            if family == "nanoleaf":
                return {"panels": [{"id": "a", "reachable": True}]}
            if family == "tapo":
                return {"devices": [{"id": "b", "reachable": True}]}
            if family == "nuki":
                return [{"nukiId": 1, "reachable": True}]
            if family == "netatmo":
                return {"devices": [{"id": "n1", "reachable": True}]}
            if family == "samsung_tv":
                return {"services": [{"id": "tv1", "reachable": True}]}
            return {"DeviceID": "hdhr1", "FriendlyName": "HDHR"}

        for family in ("nanoleaf", "tapo", "nuki", "netatmo", "samsung_tv", "hdhomerun"):
            enrollment = [
                {
                    "device": f"{family}-1",
                    "endpoint": f"https://{family}.local",
                    "token": "tokenvalue1",
                }
            ]
            if family == "hdhomerun":
                enrollment[0].pop("token", None)
            out = smarthome_http_observe(family, enrollment, reader=reader)
            self.assertEqual(out["status"], "ok", family)
            self.assertTrue(out["live_adapter"])
            self.assertFalse(out["physical_writes"])
            via = run_real_adapter_collection(
                family, {"enrollment": enrollment, "reader": reader}
            )
            self.assertEqual(via["collector"], "smarthome_http_observe")
            self.assertFalse(via["automatic_write"])
            stub = collect_smarthome_http_family(family, enrollment=None)
            self.assertEqual(stub["reason"], "live_collector_not_configured")


if __name__ == "__main__":
    unittest.main()
