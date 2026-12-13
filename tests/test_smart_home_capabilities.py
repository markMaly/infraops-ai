from __future__ import annotations

import unittest

from resolver.application.use_cases.smart_home_capabilities import (
    discover_smart_home_capabilities,
    smart_home_capability_matrix,
)
from resolver.intelligent_discovery import smart_home_actuation_blocked


class SmartHomeCapabilitiesTests(unittest.TestCase):
    def test_matrix_covers_families_and_blocks_writes(self):
        matrix = smart_home_capability_matrix()
        self.assertTrue(matrix["unsupported_writes_never_attempted"])
        self.assertFalse(matrix["auto_act_locks_heating_cameras_security"])
        ids = {row["id"] for row in matrix["integrations"]}
        for required in ("fibaro", "hue", "nanoleaf", "tapo", "netatmo", "samsung_tv", "nuki", "hdhomerun"):
            self.assertIn(required, ids)
        homebridge = next(r for r in matrix["integrations"] if r["id"] == "homebridge")
        self.assertTrue(homebridge["optional"])
        self.assertFalse(homebridge["in_discovery_catalog"])
        self.assertTrue(homebridge["actuation_blocked"])
        for row in matrix["integrations"]:
            self.assertEqual(row["writes"], "unsupported")
            self.assertTrue(row["actuation_blocked"])
        # R6: non-Fibaro families stay observe stubs — never claim live adapters.
        self.assertFalse(matrix["non_fibaro_live_adapters"])
        self.assertFalse(matrix["physical_writes"])
        self.assertIn("philips_hue", ids)
        self.assertEqual(matrix["id_aliases"]["hue"], "philips_hue")
        for row in matrix["integrations"]:
            if row["id"] == "fibaro":
                self.assertTrue(row["live_adapter"])
                self.assertEqual(row["adapter_status"], "observe_adapter")
            else:
                self.assertFalse(row["live_adapter"])
                self.assertEqual(row["adapter_status"], "observe_stub")

    def test_observations_map_without_fabrication(self):
        unavailable = discover_smart_home_capabilities(None)
        self.assertEqual(unavailable["status"], "unavailable")
        self.assertEqual(unavailable["observed"], [])
        out = discover_smart_home_capabilities(
            [
                {"target_id": "nuki", "battery": 12, "status": "observed"},
                {"integration": "hue", "available": False, "error": "bridge_timeout"},
                {"id": "unknown_gadget", "status": "observed"},
            ]
        )
        self.assertEqual(out["status"], "observed")
        by_id = {row["id"]: row for row in out["observed"]}
        self.assertTrue(by_id["nuki"]["low_battery"])
        self.assertEqual(by_id["hue"]["status"], "unavailable")
        self.assertEqual(by_id["unknown_gadget"]["status"], "unknown")
        self.assertEqual(by_id["unknown_gadget"]["writes"], "unsupported")

    def test_actuation_blocked_includes_homebridge(self):
        self.assertTrue(smart_home_actuation_blocked("homebridge"))
        self.assertTrue(smart_home_actuation_blocked("nuki"))


if __name__ == "__main__":
    unittest.main()
