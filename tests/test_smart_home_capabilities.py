from __future__ import annotations

import unittest

from resolver.application.use_cases.smart_home_capabilities import (
    discover_smart_home_capabilities,
    smart_home_capability_matrix,
)
from resolver.architecture.device_catalog import (
    CapabilityStatus,
    DEVICE_CATALOG,
    classify_capability,
)
from resolver.intelligent_discovery import smart_home_actuation_blocked
from resolver.production_adapter_runtime import (
    SMART_HOME_OBSERVE_STUB_IDS,
    collect_smart_home_observe_stub,
    run_real_adapter_collection,
)
from resolver.smarthome_integration_health import (
    normalize_integration_id,
    smarthome_health_enrollment,
)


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
        hue = next(r for r in matrix["integrations"] if r["id"] == "hue")
        self.assertEqual(hue.get("live_http_adapter"), "enrollment_gated")

    def test_observations_map_without_fabrication(self):
        unavailable = discover_smart_home_capabilities(None)
        self.assertEqual(unavailable["status"], "unavailable")
        self.assertEqual(unavailable["observed"], [])
        out = discover_smart_home_capabilities(
            [
                {"target_id": "nuki", "battery": 12, "status": "observed"},
                {"integration": "hue", "available": False, "error": "bridge_timeout"},
                {"integration": "philips_hue", "status": "observed"},
                {"id": "unknown_gadget", "status": "observed"},
            ]
        )
        self.assertEqual(out["status"], "observed")
        by_id = {row["id"]: row for row in out["observed"]}
        self.assertTrue(by_id["nuki"]["low_battery"])
        self.assertFalse(by_id["nuki"]["live_adapter"])
        self.assertEqual(by_id["nuki"]["adapter_status"], "observe_stub")
        self.assertEqual(by_id["hue"]["status"], "unavailable")
        self.assertEqual(by_id["hue"]["adapter_status"], "observe_stub")
        # philips_hue observation aliases onto hue canonical id
        self.assertIn("hue", by_id)
        self.assertEqual(by_id["unknown_gadget"]["status"], "unknown")
        self.assertEqual(by_id["unknown_gadget"]["writes"], "unsupported")

    def test_actuation_blocked_includes_homebridge(self):
        self.assertTrue(smart_home_actuation_blocked("homebridge"))
        self.assertTrue(smart_home_actuation_blocked("nuki"))

    def test_r6_observe_stub_collectors_are_honest(self):
        for adapter_id in ("hue", "philips_hue", "nanoleaf", "tapo", "nuki"):
            self.assertIn(adapter_id, SMART_HOME_OBSERVE_STUB_IDS)
            out = run_real_adapter_collection(adapter_id, {})
            self.assertEqual(out["status"], "Not configured")
            self.assertEqual(out["reason"], "live_collector_not_configured")
            self.assertTrue(out["observe_only"])
            self.assertFalse(out["automatic_write"])
            self.assertFalse(out["live_adapter"])
            self.assertFalse(out["physical_writes"])
            self.assertEqual(out["adapter_status"], "observe_stub")
            self.assertNotEqual(out.get("status"), "Unsupported")
        stub = collect_smart_home_observe_stub("philips_hue")
        self.assertEqual(stub["adapter_id"], "hue")
        self.assertEqual(stub["requested_adapter_id"], "philips_hue")

    def test_r6_hue_alias_and_nanoleaf_enrollment(self):
        self.assertEqual(normalize_integration_id("hue"), "philips_hue")
        self.assertEqual(normalize_integration_id("philips_hue"), "philips_hue")
        enrollment = smarthome_health_enrollment(
            [
                {"integration": "hue", "device": "bridge1", "dependency": "local"},
                {"integration": "nanoleaf", "device": "panels", "dependency": "local"},
            ]
        )
        by_dev = {e["device"]: e["integration"] for e in enrollment}
        self.assertEqual(by_dev["bridge1"], "philips_hue")
        self.assertEqual(by_dev["panels"], "nanoleaf")

    def test_r6_device_catalog_observe_stub_rows(self):
        ids = {d.device_id for d in DEVICE_CATALOG}
        # Enrollment-gated HTTP observe probes; live NUC/bridge still residual.
        for required, probe in (
            ("philips_hue", "hue_health"),
            ("nanoleaf", "smarthome_http_observe"),
            ("tapo", "smarthome_http_observe"),
            ("nuki", "smarthome_http_observe"),
        ):
            self.assertIn(required, ids)
            row = classify_capability(required)
            self.assertEqual(row.status, CapabilityStatus.UNVERIFIED)
            self.assertEqual(row.health_probe, probe)
            self.assertIn("enrollment-gated", row.notes)
        for family in ("nanoleaf", "tapo", "nuki"):
            meta = next(r for r in smart_home_capability_matrix()["integrations"] if r["id"] == family)
            self.assertEqual(meta.get("live_http_adapter"), "enrollment_gated")
            self.assertFalse(meta["live_adapter"])


if __name__ == "__main__":
    unittest.main()
