"""V2.38 F2 Intelligent Infrastructure Discovery — hermetic coverage."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from resolver.intelligent_discovery import (
    DISCOVERY_TARGETS,
    classify_discovery_row,
    discover_from_observations,
    discovery_catalog,
    ensure_discovery_schema,
    list_discovery_inventory,
    persist_discovery_inventory,
    smart_home_actuation_blocked,
)


REQUIRED_FAMILIES = {
    "MikroTik CCR",
    "MikroTik CRS",
    "Zyxel AP",
    "Starlink",
    "Teltonika",
    "QNAP",
    "Technitium",
    "Fibaro",
    "Raspberry Pi",
    "Docker",
    "Ubuntu",
    "Grafana",
    "Prometheus",
    "Loki",
    "Cloudflare Tunnel",
    "Plex",
    "HDHomeRun",
    "Philips Hue",
    "Nanoleaf",
    "Netatmo",
    "Tapo",
    "Samsung TV",
    "Nuki",
}


class IntelligentDiscoveryV238Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "discovery.db")
        ensure_discovery_schema(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_catalog_covers_required_fleet(self):
        catalog = discovery_catalog()
        self.assertTrue(catalog["read_only_default"])
        self.assertFalse(catalog["auto_enroll"])
        families = {row["family"] for row in catalog["targets"]}
        self.assertEqual(families, REQUIRED_FAMILIES)
        self.assertEqual(len(DISCOVERY_TARGETS), 23)
        # FR-06 honesty: no live SNMP/ARP fleet collectors in this draft.
        self.assertEqual(catalog["collector_status"], "not_configured")
        self.assertEqual(catalog["live_collectors"]["snmp"]["status"], "not_configured")
        self.assertEqual(catalog["live_collectors"]["arp"]["status"], "not_configured")

    def test_unavailable_observations_do_not_invent(self):
        result = discover_from_observations(None)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["assets"], [])
        self.assertFalse(result["invented_data"])
        self.assertFalse(result["fabricated"])

    def test_classify_mac_hostname_link_and_dependencies(self):
        asset = classify_discovery_row(
            {
                "mac": "DC:2C:6E:AA:BB:CC",
                "hostname": "ccr2004-core",
                "interface": "ether1",
                "dependencies": ["starlink", "technitium"],
            }
        )
        self.assertEqual(asset.target_id, "mikrotik_ccr")
        self.assertEqual(asset.link_type, "wired")
        self.assertEqual(asset.mac, "DC:2C:6E:AA:BB:CC")
        self.assertEqual(asset.hostname, "ccr2004-core")
        self.assertEqual(asset.dependencies, ("starlink", "technitium"))
        self.assertFalse(asset.auto_enroll)
        self.assertTrue(asset.read_only)
        self.assertEqual(asset.authority, "none")

    def test_wireless_inference_and_persist(self):
        discovery = discover_from_observations(
            [
                {
                    "mac": "00:17:88:11:22:33",
                    "hostname": "hue-bridge",
                    "interface": "wlan0",
                },
                {
                    "mac": "54:AF:97:01:02:03",
                    "hostname": "nuki-lock",
                },
            ]
        )
        self.assertEqual(discovery["status"], "observed")
        # BUG-FR-049: client-supplied observations are invented and not persisted.
        self.assertTrue(discovery["invented_data"])
        self.assertEqual(discovery.get("provenance"), "client_supplied_observations")
        ids = {a["target_id"] for a in discovery["assets"]}
        self.assertIn("hue", ids)
        self.assertIn("nuki", ids)
        hue = next(a for a in discovery["assets"] if a["target_id"] == "hue")
        self.assertEqual(hue["link_type"], "wireless")
        refused = persist_discovery_inventory(self.db, discovery)
        self.assertEqual(refused["stored"], 0)
        self.assertEqual(refused["status"], "refused_invented")
        listed = list_discovery_inventory(self.db)
        self.assertEqual(len(listed["assets"]), 0)
        # Non-invented discovery rows may still persist (live collector path).
        live = dict(discovery)
        live["invented_data"] = False
        live.pop("provenance", None)
        stored = persist_discovery_inventory(self.db, live)
        self.assertEqual(stored["stored"], 2)
        listed = list_discovery_inventory(self.db)
        self.assertEqual(len(listed["assets"]), 2)

    def test_smart_home_never_auto_acts(self):
        for target in ("nuki", "netatmo", "hue", "fibaro", "tapo"):
            self.assertTrue(smart_home_actuation_blocked(target))
        self.assertFalse(smart_home_actuation_blocked("ubuntu"))

    def test_enrollment_classification_still_non_authorizing(self):
        discovery = discover_from_observations(
            [{"mac": "B8:27:EB:00:11:22", "hostname": "rpi-dns"}],
            enrollment=[{"device": "rpi1", "mac": "B8:27:EB:00:11:22", "class": "raspberry_pi"}],
        )
        asset = discovery["assets"][0]
        self.assertEqual(asset["device_class"], "raspberry_pi")
        self.assertEqual(asset["status"], "enrolled")
        self.assertFalse(asset["auto_enroll"])
        self.assertEqual(asset["authority"], "none")
        self.assertTrue(discovery["invented_data"])


if __name__ == "__main__":
    unittest.main()
