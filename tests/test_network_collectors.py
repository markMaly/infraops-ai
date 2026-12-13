"""Isolated SNMP/ARP collector integration tests (no live fleet / NUC)."""
from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from resolver.intelligent_discovery import discovery_catalog
from resolver.network_collectors import (
    collect_arp_table,
    collect_snmp_inventory,
    discovery_live_collectors,
)


class NetworkCollectorTests(unittest.TestCase):
    def test_default_not_configured(self):
        snmp = collect_snmp_inventory()
        arp = collect_arp_table()
        self.assertEqual(snmp["status"], "not_configured")
        self.assertEqual(arp["status"], "not_configured")
        self.assertFalse(snmp["invented_data"])
        self.assertFalse(arp["physical_writes"])

    def test_inject_snmp_arp(self):
        env = {
            "TEST_INJECT_SNMP": json.dumps(
                {"status": "ok", "devices": [{"id": "sw1", "sysName": "crs"}]}
            ),
            "TEST_INJECT_ARP": json.dumps(
                {"status": "ok", "entries": [{"ip": "10.0.0.1", "mac": "aa:bb"}]}
            ),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            merged = discovery_live_collectors()
            self.assertEqual(merged["live_collectors"]["snmp"]["device_count"], 1)
            self.assertEqual(merged["live_collectors"]["arp"]["entry_count"], 1)
            catalog = discovery_catalog()
            self.assertEqual(catalog["live_collectors"]["snmp"]["status"], "injected")
            self.assertNotEqual(catalog["collector_status"], "not_configured")


if __name__ == "__main__":
    unittest.main()
