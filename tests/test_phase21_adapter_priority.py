"""Phase XXI: adapter priority extensions — existing APIs only; physical blocked."""
from __future__ import annotations

import unittest

from resolver.adapter_priority import ADAPTER_PRIORITY, adapter_priority_snapshot, supported_adapter_inventory
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


class Phase21AdapterPriorityTests(unittest.TestCase):
    def test_priority_order_and_existing_surfaces(self):
        # Phase XXIII extended the inventory; keep Phase XXI head order intact.
        self.assertEqual(
            list(ADAPTER_PRIORITY)[:7],
            [
                "systemd",
                "docker",
                "technitium",
                "grafana_prometheus",
                "loki",
                "cloudflare_tunnel",
                "mikrotik",
            ],
        )
        self.assertIn("ubuntu_nuc", ADAPTER_PRIORITY)
        self.assertLess(ADAPTER_PRIORITY.index("ubuntu_nuc"), ADAPTER_PRIORITY.index("raspberry_pi"))
        rows = supported_adapter_inventory()
        self.assertEqual([r["id"] for r in rows], list(ADAPTER_PRIORITY))
        self.assertGreaterEqual(len(rows), 6)
        for row in rows:
            self.assertFalse(row["invented_endpoints"])
            self.assertIn(row["physical_writes"], ("blocked_until_accepted", "NO-GO"))
            self.assertTrue(row["monitor_api"])
            self.assertTrue(row["recovery_rpc"])

    def test_snapshot_registries_empty(self):
        snap = adapter_priority_snapshot()
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        self.assertTrue(snap["production_rollback_adapters_empty"])
        self.assertFalse(snap["physical_writes_authorized"])
        self.assertEqual(snap["authority"], "none")


if __name__ == "__main__":
    unittest.main()
