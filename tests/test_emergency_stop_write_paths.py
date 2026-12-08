import unittest
from unittest.mock import patch

from resolver.recovery_authority import WRITE_PATH_INVENTORY, require_write_authority


class EmergencyStopWritePathTests(unittest.TestCase):
    def test_stop_blocks_every_inventoried_production_write_path(self):
        production_paths = [row["id"] for row in WRITE_PATH_INVENTORY if row.get("production_writes")]
        self.assertGreaterEqual(len(production_paths), 8)
        for path_id in production_paths:
            with self.subTest(path_id=path_id):
                with patch("resolver.recovery_authority.unified_executor_stop_active", return_value=True), \
                     patch("resolver.recovery_authority.trusted_agent_database", return_value=True), \
                     patch(
                         "resolver.recovery_authority.read_quarantine_gates",
                         return_value={
                             "distributed_quarantine_clear": True,
                             "forward_quarantine_clear": True,
                         },
                     ):
                    decision = require_write_authority(
                        path_id=path_id,
                        dispatch="a" * 64,
                        target="target:1",
                        database="/var/lib/infraops/agent.sqlite",
                        before_state={"state": "inactive"},
                        operation="start",
                        platform_fence_ok=True,
                        dependency_ok=True,
                        management_path_ok=True,
                        budget_ok=True,
                        cooldown_ok=True,
                        contract_ok=True,
                        incident="inc",
                        generation=1,
                    )
                    self.assertFalse(decision["allowed"])
                    self.assertIn("emergency_stop_clear", decision["missing"])


if __name__ == "__main__":
    unittest.main()
