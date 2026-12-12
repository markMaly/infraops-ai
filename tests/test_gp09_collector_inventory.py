import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import m69_collect_once as collector


class CollectorInventoryTests(unittest.TestCase):
    def test_incomplete_inventory_never_publishes_success(self):
        config = {"containers": ["agent"], "databases": ["/tmp/agent.db"],
                  "queue_database": "/tmp/agent.db"}
        healthy = {"timestamp": 1000, "containers": {"agent": {"up": 1}},
                   "databases": {"0": {"up": 1}}}
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "infraops-soak.prom"
            with patch.object(collector.queues, "collect",
                              return_value=(True, "infraops_soak_queue_up 1\n")):
                for report in (
                    {**healthy, "containers": {}},
                    {**healthy, "databases": {}},
                    {**healthy, "containers": {"other": {"up": 1}}},
                    {**healthy, "containers": {"agent": {"up": True}}},
                ):
                    with self.subTest(report=report):
                        with patch.object(collector.resources, "collect", return_value=healthy):
                            self.assertTrue(collector.collect_once(config, root))
                        with patch.object(collector.resources, "collect", return_value=report):
                            self.assertFalse(collector.collect_once(config, root))
                        self.assertIn("infraops_soak_collector_success 0\n", path.read_text())
                self.assertFalse(collector.collect_once({}, root))
                self.assertIn("infraops_soak_collector_success 0\n", path.read_text())
                self.assertNotIn("infraops_soak_containers_up", path.read_text())
