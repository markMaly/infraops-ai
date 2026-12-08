import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from scripts import m69_collect_once as collector


class CollectorTests(unittest.TestCase):
    def config(self):
        return {"containers":["infraops-ai-agent"],"databases":["/tmp/history.db"],"queue_database":"/tmp/history.db"}

    def test_invalid_configuration(self):
        for config in ({}, {**self.config(),"containers":["--bad"]},
                       {**self.config(),"queue_database":"/other.db"},
                       {**self.config(),"databases":["relative"]}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                collector.validate(config)

    def test_atomic_replace(self):
        with tempfile.TemporaryDirectory() as root:
            collector.atomic_publish(root,"first\n")
            collector.atomic_publish(root,"second\n")
            self.assertEqual((Path(root)/"infraops-soak.prom").read_text(),"second\n")
            self.assertEqual(len(list(Path(root).iterdir())),1)

    def test_success_and_failure_replace_previous_snapshot(self):
        report={"timestamp":1,"containers":{"infraops-ai-agent":{"up":1}},"databases":{"0":{"up":1}}}
        with tempfile.TemporaryDirectory() as root:
            with patch.object(collector.resources,"collect",return_value=report), patch.object(collector.queues,"collect",return_value=(True,"infraops_soak_queue_up 1\n")):
                self.assertTrue(collector.collect_once(self.config(),root))
            path=Path(root)/"infraops-soak.prom"
            self.assertIn("infraops_soak_collector_success 1\n",path.read_text())
            self.assertIn("infraops_soak_collector_queue_partial 0\n",path.read_text())
            with patch.object(collector.resources,"collect",side_effect=RuntimeError("secret")):
                self.assertFalse(collector.collect_once(self.config(),root))
            content=path.read_text()
            self.assertIn("infraops_soak_collector_success 0\n",content)
            self.assertNotIn("secret",content)
            self.assertNotIn("infraops_soak_containers_up",content)

    def test_queue_failure_omits_resource_metrics(self):
        report={"timestamp":1,"containers":{"infraops-ai-agent":{"up":1}},"databases":{"0":{"up":1}}}
        with tempfile.TemporaryDirectory() as root:
            with patch.object(collector.resources,"collect",return_value=report), patch.object(collector.queues,"collect",return_value=(False,"infraops_soak_queue_up 0\n")):
                self.assertFalse(collector.collect_once(self.config(),root))
            content=(Path(root)/"infraops-soak.prom").read_text()
            self.assertIn("infraops_soak_collector_success 0\n",content)
            self.assertIn("infraops_soak_collector_queue_partial 1\n",content)
            self.assertNotIn("infraops_soak_containers_up",content)
