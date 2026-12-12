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

    def test_host_monitoring_requires_host_evidence(self):
        report={"timestamp":1,"containers":{"infraops-ai-agent":{"up":1}},"databases":{"0":{"up":1}}}
        config={**self.config(),"host_monitoring":True}
        with tempfile.TemporaryDirectory() as root:
            with patch.object(collector.resources,"collect",return_value=report), patch.object(collector.queues,"collect",return_value=(True,"infraops_soak_queue_up 1\n")):
                self.assertFalse(collector.collect_once(config,root))
            self.assertIn("infraops_soak_collector_success 0\n",(Path(root)/"infraops-soak.prom").read_text())
            report2={**report,"host":{"up":1,"observed":__import__("time").time()}}
            with patch.object(collector.resources,"collect",return_value=report2), patch.object(collector.queues,"collect",return_value=(True,"infraops_soak_queue_up 1\n")):
                self.assertTrue(collector.collect_once(config,root))
            with patch.object(collector.resources,"collect",return_value={**report,"host":{"up":True}}), patch.object(collector.queues,"collect",return_value=(True,"infraops_soak_queue_up 1\n")):
                self.assertFalse(collector.collect_once(config,root))

    def test_protected_collect_publishes_config_failure(self):
        with tempfile.TemporaryDirectory() as root:
            root_path=Path(root).resolve()
            output=root_path
            missing=root_path/"missing.json"
            self.assertEqual(collector.protected_collect(missing,output),1)
            content=(output/"infraops-soak.prom").read_text()
            self.assertIn("infraops_soak_collector_success 0\n",content)
            self.assertIn("infraops_soak_collector_config_error 1\n",content)

            bad=root_path/"bad.json"
            bad.write_text("{not-json",encoding="utf-8")
            self.assertEqual(collector.protected_collect(bad,output),1)
            self.assertIn("infraops_soak_collector_config_error 1\n",(output/"infraops-soak.prom").read_text())

            huge=root_path/"huge.json"
            huge.write_bytes(b"{" + b"a"*70000)
            self.assertEqual(collector.protected_collect(huge,output),1)

            schema=root_path/"schema.json"
            schema.write_text('{"containers":[],"databases":["/tmp/a"],"queue_database":"/tmp/a"}',encoding="utf-8")
            self.assertEqual(collector.protected_collect(schema,output),1)
