import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from scripts import m69_stability_orchestrator as soak
from test_m69_stability_orchestrator import sample


class SoakDurationTests(unittest.TestCase):
    def evaluate(self, rows):
        return soak.evaluate(rows, ["agent"], ["/tmp/test.db"], 120, 60)

    def test_delayed_first_sample_requires_full_observed_duration(self):
        self.assertEqual(self.evaluate([sample(30), sample(60), sample(120)])["status"], "INCOMPLETE")
        self.assertEqual(self.evaluate([sample(30), sample(90), sample(150)])["status"], "PASS")

    def test_boolean_availability_is_not_valid_evidence(self):
        rows = [sample(0), sample(60), sample(120)]
        rows[1]["resources"]["containers"]["agent"]["up"] = True
        self.assertEqual(self.evaluate(rows)["status"], "FAIL")

    def test_boolean_elapsed_is_not_valid_evidence(self):
        self.assertEqual(self.evaluate([sample(False), sample(60), sample(120)])["status"], "FAIL")

    def test_runner_waits_for_full_observed_span(self):
        now = [0]
        def collect(*args):
            now[0] += 5
            return sample(now[0])["resources"]
        with tempfile.TemporaryDirectory() as root:
            args = SimpleNamespace(output=Path(root)/"run", container=["agent"],
                                   database=["/tmp/test.db"], duration=120, interval=60)
            result = soak.run(args, collect=collect, clock=lambda:now[0],
                              sleep=lambda seconds:now.__setitem__(0,now[0]+seconds))
            self.assertEqual(result["status"], "PASS")
            self.assertGreaterEqual(result["elapsed_seconds"], 125)
            self.assertFalse(result["release_authorized"])
