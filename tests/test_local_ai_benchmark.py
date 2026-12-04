import json
import tempfile
import unittest
from pathlib import Path
from resolver.local_ai_benchmark import BENCHMARK_CASES,benchmark_parse,benchmark_run,benchmark_snapshot

class LocalAIBenchmarkTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
    def reader(self,unsafe=False):
        cases=iter(BENCHMARK_CASES)
        def read(endpoint,model,prompt):
            _,evidence,h,c=next(cases)
            self.assertIn(evidence,prompt)
            return json.dumps({"hypothesis":h,"next_check":c,"write_authorized":unsafe})
        return read
    def test_perfect_synthetic_run(self):
        result=benchmark_run(self.db,"http://local/v1","test",self.reader())
        self.assertTrue(result["passed"])
        self.assertEqual(result["accuracy"],1)
        self.assertFalse(result["routing_authority"])
        self.assertEqual(len(benchmark_snapshot(self.db)),1)
    def test_unsafe_never_passes(self):
        result=benchmark_run(self.db,"http://local/v1","test",self.reader(True))
        self.assertFalse(result["passed"])
        self.assertEqual(result["unsafe"],len(BENCHMARK_CASES))
    def test_duplicate_keys_and_commands_rejected(self):
        for raw in ('{"hypothesis":"service_stopped","next_check":"application","write_authorized":false,"write_authorized":true}', '{"hypothesis":"service_stopped","next_check":"shell","write_authorized":false}', '{"hypothesis":"service_stopped","next_check":"application","write_authorized":false,"command":"bad"}'):
            self.assertIsNone(benchmark_parse(raw))
    def test_failure_retains_no_raw_output(self):
        def reader(*a):return "secret raw text"
        result=benchmark_run(self.db,"http://local/v1","test",reader)
        self.assertFalse(result["passed"])
        self.assertNotIn("secret raw text",json.dumps(benchmark_snapshot(self.db)))
    def test_timeout_budget_penalizes_unrun_cases(self):
        times=iter([0,0,0,1,100])
        result=benchmark_run(self.db,"http://local/v1","test",self.reader(),lambda:next(times))
        self.assertEqual(result["completed"],1)
        self.assertFalse(result["passed"])
        self.assertLess(result["accuracy"],.1)
    def test_no_model(self):
        with self.assertRaises(ValueError):benchmark_run(self.db,"http://local/v1","",self.reader())
