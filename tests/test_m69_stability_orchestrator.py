import copy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from scripts import m69_stability_orchestrator as soak


def sample(t):
    return {"elapsed":t,"resources":{"containers":{"agent":{
        "up":1,"memory_bytes":100*soak.MIB,"memory_limit_bytes":1024*soak.MIB,
        "main_rss_bytes":50*soak.MIB,"main_fds":10,"main_threads":5,
        "tasks":8,"restart_count":0}},"databases":{"0":{
        "up":1,"bytes":100,"wal_bytes":0,"disk_free_bytes":10*1024*soak.MIB}}}}


class StabilityTests(unittest.TestCase):
    def evaluate(self, rows):
        return soak.evaluate(rows,["agent"],["/tmp/test.db"],120,60)

    def test_complete_stable(self):
        report=self.evaluate([sample(0),sample(60),sample(120)])
        self.assertEqual(report["status"],"PASS")
        self.assertFalse(report["release_authorized"])

    def test_incomplete(self):
        self.assertEqual(self.evaluate([sample(0)])["status"],"INCOMPLETE")
        self.assertEqual(self.evaluate([])["status"],"INCOMPLETE")

    def test_gap(self):
        self.assertEqual(self.evaluate([sample(0),sample(180)])["status"],"FAIL")

    def test_resource_regressions(self):
        for key,value in (("memory_bytes",500*soak.MIB),("main_fds",100),
                          ("restart_count",1),("up",0),("main_threads",100)):
            with self.subTest(key=key):
                rows=[sample(0),sample(60),sample(120)]
                rows[1]["resources"]["containers"]["agent"][key]=value
                self.assertEqual(self.evaluate(rows)["status"],"FAIL")

    def test_database_growth_and_missing_metrics(self):
        rows=[sample(0),sample(60),sample(120)]
        rows[1]["resources"]["databases"]["0"]["wal_bytes"]=2*soak.DB_GROWTH
        self.assertEqual(self.evaluate(rows)["status"],"FAIL")
        del rows[1]["resources"]["containers"]["agent"]["main_fds"]
        self.assertIn("containers:agent:invalid_metrics",self.evaluate(rows)["failures"])

    def test_run_persists_evidence_without_overwrite(self):
        now=[0]
        with tempfile.TemporaryDirectory() as root:
            args=SimpleNamespace(output=Path(root)/"run",container=["agent"],
                                 database=["/tmp/test.db"],duration=120,interval=60)
            report=soak.run(args,collect=lambda *_:sample(now[0])["resources"],
                            clock=lambda:now[0],sleep=lambda seconds:now.__setitem__(0,now[0]+seconds))
            self.assertEqual(report["status"],"PASS")
            self.assertEqual(len((args.output/"samples.jsonl").read_text().splitlines()),3)
            self.assertEqual(json.loads((args.output/"report.json").read_text()),report)
            with self.assertRaises(FileExistsError):
                soak.run(args)
