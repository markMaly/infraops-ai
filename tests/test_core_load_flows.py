"""Deterministic CI load tests; no live devices, no wall-clock performance SLA."""
import gc
import json
import sqlite3
import time
import tracemalloc
import unittest
from concurrent.futures import ThreadPoolExecutor
import test_upgrade_v232 as legacy
from resolver.recovery_orchestration import reserve_recovery_target

class CoreLoadFlows(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def batch(self,count,offset=0):
        now=time.time()-1
        rows=[{"id":f"load-{i}","fingerprint":f"fp-{i}","received":now,"status":"firing","labels":{}} for i in range(offset,offset+count)]
        path=self.f.inbox/"batch.json"
        path.write_text(json.dumps(rows))
        self.f.env["resolver_ingest"]()
        self.assertFalse(path.exists())
        self.assertFalse(path.with_suffix(".bad").exists())

    def test_ten_thousand_alerts_survive_ingestion(self):
        self.batch(10000)
        with sqlite3.connect(self.f.db) as db:
            for table in ("incidents","resolver_cases","resolver_episodes"):
                self.assertEqual(db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0],10000)
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")
        self.f.rpc.assert_not_called()

    def test_hundred_incidents_compete_for_same_target(self):
        self.batch(100)
        with sqlite3.connect(self.f.db) as db:
            db.execute("UPDATE resolver_cases SET phase='resolving'")
        with ThreadPoolExecutor(max_workers=10) as pool:
            result=list(pool.map(lambda i:reserve_recovery_target(self.f.db,"docker:alloy",f"load-{i}",1,format(i,"064x")),range(100)))
        self.assertEqual(result.count("claimed"),1)
        self.assertEqual(result.count("busy"),99)
        self.assertEqual(len(self.f.rows("recovery_reservations")),1)

    def test_repeated_delivery_bounded_retained_memory_and_history(self):
        self.batch(100)
        initial=len(self.f.rows("resolver_journal"))
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        for _ in range(10):
            self.batch(100)
        gc.collect()
        baseline=tracemalloc.get_traced_memory()[0]
        for _ in range(100):
            self.batch(100)
        gc.collect()
        retained=tracemalloc.get_traced_memory()[0]-baseline
        self.assertLess(retained,2*1024*1024)
        self.assertEqual(len(self.f.rows("resolver_cases")),100)
        self.assertEqual(len(self.f.rows("resolver_journal")),initial)
        self.assertEqual(len(self.f.rows("resolver_episodes")),100)
        self.f.rpc.assert_not_called()
