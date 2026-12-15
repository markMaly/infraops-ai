"""Run on a dedicated Linux test host:
INFRAOPS_SOAK_SECONDS=86400 python -m unittest discover -s tests -p test_long_soak.py -v

Uses temporary SQLite only; never connects to real infrastructure.
Short smoke coverage runs in ordinary CI.
"""
import gc
import json
import os
import sqlite3
import time
import tracemalloc
import unittest
from unittest.mock import patch
import test_upgrade_v232 as legacy

class LongSoakTests(unittest.TestCase):
    def exercise(self,seconds,interval):
        f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        f.setUp()
        self.addCleanup(f.doCleanups)
        def batch(cycle):
            now=time.time()-1
            rows=[{"id":f"soak-{i}","fingerprint":f"fp-{i}","received":now,"status":"firing","labels":{"alertname":"unknown"}} for i in range(100)]
            path=f.inbox/"batch.json"
            path.write_text(json.dumps(rows))
            f.env["resolver_ingest"]()
            self.assertFalse(path.exists())
            self.assertFalse(path.with_suffix(".bad").exists())
            with legacy.connect(f.db) as db:
                for table in ("incidents","resolver_cases","resolver_episodes"):
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0],100)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM resolver_journal").fetchone()[0],100)
                if cycle%60==0:
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")
        with patch("socket.socket.connect",side_effect=AssertionError("Network prohibited")):
            tracemalloc.start()
            try:
                for cycle in range(5):
                    batch(cycle)
                gc.collect()
                baseline=tracemalloc.get_traced_memory()[0]
                deadline=time.monotonic()+seconds
                cycles=0
                started=time.monotonic()
                while time.monotonic()<deadline:
                    batch(cycles)
                    gc.collect()
                    retained=tracemalloc.get_traced_memory()[0]-baseline
                    self.assertLess(retained,8*1024*1024)
                    cycles+=1
                    if cycles%60==0:
                        print("soak cycles",cycles,"retained bytes",retained,flush=True)
                    time.sleep(max(0,min(interval,deadline-time.monotonic())))
                self.assertGreater(cycles,0)
                with legacy.connect(f.db) as db:
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")
                print("soak completed", cycles, "cycles", round(time.monotonic()-started,2), "seconds", flush=True)
                f.rpc.assert_not_called()
            finally:
                tracemalloc.stop()

    def test_short_soak_smoke(self):
        interval=float(os.environ.get("INFRAOPS_SOAK_INTERVAL", "0.01"))
        self.exercise(int(os.environ.get("INFRAOPS_SOAK_SMOKE_SECONDS", "1")),interval)

    @unittest.skipUnless(os.environ.get("INFRAOPS_SOAK_SECONDS"),"Explicit long soak opt-in")
    def test_long_soak(self):
        """Hour-scale isolated soak: continuous ingest under network denial.

        Duration comes from INFRAOPS_SOAK_SECONDS (CI extended = 3600).
        Interval defaults to 0.01s — a historical hardcoded 5s sleep idled
        ~99.9% of wall time and did not exercise SQLite/memory. Assertions
        (memory ceiling, integrity_check, no network, cycles>0) are unchanged.
        """
        seconds=int(os.environ["INFRAOPS_SOAK_SECONDS"])
        self.assertTrue(60<=seconds<=259200)
        interval=float(os.environ.get("INFRAOPS_SOAK_INTERVAL", "0.01"))
        self.assertTrue(0<=interval<=60)
        self.exercise(seconds,interval)
