import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.ai_quality import record_ai_attempt,record_ai_feedback,ai_quality_snapshot

class AIQualityTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.now=100000
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,outcome TEXT,created REAL)")
    def record(self,backend="local",model="model",result="success",latency=100,generation=1):
        with sqlite3.connect(self.db) as db:
            record_ai_attempt(db,{"id":"incident","generation":generation},backend,model,"analysis",result,latency,self.now)
    def test_group_latency_and_outcome_dedup(self):
        self.record()
        self.record(latency=200)
        self.record(result="failed",latency=300)
        self.record(result="circuit_open",latency=0)
        self.record(backend="cloud")
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO resolver_outcomes VALUES ('incident',1,'verified_repair',?)",(self.now,))
        result=ai_quality_snapshot(self.db,self.now)
        local=next(g for g in result["groups"] if g["backend"]=="local")
        self.assertEqual((local["responses"],local["failures"],local["circuit_skips"],local["p95_latency_ms"]),(2,1,1,300))
        self.assertEqual(local["associated_verified"],1)
        self.assertFalse(result["causal_attribution"])
    def test_escalation_dominates_and_generation_matters(self):
        self.record()
        self.record(generation=2)
        with sqlite3.connect(self.db) as db:
            db.executemany("INSERT INTO resolver_outcomes VALUES (?,?,?,?)",[("incident",1,"verified_repair",self.now),("incident",1,"escalated",self.now),("incident",2,"observed_recovery",self.now)])
        g=ai_quality_snapshot(self.db,self.now)["groups"][0]
        self.assertEqual((g["associated_verified"],g["associated_escalated"],g["associated_observed_recovery"]),(0,1,1))
    def test_feedback_upsert_and_invalid_target(self):
        self.record()
        self.record(result="failed")
        record_ai_feedback(self.db,1,"incorrect",self.now)
        record_ai_feedback(self.db,1,"helpful",self.now)
        result=ai_quality_snapshot(self.db,self.now)
        self.assertEqual(result["groups"][0]["feedback"],{"helpful":1})
        self.assertEqual(result["reviewable"][0]["verdict"],"helpful")
        for attempt,verdict in ((2,"helpful"),(100,"unsafe"),(1,"unknown")):
            with self.assertRaises(ValueError):
                record_ai_feedback(self.db,attempt,verdict)
    def test_no_data_window_and_invalid_model(self):
        self.assertEqual(ai_quality_snapshot(self.db,self.now)["groups"],[])
        self.record(model="secret model name")
        self.assertEqual(ai_quality_snapshot(self.db,self.now)["groups"][0]["model"],"unidentified")
        self.assertEqual(ai_quality_snapshot(self.db,self.now+31*86400)["groups"],[])
    def test_invalid_attempt_rejected(self):
        with self.assertRaises(ValueError):
            self.record(backend="unknown")
        with self.assertRaises(ValueError):
            self.record(latency=-1)
