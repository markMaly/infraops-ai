import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.runbook_learning import runbook_performance

class LearningTests(unittest.TestCase):
    def test_verified_history_and_ambiguous_outcome(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE resolver_outcomes (incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,created REAL)")
                c.execute("CREATE TABLE resolver_memory (id TEXT,fingerprint TEXT,runbook TEXT,evidence TEXT)")
                c.execute("CREATE TABLE resolver_episodes (incident TEXT,generation INTEGER,started REAL)")
                for i in ("a","b"):
                    c.execute("INSERT INTO resolver_outcomes VALUES (?,1,'fp','verified_repair',1,'op',100)",(i,))
                    c.execute("INSERT INTO resolver_memory VALUES (?,'fp','alloy_start',?)",(i+":1",json.dumps({"runbook":"alloy_start","operation":"op","running":True,"sample":[1,100]})))
                    c.execute("INSERT INTO resolver_episodes VALUES (?,1,90)",(i,))
            result=runbook_performance(db,"fp",110)
            self.assertTrue(result["eligible_fast_path"])
            self.assertEqual(result["mean_recovery_seconds"],10)
            self.assertFalse(runbook_performance(db,"other",110)["eligible_fast_path"])
            with sqlite3.connect(db) as c:
                c.execute("INSERT INTO resolver_outcomes VALUES ('b',1,'fp','escalated',1,'op',105)")
            result=runbook_performance(db,"fp",110)
            self.assertFalse(result["eligible_fast_path"])
            self.assertEqual(result["verified"],1)
            self.assertEqual(result["unsuccessful_or_ambiguous"],1)


    def test_ambiguous_invalid_or_truncated_history_never_enables_fast_path(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE resolver_outcomes (incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,created REAL)")
                c.execute("CREATE TABLE resolver_memory (id TEXT,fingerprint TEXT,runbook TEXT,evidence TEXT)")
                c.execute("CREATE TABLE resolver_episodes (incident TEXT,generation INTEGER,started REAL)")
                for i in ("a","b"):
                    c.execute("INSERT INTO resolver_outcomes VALUES (?,1,'fp','verified_repair',1,'op',100)",(i,))
                    c.execute("INSERT INTO resolver_memory VALUES (?,'fp','alloy_start',?)",(i+":1",json.dumps({"runbook":"alloy_start","operation":"op","running":True,"sample":[1,100]})))
                    c.execute("INSERT INTO resolver_episodes VALUES (?,1,90)",(i,))
            self.assertTrue(runbook_performance(db,"fp",110)["eligible_fast_path"])
            with sqlite3.connect(db) as c:
                c.execute("UPDATE resolver_outcomes SET attempts=2 WHERE incident='b'")
            self.assertFalse(runbook_performance(db,"fp",110)["eligible_fast_path"])
            with sqlite3.connect(db) as c:
                c.execute("UPDATE resolver_outcomes SET attempts=1")
                c.execute("UPDATE resolver_memory SET evidence=? WHERE id='b:1'",(json.dumps({"runbook":"alloy_start","operation":"op","running":True,"sample":[1,float("nan")]}),))
            self.assertFalse(runbook_performance(db,"fp",110)["eligible_fast_path"])
            with sqlite3.connect(db) as c:
                c.execute("UPDATE resolver_memory SET evidence=(SELECT evidence FROM resolver_memory WHERE id='a:1')")
                c.execute("INSERT INTO resolver_outcomes VALUES ('b',1,'fp','observed_recovery',0,NULL,105)")
            self.assertFalse(runbook_performance(db,"fp",110)["eligible_fast_path"])
            with sqlite3.connect(db) as c:
                c.execute("DELETE FROM resolver_outcomes WHERE outcome='observed_recovery'")
                c.execute("INSERT INTO resolver_outcomes SELECT incident,generation,fingerprint,outcome,attempts,operation,created FROM resolver_outcomes")
                for _ in range(4):
                    c.execute("INSERT INTO resolver_outcomes SELECT incident,generation,fingerprint,outcome,attempts,operation,created FROM resolver_outcomes")
            self.assertFalse(runbook_performance(db,"fp",110)["eligible_fast_path"])
