import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.recovery_strategy import recovery_strategy,recovery_strategy_fast_path

class StrategyTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.now=100000
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,created REAL)")
            db.execute("CREATE TABLE resolver_memory(id TEXT,fingerprint TEXT,runbook TEXT,evidence TEXT)")
    def add(self,g,outcome="verified_repair",device="dns1",attempts=1,kind="technitium",operation="op",sample=99900):
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO resolver_outcomes VALUES ('inc',?,'fp',?,?,?,?)",(g,outcome,attempts,operation,self.now-100+g))
            if outcome=="verified_repair":
                proof={"runbook":"service_start","device":device,"kind":kind,"operation":operation,"independent_health":True,"sample_time":sample}
                db.execute("INSERT INTO resolver_memory VALUES (?,'fp','service_start',?)",("inc:"+str(g),json.dumps(proof)))
    def evaluate(self,kind="technitium",device="dns1"):
        return recovery_strategy(self.db,"fp",kind,device,self.now)
    def test_exact_target_two_verified(self):
        self.add(1)
        self.assertFalse(self.evaluate()["eligible_fast_path"])
        self.add(2)
        self.assertTrue(self.evaluate()["eligible_fast_path"])
        self.assertFalse(self.evaluate(device="dns2")["eligible_fast_path"])
    def test_escalation_dominates(self):
        self.add(1)
        self.add(2)
        self.add(2,"escalated")
        self.assertEqual(self.evaluate()["strategy"],"diagnose_prior_failure")
        self.assertFalse(self.evaluate()["eligible_fast_path"])
    def test_spontaneous_not_repair(self):
        self.add(1)
        self.add(2,"observed_recovery",operation=None,attempts=0)
        self.assertFalse(self.evaluate()["eligible_fast_path"])
        self.assertEqual(self.evaluate()["spontaneous"],1)
    def test_multi_attempt_requires_diagnosis(self):
        self.add(1,attempts=2)
        self.add(2)
        self.assertFalse(self.evaluate()["eligible_fast_path"])
    def test_docker_requires_probe(self):
        self.add(1,kind="docker",sample=None)
        self.add(2,kind="docker")
        self.assertFalse(self.evaluate(kind="docker")["eligible_fast_path"])
    def test_policy_and_dependency_gate(self):
        self.add(1)
        self.add(2)
        decision=self.evaluate()
        case={"phase":"diagnosing","grafana":"firing","attempts":0}
        settings={"auto_mode":"full","emergency_stop":False}
        self.assertTrue(recovery_strategy_fast_path(decision,case,settings,[]))
        self.assertFalse(recovery_strategy_fast_path(decision,case,dict(settings,auto_mode="safe"),[]))
        self.assertFalse(recovery_strategy_fast_path(decision,case,dict(settings,emergency_stop=True),[]))
        self.assertFalse(recovery_strategy_fast_path(decision,case,settings,[{"incident":"upstream"}]))
        self.assertFalse(recovery_strategy_fast_path(decision,dict(case,grafana="resolved"),settings,[]))


    def test_conflicting_recovery_outcomes_are_ambiguous(self):
        self.add(1)
        self.add(2)
        self.add(2,"observed_recovery",operation=None,attempts=0)
        self.assertFalse(self.evaluate()["eligible_fast_path"])
        self.assertEqual(self.evaluate()["ambiguous"],1)

    def test_invalid_probe_timestamps_cannot_enable_fast_path(self):
        self.add(1,kind="docker")
        for generation,sample in enumerate((float("nan"),float("inf"),-1,200000),2):
            self.add(generation,kind="docker",sample=sample)
        self.assertFalse(self.evaluate(kind="docker")["eligible_fast_path"])
