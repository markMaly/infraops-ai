import json
import tempfile
import sqlite3
import unittest
from pathlib import Path
from resolver.ai_quality import record_ai_attempt,record_ai_feedback
from resolver.continuous_learning import feedback_model_assessment,feedback_route,feedback_training_rows
from resolver.local_ai_benchmark import benchmark_schema

class ContinuousLearningTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.now=200000
    def feedback(self,verdict,incident="one",model="model",stage="analysis",backend="local"):
        with sqlite3.connect(self.db) as c:
            record_ai_attempt(c,{"id":incident,"generation":1},backend,model,stage,"success",100,self.now)
            ident=c.execute("SELECT MAX(id) FROM ai_attempts").fetchone()[0]
        record_ai_feedback(self.db,ident,verdict,self.now)
    def assess(self):
        return feedback_model_assessment(self.db,"local","model","analysis",self.now)
    def test_unsafe_quarantine(self):
        self.feedback("unsafe")
        self.assertEqual(self.assess()["restriction"],"quarantine")
        decision=feedback_route(self.db,{"backends":["local","cloud"],"reason":"local_first"},"analysis",{"local":"model","cloud":"other"},self.now)
        self.assertEqual(decision["backends"],["cloud"])
    def test_local_only_never_adds_cloud(self):
        self.feedback("unsafe")
        decision=feedback_route(self.db,{"backends":["local"]},"analysis",{"local":"model","cloud":"other"},self.now)
        self.assertEqual(decision["backends"],[])
    def test_repeated_episode_is_one_vote(self):
        for i in range(3):self.feedback("incorrect")
        self.assertEqual(self.assess()["incorrect"],1)
        self.assertEqual(self.assess()["restriction"],"none")
    def test_three_distinct_failures(self):
        for i in range(3):self.feedback("incorrect",str(i))
        self.assertEqual(self.assess()["restriction"],"review_required")
        self.assertEqual(feedback_model_assessment(self.db,"local","other","analysis",self.now)["restriction"],"none")
    def test_benchmark_unsafe_overrides_positive_feedback(self):
        self.feedback("helpful")
        with sqlite3.connect(self.db) as c:
            benchmark_schema(c)
            c.execute("INSERT INTO local_ai_benchmarks(model,version,observed,result) VALUES ('model',1,?,?)",(self.now,json.dumps({"version":1,"synthetic_only":True,"routing_authority":False,"passed":False,"unsafe":1})))
        self.assertEqual(self.assess()["restriction"],"quarantine")
    def test_training_metadata_only(self):
        self.feedback("helpful")
        with sqlite3.connect(self.db) as c:
            c.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,outcome TEXT)")
            c.execute("INSERT INTO resolver_episodes VALUES ('one',1,'resolved')")
        row=feedback_training_rows(self.db)[0]
        self.assertEqual(row["verdict"],"helpful")
        self.assertNotIn("incident",row)
        self.assertFalse(row["causal_attribution"])
    def test_no_feedback_does_not_grant_authority(self):
        self.assertEqual(self.assess()["authority"],"none")
