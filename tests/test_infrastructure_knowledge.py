import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.infrastructure_knowledge import infrastructure_knowledge,knowledge_prompt_context

class KnowledgeTests(unittest.TestCase):
    def test_exact_fingerprint_and_verified_proof(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE resolver_outcomes (incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,created REAL)")
                c.execute("CREATE TABLE resolver_memory (id TEXT,incident TEXT,fingerprint TEXT,runbook TEXT,created REAL,evidence TEXT)")
                c.executemany("INSERT INTO resolver_outcomes VALUES (?,?,?,?,?,?)",[("a",1,"fp","verified_repair",1,100),("b",1,"fp","escalated",2,101),("c",1,"other","verified_repair",1,102)])
                for ident,fp in [("a","fp"),("b","fp"),("c","other")]:
                    c.execute("INSERT INTO resolver_memory VALUES (?,?,?,?,?,?)",(ident+":1",ident,fp,"alloy_start",100,json.dumps({"running":True,"sample":[1,100],"secret":"private"})))
            context=infrastructure_knowledge(db,"fp",now=200)
            self.assertEqual(len(context["verified_repairs"]),1)
            self.assertEqual(len(context["outcomes"]),2)
            self.assertNotIn("private",str(context))
            self.assertEqual(context["authority"],"none")
    def test_context_limit_is_valid_json(self):
        context={"authority":"none","topology":[{"peer":"x"*1000} for _ in range(20)]}
        encoded=knowledge_prompt_context(context,100)
        self.assertLessEqual(len(encoded),100)
        self.assertEqual(json.loads(encoded)["authority"],"none")
