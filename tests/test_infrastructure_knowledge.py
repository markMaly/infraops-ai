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
                c.execute("CREATE TABLE resolver_outcomes (incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,created REAL,operation TEXT)")
                c.execute("CREATE TABLE resolver_memory (id TEXT,incident TEXT,fingerprint TEXT,runbook TEXT,created REAL,evidence TEXT)")
                c.executemany("INSERT INTO resolver_outcomes VALUES (?,?,?,?,?,?,?)",[("a",1,"fp","verified_repair",1,100,"op-a"),("b",1,"fp","escalated",2,101,"op-b"),("c",1,"other","verified_repair",1,102,"op-c")])
                c.execute("CREATE TABLE resolver_episodes (incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)")
                c.executemany("INSERT INTO resolver_episodes VALUES (?,?,?,?,?,?)",[(i,1,fp,90,120,"resolved") for i,fp in [("a","fp"),("b","fp"),("c","other")]])
                for ident,fp in [("a","fp"),("b","fp"),("c","other")]:
                    c.execute("INSERT INTO resolver_memory VALUES (?,?,?,?,?,?)",(ident+":1",ident,fp,"alloy_start",100,json.dumps({"runbook":"alloy_start","operation":"op-"+ident,"running":True,"sample":[1,100],"secret":"private"})))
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

    def test_terminal_operation_proof_and_conflicts(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,created REAL,operation TEXT)")
                c.execute("CREATE TABLE resolver_memory(id TEXT,incident TEXT,fingerprint TEXT,runbook TEXT,created REAL,evidence TEXT)")
                c.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)")
                c.execute("INSERT INTO resolver_outcomes VALUES ('a',1,'fp','verified_repair',1,100,'op')")
                c.execute("INSERT INTO resolver_episodes VALUES ('a',1,'fp',90,110,'resolved')")
                proof={"runbook":"service_start","operation":"op","kind":"maintenance","independent_health":True}
                c.execute("INSERT INTO resolver_memory VALUES ('a:1','a','fp','service_start',100,?)",(json.dumps(proof),))
            get=lambda:infrastructure_knowledge(db,"fp",now=200)["verified_repairs"]
            self.assertEqual(len(get()),1)
            with sqlite3.connect(db) as c:
                c.execute("UPDATE resolver_memory SET evidence=?",(json.dumps(dict(proof,operation="other")),))
            self.assertEqual(get(),[])
            with sqlite3.connect(db) as c:
                c.execute("UPDATE resolver_memory SET evidence=?",(json.dumps(proof),))
                c.execute("UPDATE resolver_episodes SET outcome='superseded'")
            self.assertEqual(get(),[])
            with sqlite3.connect(db) as c:
                c.execute("UPDATE resolver_episodes SET outcome='resolved'")
                c.execute("INSERT INTO resolver_outcomes VALUES ('a',1,'fp','observed_recovery',1,101,NULL)")
            self.assertEqual(get(),[])
