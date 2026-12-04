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


    def test_typed_runbook_classification_and_legacy_evidence(self):
        from resolver.infrastructure_knowledge import REPAIR_RUNBOOKS,repair_runbook_classification
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE resolver_outcomes (incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,created REAL,operation TEXT)")
                c.execute("CREATE TABLE resolver_memory (id TEXT,incident TEXT,fingerprint TEXT,runbook TEXT,created REAL,evidence TEXT)")
                c.execute("CREATE TABLE resolver_episodes (incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)")
                cases=[(kind,runbook,"unclassified" if kind in ("ubuntu","technitium") else runbook,True) for kind,runbook in REPAIR_RUNBOOKS.items()]
                cases.extend([("maintenance","service_start","unclassified",True),("ubuntu","service_start","unclassified",True),("plex","certificate_renewal",None,True),("certificate","certificate_renewal",None,False),("unknown","service_start",None,True)])
                for i,(kind,stored,expected,healthy) in enumerate(cases):
                    ident="case"+str(i)
                    proof={"runbook":stored,"kind":kind,"operation":"op","independent_health":healthy,"device":"private"}
                    c.execute("INSERT INTO resolver_outcomes VALUES (?,1,?,'verified_repair',1,100,'op')",(ident,ident))
                    c.execute("INSERT INTO resolver_memory VALUES (?,?,?,?,100,?)",(ident+":1",ident,ident,stored,json.dumps(proof)))
                    c.execute("INSERT INTO resolver_episodes VALUES (?,1,?,90,110,'resolved')",(ident,ident))
            for i,(kind,stored,expected,healthy) in enumerate(cases):
                with self.subTest(kind=kind,stored=stored,healthy=healthy):
                    result=infrastructure_knowledge(db,"case"+str(i),now=200)["verified_repairs"]
                    if expected is None:
                        self.assertEqual(result,[])
                    else:
                        self.assertEqual(len(result),1)
                        self.assertEqual(result[0]["runbook"],expected)
                        self.assertNotIn("private",str(result))
            self.assertEqual(repair_runbook_classification(None),"unclassified")


    def test_explicit_service_action_distinguishes_start_and_restart(self):
        from resolver.infrastructure_knowledge import repair_runbook_classification
        self.assertEqual(repair_runbook_classification("ubuntu","start"),"linux_service_start")
        self.assertEqual(repair_runbook_classification("ubuntu","restart"),"linux_service_restart")
        self.assertEqual(repair_runbook_classification("technitium","start"),"technitium_service_start")
        self.assertEqual(repair_runbook_classification("technitium","restart"),"technitium_service_restart")
        self.assertEqual(repair_runbook_classification("technitium"),"unclassified")
        self.assertEqual(repair_runbook_classification("ubuntu","stop"),"unclassified")
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE resolver_outcomes (incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,created REAL,operation TEXT)")
                c.execute("CREATE TABLE resolver_memory (id TEXT,incident TEXT,fingerprint TEXT,runbook TEXT,created REAL,evidence TEXT)")
                c.execute("CREATE TABLE resolver_episodes (incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)")
                c.execute("INSERT INTO resolver_outcomes VALUES ('a',1,'fp','verified_repair',1,100,'op')")
                c.execute("INSERT INTO resolver_episodes VALUES ('a',1,'fp',90,110,'resolved')")
                proof={"runbook":"linux_service_restart","kind":"ubuntu","operation":"op","independent_health":True,"service_action":"restart"}
                c.execute("INSERT INTO resolver_memory VALUES ('a:1','a','fp','linux_service_restart',100,?)",(json.dumps(proof),))
            get=lambda:infrastructure_knowledge(db,"fp",now=200)["verified_repairs"]
            self.assertEqual(get()[0]["runbook"],"linux_service_restart")
            with sqlite3.connect(db) as c:
                c.execute("UPDATE resolver_memory SET evidence=?",(json.dumps(dict(proof,service_action="start")),))
            self.assertEqual(get(),[])
