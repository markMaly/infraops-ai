import json
import unittest
from resolver.knowledge_bridge import KnowledgeBridge

class KnowledgePersistenceTests(unittest.TestCase):
    def test_roundtrip(self):
        bridge=KnowledgeBridge()
        entry=bridge.record_resolver_repair("repair","fp","runbook",2,.812345,{"verified":True},serial=7)
        bridge.observe_chat_approval("repair","session","reviewed")
        snapshot=bridge.to_dict()
        snapshot["fingerprint_index"]={"wrong":["repair"]}
        restored=KnowledgeBridge.from_dict(json.loads(json.dumps(snapshot)))
        actual=restored.memory["repair"]
        self.assertEqual(actual.resolver_confidence,.812345)
        self.assertEqual(actual.resolver_serial,7)
        self.assertEqual(actual.chat_note,"reviewed")
        self.assertEqual(actual.created_at,entry.created_at)
        self.assertEqual(restored.events,bridge.events)
        self.assertEqual(restored.fingerprint_index,{"fp":["repair"]})
        self.assertEqual(restored.get_strategy_prediction_for_fingerprint("fp")["authority"],"none")

    def test_export_is_non_destructive(self):
        bridge=KnowledgeBridge()
        entry=bridge.record_resolver_repair("r","fp","runbook",1,.8,{"verified":True})
        entry.created_at=1
        snapshot=bridge.to_dict()
        self.assertIn("r",bridge.memory)
        snapshot["entries"]["r"]["resolver_evidence"]["verified"]=False
        self.assertTrue(entry.resolver_evidence["verified"])
        self.assertEqual(bridge.get_recommendations_for_fingerprint("fp"),[])

    def test_invalid_identity_and_ttl(self):
        bridge=KnowledgeBridge()
        bridge.record_resolver_repair("r","fp","runbook",1,.8,{})
        for key,value in (("repair_id","other"),("ttl_seconds",0),("created_at",float("nan")),("chat_feedback","unknown")):
            snapshot=bridge.to_dict()
            snapshot["entries"]["r"][key]=value
            with self.assertRaises(ValueError):
                KnowledgeBridge.from_dict(snapshot)


    def test_sqlite_restart_and_revision_conflict(self):
        import tempfile
        from pathlib import Path
        from resolver.knowledge_bridge import PersistentKnowledgeBridge,KnowledgeRevisionConflict
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"knowledge.db"
            store=PersistentKnowledgeBridge(path)
            rev,bridge=store.load()
            self.assertEqual(rev,0)
            bridge.record_resolver_repair("r","fp","runbook",1,.8,{"verified":True})
            self.assertEqual(store.save(bridge,rev),1)
            other=PersistentKnowledgeBridge(path)
            rev,restored=other.load()
            self.assertEqual(rev,1)
            self.assertIn("r",restored.memory)
            self.assertEqual(other.mutate(lambda b:b.observe_chat_rejection("r","operator","review")),2)
            with self.assertRaises(KnowledgeRevisionConflict):
                store.save(restored,rev)
            rev,latest=store.load()
            self.assertEqual(rev,2)
            self.assertEqual(latest.memory["r"].chat_feedback,"rejected")
            self.assertEqual(latest.get_recommendations_for_fingerprint("fp"),[])

    def test_sqlite_rejects_oversize_and_invalid_snapshot(self):
        import tempfile
        from pathlib import Path
        from resolver.knowledge_bridge import PersistentKnowledgeBridge
        with tempfile.TemporaryDirectory() as tmp:
            store=PersistentKnowledgeBridge(Path(tmp)/"knowledge.db")
            rev,bridge=store.load()
            bridge.record_resolver_repair("r","fp","runbook",1,.8,{"data":"x"*1000})
            store.MAX_BYTES=100
            with self.assertRaises(ValueError):
                store.save(bridge,rev)
            self.assertEqual(store.load()[0],0)
            store.MAX_BYTES=16000000
            bridge.memory["r"].resolver_confidence=float("nan")
            with self.assertRaises(ValueError):
                store.save(bridge,rev)
            self.assertEqual(store.load()[0],0)


    def test_verified_review_persists_feedback_and_rejects_stale_evidence(self):
        import tempfile
        import sqlite3
        import time
        from pathlib import Path
        from contextlib import closing
        from resolver.knowledge_bridge import knowledge_reviewable,knowledge_feedback_request,verified_knowledge_recommendations
        from resolver.infrastructure_knowledge import infrastructure_knowledge
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"knowledge.db"
            now=time.time()
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("CREATE TABLE resolver_memory (id TEXT,incident TEXT,fingerprint TEXT,runbook TEXT,evidence TEXT,created REAL)")
                db.execute("CREATE TABLE resolver_episodes (incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)")
                db.execute("CREATE TABLE resolver_outcomes (incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,detail TEXT,created REAL)")
                db.execute("INSERT INTO resolver_memory VALUES (?,?,?,?,?,?)",("i:1","i","fp","alloy_start",json.dumps({"runbook":"alloy_start","operation":"op","running":True,"sample":[1,now-30]}),now-20))
                db.execute("INSERT INTO resolver_episodes VALUES (?,?,?,?,?,?)",("i",1,"fp",now-60,now-10,"resolved"))
                db.execute("INSERT INTO resolver_outcomes VALUES (?,?,?,?,?,?,?,?)",("i",1,"fp","verified_repair",1,"op","ok",now-20))
            rows=knowledge_reviewable(path)["rows"]
            self.assertEqual(len(rows),1)
            item=rows[0]
            self.assertIsNone(item["verdict"])
            body={"fingerprint":"fp","repair_id":item["repair_id"],"verdict":"rejected"}
            self.assertEqual(knowledge_feedback_request(path,body)["authority"],"none")
            self.assertEqual(knowledge_reviewable(path)["rows"][0]["verdict"],"rejected")
            evidence=infrastructure_knowledge(path,"fp")["verified_repairs"]
            self.assertEqual(verified_knowledge_recommendations(path,"fp",evidence),[])
            knowledge_feedback_request(path,dict(body,verdict="approved"))
            self.assertEqual(knowledge_reviewable(path)["rows"][0]["verdict"],"approved")
            self.assertGreater(verified_knowledge_recommendations(path,"fp",evidence)[0]["score"],.8)
            with self.assertRaises(ValueError):
                knowledge_feedback_request(path,dict(body,authority="full"))
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("INSERT INTO resolver_outcomes VALUES (?,?,?,?,?,?,?,?)",("i",1,"fp","escalated",1,"op","conflicting",now-5))
            self.assertEqual(knowledge_reviewable(path)["rows"],[])
            with self.assertRaises(ValueError):
                knowledge_feedback_request(path,body)
